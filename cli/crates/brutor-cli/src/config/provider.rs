// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Configuration providers: other products that own configuration kinds.
//!
//! A provider is an external subcommand (`brutor-<name>` on `PATH`),
//! registered explicitly with the profile (`config_providers`, or
//! `BRUTOR_CONFIG_PROVIDERS`): `brutor` never runs a binary to ask whether
//! it is one. It answers `brutor-<name> config describe --json` with a
//! [`ProviderDescription`]: its kinds and their JSON Schemas, its endpoints
//! and the profile service URL they are relative to. It keeps the same plan
//! and apply contract as Agent Control (the same request, `Plan`,
//! `ApplyResult` and error documents, `cli/schemas/provider/v1/`), and a
//! kind that `expands` turns its documents into Agent Control documents
//! (`expand`).
//!
//! Descriptions are cached per provider version, so `validate` works
//! offline. The provider is called with the profile's admin credential, as
//! a Bearer token, over the service URL; the child process of `describe`
//! gets the context variables and never a credential.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use brutor_api::{Method, Operation, Request};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::schemas::AgentControl;
use super::{STACK_KIND, jcs};
use crate::env::Env;
use crate::error::{CliCode, CliError};
use crate::external::ChildContext;
use crate::http::Credential;
use crate::session::Session;

/// The provider contract's `apiVersion`.
pub const PROVIDER_API_VERSION: &str = "ai.brutor/provider/v1";
/// The longest a provider takes to describe itself.
pub const DESCRIBE_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest description read.
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024 * 1024;

/// A provider's name and version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderInfo {
    /// The name: `brutor-<name>`.
    pub name: String,
    /// Its version (the cache key of its description).
    pub version: String,
}

/// A kind a provider owns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderKind {
    /// The kind (`UpperCamelCase`); never an Agent Control kind or `Stack`.
    pub kind: String,
    /// The JSON Schema of its documents (draft 2020-12, self-contained:
    /// no reference outside it), for `validate` offline.
    pub schema: Value,
    /// Its documents expand into Agent Control documents (`endpoints.expand`).
    #[serde(default)]
    pub expands: bool,
}

/// A provider's endpoints, relative to its service URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderEndpoints {
    /// `POST`: a `PlanRequest`, answered by a `Plan`.
    pub plan: String,
    /// `POST`: an `ApplyRequest`, answered by an `ApplyResult`.
    pub apply: String,
    /// `GET`: the provider's documents (`kind`, `stack`, `full`, `generated` as query), answered by an `Export`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    /// `POST`: an `ExpandRequest`, answered by an `ExpandResult` (required when a kind `expands`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expand: Option<String>,
}

/// `brutor-<name> config describe --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProviderDescription {
    /// `ai.brutor/provider/v1`.
    pub api_version: String,
    /// `ProviderDescription`.
    pub kind: String,
    /// The provider.
    pub provider: ProviderInfo,
    /// The kinds it owns.
    pub kinds: Vec<ProviderKind>,
    /// Its endpoints.
    pub endpoints: ProviderEndpoints,
    /// The profile service whose URL the endpoints are relative to (`services.<service>`).
    pub service: String,
}

/// The request of `expand`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExpandRequest {
    /// `ai.brutor/provider/v1`.
    pub api_version: String,
    /// `ExpandRequest`.
    pub kind: String,
    /// The profile's tenant (`null` on Community).
    pub tenant: Option<String>,
    /// The documents of the provider's kinds that expand, secrets still as
    /// `secretRef` (never resolved).
    pub documents: Vec<Value>,
    /// `sha256:<hex>` over the RFC 8785 canonical JSON of `documents`.
    pub input_digest: String,
}

/// A stack the generated documents belong to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpandStack {
    /// The stack's name.
    pub name: String,
    /// The provider document it is generated from: `Kind/name`.
    pub owner: String,
}

/// A warning of an expansion, shown by `diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpandWarning {
    /// A code (`snake_case`).
    pub code: String,
    /// One sentence.
    pub message: String,
    /// The provider document it concerns: `Kind/name`.
    pub document: Option<String>,
}

/// The answer of `expand`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExpandResult {
    /// `ai.brutor/provider/v1`.
    pub api_version: String,
    /// `ExpandResult`.
    pub kind: String,
    /// The request's `inputDigest`.
    pub input_digest: String,
    /// Every stack the generated documents belong to.
    pub stacks: Vec<ExpandStack>,
    /// Agent Control documents, each labelled `ai.brutor/generated-by:
    /// <Kind>/<name>` with `metadata.stack` one of `stacks`, and one
    /// `Stack` document per stack.
    pub documents: Vec<Value>,
    /// `sha256:<hex>` over the RFC 8785 canonical JSON of `documents`.
    pub output_digest: String,
    /// Warnings, rendered by `diff`.
    #[serde(default)]
    pub warnings: Vec<ExpandWarning>,
}

/// A registered provider, described.
#[derive(Debug, Clone)]
pub struct Provider {
    /// Its name.
    pub name: String,
    /// The description.
    pub description: ProviderDescription,
    /// Whether the description came from the cache (the provider did not answer).
    pub cached: bool,
}

impl Provider {
    /// Whether it owns `kind`.
    pub fn owns(&self, kind: &str) -> bool {
        self.description.kinds.iter().any(|k| k.kind == kind)
    }

    /// The kind entry of `kind`.
    pub fn kind(&self, kind: &str) -> Option<&ProviderKind> {
        self.description.kinds.iter().find(|k| k.kind == kind)
    }

    /// Its owner name in a merged plan: `provider:<name>`.
    pub fn owner(&self) -> String {
        format!("provider:{}", self.name)
    }
}

fn contract(name: &str, message: impl Into<String>) -> CliError {
    CliError::new(CliCode::ProviderContract, format!("the configuration provider {name}: {}", message.into()))
        .with_detail("provider", name)
        .with_hint("the provider contract is cli/schemas/provider/v1 (docs: Brutor CLI, configuration reference, provider)")
}

/// Check a description against the contract and against Agent Control's kinds.
pub fn check_description(
    name: &str,
    d: &ProviderDescription,
    ac: &AgentControl,
) -> Result<(), CliError> {
    if d.api_version != PROVIDER_API_VERSION || d.kind != "ProviderDescription" {
        return Err(contract(
            name,
            format!(
                "its description is not `apiVersion: {PROVIDER_API_VERSION}`, `kind: ProviderDescription`"
            ),
        ));
    }
    if d.provider.name != name {
        return Err(contract(
            name,
            format!("it describes itself as {:?}", d.provider.name),
        ));
    }
    if d.provider.version.is_empty()
        || d.provider.version.len() > 64
        || !d
            .provider
            .version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+-_".contains(c))
    {
        return Err(contract(
            name,
            "its version is 1 to 64 letters, digits and `.+-_`",
        ));
    }
    if d.kinds.is_empty() {
        return Err(contract(name, "it owns no kind"));
    }
    for k in &d.kinds {
        if !crate::output::kinds::valid_kind_name(&k.kind) {
            return Err(contract(name, format!("{:?} is not a kind's name", k.kind)));
        }
        if k.kind == STACK_KIND || ac.owns(&k.kind) {
            return Err(contract(
                name,
                format!("it claims {}, which is Agent Control's", k.kind),
            ));
        }
        if !k.schema.is_object() {
            return Err(contract(
                name,
                format!("the schema of {} is not a JSON Schema object", k.kind),
            ));
        }
        if k.expands && d.endpoints.expand.is_none() {
            return Err(contract(
                name,
                format!(
                    "{} expands, and the provider has no `expand` endpoint",
                    k.kind
                ),
            ));
        }
    }
    for e in [
        Some(&d.endpoints.plan),
        Some(&d.endpoints.apply),
        d.endpoints.export.as_ref(),
        d.endpoints.expand.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !e.starts_with('/')
            || e.contains("..")
            || e.contains("//")
            || e.contains('?')
            || e.contains('#')
        {
            return Err(contract(
                name,
                format!("the endpoint {e:?} is a path on its service (`/v1/config/plan`)"),
            ));
        }
    }
    if !crate::profile::validate_service_name(&d.service).is_ok() {
        return Err(contract(
            name,
            format!("{:?} is not a service name", d.service),
        ));
    }
    Ok(())
}

/// Two providers never own one kind.
pub fn check_overlaps(providers: &[Provider]) -> Result<(), CliError> {
    for (i, a) in providers.iter().enumerate() {
        for b in &providers[i + 1..] {
            if let Some(k) = a.description.kinds.iter().find(|k| b.owns(&k.kind)) {
                return Err(contract(
                    &b.name,
                    format!("it claims {}, which {} owns too", k.kind, a.name),
                ));
            }
        }
    }
    Ok(())
}

fn cache_path(env: &dyn Env, name: &str, version: Option<&str>) -> Option<PathBuf> {
    let dir = super::schemas::cache_dir(env)?.join("providers").join(name);
    Some(match version {
        Some(v) => dir.join(format!("{v}.json")),
        None => dir.join("current"),
    })
}

/// The cached description of `name` (the version it last answered).
pub fn read_cache(env: &dyn Env, name: &str) -> Option<ProviderDescription> {
    let current = std::fs::read_to_string(cache_path(env, name, None)?).ok()?;
    let text = std::fs::read(cache_path(env, name, Some(current.trim()))?).ok()?;
    serde_json::from_slice(&text).ok()
}

fn write_cache(env: &dyn Env, d: &ProviderDescription) {
    let (Some(file), Some(current)) = (
        cache_path(env, &d.provider.name, Some(&d.provider.version)),
        cache_path(env, &d.provider.name, None),
    ) else {
        return;
    };
    if let Some(dir) = file.parent()
        && std::fs::create_dir_all(dir).is_err()
    {
        return;
    }
    if let Ok(text) = serde_json::to_vec_pretty(d) {
        let _ = crate::commands::files::write_atomically(&file, &text);
        let _ = crate::commands::files::write_atomically(&current, d.provider.version.as_bytes());
    }
}

/// Run `program config describe --json` with `context`; its description.
pub fn describe_program(
    name: &str,
    program: &Path,
    context: &ChildContext,
) -> Result<ProviderDescription, CliError> {
    let mut cmd = Command::new(program);
    cmd.args(["config", "describe", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for v in crate::external::credential_vars() {
        cmd.env_remove(v);
    }
    for (k, v) in &context.set {
        cmd.env(k, v);
    }
    let unavailable = |m: String| {
        CliError::new(
            CliCode::ProviderUnavailable,
            format!("the configuration provider {name}: {m}"),
        )
        .with_detail("provider", name)
    };
    let mut child = cmd
        .spawn()
        .map_err(|e| unavailable(format!("cannot run {}: {e}", program.display())))?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s
                .take(MAX_DESCRIPTION_BYTES as u64 + 1)
                .read_to_end(&mut buf);
        }
        buf
    });
    let err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if started.elapsed() > DESCRIBE_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(unavailable(format!(
                    "`config describe` did not answer within {}s",
                    DESCRIBE_TIMEOUT.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(unavailable(e.to_string())),
        }
    };
    let bytes = out.join().unwrap_or_default();
    let errtext = String::from_utf8_lossy(&err.join().unwrap_or_default())
        .trim()
        .chars()
        .take(300)
        .collect::<String>();
    if !status.success() {
        return Err(unavailable(format!(
            "`config describe --json` failed ({status}){}",
            if errtext.is_empty() {
                String::new()
            } else {
                format!(": {errtext}")
            }
        )));
    }
    if bytes.len() > MAX_DESCRIPTION_BYTES {
        return Err(contract(
            name,
            format!("its description is larger than {MAX_DESCRIPTION_BYTES} bytes"),
        ));
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| contract(name, format!("its description is not JSON: {e}")))?;
    let schema: Value = serde_json::from_str(DESCRIPTION_SCHEMA).unwrap_or(Value::Null);
    if let Ok(v) = jsonschema::validator_for(&schema) {
        let errors: Vec<String> = v
            .iter_errors(&value)
            .take(5)
            .map(|e| {
                format!(
                    "{}: {e}",
                    super::schemas::dotted(&e.instance_path.to_string())
                )
            })
            .collect();
        if !errors.is_empty() {
            return Err(contract(
                name,
                format!(
                    "its description does not follow the schema: {}",
                    errors.join("; ")
                ),
            ));
        }
    }
    serde_json::from_value(value).map_err(|e| contract(name, format!("its description: {e}")))
}

fn type_schema<T: schemars::JsonSchema>(kind: &str) -> Value {
    let generator = schemars::generate::SchemaSettings::draft2020_12().into_generator();
    let mut v = serde_json::to_value(generator.into_root_schema_for::<T>()).unwrap_or(Value::Null);
    if let Some(props) = v.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert("apiVersion".into(), serde_json::json!({"const": PROVIDER_API_VERSION, "description": "`ai.brutor/provider/v1`"}));
        props.insert("kind".into(), serde_json::json!({"const": kind}));
    }
    v
}

/// The provider contract, `cli/schemas/provider/v1/<Name>.json`: the
/// description and expansion documents (this CLI's), and the plan and
/// apply documents (Agent Control's, `GET /v1/admin/config/schema`
/// `contract`, recorded in `cli/schemas/config/contract.json`).
pub fn contract_schemas() -> Vec<(String, Value)> {
    let mut out = vec![
        (
            "ProviderDescription".to_owned(),
            type_schema::<ProviderDescription>("ProviderDescription"),
        ),
        (
            "ExpandRequest".to_owned(),
            type_schema::<ExpandRequest>("ExpandRequest"),
        ),
        (
            "ExpandResult".to_owned(),
            type_schema::<ExpandResult>("ExpandResult"),
        ),
    ];
    let server: Value = serde_json::from_str(SERVER_CONTRACT).unwrap_or(Value::Null);
    for name in [
        "PlanRequest",
        "ApplyRequest",
        "Plan",
        "ApplyResult",
        "Export",
    ] {
        let mut s = server[name].clone();
        if let Some(m) = s.as_object_mut() {
            m.insert(
                "$schema".into(),
                Value::String("https://json-schema.org/draft/2020-12/schema".into()),
            );
        }
        out.push((name.to_owned(), s));
    }
    for (name, s) in &mut out {
        if let Some(m) = s.as_object_mut() {
            m.insert(
                "$id".into(),
                Value::String(format!(
                    "https://docs.brutor.ai/schemas/provider/v1/{name}.json"
                )),
            );
        }
    }
    out
}

/// Agent Control's plan and apply documents (the provider contract's half).
pub const SERVER_CONTRACT: &str = include_str!("../../../../schemas/config/contract.json");

/// The published schema of [`ProviderDescription`].
pub const DESCRIPTION_SCHEMA: &str =
    include_str!("../../../../schemas/provider/v1/ProviderDescription.json");

/// The registered providers, described (from the cache when `offline`, or
/// when the provider cannot answer and a cached description exists).
pub fn registered(
    session: &Session<'_>,
    ac: &AgentControl,
    offline: bool,
) -> Result<Vec<Provider>, CliError> {
    let sel = session.selection()?;
    let env = session.host.env();
    let mut out = Vec::new();
    for name in &sel.config_providers {
        let cwd = session.host.current_dir();
        let cached = || read_cache(env, name);
        let description = match crate::external::resolve(name, env, cwd.as_deref()) {
            None => match (offline, cached()) {
                (true, Some(d)) => Provider {
                    name: name.clone(),
                    description: d,
                    cached: true,
                },
                _ => {
                    return Err(CliError::new(
                        CliCode::ProviderNotInstalled,
                        format!("the configuration provider {name} is registered and no executable brutor-{name} is on PATH"),
                    )
                    .with_detail("provider", name.as_str())
                    .with_hint(format!("install brutor-{name}, or remove it: `brutor profile set config_providers ...`")));
                }
            },
            Some(program) => {
                let context = crate::commands::external::context(
                    session,
                    session.output,
                    crate::interaction::Interaction::non_interactive(
                        crate::interaction::NonInteractive::NoInputFlag,
                    ),
                )?;
                session.verbose(format!(
                    "configuration provider {name}: {} config describe --json",
                    program.display()
                ));
                match describe_program(name, &program, &context) {
                    Ok(d) => {
                        check_description(name, &d, ac)?;
                        write_cache(env, &d);
                        Provider {
                            name: name.clone(),
                            description: d,
                            cached: false,
                        }
                    }
                    Err(e) if e.code == CliCode::ProviderUnavailable.name() && offline => {
                        match cached() {
                            Some(d) => {
                                session.note(format!("the configuration provider {name} did not describe itself: using its cached description of version {}", d.provider.version));
                                Provider {
                                    name: name.clone(),
                                    description: d,
                                    cached: true,
                                }
                            }
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        check_description(name, &description.description, ac)?;
        out.push(description);
    }
    check_overlaps(&out)?;
    Ok(out)
}

static PROVIDER_POST: Operation = Operation {
    method: Method::Post,
    path: "{provider endpoint}",
    success: &[200],
    refusals: &[],
    pagination: None,
    marked_idempotent: false,
};
static PROVIDER_EXPAND: Operation = Operation {
    method: Method::Post,
    path: "{provider expand}",
    success: &[200],
    refusals: &[],
    pagination: None,
    marked_idempotent: true,
};
static PROVIDER_GET: Operation = Operation {
    method: Method::Get,
    path: "{provider endpoint}",
    success: &[200],
    refusals: &[],
    pagination: None,
    marked_idempotent: false,
};

/// Which endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// `plan`.
    Plan,
    /// `apply`.
    Apply,
    /// `export`.
    Export,
    /// `expand`.
    Expand,
}

/// The header of the typed confirmation of a dangerous apply: the stack's
/// name, as the person typed it or passed it with `--confirm`.
pub const CONFIRM_HEADER: &str = "X-Brutor-Confirm";

/// The refusal of a provider's apply that needs the typed confirmation
/// (`428`, with the object to type in `details.object`).
pub const CONFIRMATION_REQUIRED: &str = "confirmation_required";

/// Call `endpoint` of `provider` with `body` (POST: JSON, or with
/// `bundles` multipart) or `query` (GET); its JSON answer. `confirm` is
/// sent as `X-Brutor-Confirm` (an apply's typed confirmation; never
/// without the person's or the flag's say-so).
pub fn call(
    session: &Session<'_>,
    provider: &Provider,
    endpoint: Endpoint,
    body: Option<&Value>,
    bundles: &[super::bundles::Bundle],
    query: &[(String, String)],
    confirm: Option<&str>,
) -> Result<Value, CliError> {
    let d = &provider.description;
    let name = provider.name.as_str();
    let path = match endpoint {
        Endpoint::Plan => Some(d.endpoints.plan.clone()),
        Endpoint::Apply => Some(d.endpoints.apply.clone()),
        Endpoint::Export => d.endpoints.export.clone(),
        Endpoint::Expand => d.endpoints.expand.clone(),
    }
    .ok_or_else(|| {
        contract(
            name,
            format!("it has no {endpoint:?} endpoint").to_lowercase(),
        )
    })?;
    let sel = session.selection()?;
    let base = sel.services.get(&d.service).cloned().ok_or_else(|| {
        CliError::new(CliCode::ProviderUnavailable, format!("the configuration provider {name} is served at the profile's service {:?}, and the profile has no URL for it", d.service))
            .with_detail("provider", name)
            .with_hint(format!("`brutor profile set services.{} URL`, or set {}", d.service, crate::profile::service_var(&d.service)))
    })?;
    let cred = session.require_admin_credential()?;
    let transport = session.transport(&base, Credential::Bearer(cred.secret))?;
    let op: &'static Operation = match endpoint {
        Endpoint::Expand => &PROVIDER_EXPAND,
        Endpoint::Export => &PROVIDER_GET,
        _ => &PROVIDER_POST,
    };
    let mut request = Request::new(op, path.clone(), "application/json");
    request.query = query.to_vec();
    if let Some(c) = confirm {
        if endpoint != Endpoint::Apply {
            return Err(CliError::unexpected(
                "a typed confirmation is sent with an apply only",
            ));
        }
        session.verbose(format!(
            "the apply of {name} carries the typed confirmation ({CONFIRM_HEADER}: {c})"
        ));
        request
            .headers
            .push((CONFIRM_HEADER.to_owned(), c.to_owned()));
    }
    if let Some(b) = body {
        request.body = super::bundles::body(op, b, bundles)?;
    }
    let answer = session.block_on(async {
        let r = brutor_api::support::send(&transport, request).await?;
        brutor_api::support::decode_json::<Value>(op, r)
    })?;
    answer.map_err(|e| {
        let mut err = crate::session::api_error(e);
        if matches!(
            err.code.as_str(),
            "network" | "tls" | "timeout" | "server_error" | "rate_limited"
        ) {
            err.code = CliCode::ProviderUnavailable.name().to_owned();
            err.message = format!("the configuration provider {name}: {}", err.message);
        } else if err.code == "invalid_response" {
            return contract(name, err.message.clone());
        }
        // The provider's own path (the operation's template is a placeholder).
        err.operation = Some(format!("{} {path} ({name})", op.method));
        err.with_detail("provider", name)
    })
}

/// Whether the CLI resolves the secrets the documents of `owner`
/// (`agent-control`, `provider:<name>`) reference and sends them beside
/// them (`secrets`). Not for the `agent-runtime` provider: an agent's
/// secrets (a webhook trigger's, say) are resolved where the Runtime runs
/// it, so its documents keep their references and the Runtime refuses a
/// value sent.
pub fn resolves_secrets_for(owner: &str) -> bool {
    owner != super::bundles::AGENT_RUNTIME_OWNER
}

/// The `expand` request of `documents`.
pub fn expand_request(tenant: Option<String>, documents: Vec<Value>) -> ExpandRequest {
    let input_digest = jcs::digest(&Value::Array(documents.clone()));
    ExpandRequest {
        api_version: PROVIDER_API_VERSION.into(),
        kind: "ExpandRequest".into(),
        tenant,
        documents,
        input_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn description(expands: bool, expand: bool) -> ProviderDescription {
        serde_json::from_value(json!({
            "apiVersion": PROVIDER_API_VERSION, "kind": "ProviderDescription",
            "provider": {"name": "example", "version": "0.1.0"},
            "kinds": [{"kind": "ServiceTemplate", "schema": {"type": "object"}, "expands": expands}],
            "endpoints": {"plan": "/v1/config/plan", "apply": "/v1/config/apply", "expand": if expand { json!("/v1/config/expand") } else { Value::Null }},
            "service": "example"
        }))
        .unwrap()
    }

    #[test]
    fn a_description_keeps_the_contract() {
        let ac = AgentControl::builtin();
        assert!(check_description("example", &description(true, true), &ac).is_ok());
        let e = check_description("example", &description(true, false), &ac).unwrap_err();
        assert_eq!((e.code.as_str(), e.exit.code()), ("provider_contract", 12));
        let mut d = description(false, false);
        d.kinds[0].kind = "AISystem".into();
        assert!(
            check_description("example", &d, &ac)
                .unwrap_err()
                .message
                .contains("Agent Control")
        );
        let mut d = description(false, false);
        d.kinds[0].kind = "Stack".into();
        assert!(check_description("example", &d, &ac).is_err());
        let mut d = description(false, false);
        d.endpoints.plan = "https://elsewhere/plan".into();
        assert!(check_description("example", &d, &ac).is_err());
        let mut d = description(false, false);
        d.provider.name = "other".into();
        assert!(check_description("example", &d, &ac).is_err());
    }

    #[test]
    fn two_providers_never_own_one_kind() {
        let p = |n: &str| Provider {
            name: n.into(),
            description: description(false, false),
            cached: false,
        };
        let e = check_overlaps(&[p("a"), p("b")]).unwrap_err();
        assert!(e.message.contains("ServiceTemplate"));
    }

    #[cfg(unix)]
    #[test]
    fn describe_runs_the_program_without_credentials_and_bounds_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let script = d.path().join("brutor-example");
        let desc = serde_json::to_string(&description(false, false)).unwrap();
        std::fs::write(&script, format!("#!/bin/sh\n[ -z \"$BRUTOR_TOKEN\" ] || {{ echo leaked >&2; exit 3; }}\n[ \"$*\" = \"config describe --json\" ] || exit 4\ncat <<'EOF'\n{desc}\nEOF\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let got = describe_program("example", &script, &ChildContext::default()).unwrap();
        assert_eq!(got, description(false, false));
        std::fs::write(&script, "#!/bin/sh\necho not json\n").unwrap();
        assert_eq!(
            describe_program("example", &script, &ChildContext::default())
                .unwrap_err()
                .code,
            "provider_contract"
        );
        std::fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();
        assert_eq!(
            describe_program("example", &script, &ChildContext::default())
                .unwrap_err()
                .code,
            "provider_unavailable"
        );
        std::fs::write(&script, "#!/bin/sh\necho '{\"apiVersion\": \"ai.brutor/provider/v1\", \"kind\": \"ProviderDescription\", \"extra\": 1}'\n").unwrap();
        assert!(
            describe_program("example", &script, &ChildContext::default())
                .unwrap_err()
                .message
                .contains("schema")
        );
    }

    #[test]
    fn the_expand_request_digests_its_documents() {
        let r = expand_request(None, vec![json!({"b": 1, "a": 2})]);
        assert_eq!(r.input_digest, jcs::digest(&json!([{"a": 2, "b": 1}])));
    }
}

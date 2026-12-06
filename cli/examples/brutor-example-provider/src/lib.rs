// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An example configuration provider for the Brutor CLI.
//!
//! It owns one kind, `ServiceTemplate`: what a platform team asks of every
//! service it runs (an owner, a tier), and **expands** each one into an
//! Agent Control `AISystem` with the standard operating envelope of its tier
//! and the standard outcome catalogue, in a stack of its own
//! (`svc-<name>`). `brutor diff` plans the generated `AISystem` through
//! Agent Control's own plan, under the caller's permissions, beside the
//! template itself, which this provider plans and applies (its state is a
//! JSON file).
//!
//! The provider contract (`cli/schemas/provider/v1/`):
//!
//! * `brutor-example-provider config describe --json`: the description;
//! * `POST /v1/config/expand`: `ExpandRequest` → `ExpandResult`,
//!   deterministic (the same documents give the same output digest);
//! * `POST /v1/config/plan`, `/v1/config/apply`, `GET /v1/config/export`:
//!   the same request, `Plan`, `ApplyResult` and `Export` documents as
//!   Agent Control's, the same saved-plan, digest, ownership and prune
//!   rules, and the same error document (`{"detail": {"code", "message"}}`).
//!
//! This is an example: it checks that a request carries a bearer token,
//! and a real provider validates that token against Agent Control (who it
//! is, what it may do) before it plans or applies anything.

use std::collections::BTreeMap;

use brutor_cli::config::jcs;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The provider's name: the CLI runs `brutor-example-provider`.
pub const NAME: &str = "example-provider";
/// The profile service its endpoints are relative to (`services.example`).
pub const SERVICE: &str = "example";
/// Its kind.
pub const KIND: &str = "ServiceTemplate";
/// The documents' `apiVersion`.
pub const API_VERSION: &str = "ai.brutor/config/v1";
/// The provider contract's `apiVersion`.
pub const PROVIDER_API_VERSION: &str = "ai.brutor/provider/v1";
/// The plan documents' `api_version`.
pub const PLAN_API_VERSION: &str = "ai.brutor/config-plan/v1";
/// How long a plan may be applied.
pub const PLAN_VALIDITY_SECS: u64 = 3600;

/// A refusal: the HTTP status and the error document.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    /// The status.
    pub status: u16,
    /// `{"detail": {"code", "message", ...}}`.
    pub body: Value,
}

fn refuse(status: u16, code: &str, message: impl Into<String>) -> Refusal {
    Refusal {
        status,
        body: json!({"detail": {"code": code, "message": message.into()}}),
    }
}

/// The JSON Schema of a `ServiceTemplate` document.
pub fn template_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": KIND,
        "description": "A service a platform team runs, expanded into a governed AI System with its tier's envelope",
        "type": "object",
        "additionalProperties": false,
        "required": ["apiVersion", "kind", "metadata", "spec"],
        "properties": {
            "apiVersion": {"const": API_VERSION},
            "kind": {"const": KIND},
            "metadata": {"type": "object"},
            "spec": {
                "type": "object",
                "additionalProperties": false,
                "required": ["owner"],
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 255, "description": "The accountable owner"},
                    "tier": {"enum": ["standard", "critical"], "default": "standard", "description": "The envelope: critical is tighter"},
                    "description": {"type": "string", "maxLength": 1024},
                    "systemKind": {"enum": ["agent", "assistant", "application", "integration", "workflow", "service"], "default": "agent"}
                }
            }
        }
    })
}

/// `config describe --json`.
pub fn describe() -> Value {
    json!({
        "apiVersion": PROVIDER_API_VERSION,
        "kind": "ProviderDescription",
        "provider": {"name": NAME, "version": env!("CARGO_PKG_VERSION")},
        "kinds": [{"kind": KIND, "schema": template_schema(), "expands": true}],
        "endpoints": {"plan": "/v1/config/plan", "apply": "/v1/config/apply", "export": "/v1/config/export", "expand": "/v1/config/expand"},
        "service": SERVICE
    })
}

/// The stack a template's AI System is generated into: `svc-<name>`, a DNS label.
pub fn stack_of(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = format!("svc-{}", s.trim_matches('-'));
    s.chars()
        .take(63)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned()
}

fn envelope(tier: &str) -> Value {
    match tier {
        "critical" => {
            json!({"max_cost_per_run_usd": 1.0, "max_llm_calls_per_run": 20, "max_error_rate": 0.01, "max_delegation_depth_per_run": 1})
        }
        _ => {
            json!({"max_cost_per_run_usd": 2.5, "max_llm_calls_per_run": 50, "max_error_rate": 0.05, "max_delegation_depth_per_run": 3})
        }
    }
}

fn outcomes() -> Value {
    json!([
        {"id": "completed", "label": "Completed", "description": "The request was done", "countsTowardBaseline": true},
        {"id": "escalated", "label": "Escalated to a person", "countsTowardBaseline": false},
        {"id": "refused", "label": "Refused: outside what the service may do", "countsTowardBaseline": false}
    ])
}

/// The Agent Control documents a template expands into.
pub fn expand_template(doc: &Value) -> Vec<Value> {
    let name = doc["metadata"]["name"].as_str().unwrap_or_default();
    let spec = &doc["spec"];
    let tier = spec["tier"].as_str().unwrap_or("standard");
    let stack = stack_of(name);
    let mut system = Map::new();
    system.insert(
        "systemKind".into(),
        json!(spec["systemKind"].as_str().unwrap_or("agent")),
    );
    system.insert("displayName".into(), json!(name));
    system.insert("owner".into(), spec["owner"].clone());
    if let Some(d) = spec["description"].as_str() {
        system.insert("intendedUse".into(), json!(d));
    }
    system.insert("envelope".into(), envelope(tier));
    system.insert("outcomes".into(), outcomes());
    vec![
        json!({"apiVersion": API_VERSION, "kind": "Stack", "metadata": {"name": stack}, "spec": {"prune": true}}),
        json!({
            "apiVersion": API_VERSION,
            "kind": "AISystem",
            "metadata": {
                "name": name,
                "description": format!("Generated from {KIND}/{name} ({tier} tier)"),
                "stack": stack,
                "labels": {"ai.brutor/generated-by": format!("{KIND}/{name}"), "tier": tier}
            },
            "spec": Value::Object(system)
        }),
    ]
}

/// `POST /v1/config/expand`.
pub fn expand(request: &Value) -> Result<Value, Refusal> {
    if request["apiVersion"] != PROVIDER_API_VERSION || request["kind"] != "ExpandRequest" {
        return Err(refuse(
            422,
            "request_invalid",
            "an ExpandRequest of ai.brutor/provider/v1",
        ));
    }
    let docs = request["documents"].as_array().cloned().unwrap_or_default();
    let digest = jcs::digest(&Value::Array(docs.clone()));
    if request["inputDigest"] != digest.as_str() {
        return Err(refuse(
            422,
            "input_digest_mismatch",
            format!("inputDigest is not the documents' ({digest})"),
        ));
    }
    let mut stacks = Vec::new();
    let mut documents = Vec::new();
    for d in &docs {
        if d["kind"] != KIND {
            return Err(refuse(
                422,
                "kind_not_expanded",
                format!("{} is not a kind this provider expands", d["kind"]),
            ));
        }
        check_template(d)?;
        let name = d["metadata"]["name"].as_str().unwrap_or_default();
        stacks.push(json!({"name": stack_of(name), "owner": format!("{KIND}/{name}")}));
        documents.extend(expand_template(d));
    }
    let output_digest = jcs::digest(&Value::Array(documents.clone()));
    Ok(json!({
        "apiVersion": PROVIDER_API_VERSION, "kind": "ExpandResult", "inputDigest": digest,
        "stacks": stacks, "documents": documents, "outputDigest": output_digest, "warnings": []
    }))
}

fn check_template(d: &Value) -> Result<(), Refusal> {
    let name = d["metadata"]["name"].as_str().unwrap_or_default();
    let owner_ok = d["spec"]["owner"].as_str().is_some_and(|o| !o.is_empty());
    let tier_ok = d["spec"]
        .get("tier")
        .is_none_or(|t| t == "standard" || t == "critical");
    if name.is_empty() || !owner_ok || !tier_ok {
        return Err(refuse(
            422,
            "config_invalid",
            format!("{KIND}/{name}: spec.owner is required and spec.tier is standard or critical"),
        ));
    }
    Ok(())
}

/// The provider's state: the templates applied, by name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct State {
    /// `{name: {stack, spec, labels, digest, applied_at}}`.
    pub templates: BTreeMap<String, Value>,
    /// The key its plans are signed with.
    pub key: String,
}

impl State {
    /// From its file's JSON.
    pub fn from_value(v: &Value) -> Self {
        Self {
            templates: v["templates"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            key: v["key"].as_str().unwrap_or_default().to_owned(),
        }
    }
    /// To its file's JSON.
    pub fn to_value(&self) -> Value {
        json!({"key": self.key, "templates": self.templates})
    }
}

fn desired(d: &Value) -> Value {
    let mut spec = d["spec"].clone();
    if spec.get("tier").is_none() {
        spec["tier"] = json!("standard");
    }
    json!({"spec": spec, "labels": d["metadata"]["labels"]})
}

/// RFC 3339 of a Unix time.
pub fn iso(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn sign(key: &str, digest: &str, expires: &str) -> String {
    let h = Sha256::digest(format!("{key}\n{digest}\n{expires}").as_bytes());
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// `POST /v1/config/plan`: what an apply of `request` would do; nothing written.
pub fn plan(state: &State, request: &Value, now: u64) -> Result<Value, Refusal> {
    let docs: Vec<&Value> = request["documents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["kind"] != "Stack")
        .collect();
    let stack_doc = request["documents"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["kind"] == "Stack");
    let stack = request["stack"]
        .as_str()
        .or_else(|| stack_doc.and_then(|d| d["metadata"]["name"].as_str()))
        .ok_or_else(|| refuse(422, "stack_required", "no stack"))?
        .to_owned();
    let prune = request["prune"]
        .as_bool()
        .or_else(|| stack_doc.and_then(|d| d["spec"]["prune"].as_bool()))
        .unwrap_or(false)
        || request["prune_only"].is_array();
    let only: Option<Vec<String>> = request["prune_only"].as_array().map(|a| {
        a.iter()
            .filter(|k| k["kind"] == KIND)
            .filter_map(|k| k["name"].as_str().map(str::to_owned))
            .collect()
    });
    let adopt = request["adopt"].as_bool().unwrap_or(false);
    let mut resources = Vec::new();
    let mut named = Vec::new();
    for d in docs {
        if d["kind"] != KIND {
            return Err(refuse(
                422,
                "kind_not_available",
                format!("{} is not a kind of this provider", d["kind"]),
            ));
        }
        check_template(d)?;
        let name = d["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        named.push(name.clone());
        let want = desired(d);
        let want_digest = jcs::digest(&want);
        let r = match state.templates.get(&name) {
            None => {
                json!({"kind": KIND, "name": name, "action": "create", "desired_digest": want_digest, "changes": [{"path": "spec", "before": null, "after": want["spec"], "secret": false}], "required_permission": null})
            }
            Some(live) if live["stack"] != stack.as_str() => {
                json!({"kind": KIND, "name": name, "action": "conflict", "conflict": "owned_by_other_stack", "owner_stack": live["stack"], "live_digest": live["digest"], "changes": []})
            }
            Some(live) if live["digest"] == want_digest.as_str() => {
                json!({"kind": KIND, "name": name, "action": "noop", "owner_stack": stack, "live_digest": live["digest"], "desired_digest": want_digest, "changes": []})
            }
            Some(live) => {
                json!({"kind": KIND, "name": name, "action": "update", "owner_stack": stack, "live_digest": live["digest"], "desired_digest": want_digest,
                                 "changes": [{"path": "spec", "before": live["spec"], "after": want["spec"], "secret": false}]})
            }
        };
        resources.push(r);
    }
    let mut retained = Vec::new();
    for (name, live) in &state.templates {
        if live["stack"] != stack.as_str() || named.contains(name) {
            continue;
        }
        if prune && only.as_ref().is_none_or(|o| o.contains(name)) {
            resources.push(json!({"kind": KIND, "name": name, "action": "delete", "owner_stack": stack, "live_digest": live["digest"], "changes": []}));
        } else {
            retained.push(json!({"kind": KIND, "name": name}));
        }
    }
    let mut summary = json!({"create": 0, "update": 0, "delete": 0, "adopt": 0, "noop": 0, "pending": 0, "conflict": 0, "retained": retained.len()});
    for r in &resources {
        let a = r["action"].as_str().unwrap_or("noop");
        summary[a] = json!(summary[a].as_u64().unwrap_or(0) + 1);
    }
    let body = json!({"stack": stack, "prune": prune, "adopt": adopt, "resources": resources, "retained": retained});
    let digest = jcs::digest(&body);
    let expires = iso(now + PLAN_VALIDITY_SECS);
    Ok(json!({
        "api_version": PLAN_API_VERSION, "kind": "Plan", "tenant_id": "default", "stack": stack, "prune": prune, "adopt": adopt,
        "mint_contracts": false, "generated_at": iso(now), "expires_at": expires, "fingerprint_kid": null,
        "plan_digest": digest, "signature": sign(&state.key, &digest, &expires),
        "resources": resources, "retained": retained, "forgotten": [], "summary": summary,
        "required_permissions": [], "missing_permissions": [], "warnings": [], "followups": []
    }))
}

/// `POST /v1/config/apply`: re-plan; with a saved plan, refuse anything
/// that changed since (`stale_plan`), an expired one (`plan_expired`), or
/// one this provider did not sign (`plan_invalid`); then write.
pub fn apply(state: &mut State, request: &Value, now: u64) -> Result<Value, Refusal> {
    let current = plan(state, request, now)?;
    if let Some(saved) = request.get("plan").filter(|p| p.is_object()) {
        let digest = saved["plan_digest"].as_str().unwrap_or_default();
        let expires = saved["expires_at"].as_str().unwrap_or_default();
        if saved["signature"].as_str() != Some(sign(&state.key, digest, expires).as_str()) {
            return Err(refuse(
                422,
                "plan_invalid",
                "the saved plan's signature does not verify",
            ));
        }
        if iso(now).as_str() >= expires {
            return Err(refuse(
                409,
                "plan_expired",
                format!("the saved plan expired at {expires}"),
            ));
        }
        if current["plan_digest"] != digest {
            return Err(refuse(
                409,
                "stale_plan",
                "what the saved plan was made against has changed: plan again",
            ));
        }
    }
    let resources = current["resources"].as_array().cloned().unwrap_or_default();
    if let Some(c) = resources.iter().find(|r| r["action"] == "conflict") {
        return Err(refuse(
            409,
            "owned_by_other_stack",
            format!(
                "{KIND}/{} is owned by the stack {}",
                c["name"].as_str().unwrap_or_default(),
                c["owner_stack"]
            ),
        ));
    }
    let stack = current["stack"].as_str().unwrap_or_default().to_owned();
    let docs: BTreeMap<String, &Value> = request["documents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["kind"] == KIND)
        .filter_map(|d| Some((d["metadata"]["name"].as_str()?.to_owned(), d)))
        .collect();
    let mut applied = Vec::new();
    let mut committed = false;
    for r in &resources {
        let name = r["name"].as_str().unwrap_or_default().to_owned();
        match r["action"].as_str() {
            Some("create" | "update") => {
                let d = docs[&name];
                let want = desired(d);
                state.templates.insert(name.clone(), json!({"stack": stack, "spec": want["spec"], "labels": want["labels"], "digest": jcs::digest(&want), "applied_at": iso(now)}));
                committed = true;
            }
            Some("delete") => {
                state.templates.remove(&name);
                committed = true;
            }
            _ => {}
        }
        applied.push(json!({"kind": KIND, "name": name, "action": r["action"], "applied_digest": state.templates.get(&name).map(|t| t["digest"].clone())}));
    }
    Ok(json!({
        "api_version": PLAN_API_VERSION, "kind": "ApplyResult", "tenant_id": "default", "stack": stack,
        "plan_digest": current["plan_digest"], "committed": committed, "resources": applied,
        "summary": current["summary"], "followups": []
    }))
}

/// `GET /v1/config/export`.
pub fn export(state: &State, stack: Option<&str>, generated: &str) -> Value {
    let documents: Vec<Value> = state
        .templates
        .iter()
        .filter(|(_, t)| stack.is_none_or(|s| t["stack"] == s))
        .filter(|_| generated != "only")
        .map(|(name, t)| {
            let mut meta = json!({"name": name, "stack": t["stack"]});
            if t["labels"].is_object() {
                meta["labels"] = t["labels"].clone();
            }
            json!({"apiVersion": API_VERSION, "kind": KIND, "metadata": meta, "spec": t["spec"]})
        })
        .collect();
    json!({"api_version": "ai.brutor/config-export/v1", "kind": "Export", "tenant_id": "default", "documents": documents, "skipped_kinds": [], "warnings": []})
}

/// A new signing key (the state's), from the clock and the process.
pub fn new_key() -> String {
    let seed = format!("{:?}{}", std::time::SystemTime::now(), std::process::id());
    Sha256::digest(seed.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_names_are_dns_labels() {
        assert_eq!(stack_of("payments"), "svc-payments");
        assert_eq!(stack_of("Payments API v2"), "svc-payments-api-v2");
        assert!(stack_of(&"x".repeat(100)).len() <= 63);
    }

    #[test]
    fn times() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_764_151_200), "2025-11-26T10:00:00Z");
    }
}

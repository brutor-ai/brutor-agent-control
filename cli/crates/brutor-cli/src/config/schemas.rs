// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The kinds and their JSON Schemas, for routing documents and for
//! checking them offline (`brutor validate`).
//!
//! Agent Control's kinds come from the server (`GET /v1/admin/config/kinds`
//! and `/schema`), cached per server API digest in the user's cache
//! directory; offline, the cache of the profile's server, else the schemas
//! this CLI was built with (`cli/schemas/config/`, recorded from the server
//! of the same commit). A provider's kinds come from its description,
//! cached per provider version (`provider`). A kind with no schema is
//! never passed silently: `validate` exits 12.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::env::Env;

/// Where a set of schemas came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SchemaOrigin {
    /// Read from the server in this run.
    Server,
    /// The cache of the server's API (`~/.cache/brutor/config/`).
    Cache,
    /// Built into this CLI (the server of its own version).
    Builtin,
    /// A provider's description (`brutor-<name> config describe --json`).
    Provider,
    /// A provider's description, cached for its version.
    ProviderCache,
}

/// One Agent Control kind, as `GET /config/kinds` lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KindInfo {
    /// The kind.
    pub kind: String,
    /// Its apply order (creates and updates down it, deletes up it).
    pub order: i64,
    /// The kinds its documents may reference.
    #[serde(default)]
    pub references: Vec<String>,
    /// Its permissions (read, create, update, delete).
    #[serde(default)]
    pub permissions: Value,
}

/// Agent Control's kinds and schemas.
#[derive(Debug, Clone)]
pub struct AgentControl {
    /// The server API digest they belong to (`None`: built in).
    pub api: Option<String>,
    /// Where they came from.
    pub origin: SchemaOrigin,
    /// The kinds, in apply order.
    pub kinds: Vec<KindInfo>,
    /// Each kind's document schema.
    pub schemas: BTreeMap<String, Value>,
}

impl AgentControl {
    /// From the answers of `/config/kinds` and `/config/schema`.
    pub fn from_answers(
        api: Option<String>,
        origin: SchemaOrigin,
        kinds: &Value,
        schema: &Value,
    ) -> Result<Self, String> {
        let mut list: Vec<KindInfo> = serde_json::from_value(kinds["kinds"].clone())
            .map_err(|e| format!("the kinds are not a kind list: {e}"))?;
        list.sort_by_key(|k| k.order);
        let schemas: BTreeMap<String, Value> = schema["kinds"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        Ok(Self {
            api,
            origin,
            kinds: list,
            schemas,
        })
    }

    /// The schemas built into this CLI.
    pub fn builtin() -> Self {
        let kinds: Value = serde_json::from_str(BUILTIN_KINDS).unwrap_or(Value::Null);
        let mut list: Vec<KindInfo> =
            serde_json::from_value(kinds["kinds"].clone()).unwrap_or_default();
        list.sort_by_key(|k| k.order);
        let schemas = BUILTIN_SCHEMAS
            .iter()
            .filter_map(|(k, text)| Some(((*k).to_owned(), serde_json::from_str(text).ok()?)))
            .collect();
        Self {
            api: None,
            origin: SchemaOrigin::Builtin,
            kinds: list,
            schemas,
        }
    }

    /// Whether `kind` is one of these.
    pub fn owns(&self, kind: &str) -> bool {
        self.kinds.iter().any(|k| k.kind == kind)
    }

    /// The apply order of `kind`.
    pub fn order(&self, kind: &str) -> Option<i64> {
        self.kinds.iter().find(|k| k.kind == kind).map(|k| k.order)
    }

    /// The cache text of these (for [`write_cache`]).
    fn cache_text(&self) -> Value {
        let kinds: Vec<Value> = self
            .kinds
            .iter()
            .map(|k| serde_json::to_value(k).unwrap_or(Value::Null))
            .collect();
        serde_json::json!({
            "api_sha256": self.api,
            "kinds": {"kinds": kinds},
            "schema": {"kinds": self.schemas},
        })
    }
}

/// The kinds of the server this CLI was built with (`GET /config/kinds`).
pub const BUILTIN_KINDS: &str = include_str!("../../../../schemas/config/kinds.json");

/// The schema of each kind of the server this CLI was built with.
pub const BUILTIN_SCHEMAS: &[(&str, &str)] = &[
    (
        "AIAsset",
        include_str!("../../../../schemas/config/AIAsset.json"),
    ),
    (
        "AISystem",
        include_str!("../../../../schemas/config/AISystem.json"),
    ),
    (
        "AgentCard",
        include_str!("../../../../schemas/config/AgentCard.json"),
    ),
    (
        "AgentIdentity",
        include_str!("../../../../schemas/config/AgentIdentity.json"),
    ),
    (
        "ArgumentPolicy",
        include_str!("../../../../schemas/config/ArgumentPolicy.json"),
    ),
    (
        "FactExtractor",
        include_str!("../../../../schemas/config/FactExtractor.json"),
    ),
    (
        "Guardrail",
        include_str!("../../../../schemas/config/Guardrail.json"),
    ),
    (
        "MCPServer",
        include_str!("../../../../schemas/config/MCPServer.json"),
    ),
    (
        "Model",
        include_str!("../../../../schemas/config/Model.json"),
    ),
    (
        "Provider",
        include_str!("../../../../schemas/config/Provider.json"),
    ),
    (
        "ResourceGroup",
        include_str!("../../../../schemas/config/ResourceGroup.json"),
    ),
    (
        "RoutingGroup",
        include_str!("../../../../schemas/config/RoutingGroup.json"),
    ),
    (
        "RunPolicy",
        include_str!("../../../../schemas/config/RunPolicy.json"),
    ),
    (
        "SemanticPolicy",
        include_str!("../../../../schemas/config/SemanticPolicy.json"),
    ),
    (
        "Skill",
        include_str!("../../../../schemas/config/Skill.json"),
    ),
    (
        "Stack",
        include_str!("../../../../schemas/config/Stack.json"),
    ),
];

/// The cache directory of configuration schemas.
pub fn cache_dir(env: &dyn Env) -> Option<PathBuf> {
    crate::paths::cache_dir(env).ok().map(|d| d.join("config"))
}

fn digest_file(api: &str) -> String {
    let hex: String = api
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    format!("agent-control-{hex}.json")
}

/// The pointer of each profile account to the API digest of its server.
fn pointers_path(dir: &std::path::Path) -> PathBuf {
    dir.join("agent-control-servers.json")
}

/// Write `schemas` to the cache and point `account` at them. Failures are ignored: the cache is a convenience.
pub fn write_cache(env: &dyn Env, account: &str, schemas: &AgentControl) {
    let (Some(dir), Some(api)) = (cache_dir(env), schemas.api.as_deref()) else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(text) = serde_json::to_vec_pretty(&schemas.cache_text()) {
        let _ = crate::commands::files::write_atomically(&dir.join(digest_file(api)), &text);
    }
    let path = pointers_path(&dir);
    let mut pointers: BTreeMap<String, String> = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    pointers.insert(account.to_owned(), api.to_owned());
    if let Ok(text) = serde_json::to_vec_pretty(&pointers) {
        let _ = crate::commands::files::write_atomically(&path, &text);
    }
}

/// The cached schemas of the server API `api`.
pub fn read_cache(env: &dyn Env, api: &str) -> Option<AgentControl> {
    let dir = cache_dir(env)?;
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join(digest_file(api))).ok()?).ok()?;
    if v["api_sha256"].as_str() != Some(api) {
        return None;
    }
    AgentControl::from_answers(
        Some(api.to_owned()),
        SchemaOrigin::Cache,
        &v["kinds"],
        &v["schema"],
    )
    .ok()
}

/// The cached schemas of the server `account` last talked to.
pub fn read_cache_for(env: &dyn Env, account: &str) -> Option<AgentControl> {
    let dir = cache_dir(env)?;
    let pointers: BTreeMap<String, String> =
        serde_json::from_slice(&std::fs::read(pointers_path(&dir)).ok()?).ok()?;
    read_cache(env, pointers.get(account)?)
}

/// Compiled validators, one per schema.
#[derive(Default)]
pub struct Validators {
    compiled: BTreeMap<String, Result<jsonschema::Validator, String>>,
}

impl std::fmt::Debug for Validators {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validators")
            .field("kinds", &self.compiled.keys())
            .finish()
    }
}

impl Validators {
    /// The problems of `doc` under `schema` (cached by `key`): `(path, message)`.
    /// A schema that does not compile is one problem.
    pub fn check(&mut self, key: &str, schema: &Value, doc: &Value) -> Vec<(String, String)> {
        let v = self
            .compiled
            .entry(key.to_owned())
            .or_insert_with(|| jsonschema::validator_for(schema).map_err(|e| e.to_string()));
        match v {
            Err(e) => vec![(
                String::new(),
                format!("the schema of {key} does not compile: {e}"),
            )],
            Ok(v) => v
                .iter_errors(doc)
                .map(|e| (dotted(&e.instance_path.to_string()), e.to_string()))
                .collect(),
        }
    }
}

/// A JSON pointer as a dotted path (`/spec/a/0` → `spec.a[0]`).
pub fn dotted(pointer: &str) -> String {
    let mut out = String::new();
    for seg in pointer.split('/').skip(1) {
        let seg = seg.replace("~1", "/").replace("~0", "~");
        if seg.parse::<usize>().is_ok() {
            out.push_str(&format!("[{seg}]"));
        } else {
            if !out.is_empty() {
                out.push('.');
            }
            out.push_str(&seg);
        }
    }
    out
}

/// What a secret field holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSlot {
    /// A `{secretRef: ...}`.
    Reference,
    /// Anything else: a value where only a reference is allowed.
    Literal,
}

/// The secret fields of `doc` under its kind's `schema` and what each holds
/// (a field the document leaves out or sets to null is not listed).
pub fn secret_fields(schema: &Value, doc: &Value) -> Vec<(String, SecretSlot)> {
    let mut out = Vec::new();
    visit(
        schema,
        schema,
        doc,
        String::new(),
        0,
        &mut |options, value, path| {
            if !options.iter().any(|b| is_secret_ref(schema, b)) {
                return false;
            }
            let reference = value
                .as_object()
                .is_some_and(|m| m.len() == 1 && m.contains_key("secretRef"));
            out.push((
                path.to_owned(),
                if reference {
                    SecretSlot::Reference
                } else {
                    SecretSlot::Literal
                },
            ));
            true
        },
    );
    out.sort();
    out.dedup();
    out
}

/// The keyword that marks a schema's `integer` as exact: a number written
/// with a decimal point or an exponent (`1.0`, `1e3`) is refused there,
/// though JSON Schema's `integer` takes it. A value compared by its JSON
/// type (a pinned claim of a workload token) is one, and so is a value the
/// gateway reads as an integer only (a provider call's timeout).
pub const EXACT_INTEGER: &str = "x-brutor-exact-integer";

/// The numbers of `doc` written as decimals where its kind's `schema` takes
/// only an exact integer: `(path, the sentence)`, naming what the value may
/// be and, when it has one, the integer to write.
pub fn decimal_integers(schema: &Value, doc: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    visit(
        schema,
        schema,
        doc,
        String::new(),
        0,
        &mut |options, value, path| {
            let Some(n) = value.as_number() else {
                return false;
            };
            let exact = options
                .iter()
                .any(|b| b[EXACT_INTEGER] == Value::Bool(true));
            if !exact || n.is_i64() || n.is_u64() {
                return false;
            }
            let mut kinds: Vec<&str> = Vec::new();
            for b in options {
                if let Some(t) = b["type"].as_str()
                    && t != "null"
                    && !kinds.contains(&t)
                {
                    kinds.push(t);
                }
            }
            let named: Vec<String> = kinds
                .iter()
                .map(|t| match *t {
                    "integer" => "an integer".to_owned(),
                    "object" | "array" => format!("an {t}"),
                    other => format!("a {other}"),
                })
                .collect();
            let only = match named.as_slice() {
                [] => "an integer".to_owned(),
                [one] => one.clone(),
                [head @ .., last] => format!("{} or {last}", head.join(", ")),
            };
            let f = n.as_f64().unwrap_or(f64::NAN);
            let integer_form = (f.is_finite() && f.fract() == 0.0 && f.abs() < 1.9e19).then(|| {
                if f < 0.0 {
                    format!("{}", f as i64)
                } else {
                    format!("{}", f as u64)
                }
            });
            let message = match integer_form {
                Some(i) => format!(
                    "{n} is a decimal number: this value is {only} only (a decimal is not an integer here); write {i}"
                ),
                None => format!("{n} is not an integer: this value is {only} only"),
            };
            out.push((path.to_owned(), message));
            true
        },
    );
    out.sort();
    out.dedup();
    out
}

fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    let mut node = node;
    for _ in 0..32 {
        match node
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix("#/"))
        {
            Some(path) => {
                let mut target = root;
                for seg in path.split('/') {
                    target = &target[seg.replace("~1", "/").replace("~0", "~")];
                }
                node = target;
            }
            None => break,
        }
    }
    node
}

/// Whether `node` is the schema of a secret reference.
fn is_secret_ref(root: &Value, node: &Value) -> bool {
    let node = resolve(root, node);
    node["properties"].get("secretRef").is_some()
        && node["required"]
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x == "secretRef"))
}

/// The schemas a value under `node` may be read with: the alternatives of
/// an `anyOf` or `oneOf`, each resolved the same way, else `node` itself.
/// An `allOf` conjoins: its members hold beside the node's own members (an
/// object with per-variant `if`/`then` settings keeps its properties), so
/// both are branches.
fn branches<'a>(root: &'a Value, node: &'a Value) -> Vec<&'a Value> {
    let node = resolve(root, node);
    let mut out = Vec::new();
    for key in ["anyOf", "oneOf"] {
        if let Some(list) = node[key].as_array() {
            for b in list {
                out.extend(branches(root, b));
            }
        }
    }
    if out.is_empty() {
        out.push(node);
    }
    if let Some(list) = node["allOf"].as_array() {
        for b in list {
            out.extend(branches(root, b));
        }
    }
    out
}

/// Every value of `value` (a document) with the schema branches it may
/// take under `node`, at its dotted path: `f(branches, value, path)`; a
/// `true` answer stops the descent below that value. Null values are not
/// visited.
fn visit(
    root: &Value,
    node: &Value,
    value: &Value,
    path: String,
    depth: usize,
    f: &mut dyn FnMut(&[&Value], &Value, &str) -> bool,
) {
    if depth > 64 || value.is_null() {
        return;
    }
    let options = branches(root, node);
    if f(&options, value, &path) {
        return;
    }
    for b in options {
        match value {
            Value::Object(map) => {
                let props = b["properties"].as_object();
                for (k, v) in map {
                    let child = match props.and_then(|p| p.get(k)) {
                        Some(s) => s,
                        None => match b.get("additionalProperties") {
                            Some(s) if s.is_object() => s,
                            _ => continue,
                        },
                    };
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    visit(root, child, v, p, depth + 1, f);
                }
            }
            Value::Array(items) => {
                if let Some(item) = b.get("items") {
                    for (i, v) in items.iter().enumerate() {
                        visit(root, item, v, format!("{path}[{i}]"), depth + 1, f);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Every `{secretRef: ...}` in `doc`, wherever it is: `(path, the reference)`.
pub fn secret_refs(doc: &Value) -> Vec<(String, Map<String, Value>)> {
    fn go(v: &Value, path: String, out: &mut Vec<(String, Map<String, Value>)>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(r)) = m.get("secretRef") {
                    out.push((path.clone(), r.clone()));
                }
                for (k, c) in m {
                    if k != "secretRef" {
                        go(
                            c,
                            if path.is_empty() {
                                k.clone()
                            } else {
                                format!("{path}.{k}")
                            },
                            out,
                        );
                    }
                }
            }
            Value::Array(items) => {
                for (i, c) in items.iter().enumerate() {
                    go(c, format!("{path}[{i}]"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    go(doc, String::new(), &mut out);
    out
}

impl PartialOrd for SecretSlot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SecretSlot {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (matches!(self, SecretSlot::Literal)).cmp(&matches!(other, SecretSlot::Literal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {"spec": {"$ref": "#/$defs/Spec"}},
            "$defs": {
                "SecretRef": {"type": "object", "properties": {"secretRef": {"type": "object"}}, "required": ["secretRef"]},
                "Spec": {"type": "object", "properties": {
                    "apiKey": {"anyOf": [{"$ref": "#/$defs/SecretRef"}, {"type": "null"}]},
                    "providers": {"type": "array", "items": {"type": "object", "properties": {
                        "token": {"$ref": "#/$defs/SecretRef"}}}},
                    "headers": {"type": "object", "additionalProperties": {"$ref": "#/$defs/SecretRef"}},
                    "plain": {"type": "string"}
                }}
            }
        })
    }

    #[test]
    fn secret_fields_are_found_through_refs_unions_lists_and_maps() {
        let doc = json!({"spec": {
            "apiKey": "sk-live-literal",
            "providers": [{"token": {"secretRef": {"env": "T"}}}, {"token": "literal"}],
            "headers": {"X-Key": {"secretRef": {"file": "./k"}}},
            "plain": "not a secret"
        }});
        let got = secret_fields(&schema(), &doc);
        assert_eq!(
            got,
            vec![
                ("spec.apiKey".to_owned(), SecretSlot::Literal),
                ("spec.headers.X-Key".to_owned(), SecretSlot::Reference),
                ("spec.providers[0].token".to_owned(), SecretSlot::Reference),
                ("spec.providers[1].token".to_owned(), SecretSlot::Literal),
            ]
        );
        assert!(secret_fields(&schema(), &json!({"spec": {"apiKey": null}})).is_empty());
    }

    #[test]
    fn an_object_with_conditional_branches_keeps_its_own_members() {
        // A guardrail provider: its own members (`apiKey`) and, per provider,
        // the settings an `allOf` of `if`/`then` adds. `allOf` conjoins: the
        // object's own properties still hold beside its members.
        let schema = json!({
            "type": "object",
            "properties": {"providers": {"type": "array", "items": {"$ref": "#/$defs/Provider"}}},
            "$defs": {
                "SecretRef": {"type": "object", "properties": {"secretRef": {"type": "object"}}, "required": ["secretRef"]},
                "Provider": {
                    "type": "object",
                    "properties": {
                        "provider": {"type": "string"},
                        "apiKey": {"anyOf": [{"$ref": "#/$defs/SecretRef"}, {"type": "null"}]},
                        "config": {"type": "object"}
                    },
                    "allOf": [{"if": {"properties": {"provider": {"const": "lakera"}}},
                               "then": {"properties": {"config": {"type": "object", "properties": {
                                   "timeoutMs": {"type": "integer", "x-brutor-exact-integer": true}}}}}}]
                }
            }
        });
        let doc = json!({"providers": [{"provider": "lakera", "apiKey": "sk-live-literal"},
                                       {"provider": "lakera", "apiKey": {"secretRef": {"env": "K"}}}]});
        assert_eq!(
            secret_fields(&schema, &doc),
            vec![
                ("providers[0].apiKey".to_owned(), SecretSlot::Literal),
                ("providers[1].apiKey".to_owned(), SecretSlot::Reference),
            ]
        );
    }

    fn claims_schema() -> Value {
        json!({
            "type": "object",
            "properties": {"spec": {"type": "object", "properties": {"credential": {"$ref": "#/$defs/Credential"}}}},
            "$defs": {"Credential": {"type": "object", "properties": {"requiredClaims": {"anyOf": [
                {"type": "object", "additionalProperties": {"anyOf": [
                    {"type": "string"},
                    {"type": "integer", "x-brutor-exact-integer": true},
                    {"type": "boolean"}
                ]}},
                {"type": "null"}
            ]}, "other": {"type": "number"}}}}
        })
    }

    fn decimals(doc: &str) -> Vec<(String, String)> {
        decimal_integers(&claims_schema(), &serde_json::from_str(doc).unwrap())
    }

    #[test]
    fn a_decimal_where_an_exact_integer_is_taken_is_refused_with_the_integer() {
        let got = decimals(
            r#"{"spec": {"credential": {"requiredClaims": {"run_attempt": 1.0, "n": 1, "s": "1.0", "b": true}}}}"#,
        );
        assert_eq!(
            got,
            vec![(
                "spec.credential.requiredClaims.run_attempt".to_owned(),
                "1.0 is a decimal number: this value is a string, an integer or a boolean only (a decimal is not an integer here); write 1".to_owned()
            )]
        );
        let got = decimals(
            r#"{"spec": {"credential": {"requiredClaims": {"e": 1e3, "neg": -2.0, "half": 1.5}}}}"#,
        );
        let messages: Vec<&str> = got.iter().map(|(_, m)| m.as_str()).collect();
        assert_eq!(got[0].0, "spec.credential.requiredClaims.e");
        assert!(messages[0].ends_with("write 1000"), "{messages:?}");
        assert_eq!(
            messages[1],
            "1.5 is not an integer: this value is a string, an integer or a boolean only"
        );
        assert!(messages[2].ends_with("write -2"), "{messages:?}");
    }

    #[test]
    fn a_decimal_elsewhere_is_not_an_exact_integer() {
        assert!(
            decimals(r#"{"spec": {"credential": {"other": 1.0, "requiredClaims": null}}}"#)
                .is_empty()
        );
        assert!(
            decimals(
                r#"{"spec": {"credential": {"requiredClaims": {"n": 18446744073709551615}}}}"#
            )
            .is_empty()
        );
    }

    #[test]
    fn yaml_keeps_a_decimal_a_decimal() {
        let doc: Value = serde_yaml_ng::from_str(
            "spec:\n  credential:\n    requiredClaims: {run_attempt: 1.0, id: 7}\n",
        )
        .unwrap();
        let got = decimal_integers(&claims_schema(), &doc);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].1.ends_with("write 1"));
    }

    #[test]
    fn pointers_become_dotted_paths() {
        assert_eq!(
            dotted("/spec/providers/0/apiKey"),
            "spec.providers[0].apiKey"
        );
        assert_eq!(
            dotted("/metadata/labels/ai.brutor~1x"),
            "metadata.labels.ai.brutor/x"
        );
        assert_eq!(dotted(""), "");
    }

    #[test]
    fn the_builtin_schemas_are_every_builtin_kind_and_compile() {
        let b = AgentControl::builtin();
        let kinds: Vec<&str> = b.kinds.iter().map(|k| k.kind.as_str()).collect();
        let mut sorted = kinds.clone();
        sorted.sort_unstable();
        let mut schemas: Vec<&str> = BUILTIN_SCHEMAS.iter().map(|(k, _)| *k).collect();
        schemas.sort_unstable();
        assert_eq!(sorted, schemas);
        let mut v = Validators::default();
        for (k, s) in &b.schemas {
            let p = v.check(k, s, &json!({}));
            assert!(
                !p.iter().any(|(_, m)| m.contains("does not compile")),
                "{k}: {p:?}"
            );
        }
    }
}

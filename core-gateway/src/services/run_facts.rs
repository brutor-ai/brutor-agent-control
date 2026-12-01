// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Run facts
//!
//! A run policy can rely on what a step's result said ("the identity check
//! answered `verified: true` for applicant A"). Such a value is a **fact**,
//! and a fact is taken only from a result the gateway itself relayed, from
//! a source the operator marked as a trusted fact source:
//!
//! | Source | Action | Trusted when |
//! |---|---|---|
//! | MCP server (and a virtual server's backing tool) | `mcp:<server>/<tool>` | the tool's override, if it has one; otherwise the server's `trusted_fact_source` |
//! | Skill | `skill:<name>` | the skill's `trusted_fact_source` |
//! | A2A agent card (outbound) | `a2a:<card>` | the card's `trusted_fact_source` |
//!
//! The type [`TrustedSource`] is the guard: it can only be made by the
//! three constructors here, each of which reads the trust flag (and, for
//! MCP, the tool's override) and answers `None` for an untrusted source, and
//! [`extract`] takes one. System-server tools, inbound A2A requests and
//! model calls never provide facts.
//!
//! A fact an extractor declares `sensitive` (and an argument recorded for a
//! sensitive correlation) is never kept in plain: it is stored as
//! `HMAC-SHA256(facts_key(tenant), "brf1\0" || JCS(value))`, the tenant's
//! key coming from the installation keyring's fact purpose. The plain value
//! never reaches Redis, the database, a log line or a response.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::services::jcs;
use crate::services::run_history::{FactsState, Scalar};

type HmacSha256 = Hmac<Sha256>;

/// The prefix every fact HMAC is taken over, before the value's JCS.
pub const HMAC_PREFIX: &[u8] = b"brf1\0";
/// The domain the tenant's fact key is derived for.
pub const FACTS_KEY_DOMAIN: &str = "brutor-run-facts-v1";
/// A declared fact whose JCS serialisation is longer is absent.
pub const FACT_VALUE_MAX_BYTES: usize = 1024;
/// A text at most this long that parses as a JSON object or array gains a
/// virtual `json` member holding the parsed value.
pub const TEXT_JSON_MAX_BYTES: usize = 256 * 1024;
/// At most this many argument pointers are recorded per action.
pub const INPUT_POINTERS_PER_ACTION: usize = 8;

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// One version of a tenant's fact key: the keyring version's id and the
/// 32-byte key.
#[derive(Clone, PartialEq, Eq)]
pub struct FactsKey {
    kid: String,
    key: [u8; 32],
}

impl std::fmt::Debug for FactsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactsKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl FactsKey {
    /// A key from its bytes (the keyring's derivation, or a test's).
    pub fn from_bytes(kid: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            kid: kid.into(),
            key,
        }
    }

    /// The keyring version the key belongs to.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// `HMAC-SHA256(key, "brf1\0" || JCS(value))` of a typed scalar; a time
    /// is its millisecond integer. An HMAC is never HMAC'd again: `None`.
    pub fn hmac(&self, value: &Scalar) -> Option<[u8; 32]> {
        let canonical = jcs::canonicalize(&value.hmac_input()?);
        let mut mac =
            HmacSha256::new_from_slice(&self.key).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(HMAC_PREFIX);
        mac.update(canonical.as_bytes());
        Some(mac.finalize().into_bytes().into())
    }
}

/// A tenant's fact keys: the keyring's encrypting version first (new values
/// are HMAC'd with it), then every older version that still decrypts.
///
/// A recorded HMAC is compared with the HMAC under every version, so a key
/// rotation in the middle of a run neither loses an earlier fact nor lets
/// two different values compare equal (an HMAC under one version equals one
/// under another only with negligible probability).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactsKeys {
    keys: Vec<FactsKey>,
}

/// The keyring could not derive the tenant's fact key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the run-facts key cannot be derived: {0}")]
pub struct FactsKeyError(pub String);

impl FactsKeys {
    /// The keys, the one new values are made with first. Empty is refused:
    /// without a key nothing sensitive could be compared.
    pub fn new(keys: Vec<FactsKey>) -> Result<Self, FactsKeyError> {
        if keys.is_empty() {
            return Err(FactsKeyError("no key version".into()));
        }
        Ok(Self { keys })
    }

    /// One key (a test's, or an installation with one version).
    pub fn single(key: FactsKey) -> Self {
        Self { keys: vec![key] }
    }

    /// The key new values are made with.
    pub fn primary(&self) -> &FactsKey {
        &self.keys[0]
    }

    /// Every key, the primary first.
    pub fn all(&self) -> &[FactsKey] {
        &self.keys
    }

    /// The key versions, in order: what a compiled policy set was made for.
    pub fn kids(&self) -> Vec<&str> {
        self.keys.iter().map(FactsKey::kid).collect()
    }

    /// The HMAC of `value` under the primary key, as a scalar.
    pub fn seal(&self, value: &Scalar) -> Option<Scalar> {
        self.primary().hmac(value).map(Scalar::Hmac)
    }

    /// The HMAC of `value` under every key, primary first.
    pub fn seal_all(&self, value: &Scalar) -> Vec<[u8; 32]> {
        self.keys.iter().filter_map(|k| k.hmac(value)).collect()
    }
}

/// The context a tenant's fact key is derived for under the keyring's
/// fact purpose: the domain, a NUL, the tenant id.
pub fn facts_key_context(tenant_id: &str) -> Vec<u8> {
    let mut context = Vec::with_capacity(FACTS_KEY_DOMAIN.len() + 1 + tenant_id.len());
    context.extend_from_slice(FACTS_KEY_DOMAIN.as_bytes());
    context.push(0);
    context.extend_from_slice(tenant_id.as_bytes());
    context
}

/// The tenant's fact keys from the installation keyring: every version that
/// still decrypts, the encrypting one first.
pub fn facts_keys(
    encryption: &crate::services::encryption::EncryptionService,
    tenant_id: &str,
) -> Result<FactsKeys, FactsKeyError> {
    let derived = encryption
        .derive_all(
            brutor_keyring::Purpose::FactHmac,
            &facts_key_context(tenant_id),
        )
        .map_err(|e| FactsKeyError(e.to_string()))?;
    let keys = derived
        .into_iter()
        .map(|d| FactsKey::from_bytes(d.kid.clone(), *d.key.expose()))
        .collect();
    FactsKeys::new(keys)
}

// ---------------------------------------------------------------------------
// Extractors
// ---------------------------------------------------------------------------

/// The type a fact must have in the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactType {
    String,
    Integer,
    Number,
    Boolean,
    /// An RFC 3339 string with `Z` or `+00:00`, kept as milliseconds UTC.
    Timestamp,
}

impl FactType {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "string" => Self::String,
            "integer" => Self::Integer,
            "number" => Self::Number,
            "boolean" => Self::Boolean,
            "timestamp" => Self::Timestamp,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Timestamp => "timestamp",
        }
    }

    /// The value as this type, exactly: no coercion (`"1"` is not an
    /// integer; an integer is a valid number; a timestamp must parse).
    pub fn typed(self, v: &Value) -> Option<Scalar> {
        match self {
            Self::String => v.as_str().map(|s| Scalar::Str(s.to_owned())),
            Self::Integer => json_int(v).map(Scalar::Int),
            Self::Number => Scalar::number(v),
            Self::Boolean => v.as_bool().map(Scalar::Bool),
            Self::Timestamp => v.as_str().and_then(parse_ts_ms).map(Scalar::Time),
        }
    }

    /// Whether `v` is an operand of this type in a rule (a timestamp
    /// operand is an RFC 3339 string).
    pub fn operand_ok(self, v: &Value) -> bool {
        match self {
            Self::String => v.is_string(),
            Self::Integer => json_int(v).is_some(),
            Self::Number => v.is_number(),
            Self::Boolean => v.is_boolean(),
            Self::Timestamp => v.as_str().and_then(parse_ts_ms).is_some(),
        }
    }
}

/// A JSON integer (not a float written with a fraction or exponent).
pub fn json_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) if n.is_i64() => n.as_i64(),
        _ => None,
    }
}

/// One declared fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactDecl {
    pub name: String,
    pub path: String,
    pub ty: FactType,
    pub sensitive: bool,
}

/// The phase an extractor reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExtractorPhase {
    Response,
    Error,
}

impl ExtractorPhase {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "response" => Some(Self::Response),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Response => "response",
            Self::Error => "error",
        }
    }
}

/// An AI System's extractor for one `(action, phase)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extractor {
    pub action: String,
    pub phase: ExtractorPhase,
    pub facts: Vec<FactDecl>,
}

impl Extractor {
    /// An extractor from its stored or declared JSON. `None` for a
    /// declaration that does not validate (the caller fails closed).
    pub fn from_json(v: &Value) -> Option<Self> {
        Self::from_json_registered(v, &[])
    }

    /// [`Self::from_json`] where an extension registers fact sources beyond
    /// the Community three (`run_policy::HOST_FACT_SOURCE`).
    pub fn from_json_registered(v: &Value, registered_sources: &[&str]) -> Option<Self> {
        if crate::services::run_policy::validate_extractor(
            v,
            &crate::services::run_policy::ExtractorCtx {
                extractors: &[],
                registered_sources,
            },
        )
        .is_err()
        {
            return None;
        }
        let facts = v["facts"]
            .as_array()?
            .iter()
            .map(|f| {
                Some(FactDecl {
                    name: f["name"].as_str()?.to_owned(),
                    path: f["path"].as_str()?.to_owned(),
                    ty: FactType::parse(f["type"].as_str()?)?,
                    sensitive: f.get("sensitive").and_then(Value::as_bool).unwrap_or(false),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            action: v["action"].as_str()?.to_owned(),
            phase: ExtractorPhase::parse(v["phase"].as_str()?)?,
            facts,
        })
    }

    /// The declared fact `name`.
    pub fn fact(&self, name: &str) -> Option<&FactDecl> {
        self.facts.iter().find(|f| f.name == name)
    }
}

// ---------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------

/// What kind of source a result came from: it decides the document a path
/// points into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Mcp,
    Skill,
    A2a,
    /// A tool the agent's own host ran and reported (`host:<tool>`).
    Host,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Skill => "skill",
            Self::A2a => "a2a",
            Self::Host => "host",
        }
    }
}

/// A source the operator trusts as a fact source, at the time of the call.
/// Only the three constructors below make one; [`extract`] takes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedSource {
    kind: SourceKind,
    /// The tool's own override decided the trust (shown on the timeline).
    by_tool_override: bool,
}

impl TrustedSource {
    /// An MCP server's tool: trusted by the tool's override when it has one
    /// (`tool_fact_trust`), otherwise by the server's `trusted_fact_source`.
    pub fn from_mcp(trusted_fact_source: bool, tool_fact_trust: Option<bool>) -> Option<Self> {
        let trusted = tool_fact_trust.unwrap_or(trusted_fact_source);
        trusted.then_some(Self {
            kind: SourceKind::Mcp,
            by_tool_override: tool_fact_trust.is_some(),
        })
    }

    /// A skill, by its `trusted_fact_source` (one flag across its
    /// published versions).
    pub fn from_skill(trusted_fact_source: bool) -> Option<Self> {
        trusted_fact_source.then_some(Self {
            kind: SourceKind::Skill,
            by_tool_override: false,
        })
    }

    /// The A2A agent card the call was routed to, by its
    /// `trusted_fact_source`.
    pub fn from_card(trusted_fact_source: bool) -> Option<Self> {
        trusted_fact_source.then_some(Self {
            kind: SourceKind::A2a,
            by_tool_override: false,
        })
    }

    /// A tool the agent's host ran and reported, by the operator's
    /// declaration that its results are a fact source. Made only by the
    /// extension that receives host reports, never by a Community surface
    /// (`tests/run_history_guard.rs`): the gateway did not see the result,
    /// so its facts are `host_reported` and only a rule that lists that
    /// provenance reads them.
    pub fn from_host(declared_fact_source: bool) -> Option<Self> {
        declared_fact_source.then_some(Self {
            kind: SourceKind::Host,
            by_tool_override: false,
        })
    }

    pub fn kind(&self) -> SourceKind {
        self.kind
    }

    pub fn by_tool_override(&self) -> bool {
        self.by_tool_override
    }
}

// ---------------------------------------------------------------------------
// Extraction
// ---------------------------------------------------------------------------

/// What an extraction left on the event.
#[derive(Debug, Clone, PartialEq)]
pub struct Extracted {
    pub facts: BTreeMap<String, Scalar>,
    pub state: FactsState,
}

impl Extracted {
    fn empty(state: FactsState) -> Self {
        Self {
            facts: BTreeMap::new(),
            state,
        }
    }

    /// No extractor of the system reads this action and phase.
    pub fn none() -> Self {
        Self::empty(FactsState::None)
    }

    /// The source is not trusted: nothing is read.
    pub fn untrusted() -> Self {
        Self::empty(FactsState::Untrusted)
    }
}

/// The relayed result, as the surface holds it.
#[derive(Debug, Clone, Copy)]
pub enum Relayed<'a> {
    /// The result parsed as JSON: MCP the JSON-RPC response, a skill
    /// `{"status", "output"}`, A2A the terminal task.
    Json(&'a Value),
    /// The bytes were not JSON.
    NotJson,
}

/// The facts of one step's result, in the order every surface uses: no
/// extractor for the action and phase → `none`; an untrusted source →
/// `untrusted`; a result that is not JSON or has no root → `unparseable`;
/// otherwise the extraction.
pub fn extract_for(
    trust: Option<&TrustedSource>,
    extractor: Option<&Extractor>,
    phase: ExtractorPhase,
    result: Relayed<'_>,
    keys: &FactsKeys,
) -> Extracted {
    let Some(extractor) = extractor.filter(|e| e.phase == phase) else {
        return Extracted::none();
    };
    let Some(source) = trust else {
        return Extracted::untrusted();
    };
    match result {
        Relayed::NotJson => Extracted::empty(FactsState::Unparseable),
        Relayed::Json(v) => extract(source, v, extractor, keys),
    }
}

/// The facts `extractor` declares, read from `result` of a trusted
/// `source`: each one present with its declared type exactly, sensitive
/// ones as HMACs; a missing or mistyped value is absent (never coerced,
/// never null), as is one whose JCS is over 1 024 bytes.
pub fn extract(
    source: &TrustedSource,
    result: &Value,
    extractor: &Extractor,
    keys: &FactsKeys,
) -> Extracted {
    let Some(root) = document(source.kind, result) else {
        return Extracted::empty(FactsState::Unparseable);
    };
    let mut facts = BTreeMap::new();
    let mut oversize = 0usize;
    for fact in &extractor.facts {
        let Some(v) = resolve_pointer(&root, &fact.path) else {
            continue;
        };
        let Some(typed) = fact.ty.typed(v) else {
            continue;
        };
        if jcs::canonicalize(v).len() > FACT_VALUE_MAX_BYTES {
            oversize += 1;
            continue;
        }
        let value = if fact.sensitive {
            match keys.seal(&typed) {
                Some(h) => h,
                None => continue,
            }
        } else {
            typed
        };
        facts.insert(fact.name.clone(), value);
    }
    if facts.is_empty() && oversize == extractor.facts.len() {
        return Extracted::empty(FactsState::Oversize);
    }
    Extracted {
        facts,
        state: FactsState::Extracted,
    }
}

/// A text that is at most 256 KiB and parses as a JSON object or array.
fn virtual_json(text: &Value) -> Option<Value> {
    let s = text.as_str()?;
    if s.len() > TEXT_JSON_MAX_BYTES {
        return None;
    }
    let v: Value = serde_json::from_str(s).ok()?;
    (v.is_object() || v.is_array()).then_some(v)
}

/// The document a fact's path points into, with its virtual `json`
/// members; `None` when the result has no such root.
pub fn document(kind: SourceKind, result: &Value) -> Option<Value> {
    match kind {
        SourceKind::Mcp => {
            let mut root = result.get("result").filter(|r| r.is_object())?.clone();
            if let Some(Value::Array(content)) = root.get_mut("content") {
                for item in content.iter_mut() {
                    if let Value::Object(obj) = item
                        && obj.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(parsed) = obj.get("text").and_then(virtual_json)
                    {
                        obj.insert("json".into(), parsed);
                    }
                }
            }
            Some(root)
        }
        SourceKind::Skill => {
            let obj = result.as_object()?;
            let output = obj.get("output")?;
            let status = obj.get("status")?;
            // A skill that printed JSON: `output` is read as the parsed value,
            // so `/output/<member>` reads both forms.
            let output = virtual_json(output).unwrap_or_else(|| output.clone());
            Some(serde_json::json!({"output": output, "status": status}))
        }
        SourceKind::A2a => {
            let state = crate::services::a2a_task_state::of_document(result)?;
            if !crate::services::run_history::A2A_TERMINAL.contains(&state.as_str()) {
                return None;
            }
            let mut root = result.clone();
            if let Some(Value::Array(artifacts)) = root.get_mut("artifacts") {
                for artifact in artifacts.iter_mut() {
                    let Some(Value::Array(parts)) = artifact.get_mut("parts") else {
                        continue;
                    };
                    for part in parts.iter_mut() {
                        let Value::Object(obj) = part else { continue };
                        match obj.get("kind").and_then(Value::as_str) {
                            Some("text") => {
                                if let Some(parsed) = obj.get("text").and_then(virtual_json) {
                                    obj.insert("json".into(), parsed);
                                }
                            }
                            // A file part is never read.
                            Some("file") => obj.clear(),
                            _ => {}
                        }
                    }
                }
            }
            Some(root)
        }
        // The value the host reported for its tool's result, or the JSON it
        // reported as text: paths point into it from its root.
        SourceKind::Host => Some(virtual_json(result).unwrap_or_else(|| result.clone())),
    }
}

// ---------------------------------------------------------------------------
// JSON Pointer, timestamps
// ---------------------------------------------------------------------------

/// Whether `p` is a pointer a rule or an extractor may name: a JSON Pointer,
/// starting with `/`, at most 256 characters and 16 tokens, no `-` token.
pub fn pointer_ok(p: &str) -> bool {
    if !p.starts_with('/') || p.chars().count() > 256 {
        return false;
    }
    let tokens: Vec<&str> = p.split('/').skip(1).collect();
    if tokens.len() > 16 {
        return false;
    }
    tokens.iter().all(|t| {
        if *t == "-" {
            return false;
        }
        let b = t.as_bytes();
        b.iter()
            .enumerate()
            .all(|(i, c)| *c != b'~' || matches!(b.get(i + 1), Some(b'0' | b'1')))
    })
}

/// The value at JSON Pointer `p`, or `None`. An array index is
/// decimal without a leading zero.
pub fn resolve_pointer<'a>(doc: &'a Value, p: &str) -> Option<&'a Value> {
    let mut cur = doc;
    for raw in p.split('/').skip(1) {
        let tok = raw.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(m) => m.get(&tok)?,
            Value::Array(a) => {
                let ok = tok == "0"
                    || (!tok.is_empty()
                        && !tok.starts_with('0')
                        && tok.bytes().all(|b| b.is_ascii_digit()));
                if !ok {
                    return None;
                }
                a.get(tok.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// An RFC 3339 time with an upper-case `T` and `Z` or `+00:00` as
/// milliseconds UTC; a fraction of 1–9 digits is truncated to ms.
pub fn parse_ts_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = b.get(r)?;
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let mut i = 19;
    let mut millis = 0u32;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        let n = end - start;
        if !(1..=9).contains(&n) {
            return None;
        }
        let frac = &s[start..end];
        let padded = format!("{frac:0<3}");
        millis = padded[..3].parse().ok()?;
        i = end;
    }
    match &s[i..] {
        "Z" | "+00:00" => {}
        _ => return None,
    }
    if year == 0 {
        return None;
    }
    let secs =
        brutor_time::UtcDateTime::from_ymd_hms(year as i32, month, day, hour, minute, second)?
            .unix_seconds();
    Some(secs * 1000 + i64::from(millis))
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// The argument at `pointer` as a scalar an input or a correlation can hold:
/// a string, an integer, a number or a boolean (null, arrays and objects
/// are absent).
pub fn arg_scalar(args: Option<&Value>, pointer: &str) -> Option<Scalar> {
    let v = resolve_pointer(args?, pointer)?;
    Scalar::plain(v)
}

/// The key version that sealed the keyed hashes of `values` (they are all
/// made with the primary, [`FactsKeys::seal`]): `None` when they hold none.
pub fn hmac_kid(values: &BTreeMap<String, Scalar>, keys: &FactsKeys) -> Option<String> {
    values
        .values()
        .any(Scalar::is_hmac)
        .then(|| keys.primary().kid().to_owned())
}

/// The arguments recorded on a step's event: the value at every pointer in
/// `pointers` (`pointer → sensitive`, at most eight, the first eight in byte
/// order), a sensitive one as its HMAC; anything not a scalar of at most
/// 1 024 bytes is absent.
pub fn record_inputs(
    pointers: &BTreeMap<String, bool>,
    args: Option<&Value>,
    keys: &FactsKeys,
) -> BTreeMap<String, Scalar> {
    let mut out = BTreeMap::new();
    for (ptr, sensitive) in pointers.iter().take(INPUT_POINTERS_PER_ACTION) {
        let Some(raw) = args.and_then(|a| resolve_pointer(a, ptr)) else {
            continue;
        };
        let Some(v) = Scalar::plain(raw) else {
            continue;
        };
        if jcs::canonicalize(raw).len() > FACT_VALUE_MAX_BYTES {
            continue;
        }
        let v = if *sensitive {
            match keys.seal(&v) {
                Some(h) => h,
                None => continue,
            }
        } else {
            v
        };
        out.insert(ptr.clone(), v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn keys() -> FactsKeys {
        FactsKeys::single(FactsKey::from_bytes("k1", [7u8; 32]))
    }

    #[test]
    fn trust_is_decided_by_the_tool_override_first() {
        assert!(TrustedSource::from_mcp(true, None).is_some());
        assert!(TrustedSource::from_mcp(false, None).is_none());
        assert!(TrustedSource::from_mcp(true, Some(false)).is_none());
        let t = TrustedSource::from_mcp(false, Some(true)).expect("override trusts");
        assert!(t.by_tool_override());
        assert!(TrustedSource::from_skill(false).is_none());
        assert!(TrustedSource::from_card(false).is_none());
    }

    #[test]
    fn a_value_is_never_coerced() {
        assert_eq!(FactType::Integer.typed(&json!("1")), None);
        assert_eq!(FactType::Integer.typed(&json!(1.5)), None);
        assert_eq!(FactType::Number.typed(&json!(1)), Some(Scalar::Int(1)));
        assert_eq!(FactType::Boolean.typed(&json!(0)), None);
        assert_eq!(FactType::String.typed(&json!(null)), None);
    }

    #[test]
    fn timestamps_take_two_offsets_and_truncate_to_ms() {
        assert_eq!(parse_ts_ms("1970-01-01T00:00:01Z"), Some(1000));
        assert_eq!(
            parse_ts_ms("1970-01-01T00:00:01.123456789+00:00"),
            Some(1123)
        );
        assert_eq!(parse_ts_ms("1970-01-01T00:00:01.5Z"), Some(1500));
        assert_eq!(parse_ts_ms("1970-01-01t00:00:01Z"), None);
        assert_eq!(parse_ts_ms("1970-01-01T00:00:01+01:00"), None);
        assert_eq!(parse_ts_ms("1970-02-30T00:00:01Z"), None);
        assert_eq!(parse_ts_ms("0000-01-01T00:00:00Z"), None);
        assert_eq!(parse_ts_ms("1970-01-01T00:00:60Z"), None);
        assert_eq!(parse_ts_ms("1970-01-01T00:00:01.Z"), None);
    }

    #[test]
    fn pointers_follow_the_json_pointer_rules() {
        let doc = json!({"a/b": {"~x": [10, 20]}});
        assert_eq!(resolve_pointer(&doc, "/a~1b/~0x/1"), Some(&json!(20)));
        assert_eq!(resolve_pointer(&doc, "/a~1b/~0x/01"), None);
        assert!(pointer_ok("/a~0b~1c"));
        assert!(!pointer_ok("/a~2"));
        assert!(!pointer_ok("/a/-"));
        assert!(!pointer_ok("a"));
    }

    #[test]
    fn a_sensitive_fact_is_never_kept_in_plain() {
        let ex = Extractor::from_json(&json!({"action": "mcp:s/t", "phase": "response",
            "facts": [{"name": "who", "path": "/structuredContent/who", "type": "string", "sensitive": true}]}))
        .unwrap();
        let src = TrustedSource::from_mcp(true, None).unwrap();
        let out = extract(
            &src,
            &json!({"result": {"structuredContent": {"who": "alice"}}}),
            &ex,
            &keys(),
        );
        let text = format!("{:?}", out.facts);
        assert!(!text.contains("alice"));
        assert!(matches!(out.facts["who"], Scalar::Hmac(_)));
    }

    #[test]
    fn an_untrusted_source_reads_nothing() {
        let ex = Extractor::from_json(&json!({"action": "mcp:s/t", "phase": "response",
            "facts": [{"name": "v", "path": "/structuredContent/v", "type": "boolean"}]}))
        .unwrap();
        let out = extract_for(
            None,
            Some(&ex),
            ExtractorPhase::Response,
            Relayed::Json(&json!({"result": {"structuredContent": {"v": true}}})),
            &keys(),
        );
        assert_eq!(out, Extracted::untrusted());
    }

    #[test]
    fn hmacs_under_a_rotated_key_differ() {
        let a = FactsKey::from_bytes("k1", [1u8; 32]);
        let b = FactsKey::from_bytes("k2", [2u8; 32]);
        let v = Scalar::Str("x".into());
        assert_ne!(a.hmac(&v), b.hmac(&v));
        let ks = FactsKeys::new(vec![b.clone(), a.clone()]).unwrap();
        assert_eq!(
            ks.seal_all(&v),
            vec![b.hmac(&v).unwrap(), a.hmac(&v).unwrap()]
        );
        assert!(FactsKeys::new(vec![]).is_err());
    }
}

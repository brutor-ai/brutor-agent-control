// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # `consumes`: a commit that needs a delegate's fresh verdict
//!
//! A `consumes` policy lets a step of `applies_to` proceed only when the
//! run recorded, from the delegate its dependency names, an outcome for the
//! **same record** (and version) that is declared, judged on a conforming
//! basis, decided under an accepted ruleset and still fresh; and when no
//! later outcome for that record, nor a delegation still in flight, has
//! superseded it (latest wins).
//!
//! It is compiled to the `requires` grammar with three operators only the
//! gateway writes ([`compile_form`]): `correlate_record` (the record named
//! by the step's argument, correlated on the keyed hash the history keeps:
//! never on a clear id), `glob_any`, and `invalidated_by.pending_any`.
//! [`judge`] decides it exactly as that rule does; when it fails,
//! [`diagnose`] names the first reason that applies, and the two always
//! agree (a property test holds them to it).
//!
//! A dependency that no longer resolves compiles to a rule that refuses
//! every step it applies to (`no_outcome`): fail closed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::glob_match;
use crate::services::jcs;
use crate::services::record_id::{self, MatchResult, RecordIdKeys, SealedRecordId};
use crate::services::run_history::{
    Decision, Phase, RunEvent, Scalar, SealedElement, State, records_of, sha256_hex,
};

/// The provenance of a delegate's outcome as a run event.
pub const DELEGATE_REPORTED: &str = "delegate_reported";
/// The basis conformances a consumption accepts.
pub const BASIS_CONSUMABLE: [&str; 2] = ["ok", "capped"];
/// The clause of a policy whose dependency no longer resolves.
pub const UNRESOLVED_CLAUSE: &str =
    "the delegate this policy consumes from is not reachable from this AI System";
/// Where a `consumes` refusal links, followed by its reason.
pub const DOCS_BASE: &str =
    "https://docs.brutor.ai/build-demo-system-agent/consume-a-delegate-outcome/#";
/// The alert a sealed record of an unreadable key version raises.
pub const KEY_UNAVAILABLE_ALERT: &str = record_id::KEY_UNAVAILABLE_ALERT;
/// Ruleset patterns per policy.
pub const RULESET_PATTERNS_MAX: usize = 16;
/// Record-id key versions one run may cite.
pub const RID_KV_MAX: usize = 8;

/// The reasons of a `consumes` refusal.
pub mod reasons {
    pub const NO_OUTCOME: &str = "no_outcome";
    pub const RECORD_MISMATCH: &str = "record_mismatch";
    pub const BASIS_NONCONFORMING: &str = "basis_nonconforming";
    pub const VERSION_MISMATCH: &str = "version_mismatch";
    pub const RULESET_NOT_ACCEPTED: &str = "ruleset_not_accepted";
    pub const EXPIRED: &str = "expired";
    pub const ALL: [&str; 6] = [
        NO_OUTCOME,
        RECORD_MISMATCH,
        BASIS_NONCONFORMING,
        VERSION_MISMATCH,
        RULESET_NOT_ACCEPTED,
        EXPIRED,
    ];
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

fn byte_sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    v
}

/// The compiled rule of a (validated) `consumes` definition, `card` being
/// the delegate card its dependency resolves to now: the `requires` rule in
/// the authoring grammar, or `{kind: "refuse_all", reason, clause}` when the
/// dependency does not resolve.
pub fn compile_form(def: &Value, card: Option<&str>) -> Value {
    let mut head = Map::new();
    for k in ["id", "applies_to", "effect"] {
        head.insert(k.into(), def[k].clone());
    }
    head.insert("kind".into(), json!("requires"));
    head.insert(
        "mode".into(),
        def.get("mode").cloned().unwrap_or_else(|| json!("audit")),
    );
    if let Some(m) = def.get("message") {
        head.insert("message".into(), m.clone());
    }
    let Some(card) = card else {
        head.insert("kind".into(), json!("refuse_all"));
        head.insert("reason".into(), json!(reasons::NO_OUTCOME));
        head.insert("clause".into(), json!(UNRESOLVED_CLAUSE));
        return Value::Object(head);
    };
    let oid = def["outcome"]["id"].as_str().unwrap_or_default();
    let rec = &def["match"]["record"];
    let mut where_ = vec![
        if oid.contains('.') {
            json!({"fact": "outcome_id", "eq": oid})
        } else {
            json!({"fact": "outcome_id", "glob": format!("{oid}.*")})
        },
        json!({"fact": "outcome_conformance", "eq": "declared"}),
        // Written sorted.
        json!({"fact": "basis_conformance", "in": byte_sorted(BASIS_CONSUMABLE.map(str::to_owned).to_vec())}),
    ];
    if let Some(rs) = def["match"].get("ruleset").and_then(Value::as_array) {
        let pats = byte_sorted(
            rs.iter()
                .filter_map(|p| p.as_str().map(str::to_owned))
                .collect(),
        );
        where_.push(json!({"fact": "ruleset", "glob_any": pats}));
    }
    let mut cr = json!({"kind": rec["kind"], "id_arg": rec["action_arg"]});
    if let Some(v) = rec.get("version_arg") {
        cr["version_arg"] = v.clone();
    }
    let action = format!("a2a:{card}");
    let mut event = json!({
        "action": action, "phase": "response", "provenance": [DELEGATE_REPORTED],
        "where": where_, "correlate_record": cr, "fresh_until": {"fact": "expires"},
    });
    if let Some(s) = def.get("max_age_seconds") {
        event["max_age"] = json!({"from_fact": "as_of", "seconds": s});
    }
    head.insert("event".into(), event);
    head.insert(
        "invalidated_by".into(),
        json!({
            "action": action, "phase": "response", "provenance": [DELEGATE_REPORTED],
            "correlate_record": {"kind": rec["kind"], "id_arg": rec["action_arg"]},
            "pending_any": true,
        }),
    );
    Value::Object(head)
}

/// The clause fingerprint of a `consumes` policy of `ai_system_id` whose
/// dependency resolves to `card`: taken over its compiled rule's matchers,
/// `correlate_record` and `pending_any` included.
pub fn cfp(def: &Value, card: Option<&str>, ai_system_id: &str) -> String {
    let form = compile_form(def, card);
    let m = |x: &Value| -> Value {
        if x.is_null() {
            return Value::Null;
        }
        let mut prov: Vec<String> = x["provenance"]
            .as_array()
            .map(|l| {
                l.iter()
                    .filter_map(|p| p.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        prov.sort();
        json!({
            "action": x["action"], "phase": x["phase"],
            // Each `in` list as the compile keeps it (sorted), as for every kind.
            "where": x.get("where").map_or_else(|| json!([]), |w| match w {
                Value::Array(l) => Value::Array(l.iter().map(|c| match c {
                    Value::Object(o) => Value::Object(o.iter()
                        .map(|(k, v)| (k.clone(), super::canonical_operand(k, v)))
                        .collect()),
                    other => other.clone(),
                }).collect()),
                other => other.clone(),
            }),
            "correlate": [], "provenance": prov,
            "fresh_until": x["fresh_until"]["fact"],
            "max_age": x.get("max_age").map_or(Value::Null, |a| {
                json!([a["from_fact"], a["seconds"].as_i64().unwrap_or(0).saturating_mul(1000)])
            }),
            "correlate_record": x.get("correlate_record").cloned().unwrap_or(Value::Null),
            "pending_any": x.get("pending_any").and_then(Value::as_bool).unwrap_or(false),
        })
    };
    let o = json!({
        "kind": "consumes", "ai_system_id": ai_system_id, "condition": null,
        "event": m(form.get("event").unwrap_or(&Value::Null)),
        "invalidated_by": m(form.get("invalidated_by").unwrap_or(&Value::Null)),
    });
    sha256_hex(jcs::canonicalize(&o).as_bytes())[..32].to_owned()
}

/// A compiled `consumes` policy, as its judgement reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumes {
    /// The delegate's card; `None`: the dependency does not resolve, and the
    /// policy refuses every step it applies to.
    pub card: Option<String>,
    /// `<outcome>.<variant>` (that variant) or `<outcome>` (any variant).
    pub outcome_id: String,
    pub record_kind: String,
    pub id_arg: String,
    pub version_arg: Option<String>,
    /// Sorted (byte order); `None`: any ruleset.
    pub rulesets: Option<Vec<String>>,
    pub max_age_ms: Option<i64>,
}

impl Consumes {
    /// The compiled form of a (validated) definition; `cards` maps the
    /// system's dependency ids to their delegate card now.
    pub fn compile(def: &Value, cards: &BTreeMap<String, String>) -> Option<Self> {
        let rec = &def["match"]["record"];
        Some(Self {
            card: def["outcome"]["dependency"]
                .as_str()
                .and_then(|d| cards.get(d))
                .cloned(),
            outcome_id: def["outcome"]["id"].as_str()?.to_owned(),
            record_kind: rec["kind"].as_str()?.to_owned(),
            id_arg: rec["action_arg"].as_str()?.to_owned(),
            version_arg: rec
                .get("version_arg")
                .and_then(Value::as_str)
                .map(str::to_owned),
            rulesets: def["match"]
                .get("ruleset")
                .and_then(Value::as_array)
                .map(|l| {
                    byte_sorted(
                        l.iter()
                            .filter_map(|p| p.as_str().map(str::to_owned))
                            .collect(),
                    )
                }),
            max_age_ms: def
                .get("max_age_seconds")
                .and_then(Value::as_i64)
                .map(|s| s.saturating_mul(1000)),
        })
    }

    /// The delegate's action, `a2a:<card>`.
    pub fn action(&self) -> Option<String> {
        self.card.as_ref().map(|c| format!("a2a:{c}"))
    }

    fn outcome_ok(&self, id: &str) -> bool {
        if self.outcome_id.contains('.') {
            id == self.outcome_id
        } else {
            id.strip_prefix(self.outcome_id.as_str())
                .is_some_and(|r| r.starts_with('.'))
        }
    }

    fn ruleset_ok(&self, rs: Option<&Scalar>) -> bool {
        match &self.rulesets {
            None => true,
            Some(pats) => {
                matches!(rs, Some(Scalar::Str(r)) if pats.iter().any(|g| glob_match(g, r)))
            }
        }
    }

    /// The members the clause fingerprint is taken over.
    pub fn clause_members(&self) -> Value {
        json!({"card": self.card, "outcome_id": self.outcome_id, "kind": self.record_kind,
            "id_arg": self.id_arg, "version_arg": self.version_arg, "rulesets": self.rulesets,
            "max_age_ms": self.max_age_ms})
    }
}

/// The members of a `consumes` definition as written (the structural part;
/// its dependency, the delegate's catalogue and the tool's input schema are
/// the control plane's to check at save).
pub(super) fn validate_members(r: &Map<String, Value>, p: &mut super::Probs) {
    use super::kinds::problems as kp;
    use super::pm;
    if let Some(out) = r.get("outcome") {
        match out.as_object() {
            None => p.add("/outcome", pm::OBJECT),
            Some(o) => {
                for k in o
                    .keys()
                    .filter(|k| !matches!(k.as_str(), "dependency" | "id"))
                {
                    p.add(format!("/outcome/{k}"), pm::UNKNOWN_MEMBER);
                }
                for k in ["dependency", "id"] {
                    if !o.contains_key(k) {
                        p.add(format!("/outcome/{k}"), pm::REQUIRED);
                    }
                }
                if o.get("id")
                    .is_some_and(|i| i.as_str().is_none_or(str::is_empty))
                {
                    p.add("/outcome/id", pm::STRING);
                }
            }
        }
    }
    if let Some(m) = r.get("match") {
        match m.as_object() {
            None => p.add("/match", pm::OBJECT),
            Some(o) => {
                for k in o
                    .keys()
                    .filter(|k| !matches!(k.as_str(), "record" | "ruleset"))
                {
                    p.add(format!("/match/{k}"), pm::UNKNOWN_MEMBER);
                }
                match o.get("record") {
                    None => p.add("/match/record", pm::REQUIRED),
                    Some(rec) => match rec.as_object() {
                        None => p.add("/match/record", pm::OBJECT),
                        Some(rec) => {
                            for k in rec.keys().filter(|k| {
                                !matches!(k.as_str(), "kind" | "action_arg" | "version_arg")
                            }) {
                                p.add(format!("/match/record/{k}"), pm::UNKNOWN_MEMBER);
                            }
                            for k in ["kind", "action_arg"] {
                                if !rec.contains_key(k) {
                                    p.add(format!("/match/record/{k}"), pm::REQUIRED);
                                }
                            }
                            if rec
                                .get("kind")
                                .is_some_and(|k| !k.as_str().is_some_and(record_kind_ok))
                            {
                                p.add("/match/record/kind", kp::RECORD_KIND_INVALID);
                            }
                            for k in ["action_arg", "version_arg"] {
                                if rec.get(k).is_some_and(|v| {
                                    !v.as_str()
                                        .is_some_and(crate::services::run_facts::pointer_ok)
                                }) {
                                    p.add(format!("/match/record/{k}"), kp::POINTER_INVALID);
                                }
                            }
                        }
                    },
                }
                if let Some(rs) = o.get("ruleset") {
                    match rs
                        .as_array()
                        .filter(|l| (1..=RULESET_PATTERNS_MAX).contains(&l.len()))
                    {
                        None => p.add("/match/ruleset", kp::RULESET_COUNT),
                        Some(l) => {
                            for (i, g) in l.iter().enumerate() {
                                match g.as_str() {
                                    None | Some("") => {
                                        p.add(format!("/match/ruleset/{i}"), pm::STRING)
                                    }
                                    Some(g) if g.chars().count() > 256 => {
                                        p.add(format!("/match/ruleset/{i}"), pm::GLOB_LENGTH)
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(s) = r.get("max_age_seconds") {
        let ok = (s.is_i64() || s.is_u64())
            && s.as_i64().is_some_and(|n| {
                (super::freshness::MAX_AGE_MIN_SECS..=super::freshness::MAX_AGE_MAX_SECS)
                    .contains(&n)
            });
        if !ok {
            p.add(
                "/max_age_seconds",
                super::freshness::problems::MAX_AGE_INVALID,
            );
        }
    }
}

/// A record kind: `[A-Za-z0-9._-]{1,64}`.
pub fn record_kind_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

// ---------------------------------------------------------------------------
// The step's record arguments
// ---------------------------------------------------------------------------

/// The grammar of a record id: 1 to 128 bytes.
pub fn record_id_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A JSON number's shortest round-trip decimal text.
fn number_text(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The step's id argument as the text that is hashed: a string exactly as
/// sent, or an integer JSON number by its base-10 text; anything else, or a
/// value outside the record-id grammar, names no record.
pub fn id_text(v: Option<&Value>) -> Option<String> {
    let t = match v? {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
        _ => return None,
    };
    record_id_ok(&t).then_some(t)
}

/// A version argument as text: a string as sent, a JSON number by its
/// decimal text; any other type is no version.
pub fn version_text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        n @ Value::Number(_) => number_text(n),
        _ => None,
    }
}

fn arg<'a>(args: Option<&'a Value>, ptr: &str) -> Option<&'a Value> {
    args?.pointer(ptr)
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// The summary key of a record.
pub fn record_ckey(kind: &str, id_hmac: &str) -> String {
    sha256_hex(jcs::canonicalize(&json!([kind, id_hmac])).as_bytes())[..32].to_owned()
}

/// The keys and the tenant a correlation recomputes hashes under, and the
/// alert it raises.
pub struct Correlator<'a> {
    pub keys: &'a dyn RecordIdKeys,
    pub tenant: &'a str,
    key_unavailable: std::cell::Cell<bool>,
}

impl<'a> Correlator<'a> {
    pub fn new(keys: &'a dyn RecordIdKeys, tenant: &'a str) -> Self {
        Self {
            keys,
            tenant,
            key_unavailable: std::cell::Cell::new(false),
        }
    }

    /// Whether a sealed record of a key version the keyring cannot read was
    /// met (the alert `record_id_key_unavailable`).
    pub fn key_unavailable(&self) -> bool {
        self.key_unavailable.get()
    }

    fn matches(&self, kind: &str, id: &str, sealed: &str) -> MatchResult {
        let Some(s) = SealedRecordId::parse(sealed) else {
            return MatchResult::NoMatch;
        };
        let r = record_id::matches(self.keys, self.tenant, kind, id, &s);
        if r == MatchResult::KeyUnavailable {
            self.key_unavailable.set(true);
        }
        r
    }

    /// `correlate_record`: the first element of `records` of `kind` whose
    /// keyed hash is the step's id (and, with `version`, whose version is
    /// that text). An element of an unreadable key version does not match.
    pub fn element<'e>(
        &self,
        kind: &str,
        id: Option<&str>,
        version: Option<Option<&str>>,
        records: &'e [SealedElement],
    ) -> Option<&'e SealedElement> {
        let id = id?;
        records.iter().find(|el| {
            el.kind == kind
                && self.matches(kind, id, &el.id_hmac) == MatchResult::Match
                && version.is_none_or(|v| v.is_some_and(|v| el.version == v))
        })
    }

    /// The hash of the step's id under one key version (`kid`); `None` when
    /// the keyring cannot give it (the alert is raised).
    fn seal(&self, kid: &str, kind: &str, id: &str) -> Option<String> {
        match self.keys.key(self.tenant, kid) {
            Ok(k) if k.kid() == kid => Some(
                record_id::seal_record(&k, self.tenant, kind, id)
                    .as_str()
                    .to_owned(),
            ),
            _ => {
                self.key_unavailable.set(true);
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Judgement
// ---------------------------------------------------------------------------

/// A `consumes` policy's verdict on one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// `None`: the step may proceed.
    pub refusal: Option<(&'static str, String)>,
    /// The satisfying event (a pass), the latest outcome for the record (a
    /// refusal), or none.
    pub relied_on: Vec<u32>,
}

fn time(f: &BTreeMap<String, Scalar>, k: &str) -> Option<i64> {
    match f.get(k) {
        Some(Scalar::Time(t)) => Some(*t),
        _ => None,
    }
}

fn text<'f>(f: &'f BTreeMap<String, Scalar>, k: &str) -> Option<&'f str> {
    match f.get(k) {
        Some(Scalar::Str(s)) => Some(s),
        _ => None,
    }
}

/// The facts the diagnosis reads of the latest outcome for the record.
#[derive(Debug, Clone, PartialEq)]
pub struct Latest {
    pub seq: u32,
    pub facts: BTreeMap<String, Scalar>,
    /// The matched element's version.
    pub version: Option<String>,
}

/// The view the reasons are read from: whether the run recorded any outcome
/// from the delegate, the pending delegations, the latest outcome for the
/// record.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct View {
    pub any_outcome: bool,
    pub pending: Vec<u32>,
    pub latest: Option<Latest>,
}

/// The first reason that applies (the table of the run-policies docs), or
/// `None` when the latest outcome for the record satisfies the policy.
pub fn diagnose(
    c: &Consumes,
    card: &str,
    view: &View,
    args: Option<&Value>,
    now_ms: i64,
) -> Option<(&'static str, String)> {
    let kind = &c.record_kind;
    let raw = arg(args, &c.id_arg);
    let idshow = match raw {
        Some(Value::String(s)) => s.clone(),
        Some(v) => jcs::canonicalize(v),
        None => String::new(),
    };
    let lseq = view.latest.as_ref().map_or(0, |l| l.seq);
    if view.pending.iter().any(|p| *p > lseq) {
        return Some((
            reasons::NO_OUTCOME,
            format!("a delegation to {card} in this run has not been recorded yet"),
        ));
    }
    if !view.any_outcome {
        return Some((
            reasons::NO_OUTCOME,
            format!("no {} from {card} is recorded in this run", c.outcome_id),
        ));
    }
    let Some(l) = &view.latest else {
        return Some((
            reasons::RECORD_MISMATCH,
            format!("the outcomes this run recorded from {card} are for other {kind} records"),
        ));
    };
    let f = &l.facts;
    let lid = text(f, "outcome_id");
    if !lid.is_some_and(|i| c.outcome_ok(i)) {
        return Some((
            reasons::NO_OUTCOME,
            format!(
                "the latest outcome from {card} for {kind} {idshow} is {}",
                lid.unwrap_or("None")
            ),
        ));
    }
    let declared = text(f, "outcome_conformance") == Some("declared");
    let bc = text(f, "basis_conformance");
    if !declared || !bc.is_some_and(|b| BASIS_CONSUMABLE.contains(&b)) {
        let shown = if declared { bc } else { None };
        return Some((
            reasons::BASIS_NONCONFORMING,
            format!(
                "the latest outcome for {kind} {idshow} has basis {}",
                shown.unwrap_or("not judged")
            ),
        ));
    }
    if let Some(va) = &c.version_arg {
        let v2 = version_text(arg(args, va));
        if v2.is_none() || v2 != l.version {
            return Some((
                reasons::VERSION_MISMATCH,
                format!(
                    "the outcome was for {kind} {idshow}@{}; this call commits against {}",
                    l.version.as_deref().unwrap_or("None"),
                    v2.as_deref().unwrap_or("no version")
                ),
            ));
        }
    }
    if c.rulesets.is_some() && !c.ruleset_ok(f.get("ruleset")) {
        return Some((
            reasons::RULESET_NOT_ACCEPTED,
            format!(
                "the outcome used ruleset {}, which this policy does not accept",
                text(f, "ruleset").unwrap_or("none")
            ),
        ));
    }
    match time(f, "expires") {
        Some(t) if now_ms < t => {}
        Some(t) => {
            return Some((
                reasons::EXPIRED,
                format!("the outcome expired at {}", sealed_ts(t)),
            ));
        }
        None => {
            return Some((
                reasons::EXPIRED,
                "the outcome expired at an unknown time".to_owned(),
            ));
        }
    }
    if let Some(max) = c.max_age_ms {
        let lim = max / 1000;
        match time(f, "as_of") {
            None => {
                return Some((
                    reasons::EXPIRED,
                    format!("the outcome's data has no as_of (limit {lim} s)"),
                ));
            }
            Some(t) if now_ms - t > max => {
                // Whole seconds rounded up: a refused age always exceeds the limit.
                let age = (now_ms - t + 999).div_euclid(1000);
                return Some((
                    reasons::EXPIRED,
                    format!("the outcome's data is {age} s old (limit {lim} s)"),
                ));
            }
            Some(_) => {}
        }
    }
    None
}

/// A time as the basis writes it: UTC, six fraction digits.
fn sealed_ts(ms: i64) -> String {
    super::sealed_time(ms)
}

fn is_delegate(e: &RunEvent, action: &str) -> bool {
    e.action == action && e.provenance.as_str() == DELEGATE_REPORTED
}

fn final_response(e: &RunEvent) -> bool {
    e.decision == Decision::Allowed && e.state == State::Final && e.phase == Phase::Response
}

/// Whether the compiled event matcher holds for `e` at `now`: a final
/// `response` reported by the delegate, the outcome id, declared, on a
/// consumable basis, an accepted ruleset, the step's record (and version),
/// fresh by `expires` and, with `max_age_seconds`, by `as_of`.
fn satisfies(
    c: &Consumes,
    action: &str,
    oe: &RunEvent,
    args: Option<&Value>,
    now_ms: i64,
    cor: &Correlator<'_>,
) -> bool {
    let e = oe;
    if !(is_delegate(e, action) && final_response(e)) {
        return false;
    }
    let f = &e.facts;
    let where_ = text(f, "outcome_id").is_some_and(|i| c.outcome_ok(i))
        && text(f, "outcome_conformance") == Some("declared")
        && text(f, "basis_conformance").is_some_and(|b| BASIS_CONSUMABLE.contains(&b))
        && (c.rulesets.is_none() || c.ruleset_ok(f.get("ruleset")));
    if !where_ {
        return false;
    }
    let id = id_text(arg(args, &c.id_arg));
    let version = c.version_arg.as_ref().map(|va| version_text(arg(args, va)));
    if cor
        .element(
            &c.record_kind,
            id.as_deref(),
            version.as_ref().map(Option::as_deref),
            records_of(oe),
        )
        .is_none()
    {
        return false;
    }
    let fresh = time(f, "expires").is_some_and(|t| now_ms < t);
    let aged = c
        .max_age_ms
        .is_none_or(|m| time(f, "as_of").is_some_and(|t| now_ms - t <= m));
    fresh && aged
}

/// Whether `e` invalidates every earlier outcome for the step's record: a
/// later outcome for it (whatever its id, conformance, ruleset or version),
/// or a later delegation still pending.
fn invalidates(
    c: &Consumes,
    action: &str,
    oe: &RunEvent,
    args: Option<&Value>,
    cor: &Correlator<'_>,
) -> bool {
    let e = oe;
    if !is_delegate(e, action) {
        return false;
    }
    if e.is_pending() {
        return true;
    }
    if !e.counts_for_negative(Phase::Response) {
        return false;
    }
    let id = id_text(arg(args, &c.id_arg));
    cor.element(&c.record_kind, id.as_deref(), None, records_of(oe))
        .is_some()
}

/// The view of the hot events (`E`: the step's system, held steps left
/// out) the diagnosis reads.
fn view_of(
    c: &Consumes,
    action: &str,
    events: &[&RunEvent],
    args: Option<&Value>,
    cor: &Correlator<'_>,
) -> View {
    let mut v = View::default();
    let id = id_text(arg(args, &c.id_arg));
    for oe in events {
        let e = oe;
        if !is_delegate(e, action) {
            continue;
        }
        if e.is_pending() {
            v.pending.push(e.seq);
            continue;
        }
        // The outcomes the run recorded: final responses carrying an id.
        if !(final_response(e) && e.facts.contains_key("outcome_id")) {
            continue;
        }
        v.any_outcome = true;
        if let Some(el) = cor.element(&c.record_kind, id.as_deref(), None, records_of(oe))
            && v.latest.as_ref().is_none_or(|l| e.seq > l.seq)
        {
            v.latest = Some(Latest {
                seq: e.seq,
                facts: e.facts.clone(),
                version: Some(el.version.clone()),
            });
        }
    }
    v
}

/// The compiled rule over the whole history (`events`: the step's system,
/// held steps left out): the satisfying outcome (the highest seq that no
/// later outcome for the record, nor a later pending delegation,
/// invalidates), or `None` when it fails.
pub fn compiled_passes(
    c: &Consumes,
    events: &[&RunEvent],
    args: Option<&Value>,
    now_ms: i64,
    cor: &Correlator<'_>,
) -> Option<u32> {
    let action = c.action()?;
    let sat: Vec<u32> = events
        .iter()
        .filter(|oe| satisfies(c, &action, oe, args, now_ms, cor))
        .map(|oe| oe.seq)
        .collect();
    let invs: Vec<u32> = events
        .iter()
        .filter(|oe| invalidates(c, &action, oe, args, cor))
        .map(|oe| oe.seq)
        .collect();
    sat.into_iter()
        .filter(|s| !invs.iter().any(|i| i > s))
        .max()
}

/// [`diagnose`] over the whole history: the reason the compiled rule fails,
/// `None` when it passes.
pub fn diagnose_events(
    c: &Consumes,
    events: &[&RunEvent],
    args: Option<&Value>,
    now_ms: i64,
    cor: &Correlator<'_>,
) -> Option<(&'static str, String)> {
    let action = c.action()?;
    let view = view_of(c, &action, events, args, cor);
    diagnose(
        c,
        c.card.as_deref().unwrap_or_default(),
        &view,
        args,
        now_ms,
    )
}

/// The judgement of a `consumes` policy over the run's hot events of the
/// step's system (`E`: held steps and other systems left out by the caller)
/// and, when part of the history was folded, its summary.
///
/// Over the whole history it is the compiled rule's verdict: a satisfying
/// outcome that no later outcome for the record, nor a later pending
/// delegation, invalidates; its reason, when it fails, is [`diagnose`]'s.
/// Over the tiers, only the latest outcome for the record can satisfy (every
/// later one invalidates every earlier one), so the verdict is the
/// diagnosis of the latest of the hot events and the summary.
pub fn judge(
    c: &Consumes,
    events: &[&RunEvent],
    summary: Option<&ConsumesSummary>,
    args: Option<&Value>,
    now_ms: i64,
    cor: &Correlator<'_>,
) -> Judged {
    let Some(action) = c.action() else {
        return Judged {
            refusal: Some((reasons::NO_OUTCOME, UNRESOLVED_CLAUSE.to_owned())),
            relied_on: Vec::new(),
        };
    };
    let card = c.card.as_deref().unwrap_or_default();
    let Some(s) = summary else {
        let best = compiled_passes(c, events, args, now_ms, cor);
        let view = view_of(c, &action, events, args, cor);
        let diag = diagnose(c, card, &view, args, now_ms);
        return match (best, diag) {
            (Some(b), _) => Judged {
                refusal: None,
                relied_on: vec![b],
            },
            (None, d) => Judged {
                // The compiled rule failed and no reason applies would be a
                // defect (the property test holds them equal): never a pass.
                refusal: Some(d.unwrap_or_else(|| {
                    (
                        reasons::NO_OUTCOME,
                        format!("no {} from {card} is recorded in this run", c.outcome_id),
                    )
                })),
                relied_on: view.latest.map(|l| vec![l.seq]).unwrap_or_default(),
            },
        };
    };
    let mut view = view_of(c, &action, events, args, cor);
    view.any_outcome |= s.seen;
    if let Some(id) = id_text(arg(args, &c.id_arg)) {
        // The step's record under every key version the run cites; the same
        // record hashed before and after a rotation merges by highest seq.
        for kv in &s.rid_kv {
            let Some(h) = cor.seal(kv, &c.record_kind, &id) else {
                continue;
            };
            if let Some(ent) = s.entries.get(&record_ckey(&c.record_kind, &h))
                && view.latest.as_ref().is_none_or(|l| ent.seq > l.seq)
            {
                view.latest = Some(Latest {
                    seq: ent.seq,
                    facts: ent.facts.clone(),
                    version: ent.version.clone(),
                });
            }
        }
    }
    let relied_on = view
        .latest
        .as_ref()
        .map(|l| vec![l.seq])
        .unwrap_or_default();
    Judged {
        refusal: diagnose(c, card, &view, args, now_ms),
        relied_on,
    }
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

/// The latest folded outcome for one record (by record key).
#[derive(Debug, Clone, PartialEq)]
pub struct ConsumesEntry {
    pub seq: u32,
    /// `outcome_id`, `outcome_conformance`, `basis_conformance`, `ruleset`,
    /// `expires`, `as_of`, as present.
    pub facts: BTreeMap<String, Scalar>,
    /// The element's version.
    pub version: Option<String>,
}

/// What a `consumes` clause keeps of the events folded out of the hot
/// window: whether an outcome of the delegate was folded, the latest per
/// record (every later outcome for a record supersedes every earlier one,
/// so only the latest can satisfy), and the record-id key versions the
/// folded records were sealed under.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ConsumesSummary {
    pub through: u32,
    pub seen: bool,
    pub entries: BTreeMap<String, ConsumesEntry>,
    /// Sorted, at most [`RID_KV_MAX`].
    pub rid_kv: Vec<String>,
}

const KEPT_FACTS: [&str; 6] = [
    "outcome_id",
    "outcome_conformance",
    "basis_conformance",
    "ruleset",
    "expires",
    "as_of",
];

/// A fold that would cite a ninth record-id key version: refused like a
/// published limit (`history_limit_reached`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a run may cite at most 8 record-id key versions")]
pub struct TooManyKeyVersions;

impl ConsumesSummary {
    /// Fold final events (any order; folded in seq order) of the clause's
    /// system. Pure and independent of the batching.
    pub fn fold<'e>(
        &mut self,
        c: &Consumes,
        ai_system_id: &str,
        events: impl IntoIterator<Item = &'e RunEvent>,
    ) -> Result<(), TooManyKeyVersions> {
        let mut sorted: Vec<&RunEvent> = events.into_iter().collect();
        sorted.sort_by_key(|oe| oe.seq);
        let action = c.action();
        for oe in sorted {
            let e = oe;
            self.through = self.through.max(e.seq);
            let Some(action) = action.as_deref() else {
                continue;
            };
            if e.ai_system_id != ai_system_id
                || e.decision == Decision::Held
                || !is_delegate(e, action)
                || !final_response(e)
                || !e.facts.contains_key("outcome_id")
            {
                continue;
            }
            self.seen = true;
            for el in records_of(oe) {
                let Some(kv) = SealedRecordId::parse(&el.id_hmac).map(|s| s.kid().to_owned())
                else {
                    continue;
                };
                if !self.rid_kv.contains(&kv) {
                    if self.rid_kv.len() >= RID_KV_MAX {
                        return Err(TooManyKeyVersions);
                    }
                    self.rid_kv.push(kv);
                    self.rid_kv.sort_unstable();
                }
                let ck = el.ckey();
                if self.entries.get(&ck).is_none_or(|cur| cur.seq < e.seq) {
                    self.entries.insert(
                        ck,
                        ConsumesEntry {
                            seq: e.seq,
                            facts: KEPT_FACTS
                                .iter()
                                .filter_map(|k| {
                                    e.facts.get(*k).map(|v| ((*k).to_owned(), v.clone()))
                                })
                                .collect(),
                            version: Some(el.version.clone()),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// `_any` as stored.
    pub fn encode_any(&self) -> String {
        jcs::canonicalize(&json!({"seen": self.seen}))
    }

    /// One entry as stored (JCS).
    pub fn encode_entry(e: &ConsumesEntry) -> String {
        let mut f: Map<String, Value> = e
            .facts
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        f.insert(
            "version".into(),
            e.version.as_ref().map_or(Value::Null, |v| json!(v)),
        );
        jcs::canonicalize(&json!({"q": e.seq, "f": f}))
    }

    pub fn decode_entry(s: &str) -> Option<ConsumesEntry> {
        let v: Value = serde_json::from_str(s).ok()?;
        let f = v.get("f")?.as_object()?;
        let mut facts = BTreeMap::new();
        for (k, x) in f {
            if k == "version" {
                continue;
            }
            if !KEPT_FACTS.contains(&k.as_str()) {
                return None;
            }
            facts.insert(k.clone(), Scalar::from_json(x)?);
        }
        Some(ConsumesEntry {
            seq: u32::try_from(v.get("q")?.as_u64()?).ok()?,
            facts,
            version: match f.get("version") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return None,
            },
        })
    }
}

/// The distinct values of a set, sorted (for tests and records).
pub fn sorted_set<T: Ord + Clone>(v: &[T]) -> Vec<T> {
    v.iter()
        .cloned()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect()
}

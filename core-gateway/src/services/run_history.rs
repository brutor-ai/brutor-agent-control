// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Run history
//!
//! Every governed step of a run leaves one **event**: appended when the
//! step is decided (pending when it is dispatched, final when it is refused
//! or held) and completed in place when its outcome is known. Run policies
//! judge a step on the events of its run (`run_policy::judge_step`).
//!
//! ## Tiers
//!
//! The history is kept hot in Redis, per `(tenant, run)`, under one hash
//! tag. The newest events (the hot window, [`HOT_WINDOW_EVENTS`] and
//! [`HOT_WINDOW_BYTES`]) are kept whole, one list per action. Older final
//! events are folded into **summaries**: per clause of the system's policy
//! set and per correlation key, exactly the state that clause's kind reads
//! from events that left the window ([`fold`]). Judging the hot window plus
//! the summaries gives the verdict judging the whole history gives (the
//! tier-equivalence property). Pending events are never folded.
//!
//! Every event is also written to `run_event_facts` (the durable record):
//! by the background writer with the step's row, and, for a step of an
//! action a policy names, synchronously before the step acts
//! (`run_history_durable`). A lost hot copy is rebuilt from that table
//! ([`HistoryStore::rebuild`]); a clause added after events were folded is
//! backfilled from it ([`HistoryStore::backfill`]).
//!
//! ## Writes
//!
//! Every write is one of this module's Lua scripts, never an ad-hoc
//! command: `append` (the decision; for an allowed step it is a dimension of
//! the step's one admission), `complete` (the outcome, before the reply),
//! `read` (the run-policy step, one round trip), `compact` (off the reply
//! path) and `load` (rebuild and backfill, under the run's lock).
//!
//! An append is atomic with the judgement it follows: it carries the
//! versions of the action lists the judgement read and the policy set's
//! epoch, and appends only when none moved. When one moved, the same call
//! answers with the events that moved it, so the step is judged again
//! without another round trip and no step is ever answered "contended"
//! for a write that did not concern it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::services::jcs;
use crate::services::run_policy::consumes::{ConsumesEntry, ConsumesSummary};
use crate::services::run_policy::kinds::{
    Capped, CappedSummary, ExclusiveEntry, OncePerEntry, SumEntry,
};
use crate::services::run_policy::{CompiledPolicy, Deadline, Kind, Matcher, Pair};

// ---------------------------------------------------------------------------
// Sizes and published limits
// ---------------------------------------------------------------------------

/// Events kept whole in the hot window.
pub const HOT_WINDOW_EVENTS: u32 = 1024;
/// Bytes of event encodings kept whole in the hot window.
pub const HOT_WINDOW_BYTES: u64 = 2 * 1024 * 1024;
/// The hot lists may run over the window while a compaction is due, up to
/// this; an append that would cross it is refused (`compacting`).
pub const HOT_HARD_EVENTS: u32 = 4096;
/// The byte form of [`HOT_HARD_EVENTS`].
pub const HOT_HARD_BYTES: u64 = 8 * 1024 * 1024;
/// Every key of a run lives this long after its last write.
pub const RUN_TTL_SECS: u64 = 86_400;
/// Published: events per run.
pub const RUN_HISTORY_MAX_EVENTS: u32 = 100_000;
/// Published: recorded event data per run (the compact encodings).
pub const RUN_HISTORY_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Published: summary state per run.
pub const RUN_SUMMARY_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// The level a run is alerted at, in percent of a published limit.
pub const ALERT_PERCENT: u64 = 80;
/// A pending event older than this is repaired from its durable row.
pub const PENDING_REPAIR_SECS: i64 = 120;
/// The set cache (30 s) plus replica clock skew (5 s): a pattern named
/// longer ago than this is written synchronously by every replica.
pub const NAMING_LAG_SECS: i64 = 35;
/// A gap whose next durable row is older than this is lost, not late.
pub const GAP_ABANDON_SECS: i64 = 900;
/// Final events folded per compaction pass.
pub const COMPACT_BATCH: usize = 256;
/// Seqs (with their times) a summary entry keeps for `relied_on`.
pub const SUMMARY_RETAINED: usize = 64;
/// The longest `within` a policy may have, in seconds.
pub const MAX_WITHIN_SECS: i64 = 86_400;
/// A2A task states after which a task does not change again.
pub const A2A_TERMINAL: [&str; 4] = ["completed", "failed", "canceled", "rejected"];

/// The published limits, as the refusal sentence names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Events,
    Bytes,
    Summary,
}

impl Limit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Bytes => "bytes",
            Self::Summary => "summary",
        }
    }

    /// The limit as the refusal sentence and the docs say it.
    pub fn text(self) -> &'static str {
        match self {
            Self::Events => "100000 events",
            Self::Bytes => "64 MiB of event data",
            Self::Summary => "16 MiB of summary state",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "events" => Some(Self::Events),
            "bytes" => Some(Self::Bytes),
            "summary" => Some(Self::Summary),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------

/// A recorded value: a fact, or an argument recorded as an input.
///
/// Its JSON form is the plain JSON value, `{"t": <ms>}` for a time and
/// `{"h": "<64 hex>"}` for an HMAC, the same in the hot copy and in the
/// durable record, so a rebuilt history keeps every type.
#[derive(Debug, Clone, PartialEq)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Num(f64),
    Bool(bool),
    /// Milliseconds UTC.
    Time(i64),
    Hmac([u8; 32]),
    /// The records a delegate's outcome names, in their sealed form (the
    /// `records` fact of a `delegate_reported` event, and of no other: no
    /// extractor produces a list). Its JSON form is the array of
    /// `{kind, id_hmac, version}`.
    List(Vec<SealedElement>),
}

/// One record of a delegate's outcome as the history keeps it: its kind,
/// its id as a keyed hash (never the clear id, always the sealed form
/// `rid1:<kid>:<hex>`), its version as text (every sealed record states
/// one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedElement {
    pub kind: String,
    pub id_hmac: String,
    pub version: String,
}

impl SealedElement {
    pub fn from_json(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        if o.keys()
            .any(|k| !matches!(k.as_str(), "kind" | "id_hmac" | "version"))
        {
            return None;
        }
        let id_hmac = o.get("id_hmac")?.as_str()?;
        crate::services::record_id::SealedRecordId::parse(id_hmac)?;
        let version = o
            .get("version")?
            .as_str()
            .filter(|v| crate::services::outcome_basis::is_version(v))?;
        Some(Self {
            kind: o.get("kind")?.as_str()?.to_owned(),
            id_hmac: id_hmac.to_owned(),
            version: version.to_owned(),
        })
    }

    /// The recorded JSON form: exactly `{kind, id_hmac, version}`, the
    /// version always stated.
    pub fn to_json(&self) -> Value {
        json!({"kind": self.kind, "id_hmac": self.id_hmac, "version": self.version})
    }

    /// The summary key of this record: the first 32 hex of the sha256 of
    /// the JCS of `[kind, id_hmac]`.
    pub fn ckey(&self) -> String {
        crate::services::run_policy::consumes::record_ckey(&self.kind, &self.id_hmac)
    }
}

/// The records fact of an event: the sealed records of a delegate's
/// outcome, none for any other event.
pub fn records_of(e: &RunEvent) -> &[SealedElement] {
    match e.facts.get(RECORDS_FACT) {
        Some(Scalar::List(l)) => l,
        _ => &[],
    }
}

/// The one list-valued fact.
pub const RECORDS_FACT: &str = "records";

impl Scalar {
    /// A plain JSON scalar: a string, a number or a boolean.
    pub fn plain(v: &Value) -> Option<Self> {
        match v {
            Value::String(s) => Some(Self::Str(s.clone())),
            Value::Bool(b) => Some(Self::Bool(*b)),
            Value::Number(_) => Self::number(v),
            _ => None,
        }
    }

    /// A JSON number: an integer when it is one.
    pub fn number(v: &Value) -> Option<Self> {
        let Value::Number(n) = v else { return None };
        if let Some(i) = n.as_i64() {
            return Some(Self::Int(i));
        }
        n.as_f64().map(Self::Num)
    }

    /// A scalar from its recorded JSON form.
    pub fn from_json(v: &Value) -> Option<Self> {
        if let Value::Object(m) = v {
            if m.len() != 1 {
                return None;
            }
            if let Some(t) = m.get("t") {
                return t.as_i64().map(Self::Time);
            }
            if let Some(h) = m.get("h") {
                let mut out = [0u8; 32];
                hex::decode_to_slice(h.as_str()?, &mut out).ok()?;
                return Some(Self::Hmac(out));
            }
            return None;
        }
        if let Value::Array(items) = v {
            return items
                .iter()
                .map(SealedElement::from_json)
                .collect::<Option<Vec<_>>>()
                .map(Self::List);
        }
        Self::plain(v)
    }

    /// The recorded JSON form.
    pub fn to_json(&self) -> Value {
        match self {
            Self::Str(s) => Value::from(s.as_str()),
            Self::Int(i) => Value::from(*i),
            Self::Num(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
            Self::Bool(b) => Value::from(*b),
            Self::Time(t) => json!({"t": t}),
            Self::Hmac(h) => json!({"h": hex::encode(h)}),
            Self::List(l) => Value::Array(l.iter().map(SealedElement::to_json).collect()),
        }
    }

    /// The value an HMAC is taken over (a time is its ms integer); an HMAC
    /// and a list have none.
    pub fn hmac_input(&self) -> Option<Value> {
        match self {
            Self::Time(t) => Some(Value::from(*t)),
            Self::Hmac(_) | Self::List(_) => None,
            other => Some(other.to_json()),
        }
    }

    /// Typed equality: strings with strings, booleans with booleans,
    /// numbers by value, times by ms, HMACs by bytes. A string never equals
    /// a number; a list equals nothing (no condition compares one).
    pub fn eq_typed(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Hmac(a), Self::Hmac(b)) => a == b,
            (Self::Time(a), Self::Time(b)) => a == b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Int(a), Self::Num(b)) | (Self::Num(b), Self::Int(a)) => (*a as f64) == *b,
            (Self::Num(a), Self::Num(b)) => a == b,
            _ => false,
        }
    }

    pub fn is_hmac(&self) -> bool {
        matches!(self, Self::Hmac(_))
    }

    pub fn is_time(&self) -> bool {
        matches!(self, Self::Time(_))
    }
}

/// The JSON-tree form the reference codecs use (tests).
#[cfg(test)]
fn scalars_to_json(m: &BTreeMap<String, Scalar>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
}

/// The JSON-tree form the reference codecs use (tests).
#[cfg(test)]
fn scalars_from_json(v: Option<&Value>) -> Result<BTreeMap<String, Scalar>, DecodeError> {
    match v {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                Scalar::from_json(v)
                    .map(|s| (k.clone(), s))
                    .ok_or(DecodeError("a recorded value is not a scalar"))
            })
            .collect(),
        Some(_) => Err(DecodeError("recorded values are not an object")),
    }
}

// ---------------------------------------------------------------------------
// The event
// ---------------------------------------------------------------------------

macro_rules! vocabulary {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($text => Some($name::$variant),)+ _ => None }
            }
        }
    };
}

vocabulary!(
    /// The gateway's decision on the step.
    Decision { Allowed => "allowed", Refused => "refused", Held => "held" }
);
vocabulary!(
    /// The step's phase: meaningful once the event is final.
    Phase { Request => "request", Response => "response", Error => "error" }
);
vocabulary!(
    /// Pending: dispatched, the outcome not yet seen.
    State { Pending => "pending", Final => "final" }
);
vocabulary!(
    /// Who saw the event happen. The Community gateway writes only
    /// `gateway_observed`.
    Provenance {
        GatewayObserved => "gateway_observed",
        DelegateReported => "delegate_reported",
        HostReported => "host_reported",
    }
);
vocabulary!(
    /// Why the gateway made a dispatched event final without its outcome.
    FinalReason {
        A2aPendingTimeout => "a2a_pending_timeout",
        BatchExpired => "batch_expired",
    }
);
vocabulary!(
    /// What extraction left on the event.
    FactsState {
        None => "none",
        Extracted => "extracted",
        Untrusted => "untrusted",
        Unparseable => "unparseable",
        Oversize => "oversize",
    }
);

/// One governed step of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct RunEvent {
    /// 1..=100 000, assigned by the append.
    pub seq: u32,
    /// Canonical.
    pub action: String,
    pub ai_system_id: String,
    pub decision: Decision,
    pub phase: Phase,
    pub state: State,
    pub provenance: Provenance,
    /// The gateway clock at the decision.
    pub requested_at_ms: i64,
    /// The gateway clock at the outcome.
    pub completed_at_ms: Option<i64>,
    /// Pointer → value or HMAC.
    pub inputs: BTreeMap<String, Scalar>,
    /// Fact name → value or HMAC.
    pub facts: BTreeMap<String, Scalar>,
    pub facts_state: FactsState,
    /// Reserved at the decision: the event, the decision records and the
    /// step's row name one id.
    pub proxy_log_id: String,
    /// The fact-HMAC keyring version the keyed hashes in `inputs` were made
    /// with (`None` exactly when `inputs` holds none). Carried to the
    /// durable row; not part of the hot copy's encoding, where a hash is
    /// compared under every version that still derives.
    pub inputs_hmac_kid: Option<String>,
    /// The same for `facts` (made at the outcome, so it can differ).
    pub facts_hmac_kid: Option<String>,
    /// Why the gateway made the event final without its outcome (durable
    /// row only, like the key versions).
    pub final_reason: Option<FinalReason>,
    /// The skill activations that scoped the step when it was decided
    /// (`skill_activation::StepActivations::ids`): what a skill-scoped
    /// (`during`) policy counts per activation. Empty for a step no skill
    /// scoped. In the hot copy's encoding (`ac`) and on the durable row.
    pub activation_ids: Vec<String>,
}

impl RunEvent {
    /// The outcome a delegate reported on an outbound delegation (its one
    /// writer is this module's delegate placeholder; a reader asks here).
    pub fn is_delegate_reported(&self) -> bool {
        self.provenance == Provenance::DelegateReported
    }

    /// Dispatched, its outcome not yet seen.
    pub fn is_pending(&self) -> bool {
        self.decision == Decision::Allowed && self.state == State::Pending
    }

    /// The time a `within` window measures: the completion of a final
    /// dispatched event, the decision otherwise.
    pub fn time(&self) -> i64 {
        match (self.decision, self.state, self.completed_at_ms) {
            (Decision::Allowed, State::Final, Some(t)) => t,
            _ => self.requested_at_ms,
        }
    }

    /// Whether the event matches a rule naming `rule_phase`, on a final
    /// reading (a pending event is only what it already is).
    pub fn phase_matches(&self, rule_phase: Phase) -> bool {
        let final_ = self.state == State::Final;
        match rule_phase {
            Phase::Request => self.decision == Decision::Allowed,
            Phase::Response => {
                self.decision == Decision::Allowed && final_ && self.phase == Phase::Response
            }
            Phase::Error => {
                self.decision == Decision::Refused
                    || (self.decision == Decision::Allowed && final_ && self.phase == Phase::Error)
            }
        }
    }

    /// Whether the event can satisfy a `requires`: never while pending,
    /// whatever the rule's phase.
    pub fn satisfies(&self, rule_phase: Phase) -> bool {
        !self.is_pending() && self.phase_matches(rule_phase)
    }

    /// Whether the event counts for a negative rule (`forbids_after`,
    /// `at_most`, an invalidation): a pending event counts, because its
    /// outcome may still match.
    pub fn counts_for_negative(&self, rule_phase: Phase) -> bool {
        self.phase_matches(rule_phase) || self.is_pending()
    }
}

/// An event's or a summary's encoding could not be read: the history is
/// unreadable (fail closed), never empty.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("run history encoding: {0}")]
pub struct DecodeError(pub &'static str);

/// The compact JSON of an event in the hot copy: short member names, a
/// member left out when it has no value, in JCS order.
pub fn encode_event(e: &RunEvent) -> String {
    let (before, after) = encode_event_around_seq(e);
    format!("{before}{}{after}", e.seq)
}

/// The length of each event's encoding ([`encode_event`]), computed with one
/// buffer for them all.
fn encoded_lens(events: &[RunEvent]) -> Vec<u64> {
    events
        .iter()
        .scan((String::new(), String::new()), |(before, after), e| {
            before.clear();
            after.clear();
            write_event_around_seq(e, before, after);
            let digits = if e.seq == 0 {
                1
            } else {
                e.seq.ilog10() as usize + 1
            };
            Some((before.len() + digits + after.len()) as u64)
        })
        .collect()
}

/// An event's encoding split around its seq's digits, so the append script
/// writes the seq it assigns without re-encoding the event.
pub fn encode_event_around_seq(e: &RunEvent) -> (String, String) {
    let mut before = String::with_capacity(160 + e.action.len() + e.proxy_log_id.len());
    let mut after = String::with_capacity(64 + e.ai_system_id.len());
    write_event_around_seq(e, &mut before, &mut after);
    (before, after)
}

/// [`encode_event_around_seq`] into the caller's buffers (appended to).
fn write_event_around_seq(e: &RunEvent, before: &mut String, after: &mut String) {
    // JCS of the event object, written member by member in name order
    // (all the names are ASCII, so UTF-16 and byte order agree): a, c, d,
    // f, fs, i, l, p | q | r, s, v, y (`ac`, after `a`, when the step was
    // scoped by a skill activation). Each value as `jcs` writes it.
    before.push_str("{\"a\":");
    jcs::write_string(before, &e.action);
    if !e.activation_ids.is_empty() {
        before.push_str(",\"ac\":[");
        for (i, id) in e.activation_ids.iter().enumerate() {
            if i > 0 {
                before.push(',');
            }
            jcs::write_string(before, id);
        }
        before.push(']');
    }
    if let Some(c) = e.completed_at_ms {
        before.push_str(",\"c\":");
        push_int(before, c);
    }
    before.push_str(",\"d\":");
    jcs::write_string(before, e.decision.as_str());
    if !e.facts.is_empty() {
        before.push_str(",\"f\":");
        push_scalars(before, &e.facts);
    }
    before.push_str(",\"fs\":");
    jcs::write_string(before, e.facts_state.as_str());
    if !e.inputs.is_empty() {
        before.push_str(",\"i\":");
        push_scalars(before, &e.inputs);
    }
    before.push_str(",\"l\":");
    jcs::write_string(before, &e.proxy_log_id);
    before.push_str(",\"p\":");
    jcs::write_string(before, e.phase.as_str());
    before.push_str(",\"q\":");
    after.push_str(",\"r\":");
    push_int(after, e.requested_at_ms);
    after.push_str(",\"s\":");
    jcs::write_string(after, e.state.as_str());
    after.push_str(",\"v\":");
    jcs::write_string(after, e.provenance.as_str());
    after.push_str(",\"y\":");
    jcs::write_string(after, &e.ai_system_id);
    after.push('}');
}

/// An unsigned integer as JCS writes a JSON number ([`push_int`]).
fn push_u64(out: &mut String, n: u64) {
    match i64::try_from(n) {
        Ok(i) => push_int(out, i),
        Err(_) => push_f64(out, n as f64),
    }
}

/// An integer as JCS writes a JSON number (an IEEE-754 double): within
/// ±2^53 the double is the integer itself and its shortest form is its
/// decimal digits, written directly; beyond, through the double.
fn push_int(out: &mut String, i: i64) {
    use std::fmt::Write as _;
    if i.unsigned_abs() <= 1u64 << 53 {
        let _ = write!(out, "{i}");
    } else {
        push_f64(out, i as f64);
    }
}

fn push_f64(out: &mut String, f: f64) {
    match jcs::es_number(f) {
        Some(s) => out.push_str(&s),
        // Not a finite number: what a JSON tree holds for it.
        None => out.push_str("null"),
    }
}

/// A map of recorded scalars as JCS writes it: members in the UTF-16
/// order of their names.
fn push_scalars(out: &mut String, m: &BTreeMap<String, Scalar>) {
    let mut members: Vec<(&String, &Scalar)> = m.iter().collect();
    if members.iter().any(|(k, _)| !k.is_ascii()) {
        members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    }
    out.push('{');
    for (i, (k, v)) in members.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        jcs::write_string(out, k);
        out.push(':');
        push_scalar(out, v);
    }
    out.push('}');
}

/// One recorded scalar as JCS writes its JSON form ([`Scalar::to_json`]).
fn push_scalar(out: &mut String, v: &Scalar) {
    match v {
        Scalar::Str(s) => jcs::write_string(out, s),
        Scalar::Int(n) => push_int(out, *n),
        Scalar::Num(f) => push_f64(out, *f),
        Scalar::Bool(true) => out.push_str("true"),
        Scalar::Bool(false) => out.push_str("false"),
        Scalar::Time(t) => {
            out.push_str("{\"t\":");
            push_int(out, *t);
            out.push('}');
        }
        Scalar::Hmac(h) => {
            out.push_str("{\"h\":\"");
            out.push_str(&hex::encode(h));
            out.push_str("\"}");
        }
        // A record list (`consumes`): its elements' JSON forms, canonical.
        Scalar::List(_) => out.push_str(&jcs::canonicalize(&v.to_json())),
    }
}

/// [`encode_event_around_seq`] through a JSON tree and `jcs::canonicalize`:
/// the reference the direct writer is checked against.
#[cfg(test)]
pub(crate) fn encode_event_tree(e: &RunEvent) -> String {
    let o = event_members(e);
    // JCS of an object: its members in name order (all the names are ASCII,
    // so UTF-16 and byte order agree), each `"name":<JCS of the value>`.
    let mut before = String::from("{");
    let mut after = String::new();
    let mut seen_q = false;
    for (i, (k, v)) in o.iter().enumerate() {
        let part = if i > 0 { "," } else { "" };
        if k == "q" {
            before.push_str(part);
            before.push_str("\"q\":");
            seen_q = true;
            continue;
        }
        let target = if seen_q { &mut after } else { &mut before };
        target.push_str(part);
        target.push_str(&jcs::canonicalize(&Value::from(k.as_str())));
        target.push(':');
        target.push_str(&jcs::canonicalize(v));
    }
    after.push('}');
    format!("{before}{}{after}", e.seq)
}

#[cfg(test)]
fn event_members(e: &RunEvent) -> BTreeMap<String, Value> {
    let mut o = BTreeMap::new();
    o.insert("q".into(), Value::from(e.seq));
    o.insert("a".into(), Value::from(e.action.as_str()));
    o.insert("y".into(), Value::from(e.ai_system_id.as_str()));
    o.insert("d".into(), Value::from(e.decision.as_str()));
    o.insert("p".into(), Value::from(e.phase.as_str()));
    o.insert("s".into(), Value::from(e.state.as_str()));
    o.insert("v".into(), Value::from(e.provenance.as_str()));
    o.insert("r".into(), Value::from(e.requested_at_ms));
    if let Some(c) = e.completed_at_ms {
        o.insert("c".into(), Value::from(c));
    }
    if !e.inputs.is_empty() {
        o.insert("i".into(), scalars_to_json(&e.inputs));
    }
    if !e.facts.is_empty() {
        o.insert("f".into(), scalars_to_json(&e.facts));
    }
    o.insert("fs".into(), Value::from(e.facts_state.as_str()));
    o.insert("l".into(), Value::from(e.proxy_log_id.as_str()));
    if !e.activation_ids.is_empty() {
        o.insert(
            "ac".into(),
            Value::Array(
                e.activation_ids
                    .iter()
                    .map(|a| Value::from(a.as_str()))
                    .collect(),
            ),
        );
    }
    o
}

/// An event from its compact JSON.
pub fn decode_event(s: &str) -> Result<RunEvent, DecodeError> {
    // Read straight into the event's fields: the hot read decodes every
    // event of the lists it reads, so no JSON tree is built for them.
    let w: WireEvent<'_> =
        serde_json::from_str(s).map_err(|_| DecodeError("an event is not JSON"))?;
    fn need<'a>(
        v: Option<std::borrow::Cow<'a, str>>,
        k: &'static str,
    ) -> Result<std::borrow::Cow<'a, str>, DecodeError> {
        v.ok_or(DecodeError(k))
    }
    Ok(RunEvent {
        seq: w
            .q
            .and_then(|q| u32::try_from(q).ok())
            .ok_or(DecodeError("q"))?,
        action: need(w.a, "a")?.into_owned(),
        ai_system_id: need(w.y, "y")?.into_owned(),
        decision: Decision::parse(&need(w.d, "d")?).ok_or(DecodeError("d"))?,
        phase: Phase::parse(&need(w.p, "p")?).ok_or(DecodeError("p"))?,
        state: State::parse(&need(w.s, "s")?).ok_or(DecodeError("s"))?,
        provenance: Provenance::parse(&need(w.v, "v")?).ok_or(DecodeError("v"))?,
        requested_at_ms: w.r.ok_or(DecodeError("r"))?,
        completed_at_ms: w.c,
        inputs: w.i.map(|m| m.0).unwrap_or_default(),
        facts: w.f.map(|m| m.0).unwrap_or_default(),
        facts_state: FactsState::parse(&need(w.fs, "fs")?).ok_or(DecodeError("fs"))?,
        proxy_log_id: need(w.l, "l")?.into_owned(),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: w
            .ac
            .map(|ids| ids.into_iter().map(std::borrow::Cow::into_owned).collect())
            .unwrap_or_default(),
    })
}

/// An event's encoding as it is read: every member optional here, so a
/// missing one is named by [`decode_event`]; members it does not know are
/// skipped.
#[derive(serde::Deserialize)]
struct WireEvent<'a> {
    q: Option<u64>,
    #[serde(borrow)]
    a: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    y: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    d: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    p: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    s: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    v: Option<std::borrow::Cow<'a, str>>,
    r: Option<i64>,
    c: Option<i64>,
    i: Option<WireScalars>,
    f: Option<WireScalars>,
    #[serde(borrow)]
    fs: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    l: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    ac: Option<Vec<std::borrow::Cow<'a, str>>>,
}

/// A recorded map of scalars read from its JSON text, as an event's
/// encoding holds one: an object of plain or tagged scalars.
pub(crate) fn scalars_from_text(text: &str) -> Result<BTreeMap<String, Scalar>, DecodeError> {
    serde_json::from_str::<WireScalars>(text)
        .map(|m| m.0)
        .map_err(|_| DecodeError("recorded values"))
}

/// A recorded map of scalars (`{"<name>": value | {"t": ms} | {"h": hex}}`).
struct WireScalars(BTreeMap<String, Scalar>);

impl<'de> serde::Deserialize<'de> for WireScalars {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = WireScalars;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of recorded scalars")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<WireScalars, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = a.next_entry::<String, WireScalar>()? {
                    out.insert(k, v.0);
                }
                Ok(WireScalars(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// One recorded scalar: a plain string, number or boolean, the tagged
/// `{"t": ms}` / `{"h": hex}` (exactly one member), or a delegate's array of
/// sealed records, as [`Scalar::from_json`].
struct WireScalar(Scalar);

impl<'de> serde::Deserialize<'de> for WireScalar {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = WireScalar;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a recorded scalar")
            }
            fn visit_str<E: Error>(self, v: &str) -> Result<WireScalar, E> {
                Ok(WireScalar(Scalar::Str(v.to_owned())))
            }
            fn visit_string<E: Error>(self, v: String) -> Result<WireScalar, E> {
                Ok(WireScalar(Scalar::Str(v)))
            }
            fn visit_bool<E: Error>(self, v: bool) -> Result<WireScalar, E> {
                Ok(WireScalar(Scalar::Bool(v)))
            }
            fn visit_i64<E: Error>(self, v: i64) -> Result<WireScalar, E> {
                Ok(WireScalar(Scalar::Int(v)))
            }
            fn visit_u64<E: Error>(self, v: u64) -> Result<WireScalar, E> {
                // As a JSON tree reads it: an integer when it fits one.
                Ok(WireScalar(match i64::try_from(v) {
                    Ok(i) => Scalar::Int(i),
                    Err(_) => Scalar::Num(v as f64),
                }))
            }
            fn visit_f64<E: Error>(self, v: f64) -> Result<WireScalar, E> {
                Ok(WireScalar(Scalar::Num(v)))
            }
            /// A delegate's records: each element exactly as
            /// [`SealedElement::from_json`] reads it, as the tree decoder does.
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<WireScalar, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = a.next_element::<Value>()? {
                    out.push(
                        SealedElement::from_json(&v)
                            .ok_or_else(|| A::Error::custom("a recorded value is not a scalar"))?,
                    );
                }
                Ok(WireScalar(Scalar::List(out)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<WireScalar, A::Error> {
                let not_scalar = || A::Error::custom("a recorded value is not a scalar");
                let Some(k) = a.next_key::<std::borrow::Cow<'de, str>>()? else {
                    return Err(not_scalar());
                };
                let out = match k.as_ref() {
                    "t" => Scalar::Time(a.next_value::<i64>()?),
                    "h" => {
                        let h = a.next_value::<std::borrow::Cow<'de, str>>()?;
                        let mut b = [0u8; 32];
                        hex::decode_to_slice(h.as_bytes(), &mut b).map_err(|_| not_scalar())?;
                        Scalar::Hmac(b)
                    }
                    _ => return Err(not_scalar()),
                };
                if a.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(not_scalar());
                }
                Ok(WireScalar(out))
            }
        }
        d.deserialize_any(V)
    }
}

/// [`decode_event`] through a JSON tree: the reference the typed decoder
/// is checked against (`decode_event_matches_the_tree_decoder`).
#[cfg(test)]
pub(crate) fn decode_event_tree(s: &str) -> Result<RunEvent, DecodeError> {
    let v: Value = serde_json::from_str(s).map_err(|_| DecodeError("an event is not JSON"))?;
    let str_of = |k: &str| v.get(k).and_then(Value::as_str);
    let need = |k: &'static str| str_of(k).ok_or(DecodeError(k));
    Ok(RunEvent {
        seq: v
            .get("q")
            .and_then(Value::as_u64)
            .and_then(|q| u32::try_from(q).ok())
            .ok_or(DecodeError("q"))?,
        action: need("a")?.to_owned(),
        ai_system_id: need("y")?.to_owned(),
        decision: Decision::parse(need("d")?).ok_or(DecodeError("d"))?,
        phase: Phase::parse(need("p")?).ok_or(DecodeError("p"))?,
        state: State::parse(need("s")?).ok_or(DecodeError("s"))?,
        provenance: Provenance::parse(need("v")?).ok_or(DecodeError("v"))?,
        requested_at_ms: v.get("r").and_then(Value::as_i64).ok_or(DecodeError("r"))?,
        completed_at_ms: match v.get("c") {
            None | Some(Value::Null) => None,
            Some(c) => Some(c.as_i64().ok_or(DecodeError("c"))?),
        },
        inputs: scalars_from_json(v.get("i"))?,
        facts: scalars_from_json(v.get("f"))?,
        facts_state: FactsState::parse(need("fs")?).ok_or(DecodeError("fs"))?,
        proxy_log_id: need("l")?.to_owned(),
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        activation_ids: match v.get("ac") {
            None => Vec::new(),
            Some(Value::Array(ids)) => ids
                .iter()
                .map(|a| a.as_str().map(str::to_owned).ok_or(DecodeError("ac")))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(DecodeError("ac")),
        },
    })
}

/// The key one action's hot list is kept under: the action itself up to
/// 200 bytes, else `h:` and the first 32 hex of its sha256.
pub fn action_key(action: &str) -> String {
    if action.len() <= 200 {
        action.to_owned()
    } else {
        format!("h:{}", &sha256_hex(action.as_bytes())[..32])
    }
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

// ---------------------------------------------------------------------------
// Outcome of a step, per surface
// ---------------------------------------------------------------------------

/// The surfaces whose replies complete an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Mcp,
    McpSse,
    System,
    Llm,
    Skill,
    A2a,
    Model,
}

impl Surface {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "mcp" => Self::Mcp,
            "mcp_sse" => Self::McpSse,
            "system" => Self::System,
            "llm" => Self::Llm,
            "skill" => Self::Skill,
            "a2a" => Self::A2a,
            "model" => Self::Model,
            _ => return None,
        })
    }
}

/// What a reply did to a step's event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub state: State,
    pub phase: Phase,
    /// The A2A task state the outcome was read from.
    pub task_state: Option<String>,
}

/// One reply a surface relayed for a step.
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    /// The upstream did not answer (transport failure, timeout, 4xx/5xx,
    /// a guardrail blocked the result).
    Failed,
    /// MCP, the system server or a model: the upstream's JSON body; for an
    /// MCP stream, whether a result frame was seen.
    Body { body: &'a Value, result_frame: bool },
    /// A skill execution's terminal status.
    SkillStatus(&'a str),
    /// One relayed A2A message (a reply or a later frame of the task).
    A2aMessage(&'a Value),
}

/// The outcome of a step from what its surface relayed. A model-emitted
/// call is final at append; an A2A step is final at the first relayed
/// message whose task state is terminal and stays pending until then.
pub fn outcome(surface: Surface, replies: &[Reply<'_>]) -> Outcome {
    let fin = |phase| Outcome {
        state: State::Final,
        phase,
        task_state: None,
    };
    match surface {
        Surface::Model => fin(Phase::Request),
        Surface::Skill => match replies.last() {
            Some(Reply::SkillStatus("COMPLETED")) => fin(Phase::Response),
            _ => fin(Phase::Error),
        },
        Surface::A2a => {
            for r in replies {
                if let Reply::A2aMessage(doc) = r
                    && let Some(st) = crate::services::a2a_task_state::of_document(doc)
                    && A2A_TERMINAL.contains(&st.as_str())
                {
                    let phase = if st == "completed" {
                        Phase::Response
                    } else {
                        Phase::Error
                    };
                    return Outcome {
                        state: State::Final,
                        phase,
                        task_state: Some(st),
                    };
                }
            }
            let task_state = match replies.last() {
                Some(Reply::A2aMessage(doc)) => crate::services::a2a_task_state::of_document(doc),
                _ => None,
            };
            Outcome {
                state: State::Pending,
                phase: Phase::Request,
                task_state,
            }
        }
        Surface::Mcp | Surface::McpSse | Surface::System | Surface::Llm => {
            let Some(Reply::Body { body, result_frame }) = replies.last() else {
                return fin(Phase::Error);
            };
            if surface == Surface::McpSse && !result_frame {
                return fin(Phase::Error);
            }
            if surface != Surface::Llm {
                let result = body.get("result");
                if !body.is_object()
                    || body.get("error").is_some()
                    || !result.is_some_and(Value::is_object)
                    || result.and_then(|r| r.get("isError")) == Some(&Value::Bool(true))
                {
                    return fin(Phase::Error);
                }
            }
            fin(Phase::Response)
        }
    }
}

/// How long a dispatched A2A step of an AI System waits for its task's
/// terminal state when the system sets nothing.
pub const A2A_PENDING_TIMEOUT_DEFAULT_SECS: i64 = 3_600;
/// The settings an AI System may give its A2A pending timeout.
pub const A2A_PENDING_TIMEOUT_RANGE_SECS: (i64, i64) = (60, 86_400);

/// The A2A pending timeout an AI System's setting gives: the setting when
/// it is one (60 s to 24 h), the default hour otherwise (the schema refuses
/// anything else, so a value outside the range is not a setting).
pub fn a2a_pending_timeout_secs(setting: Option<i64>) -> i64 {
    let (lo, hi) = A2A_PENDING_TIMEOUT_RANGE_SECS;
    setting
        .filter(|t| (lo..=hi).contains(t))
        .unwrap_or(A2A_PENDING_TIMEOUT_DEFAULT_SECS)
}

/// What the A2A pending timeout does to `event` at `now_ms`.
#[derive(Debug, Clone, PartialEq)]
pub enum A2aExpiry {
    /// Not a dispatched A2A step still pending: untouched.
    Untouched,
    /// Still pending; final `error` at `due_ms` unless its task's terminal
    /// state is relayed first.
    Pending { due_ms: i64 },
    /// The timeout passed: the event is final `error`, completed at the
    /// timeout, with the reason `a2a_pending_timeout`.
    Expired(Box<RunEvent>),
}

/// The A2A pending timeout of one event: a dispatched `a2a:` step still
/// pending `timeout_secs` (see [`a2a_pending_timeout_secs`]) after its
/// decision is final `error`, completed at the timeout (not at the moment
/// it is noticed), `final_reason = a2a_pending_timeout`. A late success
/// cannot loosen a rule after the fact: a rule that needed it sees an error.
pub fn a2a_pending_expiry(event: &RunEvent, timeout_secs: Option<i64>, now_ms: i64) -> A2aExpiry {
    if !(event.is_pending() && event.action.starts_with("a2a:")) {
        return A2aExpiry::Untouched;
    }
    let due_ms = event
        .requested_at_ms
        .saturating_add(a2a_pending_timeout_secs(timeout_secs).saturating_mul(1000));
    if now_ms < due_ms {
        return A2aExpiry::Pending { due_ms };
    }
    let mut e = event.clone();
    e.state = State::Final;
    e.phase = Phase::Error;
    e.completed_at_ms = Some(due_ms);
    e.facts.clear();
    e.facts_state = FactsState::None;
    e.facts_hmac_kid = None;
    e.final_reason = Some(FinalReason::A2aPendingTimeout);
    A2aExpiry::Expired(Box::new(e))
}

// ---------------------------------------------------------------------------
// Clauses, keys, summaries
// ---------------------------------------------------------------------------

/// The fingerprint of a clause: the first 32 hex of the sha256 of the JCS
/// of its matching part (kind, the system, the event matcher, its
/// correlation's event sides and provenance, `invalidated_by`). `within`,
/// `n`, effect, mode, message and `applies_to` are judge-time inputs, so
/// changing them needs no backfill.
pub type ClauseFp = String;

/// A correlation key: the first 32 hex of the sha256 of the JCS of the
/// event-side values (an HMAC as `"hmac:<hex>"`).
pub fn ckey_of(values: &[Scalar]) -> String {
    ckey_of_refs(values.iter())
}

/// [`ckey_of`] over borrowed values: the JCS of the array written directly
/// (an HMAC as the string `hmac:<hex>`), its sha256, the first 16 bytes in
/// hex.
fn ckey_of_refs<'a>(values: impl Iterator<Item = &'a Scalar>) -> String {
    let mut out = String::with_capacity(96);
    out.push('[');
    for (i, v) in values.enumerate() {
        if i > 0 {
            out.push(',');
        }
        match v {
            Scalar::Hmac(h) => {
                out.push_str("\"hmac:");
                out.push_str(&hex::encode(h));
                out.push('"');
            }
            other => push_scalar(&mut out, other),
        }
    }
    out.push(']');
    hex::encode(&Sha256::digest(out.as_bytes())[..16])
}

/// [`ckey_of`] through a JSON tree and `jcs::canonicalize`: the reference
/// the direct writer is checked against.
#[cfg(test)]
pub(crate) fn ckey_of_tree(values: &[Scalar]) -> String {
    let arr: Vec<Value> = values
        .iter()
        .map(|v| match v {
            Scalar::Hmac(h) => Value::from(format!("hmac:{}", hex::encode(h))),
            other => other.to_json(),
        })
        .collect();
    sha256_hex(jcs::canonicalize(&Value::Array(arr)).as_bytes())[..32].to_owned()
}

/// The correlation key of an event under `matcher`: `None` when a side is
/// missing, is a time, or is not what the pair's sensitivity says.
pub fn event_ckey(e: &RunEvent, matcher: &Matcher) -> Option<String> {
    pairs_ckey(e, &matcher.pairs)
}

/// [`event_ckey`] over a matcher's pairs.
fn pairs_ckey(e: &RunEvent, pairs: &[Pair]) -> Option<String> {
    let mut vals: Vec<&Scalar> = Vec::with_capacity(pairs.len());
    for p in pairs {
        let v = p.event_side(e)?;
        if v.is_time() || p.sensitive != v.is_hmac() {
            return None;
        }
        vals.push(v);
    }
    Some(ckey_of_refs(vals.into_iter()))
}

/// A `(seq, time)` pair a summary keeps.
pub type SeqTime = (u32, i64);

/// The flags of a `requires` clause that hold whatever the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnyFlags {
    /// An event of the clause's action and phase was folded.
    pub seen: bool,
    /// One matched the matcher (provenance and `where`).
    pub matched: bool,
}

/// One correlation key's state of a clause.
///
/// `requires`, `forbids_after` and `at_most` keep `Requires`, `ForbidsAfter`
/// and `AtMost`. A clause of
/// theirs whose matcher (or `invalidated_by`) has a freshness member keeps
/// the `Fresh*` form instead: each folded event with its freshness deadline
/// beside its time, so a folded event counts exactly while it would have
/// counted in the hot window. The capped kinds (`sum_at_most`, `exclusive`,
/// `once_per`) and `consumes` keep their own entries.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Requires {
        /// The highest seq of a correlating invalidation.
        inv: u32,
        /// Of the matches after `inv`, the one with the latest time.
        lt: Option<SeqTime>,
        /// Of the matches after `inv`, the newest by seq.
        nw: Vec<SeqTime>,
        /// The latest time of any correlating match.
        em: Option<i64>,
    },
    ForbidsAfter {
        c: u64,
        lt: Option<SeqTime>,
        nw: Vec<SeqTime>,
    },
    AtMost {
        c: u64,
        /// The latest time of a match.
        mt: Option<i64>,
        nw: Vec<SeqTime>,
        /// Every match within 24 h of `mt`, newest first.
        rc: Vec<SeqTime>,
    },
    /// A `requires` with freshness: the staircase of folded matches over
    /// `(seq, time, deadline)` (a match is dropped when a later-seq match is
    /// at least as late and lives at least as long: whenever it would
    /// satisfy, that one does too), the staircase of folded invalidations
    /// over `(seq, deadline)`, the staircase of every folded match over
    /// `(time, deadline)` whatever invalidated it (the window and freshness
    /// part of the reason), whether any correlating match was folded, and
    /// the newest matches for `relied_on`. What can no longer count at the
    /// fold's `now` is pruned.
    FreshRequires {
        m: Vec<FreshMatch>,
        iv: Vec<(u32, Deadline)>,
        e: Vec<(i64, Deadline)>,
        x: bool,
        nw: Vec<SeqTime>,
    },
    /// A `forbids_after` with freshness: the folded matches that still
    /// count, as a staircase over `(time, deadline)`, and the newest.
    FreshForbidsAfter {
        lv: Vec<FreshMatch>,
        nw: Vec<SeqTime>,
    },
    /// An `at_most` with freshness: every folded match that still counts
    /// (each one is counted), and the newest.
    FreshAtMost {
        lv: Vec<FreshMatch>,
        nw: Vec<SeqTime>,
    },
    SumAtMost(SumEntry),
    Exclusive(ExclusiveEntry),
    OncePer(OncePerEntry),
    Consumes(ConsumesEntry),
}

/// A folded match with its freshness deadline: `(seq, time, deadline)`.
pub type FreshMatch = (u32, i64, Deadline);

/// Insert `p` into a `(seq, time, deadline)` staircase: points it dominates
/// (no later seq, no later time, no later deadline) leave; `p` is kept
/// unless one already dominates it.
fn stair3_insert(list: &mut Vec<FreshMatch>, p: FreshMatch) {
    if list.iter().any(|q| q.0 >= p.0 && q.1 >= p.1 && q.2 >= p.2) {
        return;
    }
    list.retain(|q| !(q.0 <= p.0 && q.1 <= p.1 && q.2 <= p.2));
    list.push(p);
    list.sort_by_key(|q| std::cmp::Reverse(q.0));
}

/// Insert into a `(time, deadline)` staircase (the seq rides along: of two
/// equal points the later seq is kept).
fn stair2_insert(list: &mut Vec<FreshMatch>, p: FreshMatch) {
    if list
        .iter()
        .any(|q| q.1 >= p.1 && q.2 >= p.2 && (q.1, q.2, q.0) >= (p.1, p.2, p.0))
    {
        return;
    }
    list.retain(|q| !(q.1 <= p.1 && q.2 <= p.2));
    list.push(p);
    list.sort_by_key(|q| std::cmp::Reverse(q.0));
}

/// Insert into a `(seq, deadline)` staircase.
fn stair_seq_insert(list: &mut Vec<(u32, Deadline)>, p: (u32, Deadline)) {
    if list.iter().any(|q| q.0 >= p.0 && q.1 >= p.1) {
        return;
    }
    list.retain(|q| !(q.0 <= p.0 && q.1 <= p.1));
    list.push(p);
    list.sort_by_key(|q| std::cmp::Reverse(q.0));
}

/// Insert into a `(time, deadline)` staircase without seqs.
fn stair_time_insert(list: &mut Vec<(i64, Deadline)>, p: (i64, Deadline)) {
    if list.iter().any(|q| q.0 >= p.0 && q.1 >= p.1) {
        return;
    }
    list.retain(|q| !(q.0 <= p.0 && q.1 <= p.1));
    list.push(p);
    list.sort_by_key(|q| std::cmp::Reverse(*q));
}

fn dl_json(d: Deadline) -> Value {
    d.to_json()
}

fn fresh_match_json(v: &[FreshMatch]) -> Value {
    Value::Array(
        v.iter()
            .map(|(s, t, d)| json!([s, t, dl_json(*d)]))
            .collect(),
    )
}

fn fresh_match_of(v: &Value) -> Result<FreshMatch, DecodeError> {
    let a = v
        .as_array()
        .filter(|a| a.len() == 3)
        .ok_or(DecodeError("fresh match"))?;
    Ok((
        a[0].as_u64()
            .and_then(|s| u32::try_from(s).ok())
            .ok_or(DecodeError("fresh match seq"))?,
        a[1].as_i64().ok_or(DecodeError("fresh match time"))?,
        Deadline::from_json(&a[2]).ok_or(DecodeError("fresh match deadline"))?,
    ))
}

impl Entry {
    /// The empty entry of a `requires`, `forbids_after` or `at_most` clause
    /// (`fresh`: its matchers have a freshness member). The capped kinds and
    /// `consumes` fold through their own summaries.
    fn empty(kind: Kind, fresh: bool) -> Self {
        match (kind, fresh) {
            (Kind::Requires, false) => Self::Requires {
                inv: 0,
                lt: None,
                nw: Vec::new(),
                em: None,
            },
            (Kind::Requires, true) => Self::FreshRequires {
                m: Vec::new(),
                iv: Vec::new(),
                e: Vec::new(),
                x: false,
                nw: Vec::new(),
            },
            (Kind::ForbidsAfter, false) => Self::ForbidsAfter {
                c: 0,
                lt: None,
                nw: Vec::new(),
            },
            (Kind::ForbidsAfter, true) => Self::FreshForbidsAfter {
                lv: Vec::new(),
                nw: Vec::new(),
            },
            (Kind::AtMost, false) => Self::AtMost {
                c: 0,
                mt: None,
                nw: Vec::new(),
                rc: Vec::new(),
            },
            (Kind::AtMost, true) => Self::FreshAtMost {
                lv: Vec::new(),
                nw: Vec::new(),
            },
            (Kind::SumAtMost, _) => Self::SumAtMost(SumEntry::Total {
                total: 0,
                newest: Vec::new(),
            }),
            (Kind::Exclusive, _) => Self::Exclusive(ExclusiveEntry::default()),
            (Kind::OncePer, _) => Self::OncePer(OncePerEntry::default()),
            (Kind::Consumes, _) => Self::Consumes(ConsumesEntry {
                seq: 0,
                facts: BTreeMap::new(),
                version: None,
            }),
            // Never folded: a `confines` has no clause
            // (`CompiledSet::history_clauses`). The empty count is the
            // entry of a clause nothing matched.
            (Kind::Confines, _) => Self::AtMost {
                c: 0,
                mt: None,
                nw: Vec::new(),
                rc: Vec::new(),
            },
        }
    }

    fn st(v: &Option<SeqTime>) -> Value {
        v.map_or(Value::Null, |(s, t)| json!([s, t]))
    }

    fn sts(v: &[SeqTime]) -> Value {
        Value::Array(v.iter().map(|(s, t)| json!([s, t])).collect())
    }

    /// The entry's stored JSON (JCS), written member by member in name
    /// order, each number as JCS writes it.
    pub fn encode(&self) -> String {
        fn st(out: &mut String, v: &Option<SeqTime>) {
            match v {
                None => out.push_str("null"),
                Some(p) => pair(out, p),
            }
        }
        fn pair(out: &mut String, (s, t): &SeqTime) {
            out.push('[');
            push_int(out, i64::from(*s));
            out.push(',');
            push_int(out, *t);
            out.push(']');
        }
        fn sts(out: &mut String, v: &[SeqTime]) {
            out.push('[');
            for (i, p) in v.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pair(out, p);
            }
            out.push(']');
        }
        fn opt(out: &mut String, v: &Option<i64>) {
            match v {
                None => out.push_str("null"),
                Some(n) => push_int(out, *n),
            }
        }
        let mut out = String::with_capacity(64);
        match self {
            Self::Requires { inv, lt, nw, em } => {
                out.push_str("{\"em\":");
                opt(&mut out, em);
                out.push_str(",\"inv\":");
                push_int(&mut out, i64::from(*inv));
                out.push_str(",\"lt\":");
                st(&mut out, lt);
                out.push_str(",\"nw\":");
                sts(&mut out, nw);
            }
            Self::ForbidsAfter { c, lt, nw } => {
                out.push_str("{\"c\":");
                push_u64(&mut out, *c);
                out.push_str(",\"lt\":");
                st(&mut out, lt);
                out.push_str(",\"nw\":");
                sts(&mut out, nw);
            }
            Self::AtMost { c, mt, nw, rc } => {
                out.push_str("{\"c\":");
                push_u64(&mut out, *c);
                out.push_str(",\"mt\":");
                opt(&mut out, mt);
                out.push_str(",\"nw\":");
                sts(&mut out, nw);
                out.push_str(",\"rc\":");
                sts(&mut out, rc);
            }
            // The freshness forms, the capped kinds and `consumes`: their own
            // encodings.
            Self::FreshRequires { .. }
            | Self::FreshForbidsAfter { .. }
            | Self::FreshAtMost { .. }
            | Self::SumAtMost(_)
            | Self::Exclusive(_)
            | Self::OncePer(_)
            | Self::Consumes(_) => return self.encode_tree(),
        }
        out.push('}');
        out
    }

    /// [`Entry::encode`] through a JSON tree and `jcs::canonicalize`: the
    /// reference the direct writer is checked against, and the encoding of
    /// the forms it does not write itself.
    pub(crate) fn encode_tree(&self) -> String {
        let v = match self {
            Self::Requires { inv, lt, nw, em } => {
                json!({"inv": inv, "lt": Self::st(lt), "nw": Self::sts(nw), "em": em})
            }
            Self::ForbidsAfter { c, lt, nw } => {
                json!({"c": c, "lt": Self::st(lt), "nw": Self::sts(nw)})
            }
            Self::AtMost { c, mt, nw, rc } => {
                json!({"c": c, "mt": mt, "nw": Self::sts(nw), "rc": Self::sts(rc)})
            }
            Self::FreshRequires { m, iv, e, x, nw } => json!({
                "m": fresh_match_json(m),
                "iv": iv.iter().map(|(s, d)| json!([s, dl_json(*d)])).collect::<Vec<_>>(),
                "e": e.iter().map(|(t, d)| json!([t, dl_json(*d)])).collect::<Vec<_>>(),
                "x": x,
                "nw": Self::sts(nw),
            }),
            Self::FreshForbidsAfter { lv, nw } | Self::FreshAtMost { lv, nw } => {
                json!({"lv": fresh_match_json(lv), "nw": Self::sts(nw)})
            }
            Self::SumAtMost(e) => return e.encode(),
            Self::Exclusive(e) => return e.encode(),
            Self::OncePer(e) => return e.encode(),
            Self::Consumes(e) => return ConsumesSummary::encode_entry(e),
        };
        jcs::canonicalize(&v)
    }

    /// An entry of a clause of `kind` from its stored JSON.
    pub fn decode(kind: Kind, s: &str) -> Result<Self, DecodeError> {
        match kind {
            Kind::SumAtMost => {
                return SumEntry::decode(s)
                    .map(Self::SumAtMost)
                    .ok_or(DecodeError("sum entry"));
            }
            Kind::Exclusive => {
                return ExclusiveEntry::decode(s)
                    .map(Self::Exclusive)
                    .ok_or(DecodeError("exclusive entry"));
            }
            Kind::OncePer => {
                return OncePerEntry::decode(s)
                    .map(Self::OncePer)
                    .ok_or(DecodeError("once_per entry"));
            }
            Kind::Consumes => {
                return ConsumesSummary::decode_entry(s)
                    .map(Self::Consumes)
                    .ok_or(DecodeError("consumes entry"));
            }
            Kind::Confines => return Err(DecodeError("a confines policy has no summary")),
            Kind::Requires | Kind::ForbidsAfter | Kind::AtMost => {}
        }
        let v: Value = serde_json::from_str(s).map_err(|_| DecodeError("entry"))?;
        let st = |k: &str| -> Result<Option<SeqTime>, DecodeError> {
            match v.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(x) => Ok(Some(seq_time(x)?)),
            }
        };
        let sts = |k: &str| -> Result<Vec<SeqTime>, DecodeError> {
            v.get(k)
                .and_then(Value::as_array)
                .ok_or(DecodeError("entry list"))?
                .iter()
                .map(seq_time)
                .collect()
        };
        let list = |k: &str| -> Result<&Vec<Value>, DecodeError> {
            v.get(k)
                .and_then(Value::as_array)
                .ok_or(DecodeError("entry list"))
        };
        let fms = |k: &str| -> Result<Vec<FreshMatch>, DecodeError> {
            list(k)?.iter().map(fresh_match_of).collect()
        };
        let opt_i = |k: &str| -> Result<Option<i64>, DecodeError> {
            match v.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(x) => x.as_i64().map(Some).ok_or(DecodeError("entry time")),
            }
        };
        let u = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .ok_or(DecodeError("entry count"))
        };
        fn pair(p: &Value) -> Option<(&Value, &Value)> {
            let a = p.as_array().filter(|a| a.len() == 2)?;
            Some((&a[0], &a[1]))
        }
        let fresh = v.get("m").is_some() || v.get("lv").is_some();
        Ok(match (kind, fresh) {
            (Kind::Requires, false) => Self::Requires {
                inv: u32::try_from(u("inv")?).map_err(|_| DecodeError("inv"))?,
                lt: st("lt")?,
                nw: sts("nw")?,
                em: opt_i("em")?,
            },
            (Kind::Requires, true) => Self::FreshRequires {
                m: fms("m")?,
                iv: list("iv")?
                    .iter()
                    .map(|p| {
                        let (s, d) = pair(p)?;
                        Some((u32::try_from(s.as_u64()?).ok()?, Deadline::from_json(d)?))
                    })
                    .collect::<Option<_>>()
                    .ok_or(DecodeError("invalidations"))?,
                e: list("e")?
                    .iter()
                    .map(|p| {
                        let (t, d) = pair(p)?;
                        Some((t.as_i64()?, Deadline::from_json(d)?))
                    })
                    .collect::<Option<_>>()
                    .ok_or(DecodeError("matches"))?,
                x: v.get("x")
                    .and_then(Value::as_bool)
                    .ok_or(DecodeError("x"))?,
                nw: sts("nw")?,
            },
            (Kind::ForbidsAfter, false) => Self::ForbidsAfter {
                c: u("c")?,
                lt: st("lt")?,
                nw: sts("nw")?,
            },
            (Kind::ForbidsAfter, true) => Self::FreshForbidsAfter {
                lv: fms("lv")?,
                nw: sts("nw")?,
            },
            (Kind::AtMost, false) => Self::AtMost {
                c: u("c")?,
                mt: opt_i("mt")?,
                nw: sts("nw")?,
                rc: sts("rc")?,
            },
            (Kind::AtMost, true) => Self::FreshAtMost {
                lv: fms("lv")?,
                nw: sts("nw")?,
            },
            _ => return Err(DecodeError("entry kind")),
        })
    }
}

fn seq_time(v: &Value) -> Result<SeqTime, DecodeError> {
    let a = v
        .as_array()
        .filter(|a| a.len() == 2)
        .ok_or(DecodeError("pair"))?;
    let s = a[0]
        .as_u64()
        .and_then(|s| u32::try_from(s).ok())
        .ok_or(DecodeError("pair seq"))?;
    let t = a[1].as_i64().ok_or(DecodeError("pair time"))?;
    Ok((s, t))
}

/// One clause's summary: the exact state its kind reads from the events
/// folded out of the hot window.
#[derive(Debug, Clone, PartialEq)]
pub struct ClauseSummary {
    pub kind: Kind,
    /// The highest seq folded.
    pub through: u32,
    /// `requires` (`seen`, `matched`) and `consumes` (`seen`: an outcome of
    /// the delegate was folded).
    pub any: AnyFlags,
    pub entries: BTreeMap<String, Entry>,
    /// `consumes` only: the record-id key versions the folded records were
    /// sealed under (sorted, at most eight).
    pub rid_kv: Vec<String>,
}

/// The summary field that holds a `consumes` clause's record-id key
/// versions.
pub const RID_KV_FIELD: &str = "_rid_kv";

impl ClauseSummary {
    pub fn empty(kind: Kind) -> Self {
        Self {
            kind,
            through: 0,
            any: AnyFlags::default(),
            entries: BTreeMap::new(),
            rid_kv: Vec::new(),
        }
    }

    /// `_any` as stored: `{"m","s"}` for `requires`, `{"seen"}` for
    /// `consumes`, `{}` otherwise.
    pub fn encode_any(&self) -> String {
        match self.kind {
            Kind::Requires => {
                jcs::canonicalize(&json!({"m": self.any.matched, "s": self.any.seen}))
            }
            Kind::Consumes => jcs::canonicalize(&json!({"seen": self.any.seen})),
            _ => "{}".to_owned(),
        }
    }

    pub fn decode_any(kind: Kind, s: &str) -> Result<AnyFlags, DecodeError> {
        let v: Value = serde_json::from_str(s).map_err(|_| DecodeError("_any"))?;
        let flag = |k: &str| v.get(k).and_then(Value::as_bool);
        Ok(match kind {
            Kind::Requires => AnyFlags {
                matched: flag("m").ok_or(DecodeError("_any.m"))?,
                seen: flag("s").ok_or(DecodeError("_any.s"))?,
            },
            Kind::Consumes => AnyFlags {
                matched: false,
                seen: flag("seen").ok_or(DecodeError("_any.seen"))?,
            },
            _ => AnyFlags::default(),
        })
    }

    /// `_rid_kv` from its stored JSON.
    pub fn decode_rid_kv(s: &str) -> Result<Vec<String>, DecodeError> {
        let v: Value = serde_json::from_str(s).map_err(|_| DecodeError("_rid_kv"))?;
        v.as_array()
            .ok_or(DecodeError("_rid_kv"))?
            .iter()
            .map(|k| {
                k.as_str()
                    .filter(|k| crate::services::record_id::is_sealing_kid(k))
                    .map(str::to_owned)
            })
            .collect::<Option<Vec<String>>>()
            .filter(|l| l.len() <= crate::services::run_policy::consumes::RID_KV_MAX)
            .ok_or(DecodeError("_rid_kv"))
    }

    /// Every stored field of the summary hash: `_through`, `_any`, `_rid_kv`
    /// (`consumes`) and one per key.
    pub fn fields(&self) -> Vec<(String, String)> {
        let mut out = vec![
            ("_through".to_owned(), self.through.to_string()),
            ("_any".to_owned(), self.encode_any()),
        ];
        if self.kind == Kind::Consumes {
            out.push((
                RID_KV_FIELD.to_owned(),
                jcs::canonicalize(&json!(self.rid_kv)),
            ));
        }
        out.extend(self.entries.iter().map(|(k, e)| (k.clone(), e.encode())));
        out
    }

    /// The bytes the summary keeps (the summary limit's measure).
    pub fn bytes(&self) -> u64 {
        fields_bytes(&self.fields())
    }

    /// The summary of a capped clause, in its kind's own form.
    fn capped(&self, rule: &Capped) -> Result<CappedSummary, FoldError> {
        let mut s = CappedSummary::empty(rule);
        let through = self.through;
        match &mut s {
            CappedSummary::Sum {
                through: t,
                entries,
            } => {
                *t = through;
                for (k, e) in &self.entries {
                    let Entry::SumAtMost(e) = e else {
                        return Err(FoldError::KindMismatch);
                    };
                    entries.insert(k.clone(), e.clone());
                }
            }
            CappedSummary::Exclusive {
                through: t,
                entries,
            } => {
                *t = through;
                for (k, e) in &self.entries {
                    let Entry::Exclusive(e) = e else {
                        return Err(FoldError::KindMismatch);
                    };
                    entries.insert(k.clone(), e.clone());
                }
            }
            CappedSummary::OncePer {
                through: t,
                entries,
            } => {
                *t = through;
                for (k, e) in &self.entries {
                    let Entry::OncePer(e) = e else {
                        return Err(FoldError::KindMismatch);
                    };
                    entries.insert(k.clone(), e.clone());
                }
            }
        }
        Ok(s)
    }

    /// Take back a capped clause's summary after its fold.
    fn set_capped(&mut self, s: CappedSummary) {
        self.through = self.through.max(s.through());
        self.entries = match s {
            CappedSummary::Sum { entries, .. } => entries
                .into_iter()
                .map(|(k, e)| (k, Entry::SumAtMost(e)))
                .collect(),
            CappedSummary::Exclusive { entries, .. } => entries
                .into_iter()
                .map(|(k, e)| (k, Entry::Exclusive(e)))
                .collect(),
            CappedSummary::OncePer { entries, .. } => entries
                .into_iter()
                .map(|(k, e)| (k, Entry::OncePer(e)))
                .collect(),
        };
    }

    /// The summary of a `consumes` clause, in its kind's own form.
    pub fn consumes(&self) -> Result<ConsumesSummary, FoldError> {
        let mut entries = BTreeMap::new();
        for (k, e) in &self.entries {
            let Entry::Consumes(e) = e else {
                return Err(FoldError::KindMismatch);
            };
            entries.insert(k.clone(), e.clone());
        }
        Ok(ConsumesSummary {
            through: self.through,
            seen: self.any.seen,
            entries,
            rid_kv: self.rid_kv.clone(),
        })
    }

    fn set_consumes(&mut self, s: ConsumesSummary) {
        self.through = self.through.max(s.through);
        self.any.seen = s.seen;
        self.rid_kv = s.rid_kv;
        self.entries = s
            .entries
            .into_iter()
            .map(|(k, e)| (k, Entry::Consumes(e)))
            .collect();
    }
}

/// The bytes a summary's `fields` keep.
fn fields_bytes(fields: &[(String, String)]) -> u64 {
    fields.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum()
}

fn push_newest(list: &mut Vec<SeqTime>, item: SeqTime) {
    list.retain(|x| x.0 != item.0);
    list.push(item);
    list.sort_by_key(|x| std::cmp::Reverse(x.0));
    list.truncate(SUMMARY_RETAINED);
}

/// The pair with the latest time (ties by seq).
fn later(a: Option<SeqTime>, b: SeqTime) -> Option<SeqTime> {
    match a {
        None => Some(b),
        Some(a) => Some(if (b.1, b.0) > (a.1, a.0) { b } else { a }),
    }
}

/// The provenance and the `where` conditions of a matcher hold for a final
/// event (its correlation is the key, not part of the match).
fn fact_only_holds(m: &Matcher, e: &RunEvent) -> bool {
    m.provenance.iter().any(|p| p == e.provenance.as_str())
        && m.where_.iter().all(|c| c.holds(&e.facts))
}

/// Whether a `requires`, `forbids_after` or `at_most` clause keeps the
/// freshness form of its entries.
pub fn clause_is_fresh(pol: &CompiledPolicy) -> bool {
    pol.event.fresh.is_set()
        || pol
            .invalidated_by
            .as_ref()
            .is_some_and(|ib| ib.fresh.is_set())
}

/// Fold final events into one clause's summary, in seq order, at the
/// fold's `now` (an event whose deadline has passed at `now` can never count
/// again, so it is pruned). Pure, and independent of how the events are
/// batched at one `now`: the hot path's compaction and the cold rebuild
/// both use it.
///
/// `events` must be final (pending events are never folded): a pending one
/// is a caller's error and is refused.
pub fn fold<'a>(
    pol: &CompiledPolicy,
    ai_system_id: &str,
    summary: &mut ClauseSummary,
    events: impl IntoIterator<Item = &'a RunEvent>,
    now_ms: i64,
) -> Result<(), FoldError> {
    fold_clauses(&mut [(pol, ai_system_id, summary)], events, now_ms)
}

/// The matches of an `at_most` key within 24 h of its newest, kept for
/// the fold by seq and by time, so adding one and dropping the expired ones
/// costs a logarithm, not a pass over the list.
#[derive(Default)]
struct Recent {
    by_seq: BTreeMap<u32, i64>,
    by_time: BTreeSet<(i64, u32)>,
}

impl Recent {
    fn of(list: &[SeqTime]) -> Self {
        let mut r = Self::default();
        for (s, t) in list {
            r.insert(*s, *t);
        }
        r
    }

    fn insert(&mut self, seq: u32, t: i64) {
        if let Some(old) = self.by_seq.insert(seq, t) {
            self.by_time.remove(&(old, seq));
        }
        self.by_time.insert((t, seq));
    }

    fn prune(&mut self, cutoff: i64) {
        while let Some(&(t, s)) = self.by_time.first() {
            if t >= cutoff {
                break;
            }
            self.by_time.pop_first();
            self.by_seq.remove(&s);
        }
    }

    fn newest_first(&self) -> Vec<SeqTime> {
        self.by_seq.iter().rev().map(|(s, t)| (*s, *t)).collect()
    }
}

/// [`fold`] over several clauses at once (compaction and rebuild fold
/// into every clause of the set): one pass over the events, and an event's
/// correlation key computed once per distinct correlation rather than once
/// per clause. The same result as folding each clause on its own.
pub fn fold_clauses<'a>(
    clauses: &mut [(&CompiledPolicy, &str, &mut ClauseSummary)],
    events: impl IntoIterator<Item = &'a RunEvent>,
    now_ms: i64,
) -> Result<(), FoldError> {
    let mut sorted: Vec<&RunEvent> = events.into_iter().collect();
    sorted.sort_by_key(|e| e.seq);
    if let Some(e) = sorted.iter().find(|e| e.state != State::Final) {
        return Err(FoldError::Pending(e.seq));
    }
    // The capped kinds and `consumes` fold through their own summaries.
    for (pol, ai_system_id, summary) in clauses.iter_mut() {
        if let Some(rule) = &pol.capped {
            let mut s = summary.capped(rule)?;
            s.fold(rule, ai_system_id, sorted.iter().copied(), now_ms)
                .map_err(FoldError::Pending)?;
            summary.set_capped(s);
        } else if let Some(c) = &pol.consumes {
            let mut s = summary.consumes()?;
            s.fold(c, ai_system_id, sorted.iter().copied())
                .map_err(|_| FoldError::KeyVersions)?;
            summary.set_consumes(s);
        }
    }
    let fresh: Vec<bool> = clauses.iter().map(|(p, _, _)| clause_is_fresh(p)).collect();
    let mut recent: Vec<BTreeMap<String, Recent>> =
        clauses.iter().map(|_| BTreeMap::new()).collect();
    // The distinct correlations of the clauses (the same pairs share one
    // key per event), and each clause's event and invalidation among them.
    let mut distinct: Vec<Vec<Pair>> = Vec::new();
    let mut slot = |pairs: &[Pair]| -> usize {
        match distinct.iter().position(|d| d.as_slice() == pairs) {
            Some(i) => i,
            None => {
                distinct.push(pairs.to_vec());
                distinct.len() - 1
            }
        }
    };
    let slots: Vec<(usize, Option<usize>)> = clauses
        .iter()
        .map(|(pol, _, _)| {
            (
                slot(&pol.event.pairs),
                pol.invalidated_by.as_ref().map(|ib| slot(&ib.pairs)),
            )
        })
        .collect();
    let mut keys: Vec<Option<Option<String>>> = vec![None; distinct.len()];
    // The clauses an event of each action can touch (its event's action or
    // its invalidation's), in clause order; every other clause only moves
    // its `through`, set once after the fold.
    let mut by_action: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (ci, (pol, _, _)) in clauses.iter().enumerate() {
        // The capped kinds and `consumes` folded through their own
        // summaries above.
        if pol.capped.is_some() || pol.consumes.is_some() {
            continue;
        }
        by_action
            .entry(pol.event.action.clone())
            .or_default()
            .push(ci);
        if let Some(ib) = &pol.invalidated_by
            && ib.action != pol.event.action
        {
            by_action.entry(ib.action.clone()).or_default().push(ci);
        }
    }
    for v in by_action.values_mut() {
        v.sort_unstable();
    }
    let none: Vec<usize> = Vec::new();
    let mut max_seq: Option<u32> = None;
    for e in sorted {
        if e.state != State::Final {
            return Err(FoldError::Pending(e.seq));
        }
        max_seq = Some(max_seq.map_or(e.seq, |m| m.max(e.seq)));
        keys.iter_mut().for_each(|k| *k = None);
        let mut ckey = |i: usize| -> Option<String> {
            keys[i]
                .get_or_insert_with(|| pairs_ckey(e, &distinct[i]))
                .clone()
        };
        let touched = by_action.get(e.action.as_str()).unwrap_or(&none);
        for &ci in touched {
            let (pol, ai_system_id, summary) = &mut clauses[ci];
            summary.through = summary.through.max(e.seq);
            if e.ai_system_id != *ai_system_id || e.decision == Decision::Held {
                continue;
            }
            let ev = &pol.event;
            let t = e.time();
            let fresh = fresh[ci];
            match pol.kind {
                Kind::Requires => {
                    if let Some(ib) = &pol.invalidated_by
                        && e.action == ib.action
                        && e.phase_matches(ib.phase)
                        && fact_only_holds(ib, e)
                    {
                        let dl = ib.fresh.deadline(&e.facts);
                        let targets: Vec<String> = if ib.pairs.is_empty() {
                            // An uncorrelated invalidation resets every key.
                            summary.entries.keys().cloned().collect()
                        } else {
                            slots[ci].1.and_then(&mut ckey).into_iter().collect()
                        };
                        for k in targets {
                            let ent = summary
                                .entries
                                .entry(k)
                                .or_insert_with(|| Entry::empty(Kind::Requires, fresh));
                            match ent {
                                Entry::Requires { inv, lt, nw, .. } => {
                                    *inv = e.seq;
                                    *lt = None;
                                    nw.clear();
                                }
                                // A stale invalidation never counts.
                                Entry::FreshRequires { m, iv, nw, .. } if dl != Deadline::Stale => {
                                    stair_seq_insert(iv, (e.seq, dl));
                                    if dl == Deadline::Never {
                                        // Every earlier match is invalidated for good.
                                        m.retain(|x| x.0 > e.seq);
                                        nw.clear();
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    if e.action == ev.action && e.phase_matches(ev.phase) {
                        summary.any.seen = true;
                        if fact_only_holds(ev, e) {
                            summary.any.matched = true;
                            if let Some(k) = ckey(slots[ci].0) {
                                let ent = summary
                                    .entries
                                    .entry(k)
                                    .or_insert_with(|| Entry::empty(Kind::Requires, fresh));
                                match ent {
                                    Entry::Requires { lt, nw, em, .. } => {
                                        *em = Some(em.map_or(t, |m| m.max(t)));
                                        *lt = later(*lt, (e.seq, t));
                                        push_newest(nw, (e.seq, t));
                                    }
                                    Entry::FreshRequires {
                                        m, e: all, x, nw, ..
                                    } => {
                                        *x = true;
                                        let dl = ev.fresh.deadline(&e.facts);
                                        if dl.live(now_ms) {
                                            stair3_insert(m, (e.seq, t, dl));
                                            stair_time_insert(all, (t, dl));
                                        }
                                        push_newest(nw, (e.seq, t));
                                    }
                                    _ => return Err(FoldError::KindMismatch),
                                }
                            }
                        }
                    }
                }
                Kind::ForbidsAfter | Kind::AtMost => {
                    if !(e.action == ev.action
                        && e.phase_matches(ev.phase)
                        && fact_only_holds(ev, e))
                    {
                        continue;
                    }
                    let Some(k) = ckey(slots[ci].0) else { continue };
                    let ent = summary
                        .entries
                        .entry(k.clone())
                        .or_insert_with(|| Entry::empty(pol.kind, fresh));
                    match ent {
                        Entry::ForbidsAfter { c, lt, nw } => {
                            *c += 1;
                            *lt = later(*lt, (e.seq, t));
                            push_newest(nw, (e.seq, t));
                        }
                        Entry::AtMost { c, mt, nw, rc } => {
                            *c += 1;
                            let newest = mt.map_or(t, |m| m.max(t));
                            *mt = Some(newest);
                            push_newest(nw, (e.seq, t));
                            // Every match within 24 h (the longest `within`) of
                            // the key's newest: a raised `within` needs no
                            // backfill.
                            let r = recent[ci].entry(k).or_insert_with(|| Recent::of(rc));
                            r.insert(e.seq, t);
                            r.prune(newest - MAX_WITHIN_SECS * 1000);
                        }
                        Entry::FreshForbidsAfter { lv, nw } => {
                            let dl = ev.fresh.deadline(&e.facts);
                            if dl.live(now_ms) {
                                stair2_insert(lv, (e.seq, t, dl));
                            }
                            push_newest(nw, (e.seq, t));
                        }
                        Entry::FreshAtMost { lv, nw } => {
                            let dl = ev.fresh.deadline(&e.facts);
                            if dl.live(now_ms) {
                                lv.retain(|x| x.0 != e.seq);
                                lv.push((e.seq, t, dl));
                                lv.sort_by_key(|x| std::cmp::Reverse(x.0));
                            }
                            push_newest(nw, (e.seq, t));
                        }
                        _ => return Err(FoldError::KindMismatch),
                    }
                }
                Kind::SumAtMost
                | Kind::Exclusive
                | Kind::OncePer
                | Kind::Consumes
                | Kind::Confines => {
                    return Err(FoldError::KindMismatch);
                }
            }
        }
    }
    if let Some(m) = max_seq {
        for (pol, _, summary) in clauses.iter_mut() {
            if pol.capped.is_some() || pol.consumes.is_some() {
                continue;
            }
            summary.through = summary.through.max(m);
        }
    }
    for (ci, ((_, _, summary), keys)) in clauses.iter_mut().zip(recent).enumerate() {
        for (k, r) in keys {
            if let Some(Entry::AtMost { rc, .. }) = summary.entries.get_mut(&k) {
                *rc = r.newest_first();
            }
        }
        if fresh[ci] {
            // What can no longer count at the fold's `now` is pruned.
            for ent in summary.entries.values_mut() {
                match ent {
                    Entry::FreshRequires { m, iv, e, .. } => {
                        m.retain(|x| x.2.live(now_ms));
                        iv.retain(|x| x.1.live(now_ms));
                        e.retain(|x| x.1.live(now_ms));
                    }
                    Entry::FreshForbidsAfter { lv, .. } | Entry::FreshAtMost { lv, .. } => {
                        lv.retain(|x| x.2.live(now_ms));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// A fold that cannot be done: the caller's state is wrong, never a
/// reason to drop events.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FoldError {
    #[error("event {0} is pending and cannot be folded")]
    Pending(u32),
    #[error("a summary entry of another kind")]
    KindMismatch,
    /// A `consumes` fold would cite a ninth record-id key version: refused
    /// like a published limit.
    #[error("a run may cite at most 8 record-id key versions")]
    KeyVersions,
}

/// The freshness form of a clause's entries under several fact-key
/// versions, merged: their staircases' union (exact: the same logical
/// events, keyed under different key versions).
pub fn merge_fresh(entries: &[&Entry]) -> Option<Entry> {
    let mut nws: Vec<SeqTime> = Vec::new();
    let mut merged: Option<Entry> = None;
    for e in entries {
        match (&mut merged, *e) {
            (None, first) => merged = Some(first.clone()),
            (
                Some(Entry::FreshRequires {
                    m, iv, e: all, x, ..
                }),
                Entry::FreshRequires {
                    m: m2,
                    iv: iv2,
                    e: all2,
                    x: x2,
                    ..
                },
            ) => {
                for p in iv2 {
                    stair_seq_insert(iv, *p);
                }
                for p in m2 {
                    stair3_insert(m, *p);
                }
                for p in all2 {
                    stair_time_insert(all, *p);
                }
                *x |= *x2;
            }
            (
                Some(Entry::FreshForbidsAfter { lv, .. }),
                Entry::FreshForbidsAfter { lv: lv2, .. },
            ) => {
                for p in lv2 {
                    stair2_insert(lv, *p);
                }
            }
            (Some(Entry::FreshAtMost { lv, .. }), Entry::FreshAtMost { lv: lv2, .. }) => {
                for p in lv2 {
                    if !lv.iter().any(|q| q.0 == p.0) {
                        lv.push(*p);
                    }
                }
                lv.sort_by_key(|q| std::cmp::Reverse(q.0));
            }
            _ => return None,
        }
        if let Entry::FreshRequires { nw, .. }
        | Entry::FreshForbidsAfter { nw, .. }
        | Entry::FreshAtMost { nw, .. } = e
        {
            nws.extend(nw.iter().copied());
        }
    }
    nws.sort_by_key(|x| std::cmp::Reverse(x.0));
    nws.dedup_by_key(|x| x.0);
    nws.truncate(SUMMARY_RETAINED);
    if let Some(
        Entry::FreshRequires { nw, .. }
        | Entry::FreshForbidsAfter { nw, .. }
        | Entry::FreshAtMost { nw, .. },
    ) = &mut merged
    {
        *nw = nws;
    }
    // The staircase of invalidations prunes what it invalidates for good.
    if let Some(Entry::FreshRequires { m, iv, .. }) = &mut merged
        && let Some(never) = iv
            .iter()
            .filter(|(_, d)| *d == Deadline::Never)
            .map(|(s, _)| *s)
            .max()
    {
        m.retain(|x| x.0 > never);
    }
    merged
}

/// What a step reads of one clause's summary: `_through`, `_any`, `_rid_kv`
/// (`consumes`), and the entries of the step's correlation keys (one per
/// fact-key or record-id key version that makes a different key), each with
/// its key.
#[derive(Debug, Clone, PartialEq)]
pub struct ClauseRead {
    pub kind: Kind,
    pub through: u32,
    pub any: AnyFlags,
    pub entries: Vec<(String, Entry)>,
    pub rid_kv: Vec<String>,
}

impl ClauseRead {
    /// The read of a whole summary at the step's keys.
    pub fn of(summary: &ClauseSummary, ckeys: &[String]) -> Self {
        Self {
            kind: summary.kind,
            through: summary.through,
            any: summary.any,
            entries: ckeys
                .iter()
                .filter_map(|k| summary.entries.get(k).map(|e| (k.clone(), e.clone())))
                .collect(),
            rid_kv: summary.rid_kv.clone(),
        }
    }

    /// The entries alone.
    pub fn entry_values(&self) -> Vec<&Entry> {
        self.entries.iter().map(|(_, e)| e).collect()
    }

    /// The `consumes` summary the read holds (its entries at the step's
    /// record keys).
    pub fn consumes(&self) -> Option<ConsumesSummary> {
        let mut entries = BTreeMap::new();
        for (k, e) in &self.entries {
            let Entry::Consumes(e) = e else {
                return None;
            };
            entries.insert(k.clone(), e.clone());
        }
        Some(ConsumesSummary {
            through: self.through,
            seen: self.any.seen,
            entries,
            rid_kv: self.rid_kv.clone(),
        })
    }
}

/// A run's history as a step reads it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RunHistory {
    /// The hot events of the action keys the step's policies read, seq
    /// order.
    pub hot: Vec<RunEvent>,
    /// Per applicable clause, what the step reads of its summary.
    pub summaries: BTreeMap<ClauseFp, ClauseRead>,
    /// The highest seq folded out of the hot window (0: none).
    pub compacted_through: u32,
    /// What the judgement read: the version of every action list (the
    /// highest seq appended to it), checked again by the append.
    pub read_set: BTreeMap<String, u32>,
    /// The policy-set epoch the history was read under.
    pub epoch: u64,
    /// The hot copy's level (0, 80, 100) and incomplete flag.
    pub level: u8,
    pub incomplete: bool,
}

// ---------------------------------------------------------------------------
// Published limits
// ---------------------------------------------------------------------------

/// The run's counters an append is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Meta {
    pub seq: u32,
    pub total_bytes: u64,
    pub hot: u32,
    pub hot_bytes: u64,
    pub level: u8,
}

/// What an append of one event does to a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendCheck {
    pub stored: bool,
    pub level: u8,
    /// The level the run reached with this append, when it is new (80 or
    /// 100): the alert.
    pub raise: Option<u8>,
    /// The published limit a refused append would have passed.
    pub limit: Option<Limit>,
    /// Why the append is refused: `history_limit_reached` (only for a step
    /// a policy applies to; another step proceeds unrecorded) or
    /// `compacting`.
    pub refused: Option<&'static str>,
    pub compact_due: bool,
}

/// The published limits and the hard hot bound against one append. The
/// same rule the `append` script applies.
pub fn append_check(
    meta: Meta,
    event_bytes: u64,
    summary_bytes: u64,
    policy_applies: bool,
) -> AppendCheck {
    let seq = u64::from(meta.seq) + 1;
    let total = meta.total_bytes + event_bytes;
    let limit = if seq > u64::from(RUN_HISTORY_MAX_EVENTS) {
        Some(Limit::Events)
    } else if total > RUN_HISTORY_MAX_BYTES {
        Some(Limit::Bytes)
    } else if summary_bytes > RUN_SUMMARY_MAX_BYTES {
        Some(Limit::Summary)
    } else {
        None
    };
    if let Some(limit) = limit {
        return AppendCheck {
            stored: false,
            level: 100,
            raise: (meta.level < 100).then_some(100),
            limit: Some(limit),
            refused: policy_applies.then_some("history_limit_reached"),
            compact_due: false,
        };
    }
    let hot = u64::from(meta.hot) + 1;
    let hot_bytes = meta.hot_bytes + event_bytes;
    if hot > u64::from(HOT_HARD_EVENTS) || hot_bytes > HOT_HARD_BYTES {
        return AppendCheck {
            stored: false,
            level: meta.level,
            raise: None,
            limit: None,
            refused: Some("compacting"),
            compact_due: true,
        };
    }
    let alert = |v: u64, max: u64| v * 100 >= max * ALERT_PERCENT;
    let level = if alert(seq, u64::from(RUN_HISTORY_MAX_EVENTS))
        || alert(total, RUN_HISTORY_MAX_BYTES)
        || alert(summary_bytes, RUN_SUMMARY_MAX_BYTES)
    {
        80
    } else {
        0
    }
    .max(meta.level);
    AppendCheck {
        stored: true,
        level,
        raise: (level == 80 && meta.level < 80).then_some(80),
        limit: None,
        refused: None,
        compact_due: hot > u64::from(HOT_WINDOW_EVENTS) || hot_bytes > HOT_WINDOW_BYTES,
    }
}

// ---------------------------------------------------------------------------
// The lost-row check of a cold read
// ---------------------------------------------------------------------------

/// A durable row's position, as the lost-row check reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowAt {
    pub seq: u32,
    pub decided_at_ms: i64,
}

/// A named pattern and since when it is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPattern {
    pub pattern: String,
    pub named_at_ms: i64,
}

/// What a missing row means for the judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapVerdict {
    /// It cannot hold an event of a named action the judgement reads.
    Harmless,
    /// It may still arrive: answer `rebuilding` and retry.
    Wait,
    /// It is lost: the run's history is incomplete.
    Incomplete,
}

impl GapVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Harmless => "harmless",
            Self::Wait => "wait",
            Self::Incomplete => "incomplete",
        }
    }
}

/// One gap the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub from: u32,
    /// `None`: after the newest durable row.
    pub to: Option<u32>,
    pub kind: &'static str,
    pub result: GapVerdict,
}

/// The lost-row check over `rows` (durable seqs of the run, any order):
/// within `range` when given, else from seq 1 to the newest row, plus the
/// position after the newest row. A gap is harmless only when the row below
/// it was decided after every named pattern matching an action the
/// judgement reads had reached every replica (`named_at + 35 s`); otherwise
/// it is waited for while the next row (or, after the newest, the newest
/// row itself) is younger than 900 s, and lost after.
pub fn gap_check(
    rows: &[RowAt],
    named: &[NamedPattern],
    reads: &[&str],
    now_ms: i64,
    range: Option<(u32, u32)>,
) -> (Vec<Gap>, GapVerdict) {
    let seqs: BTreeMap<u32, &RowAt> = rows.iter().map(|r| (r.seq, r)).collect();
    let relevant: Vec<&NamedPattern> = named
        .iter()
        .filter(|n| {
            reads
                .iter()
                .any(|a| crate::services::run_policy::glob_match(&n.pattern, a))
        })
        .collect();
    let lag = NAMING_LAG_SECS * 1000;
    let abandon = GAP_ABANDON_SECS * 1000;
    let settled = |p: &RowAt| {
        relevant
            .iter()
            .all(|n| p.decided_at_ms > n.named_at_ms + lag)
    };
    let hi_row = seqs.keys().next_back().copied().unwrap_or(0);
    let (lo, hi) = range.unwrap_or((1, hi_row));
    let mut found = Vec::new();
    let mut s = lo;
    while s <= hi {
        if seqs.contains_key(&s) {
            s += 1;
            continue;
        }
        let start = s;
        while s <= hi && !seqs.contains_key(&s) {
            s += 1;
        }
        let below = seqs.range(..start).next_back().map(|(_, r)| *r);
        let above = seqs.range(s..).next().map(|(_, r)| *r);
        let next_ms = above.map_or(now_ms, |r| r.decided_at_ms);
        let result = if below.is_some_and(settled) {
            GapVerdict::Harmless
        } else if now_ms - next_ms < abandon {
            GapVerdict::Wait
        } else {
            GapVerdict::Incomplete
        };
        found.push(Gap {
            from: start,
            to: Some(s - 1),
            kind: if above.is_some() {
                "interior"
            } else {
                "trailing"
            },
            result,
        });
    }
    // No durable row at all shows no gap, yet a step of a pattern named
    // within the naming lag may still be on its way from a replica that
    // wrote it asynchronously: wait (never abandoned: past the lag it is
    // harmless).
    if range.is_none() && seqs.is_empty() && relevant.iter().any(|n| now_ms <= n.named_at_ms + lag)
    {
        found.push(Gap {
            from: 1,
            to: None,
            kind: "empty_run",
            result: GapVerdict::Wait,
        });
    }
    if range.is_none()
        && let Some(p) = seqs.get(&hi_row)
        && !settled(p)
    {
        let result = if now_ms - p.decided_at_ms < abandon {
            GapVerdict::Wait
        } else {
            GapVerdict::Incomplete
        };
        found.push(Gap {
            from: hi_row + 1,
            to: None,
            kind: "after_newest",
            result,
        });
    }
    let overall = found
        .iter()
        .map(|g| g.result)
        .max()
        .unwrap_or(GapVerdict::Harmless);
    (found, overall)
}

/// The summary keys folding `e` into `pol`'s clause can touch: what a
/// compaction reads of the summary before it folds.
pub fn fold_ckeys(pol: &CompiledPolicy, e: &RunEvent) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rule) = &pol.capped {
        match rule {
            Capped::SumAtMost(s) => out.extend(event_ckey(e, &s.event)),
            Capped::Exclusive(x) => {
                for side in &x.sides {
                    out.extend(event_ckey(e, side));
                }
            }
            Capped::OncePer(o) => {
                out.extend(event_ckey(e, &o.per));
                out.extend(crate::services::run_policy::kinds::attempt_ckey(
                    e,
                    &o.per.pairs,
                ));
            }
        }
        return out;
    }
    if pol.consumes.is_some() {
        out.extend(records_of(e).iter().map(SealedElement::ckey));
        return out;
    }
    out.extend(event_ckey(e, &pol.event));
    if let Some(ib) = &pol.invalidated_by {
        out.extend(event_ckey(e, ib));
    }
    out
}

// ---------------------------------------------------------------------------
// Tiers from a whole history (the cold path's split)
// ---------------------------------------------------------------------------

/// A whole history split as the hot copy keeps it: the events above
/// `split` and every pending event stay hot; the final events at or below
/// `split` are folded into each clause's summary.
pub struct Tiers {
    pub hot: Vec<RunEvent>,
    pub summaries: BTreeMap<ClauseFp, ClauseSummary>,
    pub compacted_through: u32,
}

/// Split `events` at `split` and fold the folded part into the summaries
/// of `clauses` (each with its system), at the fold's `now`.
pub fn tiers(
    events: &[RunEvent],
    split: u32,
    clauses: &[(&CompiledPolicy, &str)],
    now_ms: i64,
) -> Result<Tiers, FoldError> {
    let (folded, hot): (Vec<&RunEvent>, Vec<&RunEvent>) = events
        .iter()
        .partition(|e| e.seq <= split && e.state == State::Final);
    let compacted_through = folded.iter().map(|e| e.seq).max().unwrap_or(0);
    let mut summaries = BTreeMap::new();
    for (pol, sys) in clauses {
        let mut s = ClauseSummary::empty(pol.kind);
        fold(pol, sys, &mut s, folded.iter().copied(), now_ms)?;
        summaries.insert(pol.cfp.clone(), s);
    }
    Ok(Tiers {
        hot: hot.into_iter().cloned().collect(),
        summaries,
        compacted_through,
    })
}

/// The seqs of the hot events (used to keep a backfill from folding what
/// is still hot).
pub fn hot_seqs(hot: &[RunEvent]) -> BTreeSet<u32> {
    hot.iter().map(|e| e.seq).collect()
}

/// Whether an event a durable row describes is pending: an allowed row
/// still at its decision (`request`) that is not a model-emitted call
/// (those are final at append).
pub fn row_is_pending(action: &str, decision: Decision, phase: Phase) -> bool {
    decision == Decision::Allowed && phase == Phase::Request && !action.starts_with("model:")
}

// ---------------------------------------------------------------------------
// The hot copy (Redis)
// ---------------------------------------------------------------------------

/// A run, as the hot copy keys it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRef {
    pub tenant_id: String,
    pub root_task_id: String,
}

impl RunRef {
    pub fn new(tenant_id: impl Into<String>, root_task_id: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            root_task_id: root_task_id.into(),
        }
    }

    /// The prefix of every key of the run: one hash tag, one cluster slot.
    pub fn prefix(&self) -> String {
        format!(
            "brutor:runhist:{{{}:{}}}:",
            self.tenant_id, self.root_task_id
        )
    }

    pub fn meta_key(&self) -> String {
        format!("{}meta", self.prefix())
    }

    pub fn lock_key(&self) -> String {
        format!("{}lk", self.prefix())
    }
}

/// The sizes the hot copy is kept within. Production uses the published
/// values ([`Limits::published`]); a test lowers them to reach a limit
/// quickly, never a production build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_events: u32,
    pub max_bytes: u64,
    pub max_summary_bytes: u64,
    pub window_events: u32,
    pub window_bytes: u64,
    pub hard_events: u32,
    pub hard_bytes: u64,
}

impl Limits {
    pub const fn published() -> Self {
        Self {
            max_events: RUN_HISTORY_MAX_EVENTS,
            max_bytes: RUN_HISTORY_MAX_BYTES,
            max_summary_bytes: RUN_SUMMARY_MAX_BYTES,
            window_events: HOT_WINDOW_EVENTS,
            window_bytes: HOT_WINDOW_BYTES,
            hard_events: HOT_HARD_EVENTS,
            hard_bytes: HOT_HARD_BYTES,
        }
    }

    fn json(&self) -> Value {
        json!({
            "events": self.max_events, "bytes": self.max_bytes, "summary": self.max_summary_bytes,
            "window_events": self.window_events, "window_bytes": self.window_bytes,
            "hard_events": self.hard_events, "hard_bytes": self.hard_bytes,
            "alert": ALERT_PERCENT,
        })
    }
}

/// The history could not be read or written for a step.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HistoryError {
    /// Redis or the database cannot be read (`unavailable`).
    #[error("the run history cannot be read: {0}")]
    Unavailable(String),
    /// The hot copy is being rebuilt or backfilled (`rebuilding`);
    /// `lost_row`: waiting for a row that may still arrive.
    #[error("the run history is being rebuilt")]
    Rebuilding { lost_row: bool },
    /// The compaction is behind (`compacting`).
    #[error("the run history is being compacted")]
    Compacting,
    /// Rows were lost (`history_incomplete`).
    #[error("rows of the run history were lost")]
    Incomplete,
    /// A published limit was reached (`history_limit_reached`).
    #[error("the run history reached its limit of {}", .0.text())]
    LimitReached(Limit),
}

impl From<redis::RedisError> for HistoryError {
    fn from(e: redis::RedisError) -> Self {
        Self::Unavailable(e.to_string())
    }
}

impl From<crate::services::run_history_durable::DurableError> for HistoryError {
    fn from(e: crate::services::run_history_durable::DurableError) -> Self {
        Self::Unavailable(e.to_string())
    }
}

impl From<DecodeError> for HistoryError {
    fn from(e: DecodeError) -> Self {
        Self::Unavailable(e.to_string())
    }
}

/// What the outcome of a step needs from its decision: the AI System's
/// compiled set (its extractors, its A2A pending timeout) and the tenant's
/// fact keys. Carried with the event, so the reply path reads nothing more.
#[derive(Debug, Clone)]
pub struct OutcomeCtx {
    pub set: std::sync::Arc<crate::services::run_policy::CompiledSet>,
    pub keys: crate::services::run_facts::FactsKeys,
}

/// The step's event after its append: the only handle to complete it.
/// Not `Clone`, and made only here, so an outcome is written once, for the
/// event that was appended; dropping it without completing is a lint.
#[must_use = "a dispatched step's event must be completed before its reply"]
#[derive(Debug)]
pub struct StepEvent {
    run: RunRef,
    event: RunEvent,
    named: bool,
    ctx: Option<OutcomeCtx>,
    guard: Option<DropGuard>,
}

/// What an event dropped without its outcome comes to (see [`StepEvent`]'s
/// `Drop`).
struct DropGuard {
    state: crate::services::SharedState,
    /// The call left for its upstream: its outcome is unknown.
    sent: bool,
}

impl std::fmt::Debug for DropGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropGuard")
            .field("sent", &self.sent)
            .finish()
    }
}

/// A step dropped without its outcome. Before its call left (a check of
/// the surface after the gate refused it), it never ran: its event is
/// completed `error` (no event is ever removed), off the answer's path.
/// After, its outcome is unknown: it stays pending (a lost outcome never
/// loosens a rule), counted.
impl Drop for StepEvent {
    fn drop(&mut self) {
        let Some(guard) = self.guard.take() else {
            return;
        };
        if guard.sent {
            metrics::counter!("brutor_run_history_unanswered_total").increment(1);
            tracing::warn!(tenant_id = %self.run.tenant_id, action = %self.event.action, seq = self.event.seq, "a dispatched step's event was left without its outcome; it stays pending");
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let step = StepEvent {
            run: self.run.clone(),
            event: self.event.clone(),
            named: self.named,
            ctx: None,
            guard: None,
        };
        let state = guard.state;
        rt.spawn(async move {
            let named = step.named;
            let record = complete(&state, step, Answer::failed()).await;
            if !named
                && let Err(e) =
                    crate::services::run_history_durable::upsert_async(&state.db, &record).await
            {
                tracing::warn!(error = %e, "an undispatched step's event could not be written durably");
            }
        });
    }
}

impl StepEvent {
    pub(crate) fn appended(run: RunRef, event: RunEvent, named: bool) -> Self {
        Self {
            run,
            event,
            named,
            ctx: None,
            guard: None,
        }
    }

    /// The same event, with what its outcome needs (set at the decision),
    /// armed: dropped before its call leaves, it is completed `error`.
    pub fn with_ctx(mut self, ctx: OutcomeCtx, state: &crate::services::SharedState) -> Self {
        self.ctx = Some(ctx);
        self.guard = Some(DropGuard {
            state: state.clone(),
            sent: false,
        });
        self
    }

    /// The step's call left for its upstream (or its handler): from now on
    /// only its relayed outcome completes it.
    pub fn mark_sent(&mut self) {
        if let Some(g) = self.guard.as_mut() {
            g.sent = true;
        }
    }

    /// The event is being completed or parked: nothing is left to its drop.
    fn disarm(&mut self) {
        self.guard = None;
    }

    pub fn event(&self) -> &RunEvent {
        &self.event
    }

    pub fn run(&self) -> &RunRef {
        &self.run
    }

    pub fn ctx(&self) -> Option<&OutcomeCtx> {
        self.ctx.as_ref()
    }

    /// Whether the step's AI System extracts facts from its action (either
    /// phase): only then is its source's trust worth reading.
    pub fn reads_facts(&self) -> bool {
        self.ctx.as_ref().is_some_and(|c| {
            c.set
                .extractors
                .iter()
                .any(|e| e.action == self.event.action)
        })
    }

    /// Whether the step is named (its outcome is also written durably
    /// before the reply).
    pub fn named(&self) -> bool {
        self.named
    }

    /// Keep the event of a step whose outcome comes later (an A2A task
    /// that is not terminal yet), to complete it when a relayed message
    /// carries the outcome or the AI System's A2A pending timeout passes.
    pub fn park(mut self) -> Parked {
        self.disarm();
        Parked {
            tenant_id: self.run.tenant_id.clone(),
            root_task_id: self.run.root_task_id.clone(),
            event: encode_event(&self.event),
            inputs_hmac_kid: self.event.inputs_hmac_kid.clone(),
            named: self.named,
        }
    }

    /// Keep the event of a host-reported step whose outcome a later request
    /// of the host reports (a tool call the host runs after its decision):
    /// nothing is left to its drop, and its pending record rides on the
    /// decision's row. The report completes it by its place in the run
    /// ([`complete_host_reported`]); a report that never comes leaves it
    /// pending (fail closed), as the durable row records it.
    pub fn await_report(mut self) -> crate::services::run_history_durable::RunEventRecord {
        self.disarm();
        crate::services::run_history_durable::RunEventRecord::of(
            &self.run.tenant_id,
            &self.run.root_task_id,
            &self.event,
            crate::services::run_history_durable::ASYNC,
        )
    }

    /// The final event of an outcome (not yet written): its phase, the
    /// completion time and, for a final outcome, the facts extracted with
    /// the key version that sealed them.
    pub fn finished(
        &self,
        outcome: &Outcome,
        extracted: crate::services::run_facts::Extracted,
        facts_hmac_kid: Option<String>,
        now_ms: i64,
    ) -> RunEvent {
        let mut e = self.event.clone();
        e.state = outcome.state;
        e.phase = outcome.phase;
        if outcome.state == State::Final {
            e.completed_at_ms = Some(now_ms);
            e.facts = extracted.facts;
            e.facts_state = extracted.state;
            e.facts_hmac_kid = facts_hmac_kid;
        }
        e
    }

    /// The step's event as a refused step's: `refused`, final at its
    /// decision (`request`), with no facts (nothing ran), as the gate
    /// appends the event of a step it refuses. Its decision time and
    /// inputs are kept.
    fn refused(&self, now_ms: i64) -> RunEvent {
        let mut e = self.event.clone();
        e.decision = Decision::Refused;
        e.phase = Phase::Request;
        e.state = State::Final;
        e.completed_at_ms = Some(now_ms);
        e.facts = BTreeMap::new();
        e.facts_state = FactsState::None;
        e.facts_hmac_kid = None;
        e.final_reason = None;
        e
    }
}

/// A step's event kept for a later outcome (kept with the A2A task, so
/// any replica that relays the terminal message completes it). It can
/// only be turned back into the [`StepEvent`] it was parked from.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Parked {
    tenant_id: String,
    root_task_id: String,
    /// The event's compact encoding.
    event: String,
    /// The key version of its inputs' hashes (not in the encoding).
    #[serde(default)]
    inputs_hmac_kid: Option<String>,
    named: bool,
}

impl Parked {
    /// The step's event again, to complete it (its outcome context is the
    /// AI System's set at the time it completes).
    pub fn resume(self) -> Result<StepEvent, DecodeError> {
        let mut event = decode_event(&self.event)?;
        event.inputs_hmac_kid = self.inputs_hmac_kid;
        Ok(StepEvent {
            run: RunRef::new(self.tenant_id, self.root_task_id),
            event,
            named: self.named,
            ctx: None,
            guard: None,
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// The parked event (decoded), to read its AI System and decision time.
    pub fn peek(&self) -> Result<RunEvent, DecodeError> {
        decode_event(&self.event)
    }
}

// ---------------------------------------------------------------------------
// A delegate's outcome as a run event
// ---------------------------------------------------------------------------

/// A delegate's reported outcome as the outbound call judged it, the
/// call-time verdict the outbound row seals: what the delegate event's
/// facts are taken from. Never anything the caller sent.
#[derive(Debug, Clone, Copy)]
pub struct DelegateOutcome<'a> {
    /// The reported outcome id, when one was reported.
    pub outcome_id: Option<&'a str>,
    /// `declared`, `undeclared` or `unreported`.
    pub outcome_conformance: &'a str,
    /// The basis conformance, judged only for a declared outcome.
    pub basis_conformance: Option<&'a str>,
    /// The sealed basis as the outbound row stores it (records as keyed
    /// hashes, never a clear id).
    pub basis: Option<&'a Value>,
    /// The `shared_service` dependency the card resolved through.
    pub dependency_id: &'a str,
    /// The delegate's AI System.
    pub delegate_system_id: &'a str,
}

impl DelegateOutcome<'_> {
    /// The facts of the delegate event and what extraction left: the
    /// outcome id and its conformance when one was reported (`extracted`),
    /// the basis conformance when judged, the sealed records unless the
    /// basis is invalid (a basis whose record key was unavailable is
    /// invalid), `as_of` and `ruleset` when parsed, `expires` from the
    /// effective expiry only (never the reported one); always the
    /// dependency and the delegate's system. A delegation that reported
    /// nothing has only those two (`none`).
    pub fn facts(&self) -> (BTreeMap<String, Scalar>, FactsState) {
        let mut f = BTreeMap::new();
        f.insert(
            "dependency_id".to_owned(),
            Scalar::Str(self.dependency_id.to_owned()),
        );
        f.insert(
            "delegate_system_id".to_owned(),
            Scalar::Str(self.delegate_system_id.to_owned()),
        );
        let Some(id) = self.outcome_id else {
            return (f, FactsState::None);
        };
        f.insert("outcome_id".to_owned(), Scalar::Str(id.to_owned()));
        f.insert(
            "outcome_conformance".to_owned(),
            Scalar::Str(self.outcome_conformance.to_owned()),
        );
        if let Some(b) = self.basis_conformance {
            f.insert("basis_conformance".to_owned(), Scalar::Str(b.to_owned()));
        }
        let invalid = self.basis_conformance == Some("invalid");
        if let Some(basis) = self.basis.filter(|_| !invalid) {
            if let Some(records) = basis
                .get("records")
                .and_then(Value::as_array)
                .and_then(|l| {
                    l.iter()
                        .map(SealedElement::from_json)
                        .collect::<Option<Vec<_>>>()
                })
                .filter(|l| !l.is_empty())
            {
                f.insert(RECORDS_FACT.to_owned(), Scalar::List(records));
            }
            let time = |k: &str| {
                basis
                    .get(k)
                    .and_then(Value::as_str)
                    .and_then(crate::services::run_facts::parse_ts_ms)
            };
            if let Some(t) = time("as_of") {
                f.insert("as_of".to_owned(), Scalar::Time(t));
            }
            if let Some(r) = basis.get("ruleset").and_then(Value::as_str) {
                f.insert("ruleset".to_owned(), Scalar::Str(r.to_owned()));
            }
            if let Some(t) = time("expires_effective") {
                f.insert("expires".to_owned(), Scalar::Time(t));
            }
        }
        (f, FactsState::Extracted)
    }
}

/// The delegate event an outbound delegation carries beside its own step:
/// the same action, system, decision time and log id, reported by the
/// delegate, pending and without facts until the delegation's outcome is
/// known. Appended in the step's own append, numbered right after it, so
/// a delegation is visibly in flight from its decision.
///
/// The one place a `delegate_reported` event is made: reached only from
/// the outbound A2A route (`tests/consumes_origin_guard.rs`).
pub fn delegate_placeholder(step: &RunEvent) -> RunEvent {
    RunEvent {
        seq: step.seq.saturating_add(1),
        action: step.action.clone(),
        ai_system_id: step.ai_system_id.clone(),
        decision: Decision::Allowed,
        phase: Phase::Request,
        state: State::Pending,
        provenance: Provenance::DelegateReported,
        requested_at_ms: step.requested_at_ms,
        completed_at_ms: None,
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: step.proxy_log_id.clone(),
        activation_ids: Vec::new(),
    }
}

impl AppendPlan {
    /// The append of an outbound delegation: its step, then its delegate
    /// event ([`delegate_placeholder`]), seqs `s` and `s + 1` in one script.
    pub fn outbound(
        step: RunEvent,
        read_set: BTreeMap<String, u32>,
        epoch: Option<u64>,
        policy_applies: bool,
    ) -> Self {
        let placeholder = delegate_placeholder(&step);
        Self {
            events: vec![step, placeholder],
            read_set,
            epoch,
            policy_applies,
        }
    }
}

impl StepEvent {
    /// The final delegate event of an outbound delegation: phase `response`
    /// whatever happened to the delegation (an error or a timeout leaves
    /// only the dependency and the delegate's system), with the facts of
    /// `outcome`. Only the placeholder's own handle gives it.
    /// `None` for any other step's handle.
    pub fn delegate_outcome(&self, outcome: &DelegateOutcome<'_>, now_ms: i64) -> Option<RunEvent> {
        let mut e = self.event.clone();
        if e.provenance != Provenance::DelegateReported {
            return None;
        }
        let (facts, state) = outcome.facts();
        e.state = State::Final;
        e.phase = Phase::Response;
        e.completed_at_ms = Some(now_ms);
        e.facts = facts;
        e.facts_state = state;
        Some(e)
    }
}

/// The delegation an outbound step makes: the caller's declared
/// `shared_service` dependency its card resolves through, and the delegate's
/// AI System. Resolved from the caller's policy set, never from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    pub dependency_id: String,
    pub delegate_system_id: String,
}

/// What the outbound call judged of a delegate's reported outcome (its
/// call-time verdict on the delegate's outcome basis): the delegate event's facts besides its delegation.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reported<'a> {
    pub outcome_id: Option<&'a str>,
    /// `declared`, `undeclared` or `unreported`.
    pub outcome_conformance: &'a str,
    pub basis_conformance: Option<&'a str>,
    /// The sealed basis (records as keyed hashes).
    pub basis: Option<&'a Value>,
}

/// The delegate event of an outbound delegation, appended with its step
/// (seq `s + 1`), pending until the delegation's outcome is known. Dropped
/// before the call left, the delegation never happened: it is made final
/// with only its delegation (no outcome id), off the answer's path. Dropped
/// after, its outcome is unknown: it stays pending (fail closed), counted.
pub struct DelegateEvent {
    step: Option<StepEvent>,
    delegation: Delegation,
    state: Option<crate::services::SharedState>,
    sent: bool,
}

impl std::fmt::Debug for DelegateEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelegateEvent")
            .field("event", &self.step.as_ref().map(StepEvent::event))
            .field("delegation", &self.delegation)
            .field("sent", &self.sent)
            .finish()
    }
}

impl DelegateEvent {
    /// The placeholder's handle, armed on `state`.
    pub(crate) fn new(
        step: StepEvent,
        delegation: Delegation,
        state: &crate::services::SharedState,
    ) -> Self {
        Self {
            step: Some(step),
            delegation,
            state: Some(state.clone()),
            sent: false,
        }
    }

    /// The placeholder as appended.
    pub fn event(&self) -> Option<&RunEvent> {
        self.step.as_ref().map(StepEvent::event)
    }

    pub fn run(&self) -> Option<&RunRef> {
        self.step.as_ref().map(StepEvent::run)
    }

    pub fn delegation(&self) -> &Delegation {
        &self.delegation
    }

    /// The delegation's call left for the delegate.
    pub fn mark_sent(&mut self) {
        self.sent = true;
    }

    /// The placeholder's handle and its final event under `reported` (none:
    /// the delegation reported nothing, failed or timed out).
    fn finish(
        &mut self,
        reported: Option<&Reported<'_>>,
        now_ms: i64,
    ) -> Option<(StepEvent, RunEvent)> {
        let step = self.step.take()?;
        let r = reported.copied().unwrap_or_default();
        let outcome = DelegateOutcome {
            outcome_id: r.outcome_id,
            outcome_conformance: r.outcome_conformance,
            basis_conformance: r.basis_conformance,
            basis: r.basis,
            dependency_id: &self.delegation.dependency_id,
            delegate_system_id: &self.delegation.delegate_system_id,
        };
        let finished = step.delegate_outcome(&outcome, now_ms)?;
        Some((step, finished))
    }
}

impl Drop for DelegateEvent {
    fn drop(&mut self) {
        if self.step.is_none() {
            return;
        }
        if self.sent {
            metrics::counter!("brutor_run_history_unanswered_total").increment(1);
            tracing::warn!(action = ?self.event().map(|e| &e.action), "a delegation's event was left without its outcome; it stays pending");
            return;
        }
        let Some(state) = self.state.take() else {
            return;
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some(item) = self.finish(None, brutor_time::UtcDateTime::now().unix_millis()) else {
            return;
        };
        rt.spawn(async move {
            let named = item.0.named;
            for record in write_outcomes(&state, vec![item]).await {
                if !named
                    && let Err(e) =
                        crate::services::run_history_durable::upsert_async(&state.db, &record).await
                {
                    tracing::warn!(error = %e, "an undelegated step's delegate event could not be written durably");
                }
            }
        });
    }
}

impl RunHistory {
    /// Take in the events an append answered `Moved` with: judge again on
    /// the history with them.
    pub fn absorb(&mut self, events: Vec<RunEvent>, versions: BTreeMap<String, u32>) {
        for e in events {
            if !self.hot.iter().any(|h| h.seq == e.seq) {
                self.hot.push(e);
            }
        }
        self.hot.sort_by_key(|e| e.seq);
        self.read_set.extend(versions);
    }
}

/// What an append asks for.
#[derive(Debug, Clone)]
pub struct AppendPlan {
    /// The events, their seqs assigned by the script in order.
    pub events: Vec<RunEvent>,
    /// The versions of the action lists the judgement read (empty: the
    /// skip path, nothing read).
    pub read_set: BTreeMap<String, u32>,
    /// The policy-set epoch the judgement used (`None`: not checked).
    pub epoch: Option<u64>,
    /// A policy applies to the step: past a published limit it is refused,
    /// otherwise it proceeds unrecorded.
    pub policy_applies: bool,
}

impl AppendPlan {
    /// The events of a stored append, numbered from `first_seq`: the
    /// handles the surfaces complete them with.
    pub fn stored(&self, run: &RunRef, first_seq: u32, named: bool) -> Vec<StepEvent> {
        self.events
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let mut e = e.clone();
                e.seq = first_seq + i as u32;
                StepEvent::appended(run.clone(), e, named)
            })
            .collect()
    }
}

/// What an append did.
#[derive(Debug, Clone, PartialEq)]
pub enum Appended {
    /// Stored, numbered from `first_seq`.
    Stored {
        first_seq: u32,
        compact_due: bool,
        level: u8,
        raise: Option<u8>,
    },
    /// An action list the judgement read moved: the events that moved it
    /// (judge again with them), unless a compaction folded some of them
    /// (`reread`).
    Moved {
        events: Vec<RunEvent>,
        versions: BTreeMap<String, u32>,
        reread: bool,
    },
    /// The policy set changed: reload it and judge again.
    EpochMoved { epoch: u64 },
    /// A published limit: not stored.
    Limit { limit: Limit, raise: Option<u8> },
    /// Over the hard hot bound: not stored; a compaction is due.
    Backlog,
}

/// What a completion did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteOutcome {
    Completed,
    /// The event was already final (a repeated outcome).
    AlreadyFinal,
    /// The hot copy no longer holds the run (lost or expired): the
    /// durable record carries the outcome.
    NotHot,
}

/// The Lua functions of the history append, shared by the standalone
/// `append` script and the step's one admission (`DimKind::History`).
///
/// `hist_check(meta, epoch_key, spec)` returns `nil` when the append may
/// go ahead, else the refusal; `hist_apply(meta, spec)` appends.
macro_rules! history_lua_functions {
    () => {
        r#"
local function hist_touch(prefix, ttl)
  local meta = prefix .. 'meta'
  redis.call('EXPIRE', meta, ttl)
  redis.call('EXPIRE', prefix .. 's', ttl)
  redis.call('EXPIRE', prefix .. 'ak', ttl)
  redis.call('EXPIRE', prefix .. 'sk', ttl)
  for _, ak in ipairs(redis.call('SMEMBERS', prefix .. 'ak')) do
    redis.call('EXPIRE', prefix .. 'a:' .. ak, ttl)
  end
  for _, cfp in ipairs(redis.call('SMEMBERS', prefix .. 'sk')) do
    redis.call('EXPIRE', prefix .. 'sum:' .. cfp, ttl)
  end
end

local function hist_num(v)
  if not v then return 0 end
  return tonumber(v) or 0
end

local function hist_check(meta, epoch_key, spec)
  if spec.epoch ~= nil and spec.epoch ~= cjson.null then
    local cur = hist_num(redis.call('GET', epoch_key))
    if cur ~= spec.epoch then return {'epoch', tostring(cur)} end
  end
  local moved = {}
  for ak, v in pairs(spec.read) do
    local cur = hist_num(redis.call('HGET', meta, 'k:' .. ak))
    if cur ~= v then moved[#moved + 1] = ak end
  end
  if #moved > 0 then
    table.sort(moved)
    local out = {'moved'}
    local compacted = hist_num(redis.call('HGET', meta, 'compacted_through'))
    out[2] = tostring(compacted)
    for _, ak in ipairs(moved) do
      out[#out + 1] = ak
      out[#out + 1] = tostring(hist_num(redis.call('HGET', meta, 'k:' .. ak)))
      local after = spec.read[ak]
      local items = {}
      for _, item in ipairs(redis.call('LRANGE', spec.prefix .. 'a:' .. ak, 0, -1)) do
        if cjson.decode(item).q > after then items[#items + 1] = item end
      end
      out[#out + 1] = cjson.encode(items)
    end
    return out
  end
  local m = redis.call('HMGET', meta, 'seq', 'total_bytes', 'hot', 'hot_bytes', 'sum_bytes', 'level')
  local seq, total, hot, hot_bytes, sum_bytes, level =
    hist_num(m[1]), hist_num(m[2]), hist_num(m[3]), hist_num(m[4]), hist_num(m[5]), hist_num(m[6])
  local n, bytes = #spec.events, 0
  for _, ev in ipairs(spec.events) do
    bytes = bytes + #ev.pre + #ev.post + #tostring(seq + n)
  end
  local lim = spec.max
  local limit = nil
  if seq + n > lim.events then limit = 'events'
  elseif total + bytes > lim.bytes then limit = 'bytes'
  elseif sum_bytes > lim.summary then limit = 'summary' end
  if limit then
    local raise = '0'
    if level < 100 then
      raise = '100'
      redis.call('HSET', meta, 'level', 100)
      hist_touch(spec.prefix, spec.ttl)
    end
    return {'limit', limit, raise}
  end
  if hot + n > lim.hard_events or hot_bytes + bytes > lim.hard_bytes then
    return {'backlog'}
  end
  return nil
end

local function hist_apply(meta, spec)
  local m = redis.call('HMGET', meta, 'seq', 'total_bytes', 'hot', 'hot_bytes', 'sum_bytes', 'level')
  local seq, total, hot, hot_bytes, sum_bytes, level =
    hist_num(m[1]), hist_num(m[2]), hist_num(m[3]), hist_num(m[4]), hist_num(m[5]), hist_num(m[6])
  local first = seq + 1
  local bytes = 0
  for i, ev in ipairs(spec.events) do
    local s = seq + i
    local enc = ev.pre .. tostring(s) .. ev.post
    bytes = bytes + #enc
    redis.call('RPUSH', spec.prefix .. 'a:' .. ev.ak, enc)
    redis.call('SADD', spec.prefix .. 'ak', ev.ak)
    redis.call('HSET', spec.prefix .. 's', s, ev.ak)
    redis.call('HSET', meta, 'k:' .. ev.ak, s)
    redis.call('HINCRBY', meta, 'n:' .. ev.ak, 1)
  end
  local n = #spec.events
  seq, total, hot, hot_bytes = seq + n, total + bytes, hot + n, hot_bytes + bytes
  local lim = spec.max
  local alert = lim.alert
  local new_level = level
  if seq * 100 >= lim.events * alert or total * 100 >= lim.bytes * alert
     or sum_bytes * 100 >= lim.summary * alert then
    if new_level < 80 then new_level = 80 end
  end
  local raise = '0'
  if new_level == 80 and level < 80 then raise = '80' end
  redis.call('HSET', meta, 'seq', seq, 'total_bytes', total, 'hot', hot, 'hot_bytes', hot_bytes,
    'level', new_level)
  redis.call('HINCRBY', meta, 'ver', 1)
  hist_touch(spec.prefix, spec.ttl)
  local due = '0'
  if hot > lim.window_events or hot_bytes > lim.window_bytes then due = '1' end
  return {'ok', tostring(first), due, tostring(new_level), raise}
end
"#
    };
}
pub(crate) use history_lua_functions;

pub const HISTORY_LUA_FUNCTIONS: &str = history_lua_functions!();

const APPEND_MAIN: &str = r#"
local spec = cjson.decode(ARGV[1])
local refused = hist_check(KEYS[1], KEYS[2], spec)
if refused then return refused end
return hist_apply(KEYS[1], spec)
"#;

/// The outcomes of several events of one run in one script (a delegation's
/// step and its delegate event): each completed as `COMPLETE_LUA` completes
/// one, all in the same atomic call; the answers in order, as JSON.
const COMPLETE_ALL_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
local meta = KEYS[1]
local out = {}
if redis.call('EXISTS', meta) == 0 then
  for i = 1, #spec.items do out[i] = 'not_hot' end
  return cjson.encode(out)
end
local wrote = false
for n, it in ipairs(spec.items) do
  local answer = 'not_hot'
  local ak = redis.call('HGET', spec.prefix .. 's', it.seq)
  if ak then
    local list = spec.prefix .. 'a:' .. ak
    local items = redis.call('LRANGE', list, 0, -1)
    for i, item in ipairs(items) do
      local ev = cjson.decode(item)
      if ev.q == it.seq then
        if ev.s ~= 'pending' then
          answer = 'already_final'
        else
          redis.call('LSET', list, i - 1, it.enc)
          local delta = #it.enc - #item
          redis.call('HINCRBY', meta, 'hot_bytes', delta)
          redis.call('HINCRBY', meta, 'total_bytes', delta)
          answer = 'completed'
          wrote = true
        end
        break
      end
    end
  end
  out[n] = answer
end
if wrote then
  redis.call('HINCRBY', meta, 'ver', 1)
  hist_touch(spec.prefix, spec.ttl)
end
return cjson.encode(out)
"#;

const COMPLETE_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
local meta = KEYS[1]
if redis.call('EXISTS', meta) == 0 then return 'not_hot' end
local ak = redis.call('HGET', spec.prefix .. 's', spec.seq)
if not ak then return 'not_hot' end
if spec.ak and spec.ak ~= ak then return 'other_action' end
local list = spec.prefix .. 'a:' .. ak
local items = redis.call('LRANGE', list, 0, -1)
for i, item in ipairs(items) do
  local ev = cjson.decode(item)
  if ev.q == spec.seq then
    if spec.v and ev.v ~= spec.v then return 'not_reported' end
    if ev.s ~= 'pending' then return 'already_final' end
    redis.call('LSET', list, i - 1, spec.enc)
    local delta = #spec.enc - #item
    redis.call('HINCRBY', meta, 'hot_bytes', delta)
    redis.call('HINCRBY', meta, 'total_bytes', delta)
    redis.call('HINCRBY', meta, 'ver', 1)
    hist_touch(spec.prefix, spec.ttl)
    return 'completed'
  end
end
return 'not_hot'
"#;

const READ_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
local meta = KEYS[1]
local out = {}
out.exists = redis.call('EXISTS', meta) == 1
local flat = redis.call('HGETALL', meta)
local m = {}
for i = 1, #flat, 2 do m[flat[i]] = flat[i + 1] end
out.meta = m
out.epoch = tostring(hist_num(redis.call('GET', KEYS[2])))
out.lock = redis.call('EXISTS', spec.prefix .. 'lk') == 1
local lists = {}
out.intact = true
for i, ak in ipairs(spec.lists) do
  local list = spec.prefix .. 'a:' .. ak
  local items = redis.call('LRANGE', list, 0, -1)
  if #items ~= hist_num(m['n:' .. ak]) then out.intact = false end
  lists[i] = items
end
-- The lists, then each clause's summary fields (in the spec's order), as
-- bulk replies beside the head: never re-encoded as JSON.
local reply = {cjson.encode(out)}
for i = 1, #spec.lists do reply[i + 1] = lists[i] end
for j, s in ipairs(spec.sums) do
  local fields = {'_through', '_any'}
  for _, k in ipairs(s.ckeys) do fields[#fields + 1] = k end
  reply[#spec.lists + 1 + j] = redis.call('HMGET', spec.prefix .. 'sum:' .. s.cfp, unpack(fields))
end
return reply
"#;

const LOCK_RELEASE_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"#;

const SNAPSHOT_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
if redis.call('GET', spec.prefix .. 'lk') ~= spec.token then return 'lock' end
local meta = KEYS[1]
local out = {}
local flat = redis.call('HGETALL', meta)
local m = {}
for i = 1, #flat, 2 do m[flat[i]] = flat[i + 1] end
out.meta = m
out.lists = {}
if spec.lists then
  for _, ak in ipairs(redis.call('SMEMBERS', spec.prefix .. 'ak')) do
    out.lists[ak] = redis.call('LRANGE', spec.prefix .. 'a:' .. ak, 0, -1)
  end
end
out.sums = {}
for _, s in ipairs(spec.sums) do
  local key = spec.prefix .. 'sum:' .. s.cfp
  if s.all then
    local f = redis.call('HGETALL', key)
    local t = {}
    for i = 1, #f, 2 do t[f[i]] = f[i + 1] end
    out.sums[s.cfp] = t
  else
    local fields = {'_through', '_any'}
    for _, k in ipairs(s.ckeys) do fields[#fields + 1] = k end
    local vals = redis.call('HMGET', key, unpack(fields))
    local t = {}
    for i, f in ipairs(fields) do if vals[i] then t[f] = vals[i] end end
    out.sums[s.cfp] = t
  end
end
return cjson.encode(out)
"#;

const COMPACT_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
if redis.call('GET', spec.prefix .. 'lk') ~= spec.token then return 'lock' end
local meta = KEYS[1]
local dropped, bytes = 0, 0
for ak, seqs in pairs(spec.drop) do
  local gone = {}
  for _, s in ipairs(seqs) do gone[s] = true end
  local list = spec.prefix .. 'a:' .. ak
  local keep = {}
  local n = 0
  for _, item in ipairs(redis.call('LRANGE', list, 0, -1)) do
    local q = cjson.decode(item).q
    if gone[q] then
      dropped = dropped + 1
      bytes = bytes + #item
      n = n + 1
      redis.call('HDEL', spec.prefix .. 's', q)
    else
      keep[#keep + 1] = item
    end
  end
  redis.call('DEL', list)
  if #keep > 0 then
    for i = 1, #keep, 512 do
      redis.call('RPUSH', list, unpack(keep, i, math.min(i + 511, #keep)))
    end
  else
    redis.call('SREM', spec.prefix .. 'ak', ak)
  end
  redis.call('HINCRBY', meta, 'n:' .. ak, -n)
end
for cfp, fields in pairs(spec.sums) do
  local key = spec.prefix .. 'sum:' .. cfp
  for f, v in pairs(fields) do redis.call('HSET', key, f, v) end
  redis.call('SADD', spec.prefix .. 'sk', cfp)
end
redis.call('HINCRBY', meta, 'hot', -dropped)
redis.call('HINCRBY', meta, 'hot_bytes', -bytes)
redis.call('HINCRBY', meta, 'sum_bytes', spec.sum_delta)
redis.call('HSET', meta, 'compacted_through', spec.through)
redis.call('HINCRBY', meta, 'ver', 1)
hist_touch(spec.prefix, spec.ttl)
return 'compacted'
"#;

const LOAD_LUA: &str = r#"
local spec = cjson.decode(ARGV[1])
if redis.call('GET', spec.prefix .. 'lk') ~= spec.token then return 'lock' end
local meta = KEYS[1]
if spec.full then
  for _, ak in ipairs(redis.call('SMEMBERS', spec.prefix .. 'ak')) do
    redis.call('DEL', spec.prefix .. 'a:' .. ak)
  end
  for _, cfp in ipairs(redis.call('SMEMBERS', spec.prefix .. 'sk')) do
    redis.call('DEL', spec.prefix .. 'sum:' .. cfp)
  end
  redis.call('DEL', meta, spec.prefix .. 's', spec.prefix .. 'ak', spec.prefix .. 'sk')
  for k, v in pairs(spec.meta) do redis.call('HSET', meta, k, v) end
  for ak, items in pairs(spec.lists) do
    local list = spec.prefix .. 'a:' .. ak
    for i = 1, #items, 512 do
      redis.call('RPUSH', list, unpack(items, i, math.min(i + 511, #items)))
    end
    redis.call('SADD', spec.prefix .. 'ak', ak)
    redis.call('HSET', meta, 'n:' .. ak, #items)
    for _, item in ipairs(items) do
      local q = cjson.decode(item).q
      redis.call('HSET', spec.prefix .. 's', q, ak)
    end
  end
  for ak, v in pairs(spec.versions) do redis.call('HSET', meta, 'k:' .. ak, v) end
else
  if hist_num(redis.call('HGET', meta, 'compacted_through')) ~= spec.compacted_through then
    return 'moved'
  end
end
for cfp, fields in pairs(spec.sums) do
  local key = spec.prefix .. 'sum:' .. cfp
  redis.call('DEL', key)
  for f, v in pairs(fields) do redis.call('HSET', key, f, v) end
  redis.call('SADD', spec.prefix .. 'sk', cfp)
end
redis.call('HINCRBY', meta, 'sum_bytes', spec.sum_delta)
redis.call('HINCRBY', meta, 'ver', 1)
hist_touch(spec.prefix, spec.ttl)
return 'loaded'
"#;

fn script(main: &str) -> redis::Script {
    redis::Script::new(&format!("{HISTORY_LUA_FUNCTIONS}\n{main}"))
}

static APPEND_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(APPEND_MAIN));
static COMPLETE_ALL_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(COMPLETE_ALL_LUA));
static COMPLETE_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(COMPLETE_LUA));
static READ_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(READ_LUA));
static SNAPSHOT_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(SNAPSHOT_LUA));
static COMPACT_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(COMPACT_LUA));
static LOAD_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| script(LOAD_LUA));
static LOCK_RELEASE_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| redis::Script::new(LOCK_RELEASE_LUA));

/// The run's lock (compaction, rebuild, backfill), held until released or
/// for 10 s.
#[derive(Debug)]
pub struct Lock {
    key: String,
    token: String,
}

/// A lock is held for at most this long.
pub const LOCK_MS: u64 = 10_000;

/// What a step needs to read: the action lists its policies read and, per
/// applicable clause, the step's correlation keys.
#[derive(Debug, Clone, Default)]
pub struct ReadPlan {
    pub actions: Vec<String>,
    pub clauses: Vec<(ClauseFp, Kind, Vec<String>)>,
}

/// A read of the hot copy.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadOutcome {
    /// The history the step is judged on.
    Ready(RunHistory),
    /// The hot copy does not hold the run: rebuild it from the durable
    /// record; a step that starts its run judges on the empty history
    /// given, whose read set (every list at version 0) still makes its
    /// append fail when another step of the run appended first.
    Absent(RunHistory),
    /// These clauses' summaries are behind what was folded: backfill them.
    Behind(Vec<ClauseFp>),
    /// A rebuild or backfill holds the run's lock.
    Locked,
}

fn parse_list(v: &Value) -> Result<Vec<RunEvent>, HistoryError> {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .ok_or(DecodeError("list item"))
                    .and_then(decode_event)
                    .map_err(HistoryError::from)
            })
            .collect(),
        // An empty Lua table encodes as `{}`.
        Value::Object(m) if m.is_empty() => Ok(Vec::new()),
        _ => Err(DecodeError("list").into()),
    }
}

fn meta_num(m: &Value, k: &str) -> u64 {
    m.get(k)
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .map_or(0, |n| n.max(0) as u64)
}

/// The spec of one append (the standalone script's and the admission's
/// `DimKind::History`): the run's key prefix, the epoch and read set the
/// judgement used, the events split around their seq, the published limits
/// and the hard bound. `enforced`: an enforced policy applies to the step
/// (an admission that cannot reach the shared store then refuses it; one
/// only audit policies apply to proceeds unrecorded).
pub fn append_spec(run: &RunRef, plan: &AppendPlan, limits: Limits, enforced: bool) -> Value {
    let events: Vec<Value> = plan
        .events
        .iter()
        .map(|e| {
            let (pre, post) = encode_event_around_seq(e);
            json!({"ak": action_key(&e.action), "pre": pre, "post": post})
        })
        .collect();
    json!({
        "prefix": run.prefix(),
        "epoch": plan.epoch,
        "read": plan.read_set,
        "events": events,
        "max": limits.json(),
        "ttl": RUN_TTL_SECS,
        "policy_applies": plan.policy_applies,
        "enforced": enforced,
    })
}

/// What an append answered (the standalone script, or the admission's
/// history dimension, which answers the same shapes): `ok`, `epoch`,
/// `moved` with the events that moved the read set, `limit`, `backlog`.
pub fn parse_append_answer(
    strs: &[String],
    read_set: &BTreeMap<String, u32>,
) -> Result<Appended, HistoryError> {
    let num = |i: usize| strs.get(i).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    match strs.first().map(String::as_str) {
        Some("ok") => {
            let raise = num(4) as u8;
            if raise > 0 {
                metrics::counter!("brutor_run_history_level_total", "level" => raise.to_string())
                    .increment(1);
            }
            Ok(Appended::Stored {
                first_seq: num(1) as u32,
                compact_due: num(2) == 1,
                level: num(3) as u8,
                raise: (raise > 0).then_some(raise),
            })
        }
        Some("epoch") => Ok(Appended::EpochMoved { epoch: num(1) }),
        Some("moved") => {
            let compacted = num(1) as u32;
            let mut versions = BTreeMap::new();
            let mut events = Vec::new();
            let mut i = 2;
            while i + 2 < strs.len() {
                let ak = strs[i].clone();
                let ver: u32 = strs[i + 1].parse().unwrap_or(0);
                let items: Value =
                    serde_json::from_str(&strs[i + 2]).map_err(|_| DecodeError("moved items"))?;
                events.extend(parse_list(&items)?);
                versions.insert(ak, ver);
                i += 3;
            }
            // A moved list whose missing events were folded since the read
            // cannot be patched: read again.
            let reread = read_set.values().any(|v| compacted > *v);
            events.sort_by_key(|e| e.seq);
            Ok(Appended::Moved {
                events,
                versions,
                reread,
            })
        }
        Some("limit") => {
            let limit =
                Limit::parse(strs.get(1).map_or("", String::as_str)).ok_or(DecodeError("limit"))?;
            let raise = num(2) as u8;
            if raise > 0 {
                metrics::counter!("brutor_run_history_level_total", "level" => "100").increment(1);
            }
            Ok(Appended::Limit {
                limit,
                raise: (raise > 0).then_some(raise),
            })
        }
        Some("backlog") => Ok(Appended::Backlog),
        Some("unavailable") => Err(HistoryError::Unavailable(
            "the shared store holding the run's history cannot be reached".into(),
        )),
        _ => Err(HistoryError::Unavailable("unexpected append answer".into())),
    }
}

/// The hot copy of the runs' histories.
#[derive(Clone)]
pub struct HistoryStore {
    redis: crate::services::cache::usage_state::store::StoreConn,
    limits: Limits,
}

impl HistoryStore {
    /// The store with the published limits.
    pub fn new(redis: crate::services::cache::usage_state::store::StoreConn) -> Self {
        Self {
            redis,
            limits: Limits::published(),
        }
    }

    /// The store with other limits: tests only (a lowered limit reached in
    /// a few hundred steps).
    #[doc(hidden)]
    pub fn with_limits(
        redis: crate::services::cache::usage_state::store::StoreConn,
        limits: Limits,
    ) -> Self {
        Self { redis, limits }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    fn conn(&self) -> crate::services::cache::usage_state::store::StoreConn {
        self.redis.clone()
    }

    /// Append the events of `plan` (one step, or the model-emitted calls of
    /// one response) if nothing the judgement read moved and the published
    /// limits and the hard bound allow it. The append of an allowed step is
    /// a dimension of its admission; this standalone form is the refused or
    /// held step's, and the model calls'.
    pub async fn append(
        &self,
        run: &RunRef,
        epoch_key: &str,
        plan: &AppendPlan,
    ) -> Result<Appended, HistoryError> {
        let spec = append_spec(run, plan, self.limits, false);
        let answer: Vec<redis::Value> = APPEND_SCRIPT
            .key(run.meta_key())
            .key(epoch_key)
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .in_time()
            .await?;
        let strs: Vec<String> = answer
            .iter()
            .map(|v| redis::from_redis_value::<String>(v).unwrap_or_default())
            .collect();
        parse_append_answer(&strs, &plan.read_set)
    }

    /// Record a step's outcome in place, before its reply. A failure is
    /// counted and the event stays pending (fail closed); the caller still
    /// returns the reply.
    pub async fn complete(
        &self,
        mut step: StepEvent,
        finished: &RunEvent,
    ) -> Result<CompleteOutcome, HistoryError> {
        step.disarm();
        if finished.seq != step.event.seq || finished.action != step.event.action {
            return Err(HistoryError::Unavailable(
                "an outcome for another event".into(),
            ));
        }
        let spec = json!({
            "prefix": step.run.prefix(),
            "seq": finished.seq,
            "enc": encode_event(finished),
            "ttl": RUN_TTL_SECS,
        });
        let answer: Result<String, _> = COMPLETE_SCRIPT
            .key(step.run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .in_time()
            .await;
        match answer.as_deref() {
            Ok("completed") => Ok(CompleteOutcome::Completed),
            Ok("already_final") => Ok(CompleteOutcome::AlreadyFinal),
            Ok("not_hot") => Ok(CompleteOutcome::NotHot),
            Ok(_) => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                Err(HistoryError::Unavailable(
                    "unexpected complete answer".into(),
                ))
            }
            Err(e) => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                Err(HistoryError::Unavailable(e.to_string()))
            }
        }
    }

    /// The outcomes of several events of one run in one script, in order
    /// (an outbound delegation's step and its delegate event, awaited before
    /// the reply is relayed): a consuming call right after the reply, on any
    /// replica, sees both. Each `finished` must be the outcome of its own
    /// handle's event.
    pub async fn complete_all(
        &self,
        items: Vec<(StepEvent, RunEvent)>,
    ) -> Result<Vec<CompleteOutcome>, HistoryError> {
        // Answered here, as `complete` answers one: a write that fails is
        // logged by the caller and repaired from the rows, never reported
        // as a step left without its outcome when the handles drop.
        let items: Vec<(StepEvent, RunEvent)> = items
            .into_iter()
            .map(|(mut step, finished)| {
                step.disarm();
                (step, finished)
            })
            .collect();
        let Some((first, _)) = items.first() else {
            return Ok(Vec::new());
        };
        let run = first.run.clone();
        let mut specs = Vec::with_capacity(items.len());
        for (step, finished) in &items {
            if step.run != run
                || finished.seq != step.event.seq
                || finished.action != step.event.action
                || finished.provenance != step.event.provenance
            {
                return Err(HistoryError::Unavailable(
                    "an outcome for another event".into(),
                ));
            }
            specs.push(json!({"seq": finished.seq, "enc": encode_event(finished)}));
        }
        let spec = json!({"prefix": run.prefix(), "items": specs, "ttl": RUN_TTL_SECS});
        let answer: Result<String, _> = COMPLETE_ALL_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .in_time()
            .await;
        let parsed: Option<Vec<CompleteOutcome>> = answer
            .as_deref()
            .ok()
            .and_then(|a| serde_json::from_str::<Vec<String>>(a).ok())
            .and_then(|l| {
                l.iter()
                    .map(|a| match a.as_str() {
                        "completed" => Some(CompleteOutcome::Completed),
                        "already_final" => Some(CompleteOutcome::AlreadyFinal),
                        "not_hot" => Some(CompleteOutcome::NotHot),
                        _ => None,
                    })
                    .collect()
            })
            .filter(|l: &Vec<CompleteOutcome>| l.len() == items.len());
        match parsed {
            Some(l) => Ok(l),
            None => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                Err(HistoryError::Unavailable(match answer {
                    Err(e) => e.to_string(),
                    Ok(_) => "unexpected complete answer".into(),
                }))
            }
        }
    }

    /// Record the outcome of a step whose result arrives in a later request
    /// than its decision (a host's tool call, reported after it ran), by the
    /// event's place in its run: `(run, seq)`. Only an event the host
    /// reported can be completed this way, and only with an outcome of the
    /// same action: the stored event's provenance must be `host_reported`
    /// and its action `finished.action`, or nothing is written and the
    /// answer is an error (fail closed). A gateway-observed step is
    /// completed only through the [`StepEvent`] its own request holds.
    pub async fn complete_reported(
        &self,
        run: &RunRef,
        finished: &RunEvent,
    ) -> Result<CompleteOutcome, HistoryError> {
        if finished.provenance != Provenance::HostReported {
            return Err(HistoryError::Unavailable(
                "only a host-reported event is completed by its place in the run".into(),
            ));
        }
        let spec = json!({
            "prefix": run.prefix(),
            "seq": finished.seq,
            "enc": encode_event(finished),
            "ttl": RUN_TTL_SECS,
            "ak": action_key(&finished.action),
            "v": Provenance::HostReported.as_str(),
        });
        let answer: Result<String, _> = COMPLETE_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .in_time()
            .await;
        match answer.as_deref() {
            Ok("completed") => Ok(CompleteOutcome::Completed),
            Ok("already_final") => Ok(CompleteOutcome::AlreadyFinal),
            Ok("not_hot") => Ok(CompleteOutcome::NotHot),
            Ok("other_action") => Err(HistoryError::Unavailable(
                "the event at this place in the run is of another action".into(),
            )),
            Ok("not_reported") => Err(HistoryError::Unavailable(
                "the event at this place in the run was not reported by a host".into(),
            )),
            Ok(_) => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                Err(HistoryError::Unavailable(
                    "unexpected complete answer".into(),
                ))
            }
            Err(e) => {
                metrics::counter!("brutor_run_history_write_failed_total").increment(1);
                Err(HistoryError::Unavailable(e.to_string()))
            }
        }
    }

    /// One round trip: the hot lists of `plan.actions` and, per clause, its
    /// `_through`, `_any` and the step's keys.
    pub async fn read(
        &self,
        run: &RunRef,
        epoch_key: &str,
        plan: &ReadPlan,
    ) -> Result<ReadOutcome, HistoryError> {
        let lists: Vec<String> = plan.actions.iter().map(|a| action_key(a)).collect();
        let spec = json!({
            "prefix": run.prefix(),
            "lists": lists,
            "sums": plan.clauses.iter().map(|(cfp, _, ck)| json!({"cfp": cfp, "ckeys": ck})).collect::<Vec<_>>(),
        });
        let reply: Vec<redis::Value> = READ_SCRIPT
            .key(run.meta_key())
            .key(epoch_key)
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .in_time()
            .await?;
        let raw: String = reply
            .first()
            .map(redis::from_redis_value::<String>)
            .transpose()?
            .ok_or(DecodeError("read"))?;
        let v: Value = serde_json::from_str(&raw).map_err(|_| DecodeError("read"))?;
        if v["lock"] == Value::Bool(true) && v["exists"] != Value::Bool(true) {
            return Ok(ReadOutcome::Locked);
        }
        let empty = || RunHistory {
            read_set: lists.iter().map(|ak| (ak.clone(), 0)).collect(),
            epoch: v["epoch"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            ..RunHistory::default()
        };
        if v["exists"] != Value::Bool(true) {
            return Ok(ReadOutcome::Absent(empty()));
        }
        if v["intact"] != Value::Bool(true) {
            // A list shorter or longer than the run recorded (evicted, or
            // written outside the scripts): the hot copy cannot be trusted.
            return Ok(ReadOutcome::Absent(empty()));
        }
        let meta = &v["meta"];
        let compacted_through = meta_num(meta, "compacted_through") as u32;
        let mut hot = Vec::new();
        let mut read_set = BTreeMap::new();
        for (i, ak) in lists.iter().enumerate() {
            let items: Vec<String> = match reply.get(i + 1) {
                Some(r) => redis::from_redis_value(r)?,
                None => return Err(DecodeError("read lists").into()),
            };
            for item in &items {
                hot.push(decode_event(item)?);
            }
            read_set.insert(ak.clone(), meta_num(meta, &format!("k:{ak}")) as u32);
        }
        hot.sort_by_key(|e| e.seq);
        let mut summaries = BTreeMap::new();
        let mut behind = Vec::new();
        for (j, (cfp, kind, ckeys)) in plan.clauses.iter().enumerate() {
            let vals: Vec<Option<String>> = match reply.get(lists.len() + 1 + j) {
                Some(r) => redis::from_redis_value(r)?,
                None => return Err(DecodeError("read summaries").into()),
            };
            let field = |i: usize| vals.get(i).and_then(Option::as_deref);
            let through: u32 = field(0).and_then(|s| s.parse().ok()).unwrap_or(0);
            if through < compacted_through {
                behind.push(cfp.clone());
                continue;
            }
            let any = match field(1) {
                Some(s) => ClauseSummary::decode_any(*kind, s)?,
                None => AnyFlags::default(),
            };
            let mut entries = Vec::new();
            let mut rid_kv = Vec::new();
            for (i, k) in ckeys.iter().enumerate() {
                let Some(raw) = field(i + 2) else { continue };
                if k == RID_KV_FIELD {
                    // A `consumes` clause's key versions ride as one of its keys.
                    rid_kv = ClauseSummary::decode_rid_kv(raw)?;
                    continue;
                }
                entries.push((k.clone(), Entry::decode(*kind, raw)?));
            }
            summaries.insert(
                cfp.clone(),
                ClauseRead {
                    kind: *kind,
                    through,
                    any,
                    entries,
                    rid_kv,
                },
            );
        }
        if !behind.is_empty() {
            return Ok(ReadOutcome::Behind(behind));
        }
        Ok(ReadOutcome::Ready(RunHistory {
            hot,
            summaries,
            compacted_through,
            read_set,
            epoch: v["epoch"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            level: meta_num(meta, "level") as u8,
            incomplete: meta_num(meta, "incomplete") == 1,
        }))
    }

    /// Take the run's lock, or `None` while another holder has it.
    pub async fn lock(&self, run: &RunRef) -> Result<Option<Lock>, HistoryError> {
        let token = ulid::Ulid::new().to_string();
        let set: Option<String> = redis::cmd("SET")
            .arg(run.lock_key())
            .arg(&token)
            .arg("NX")
            .arg("PX")
            .arg(LOCK_MS)
            .query_async(&mut self.conn())
            .in_time()
            .await?;
        Ok(set.map(|_| Lock {
            key: run.lock_key(),
            token,
        }))
    }

    /// Release the lock (only if still ours).
    pub async fn unlock(&self, lock: Lock) -> Result<(), HistoryError> {
        let _: i64 = LOCK_RELEASE_SCRIPT
            .key(&lock.key)
            .arg(&lock.token)
            .invoke_async(&mut self.conn())
            .in_time()
            .await?;
        Ok(())
    }

    /// The run's events, all of them, under the lock: what a compaction
    /// reads (with the clauses' summary fields it asks for).
    async fn snapshot(
        &self,
        run: &RunRef,
        lock: &Lock,
        sums: &[Value],
        with_lists: bool,
    ) -> Result<Option<Value>, HistoryError> {
        let spec =
            json!({"prefix": run.prefix(), "token": lock.token, "sums": sums, "lists": with_lists});
        let raw: String = SNAPSHOT_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .bulk_in_time()
            .await?;
        if raw == "lock" {
            return Ok(None);
        }
        Ok(Some(
            serde_json::from_str(&raw).map_err(|_| DecodeError("snapshot"))?,
        ))
    }

    /// One compaction pass, off the reply path: under the lock, fold the
    /// oldest final events beyond the window (at most [`COMPACT_BATCH`])
    /// into the summaries of every clause of the current set that is up to
    /// date, and drop them from the hot lists. A clause that is behind is
    /// left for its backfill. Returns the number of events folded (0 when
    /// nothing was due or the lock was held).
    pub async fn compact(
        &self,
        run: &RunRef,
        clauses: &[&CompiledPolicy],
        now_ms: i64,
    ) -> Result<usize, HistoryError> {
        let Some(lock) = self.lock(run).await? else {
            return Ok(0);
        };
        let out = self.compact_locked(run, &lock, clauses, now_ms).await;
        self.unlock(lock).await?;
        out
    }

    async fn compact_locked(
        &self,
        run: &RunRef,
        lock: &Lock,
        clauses: &[&CompiledPolicy],
        now_ms: i64,
    ) -> Result<usize, HistoryError> {
        let heads: Vec<Value> = clauses
            .iter()
            .map(|p| json!({"cfp": p.cfp, "ckeys": Vec::<String>::new()}))
            .collect();
        let Some(snap) = self.snapshot(run, lock, &heads, true).await? else {
            return Ok(0);
        };
        let meta = &snap["meta"];
        let compacted = meta_num(meta, "compacted_through") as u32;
        // Each hot event with its stored length (the window's measure).
        let mut all: Vec<(RunEvent, u64)> = Vec::new();
        if let Some(lists) = snap["lists"].as_object() {
            for items in lists.values() {
                for item in items.as_array().map(Vec::as_slice).unwrap_or_default() {
                    let raw = item.as_str().ok_or(DecodeError("list item"))?;
                    all.push((decode_event(raw)?, raw.len() as u64));
                }
            }
        }
        all.sort_by_key(|(e, _)| e.seq);
        let hot_n = all.len();
        let hot_bytes: u64 = all.iter().map(|(_, b)| b).sum();
        // The oldest final events, until the window holds the rest.
        let mut fold_set = Vec::new();
        let (mut n_left, mut b_left) = (hot_n, hot_bytes);
        for (e, b) in &all {
            if fold_set.len() >= COMPACT_BATCH {
                break;
            }
            if n_left <= self.limits.window_events as usize && b_left <= self.limits.window_bytes {
                break;
            }
            if e.state != State::Final {
                continue;
            }
            n_left -= 1;
            b_left -= b;
            fold_set.push(e.clone());
        }
        if fold_set.is_empty() {
            return Ok(0);
        }
        let through = fold_set
            .iter()
            .map(|e| e.seq)
            .max()
            .unwrap_or(0)
            .max(compacted);
        // The clauses up to date at `compacted`, and the summary fields their
        // folds touch.
        let mut current: Vec<&CompiledPolicy> = Vec::new();
        let mut wanted = Vec::new();
        // Each folded event's key under each distinct correlation, once:
        // clauses with the same pairs share it.
        let mut by_pairs: Vec<(Vec<Pair>, Vec<Option<String>>)> = Vec::new();
        let mut keys_of = |pairs: &[Pair]| -> Vec<Option<String>> {
            if let Some((_, k)) = by_pairs.iter().find(|(p, _)| p.as_slice() == pairs) {
                return k.clone();
            }
            let k: Vec<Option<String>> = fold_set.iter().map(|e| pairs_ckey(e, pairs)).collect();
            by_pairs.push((pairs.to_vec(), k.clone()));
            k
        };
        for p in clauses {
            let head = &snap["sums"][&p.cfp];
            let t: u32 = head
                .get("_through")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if t != compacted {
                continue;
            }
            current.push(p);
            let reset_all = p.invalidated_by.as_ref().is_some_and(|ib| {
                ib.pairs.is_empty() && fold_set.iter().any(|e| e.action == ib.action)
            });
            let mut ckeys: BTreeSet<String> = BTreeSet::new();
            if p.capped.is_some() || p.consumes.is_some() {
                // The capped kinds and `consumes` key their own sides (and
                // records).
                for e in &fold_set {
                    ckeys.extend(fold_ckeys(p, e));
                }
            } else {
                ckeys.extend(keys_of(&p.event.pairs).into_iter().flatten());
                if let Some(ib) = &p.invalidated_by {
                    ckeys.extend(keys_of(&ib.pairs).into_iter().flatten());
                }
            }
            if p.kind == Kind::Consumes {
                ckeys.insert(RID_KV_FIELD.to_owned());
            }
            wanted.push(json!({"cfp": p.cfp, "all": reset_all, "ckeys": ckeys}));
        }
        let fields = self
            .snapshot(run, lock, &wanted, false)
            .await?
            .ok_or(HistoryError::Rebuilding { lost_row: false })?;
        let mut sums = Map::new();
        let mut sum_delta: i64 = 0;
        let mut summaries = Vec::with_capacity(current.len());
        for p in &current {
            summaries.push(summary_from_fields(p.kind, &fields["sums"][&p.cfp])?);
        }
        let befores: Vec<i64> = summaries.iter().map(|s| s.bytes() as i64).collect();
        {
            let mut clauses: Vec<(&CompiledPolicy, &str, &mut ClauseSummary)> = current
                .iter()
                .zip(summaries.iter_mut())
                .map(|(p, s)| (*p, p.ai_system_id.as_str(), s))
                .collect();
            fold_clauses(&mut clauses, &fold_set, now_ms)
                .map_err(|e| HistoryError::Unavailable(e.to_string()))?;
        }
        for ((p, mut s), before) in current.iter().zip(summaries).zip(befores) {
            s.through = through;
            // Encoded once: the fields written and the bytes they keep.
            let fields = s.fields();
            sum_delta += fields_bytes(&fields) as i64 - before;
            sums.insert(
                p.cfp.clone(),
                Value::Object(
                    fields
                        .into_iter()
                        .map(|(k, v)| (k, Value::from(v)))
                        .collect(),
                ),
            );
        }
        let mut drop: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for e in &fold_set {
            drop.entry(action_key(&e.action)).or_default().push(e.seq);
        }
        let spec = json!({
            "prefix": run.prefix(), "token": lock.token, "drop": drop, "sums": sums,
            "sum_delta": sum_delta, "through": through, "ttl": RUN_TTL_SECS,
        });
        let answer: String = COMPACT_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .bulk_in_time()
            .await?;
        if answer != "compacted" {
            return Ok(0);
        }
        Ok(fold_set.len())
    }

    /// Rebuild the hot copy of a run from its durable rows (`rows`, every
    /// row of the run in seq order) under `lock`: the newest events (and
    /// every pending one) whole, the rest folded into the summaries of
    /// `clauses`. `incomplete` marks a run whose lost rows could not be
    /// ruled out.
    pub async fn load_rebuilt(
        &self,
        run: &RunRef,
        lock: &Lock,
        events: &[RunEvent],
        clauses: &[&CompiledPolicy],
        incomplete: bool,
        now_ms: i64,
    ) -> Result<(), HistoryError> {
        let lens = encoded_lens(events);
        let (hot, folded) = split_for_window_sized(events, &lens, self.limits);
        let compacted_through = folded.iter().map(|e| e.seq).max().unwrap_or(0);
        let mut sums = Map::new();
        let mut sum_bytes: u64 = 0;
        let mut summaries: Vec<ClauseSummary> = clauses
            .iter()
            .map(|p| ClauseSummary::empty(p.kind))
            .collect();
        {
            let mut all: Vec<(&CompiledPolicy, &str, &mut ClauseSummary)> = clauses
                .iter()
                .zip(summaries.iter_mut())
                .map(|(p, s)| (*p, p.ai_system_id.as_str(), s))
                .collect();
            fold_clauses(&mut all, folded.iter().copied(), now_ms)
                .map_err(|e| HistoryError::Unavailable(e.to_string()))?;
        }
        for (p, mut s) in clauses.iter().zip(summaries) {
            s.through = compacted_through;
            // Encoded once: the fields written and the bytes they keep.
            let fields = s.fields();
            sum_bytes += fields_bytes(&fields);
            sums.insert(
                p.cfp.clone(),
                Value::Object(
                    fields
                        .into_iter()
                        .map(|(k, v)| (k, Value::from(v)))
                        .collect(),
                ),
            );
        }
        let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
        // Each list's version: the seq of its action's last event (in the
        // events' order), its key made once per action.
        let mut last: std::collections::HashMap<&str, (usize, u32)> =
            std::collections::HashMap::new();
        for (i, e) in events.iter().enumerate() {
            last.insert(e.action.as_str(), (i, e.seq));
        }
        let mut by_last: Vec<(&str, (usize, u32))> = last.into_iter().collect();
        by_last.sort_by_key(|(_, (i, _))| *i);
        let mut versions: BTreeMap<String, u32> = BTreeMap::new();
        for (action, (_, seq)) in by_last {
            versions.insert(action_key(action), seq);
        }
        let mut hot_bytes = 0u64;
        for e in &hot {
            let enc = encode_event(e);
            hot_bytes += enc.len() as u64;
            lists.entry(action_key(&e.action)).or_default().push(enc);
        }
        let seq = events.iter().map(|e| e.seq).max().unwrap_or(0);
        let total: u64 = lens.iter().sum();
        let lim = self.limits;
        let alert = |v: u64, max: u64| v * 100 >= max * ALERT_PERCENT;
        let level = if u64::from(seq) >= u64::from(lim.max_events) || total >= lim.max_bytes {
            100
        } else if alert(u64::from(seq), u64::from(lim.max_events))
            || alert(total, lim.max_bytes)
            || alert(sum_bytes, lim.max_summary_bytes)
        {
            80
        } else {
            0
        };
        let meta = json!({
            "seq": seq, "total_bytes": total, "hot": hot.len(), "hot_bytes": hot_bytes,
            "sum_bytes": 0, "compacted_through": compacted_through, "level": level,
            "incomplete": u8::from(incomplete), "ver": 1,
        });
        let spec = json!({
            "prefix": run.prefix(), "token": lock.token, "full": true, "meta": meta,
            "lists": lists, "versions": versions, "sums": sums, "sum_delta": sum_bytes,
            "ttl": RUN_TTL_SECS,
        });
        let answer: String = LOAD_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .bulk_in_time()
            .await?;
        match answer.as_str() {
            "loaded" => Ok(()),
            _ => Err(HistoryError::Rebuilding { lost_row: false }),
        }
    }

    /// Load one clause's backfilled summary under `lock`, if nothing was
    /// folded meanwhile.
    pub async fn load_backfilled(
        &self,
        run: &RunRef,
        lock: &Lock,
        cfp: &str,
        summary: &ClauseSummary,
        compacted_through: u32,
    ) -> Result<bool, HistoryError> {
        let mut sums = Map::new();
        sums.insert(
            cfp.to_owned(),
            Value::Object(
                summary
                    .fields()
                    .into_iter()
                    .map(|(k, v)| (k, Value::from(v)))
                    .collect(),
            ),
        );
        let spec = json!({
            "prefix": run.prefix(), "token": lock.token, "full": false, "sums": sums,
            "compacted_through": compacted_through, "sum_delta": summary.bytes(),
            "ttl": RUN_TTL_SECS,
        });
        let answer: String = LOAD_SCRIPT
            .key(run.meta_key())
            .arg(spec.to_string())
            .invoke_async(&mut self.conn())
            .bulk_in_time()
            .await?;
        Ok(answer == "loaded")
    }

    /// Rebuild the run's hot copy from `run_event_facts`: under the lock,
    /// every row in seq order, the lost-row check against the set's named
    /// patterns and the actions its clauses read, then [`Self::load_rebuilt`].
    pub async fn rebuild(
        &self,
        pool: &sqlx::PgPool,
        run: &RunRef,
        clauses: &[&CompiledPolicy],
        named: &[NamedPattern],
        now_ms: i64,
    ) -> Result<(), HistoryError> {
        let Some(lock) = self.lock(run).await? else {
            return Err(HistoryError::Rebuilding { lost_row: false });
        };
        let out = self
            .rebuild_locked(pool, run, &lock, clauses, named, now_ms)
            .await;
        self.unlock(lock).await?;
        out
    }

    async fn rebuild_locked(
        &self,
        pool: &sqlx::PgPool,
        run: &RunRef,
        lock: &Lock,
        clauses: &[&CompiledPolicy],
        named: &[NamedPattern],
        now_ms: i64,
    ) -> Result<(), HistoryError> {
        use crate::services::run_history_durable as durable;
        let rows = durable::load_events(pool, &run.tenant_id, &run.root_task_id).await?;
        let positions: Vec<RowAt> = rows
            .iter()
            .map(|(seq, decided_at_ms, _)| RowAt {
                seq: (*seq).max(0) as u32,
                decided_at_ms: *decided_at_ms,
            })
            .collect();
        let reads: BTreeSet<&str> = clauses.iter().flat_map(|p| p.reads()).collect();
        let reads: Vec<&str> = reads.into_iter().collect();
        let (_, verdict) = gap_check(&positions, named, &reads, now_ms, None);
        let incomplete = match verdict {
            GapVerdict::Harmless => false,
            GapVerdict::Wait => return Err(HistoryError::Rebuilding { lost_row: true }),
            GapVerdict::Incomplete => true,
        };
        // `gap_check` reports the empty run itself (`empty_run`, a wait).
        let events: Vec<RunEvent> = rows.into_iter().map(|(_, _, e)| e).collect();
        self.load_rebuilt(run, lock, &events, clauses, incomplete, now_ms)
            .await?;
        if incomplete {
            return Err(HistoryError::Incomplete);
        }
        Ok(())
    }

    /// Backfill the summaries of `behind` (clauses whose `_through` is below
    /// what was folded): under the lock, the lost-row check over the folded
    /// range, then each clause folded from its actions' durable rows. A
    /// folded row the durable record still shows pending (its outcome row
    /// not written yet) cannot be summarised: the run is rebuilt instead,
    /// which keeps it hot.
    pub async fn backfill(
        &self,
        pool: &sqlx::PgPool,
        run: &RunRef,
        all_clauses: &[&CompiledPolicy],
        behind: &[ClauseFp],
        named: &[NamedPattern],
        now_ms: i64,
    ) -> Result<(), HistoryError> {
        use crate::services::run_history_durable as durable;
        let Some(lock) = self.lock(run).await? else {
            return Err(HistoryError::Rebuilding { lost_row: false });
        };
        let result: Result<bool, HistoryError> = async {
            let heads: Vec<Value> = behind
                .iter()
                .map(|cfp| json!({"cfp": cfp, "ckeys": Vec::<String>::new()}))
                .collect();
            let snap = self
                .snapshot(run, &lock, &heads, true)
                .await?
                .ok_or(HistoryError::Rebuilding { lost_row: false })?;
            let compacted = meta_num(&snap["meta"], "compacted_through") as u32;
            let mut hot_seqs = BTreeSet::new();
            if let Some(lists) = snap["lists"].as_object() {
                for items in lists.values() {
                    hot_seqs.extend(parse_list(items)?.iter().map(|e| e.seq));
                }
            }
            for cfp in behind {
                let Some(p) = all_clauses.iter().find(|p| &p.cfp == cfp) else {
                    continue;
                };
                let head = &snap["sums"][cfp];
                let through: u32 = head
                    .get("_through")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let mut s = match head.get("_any") {
                    Some(_) => {
                        let all = self
                            .snapshot(
                                run,
                                &lock,
                                &[json!({"cfp": cfp, "all": true, "ckeys": []})],
                                false,
                            )
                            .await?
                            .ok_or(HistoryError::Rebuilding { lost_row: false })?;
                        summary_from_fields(p.kind, &all["sums"][cfp])?
                    }
                    None => ClauseSummary::empty(p.kind),
                };
                let positions = durable::row_positions(
                    pool,
                    &run.tenant_id,
                    &run.root_task_id,
                    through,
                    compacted,
                )
                .await?;
                let reads = p.reads();
                let (_, verdict) = gap_check(
                    &positions,
                    named,
                    &reads,
                    now_ms,
                    Some((through + 1, compacted)),
                );
                match verdict {
                    GapVerdict::Harmless => {}
                    GapVerdict::Wait => return Err(HistoryError::Rebuilding { lost_row: true }),
                    GapVerdict::Incomplete => return Err(HistoryError::Incomplete),
                }
                let actions: Vec<String> = reads.iter().map(|a| (*a).to_owned()).collect();
                let rows = durable::load_rows(
                    pool,
                    &run.tenant_id,
                    &run.root_task_id,
                    Some(&actions),
                    through,
                    compacted,
                )
                .await?;
                let mut events = Vec::new();
                for r in &rows {
                    let e = r.to_event()?;
                    if hot_seqs.contains(&e.seq) {
                        continue;
                    }
                    if e.state != State::Final {
                        return Ok(false);
                    }
                    events.push(e);
                }
                fold(p, &p.ai_system_id, &mut s, &events, now_ms)
                    .map_err(|e| HistoryError::Unavailable(e.to_string()))?;
                s.through = compacted;
                if !self.load_backfilled(run, &lock, cfp, &s, compacted).await? {
                    return Err(HistoryError::Rebuilding { lost_row: false });
                }
            }
            Ok(true)
        }
        .await;
        let result = match result {
            Ok(false) => {
                self.rebuild_locked(pool, run, &lock, all_clauses, named, now_ms)
                    .await
            }
            Ok(true) => Ok(()),
            Err(e) => Err(e),
        };
        self.unlock(lock).await?;
        result
    }
}

/// Every call the run history makes to the shared store is bounded: a store
/// that does not answer is an error the caller handles (a step refused, an
/// outcome left pending and repaired later), never a request that hangs.
trait InTime<T>: std::future::Future<Output = Result<T, redis::RedisError>> + Sized {
    /// Within the store's deadline (`usage_state::store::STORE_DEADLINE`).
    fn in_time(self) -> impl std::future::Future<Output = Result<T, redis::RedisError>> {
        crate::services::cache::usage_state::store::within_deadline(self)
    }

    /// Within [`BULK_DEADLINE`]: a rebuild, backfill or compaction script
    /// that moves up to a whole window of events.
    fn bulk_in_time(self) -> impl std::future::Future<Output = Result<T, redis::RedisError>> {
        async move {
            match tokio::time::timeout(BULK_DEADLINE, self).await {
                Ok(r) => r,
                Err(_) => Err(redis::RedisError::from((
                    redis::ErrorKind::IoError,
                    "the run history's store did not answer in time",
                ))),
            }
        }
    }
}

impl<T, F: std::future::Future<Output = Result<T, redis::RedisError>>> InTime<T> for F {}

/// The bound of a bulk run-history script.
const BULK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// How [`read`] treats a hot copy that cannot answer as it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    /// The step's judgement: a missing hot copy is rebuilt from the durable
    /// record and summaries behind what was folded are backfilled, then read
    /// again.
    Repair,
    /// An evaluation of the step (`action_gate::GateEffect::Evaluate`): the
    /// hot copy as it stands, never rebuilt, backfilled or locked. A copy
    /// that cannot answer is [`HistoryError::Unavailable`] (the evaluation
    /// reports `history_unavailable`), except a run the hot copy does not
    /// hold for a step that starts it: its history is the empty one.
    HotOnly,
}

/// What [`read`] needs besides the store: the step's read plan and, for a
/// repair, what a rebuild or backfill folds.
pub struct ReadRequest<'a> {
    pub run: &'a RunRef,
    pub epoch_key: &'a str,
    pub plan: &'a ReadPlan,
    /// The durable record a repair rebuilds from.
    pub pool: &'a sqlx::PgPool,
    /// Every clause of the system's policy set (a rebuild folds them all).
    pub clauses: &'a [&'a CompiledPolicy],
    pub named: &'a [NamedPattern],
    pub now_ms: i64,
    /// The step starts its run: a run the hot copy does not hold has the
    /// empty history.
    pub starts_run: bool,
}

/// The rounds of repair a [`ReadMode::Repair`] read takes before it gives
/// up: a rebuild, then a backfill of what moved meanwhile.
const READ_REPAIRS: usize = 2;

/// Read the history a step is judged on: one round trip on a hot copy that
/// answers ([`HistoryStore::read`]); otherwise what `mode` says.
pub async fn read(
    store: &HistoryStore,
    req: ReadRequest<'_>,
    mode: ReadMode,
) -> Result<RunHistory, HistoryError> {
    let mut repairs = 0;
    loop {
        match (store.read(req.run, req.epoch_key, req.plan).await?, mode) {
            (ReadOutcome::Ready(mut history), ReadMode::Repair) => {
                // A long-pending event whose outcome reached only the
                // database is completed from its durable row.
                store
                    .repair_pending(req.pool, req.run, &mut history, req.now_ms)
                    .await;
                return Ok(history);
            }
            // An evaluation writes nothing: the copy as it stands.
            (ReadOutcome::Ready(history), ReadMode::HotOnly) => return Ok(history),
            (ReadOutcome::Absent(empty), ReadMode::HotOnly) if req.starts_run => return Ok(empty),
            (miss, ReadMode::HotOnly) => {
                return Err(HistoryError::Unavailable(format!(
                    "the hot copy cannot answer as it stands ({}), and this read repairs nothing",
                    miss.as_str()
                )));
            }
            (_, ReadMode::Repair) if repairs == READ_REPAIRS => {
                return Err(HistoryError::Rebuilding { lost_row: false });
            }
            (ReadOutcome::Absent(_), ReadMode::Repair) => {
                store
                    .rebuild(req.pool, req.run, req.clauses, req.named, req.now_ms)
                    .await?;
            }
            (ReadOutcome::Behind(behind), ReadMode::Repair) => {
                store
                    .backfill(
                        req.pool,
                        req.run,
                        req.clauses,
                        &behind,
                        req.named,
                        req.now_ms,
                    )
                    .await?;
            }
            (ReadOutcome::Locked, ReadMode::Repair) => {
                return Err(HistoryError::Rebuilding { lost_row: false });
            }
        }
        repairs += 1;
    }
}

impl ReadOutcome {
    /// The outcome's name, for a log or an error.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReadOutcome::Ready(_) => "ready",
            ReadOutcome::Absent(_) => "absent",
            ReadOutcome::Behind(_) => "summaries behind",
            ReadOutcome::Locked => "being rebuilt",
        }
    }
}

/// The hot window of a whole history: the newest events within the window
/// sizes, plus every pending event whatever its age; the rest (final) is
/// folded.
pub fn split_for_window(events: &[RunEvent], limits: Limits) -> (Vec<&RunEvent>, Vec<&RunEvent>) {
    let lens: Vec<u64> = events
        .iter()
        .map(|e| encode_event(e).len() as u64)
        .collect();
    split_for_window_sized(events, &lens, limits)
}

/// [`split_for_window`] with each event's encoded length given.
fn split_for_window_sized<'e>(
    events: &'e [RunEvent],
    lens: &[u64],
    limits: Limits,
) -> (Vec<&'e RunEvent>, Vec<&'e RunEvent>) {
    let mut sorted: Vec<(&RunEvent, u64)> = events.iter().zip(lens.iter().copied()).collect();
    sorted.sort_by_key(|(e, _)| std::cmp::Reverse(e.seq));
    let (mut n, mut bytes) = (0u32, 0u64);
    let mut hot = Vec::new();
    let mut folded = Vec::new();
    let mut window_full = false;
    for (e, b) in sorted {
        if !window_full && n < limits.window_events && bytes + b <= limits.window_bytes {
            n += 1;
            bytes += b;
            hot.push(e);
            continue;
        }
        window_full = true;
        if e.state == State::Final {
            folded.push(e);
        } else {
            hot.push(e);
        }
    }
    hot.sort_by_key(|e| e.seq);
    folded.sort_by_key(|e| e.seq);
    (hot, folded)
}

fn summary_from_fields(kind: Kind, fields: &Value) -> Result<ClauseSummary, HistoryError> {
    let mut s = ClauseSummary::empty(kind);
    let Some(obj) = fields.as_object() else {
        return Ok(s);
    };
    for (k, v) in obj {
        let v = v.as_str().ok_or(DecodeError("summary field"))?;
        match k.as_str() {
            "_through" => s.through = v.parse().map_err(|_| DecodeError("_through"))?,
            "_any" => s.any = ClauseSummary::decode_any(kind, v)?,
            RID_KV_FIELD if kind == Kind::Consumes => s.rid_kv = ClauseSummary::decode_rid_kv(v)?,
            key => {
                s.entries.insert(key.to_owned(), Entry::decode(kind, v)?);
            }
        }
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// The reply path: every surface completes its step's event here
// ---------------------------------------------------------------------------

/// What a surface relayed for one dispatched step.
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    pub surface: Surface,
    /// The replies, in the order relayed ([`outcome`]).
    pub replies: &'a [Reply<'a>],
    /// The source the step's facts may come from: `None` for a source no
    /// operator vouched for (its result yields `untrusted`, never facts).
    pub source: Option<&'a crate::services::run_facts::TrustedSource>,
    /// The result the facts are read from: MCP the JSON-RPC response, a
    /// skill `{"status", "output"}`, A2A the terminal task ([`Relayed`]).
    pub result: crate::services::run_facts::Relayed<'a>,
    /// A2A: the task the reply names; an event whose task is not terminal
    /// yet is parked under it.
    pub task_id: Option<&'a str>,
}

impl<'a> Answer<'a> {
    /// A step that failed before or at its dispatch (transport failure, a
    /// guardrail blocked the result, the durable decision write failed): an
    /// `error` with no facts, on every surface.
    pub fn failed() -> Self {
        Answer {
            // A failure is `error` on the request/response surfaces.
            surface: Surface::Mcp,
            replies: &[Reply::Failed],
            source: None,
            result: crate::services::run_facts::Relayed::NotJson,
            task_id: None,
        }
    }
}

/// The facts of a final outcome, from the step's trusted source and its
/// AI System's extractor for the action and phase.
fn facts_of(
    step: &StepEvent,
    outcome: &Outcome,
    answer: &Answer<'_>,
) -> (crate::services::run_facts::Extracted, Option<String>) {
    use crate::services::run_facts::{self, Extracted, ExtractorPhase};
    let phase = match (outcome.state, outcome.phase) {
        (State::Final, Phase::Response) => ExtractorPhase::Response,
        (State::Final, Phase::Error) => ExtractorPhase::Error,
        _ => return (Extracted::none(), None),
    };
    let Some(ctx) = step.ctx() else {
        return (Extracted::none(), None);
    };
    let extracted = run_facts::extract_for(
        answer.source,
        ctx.set.extractor(&step.event.action, phase),
        phase,
        answer.result,
        &ctx.keys,
    );
    let kid = run_facts::hmac_kid(&extracted.facts, &ctx.keys);
    (extracted, kid)
}

/// Complete a dispatched step's event with what its surface relayed,
/// before the reply is returned (O3): its outcome, its facts, in the hot
/// copy (one round trip), and for a named step durably too (O7). An A2A
/// step whose task is not terminal yet is parked under its task id
/// instead. Never refuses: the side effect happened, so a failed write is
/// counted and the event stays pending (fail closed).
///
/// Returns the step's durable record as it now stands, for the step's row
/// (the background writer upserts it with the row, O5).
pub async fn complete(
    state: &crate::services::SharedState,
    step: StepEvent,
    answer: Answer<'_>,
) -> crate::services::run_history_durable::RunEventRecord {
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let now_ms = brutor_time::UtcDateTime::now().unix_millis();
    match prepare(state, step, &answer, now_ms).await {
        Prepared::Parked(record) => record,
        Prepared::Finished(step, finished) => {
            let record = RunEventRecord::of(
                &step.run.tenant_id,
                &step.run.root_task_id,
                &finished,
                durable::ASYNC,
            );
            // Boxed: completed from deep surface futures, it keeps their
            // frames small.
            Box::pin(write_outcomes(state, vec![(step, finished)])).await;
            record
        }
    }
}

/// What a host reported of a step it ran after its decision, in a later
/// request than the decision (a tool call the agent's own host runs).
#[derive(Debug, Clone, Copy)]
pub struct HostReport<'a> {
    /// The step's canonical action (`host:<tool>`).
    pub action: &'a str,
    /// The id the step's decision reserved: its event and its row name it.
    pub proxy_log_id: &'a str,
    /// The host reported an error, or the gateway refused its result (the
    /// host is told to discard it): `error`, with no facts.
    pub failed: bool,
    /// The source the step's facts may come from: `None` for a result no
    /// operator vouched for (it yields `untrusted`, never facts).
    pub source: Option<&'a crate::services::run_facts::TrustedSource>,
    /// The result the host reported.
    pub result: crate::services::run_facts::Relayed<'a>,
}

/// What a host's report did to its step's event.
#[derive(Debug, Clone, PartialEq)]
pub enum HostCompletion {
    /// Completed now: its final record, for the report's row.
    Completed(Box<crate::services::run_history_durable::RunEventRecord>),
    /// Already final (a report repeated): nothing written.
    AlreadyFinal,
    /// The run's hot copy holds no event of the step (no history kept, or
    /// the run's history is gone): nothing written; a durable row still
    /// pending is repaired from its row or stays pending (fail closed).
    NotHot,
}

/// Complete the event of a host-reported step with the host's report, by
/// its place in the run (`HistoryStore::complete_reported`): the run's hot
/// event of `report.action` whose decision reserved `report.proxy_log_id`,
/// still pending, is made final (`response`, or `error` when it failed), with
/// the facts the AI System's extractor reads from a trusted result. A named
/// step's outcome is written durably before the answer; the returned record
/// rides on the report's row either way (the upsert never takes a final
/// row back to pending). Only an event the host reported is completed this
/// way; anything else is an error and writes nothing (fail closed).
pub async fn complete_host_reported(
    state: &crate::services::AppState,
    run: &RunRef,
    ai_system_id: &str,
    report: &HostReport<'_>,
) -> Result<HostCompletion, HistoryError> {
    use crate::services::run_facts::{self, ExtractorPhase};
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let Some(redis) = state.redis.clone() else {
        return Err(HistoryError::Unavailable("no shared store".into()));
    };
    let store = HistoryStore::new(redis);
    let plan = ReadPlan {
        actions: vec![report.action.to_owned()],
        clauses: Vec::new(),
    };
    let epoch = crate::services::run_policy::epoch_key(&run.tenant_id, ai_system_id);
    let hot = match store.read(run, &epoch, &plan).await? {
        ReadOutcome::Ready(h) => h.hot,
        ReadOutcome::Absent(_) => return Ok(HostCompletion::NotHot),
        ReadOutcome::Locked => return Err(HistoryError::Rebuilding { lost_row: false }),
        ReadOutcome::Behind(_) => {
            return Err(HistoryError::Unavailable(
                "a read of no clause is behind".into(),
            ));
        }
    };
    let Some(event) = hot
        .into_iter()
        .find(|e| e.proxy_log_id == report.proxy_log_id && e.action == report.action)
    else {
        return Ok(HostCompletion::NotHot);
    };
    if event.provenance != Provenance::HostReported {
        return Err(HistoryError::Unavailable(
            "the step's event was not reported by a host".into(),
        ));
    }
    if !event.is_pending() {
        return Ok(HostCompletion::AlreadyFinal);
    }
    let step = StepEvent {
        run: run.clone(),
        event,
        named: false,
        ctx: None,
        guard: None,
    };
    let ctx = outcome_ctx(state, &step).await;
    let named = ctx
        .as_ref()
        .is_some_and(|c| c.set.is_named(&step.event.action));
    let outcome = Outcome {
        state: State::Final,
        phase: if report.failed {
            Phase::Error
        } else {
            Phase::Response
        },
        task_state: None,
    };
    let (extracted, kid) = match (&ctx, report.failed) {
        (Some(ctx), false) => {
            let extracted = run_facts::extract_for(
                report.source,
                ctx.set
                    .extractor(&step.event.action, ExtractorPhase::Response),
                ExtractorPhase::Response,
                report.result,
                &ctx.keys,
            );
            let kid = run_facts::hmac_kid(&extracted.facts, &ctx.keys);
            (extracted, kid)
        }
        _ => (run_facts::Extracted::none(), None),
    };
    let now_ms = brutor_time::UtcDateTime::now().unix_millis();
    let finished = step.finished(&outcome, extracted, kid, now_ms);
    match store.complete_reported(run, &finished).await? {
        CompleteOutcome::Completed => {}
        CompleteOutcome::AlreadyFinal => return Ok(HostCompletion::AlreadyFinal),
        CompleteOutcome::NotHot => return Ok(HostCompletion::NotHot),
    }
    if named {
        let row = RunEventRecord::of(&run.tenant_id, &run.root_task_id, &finished, durable::SYNC);
        if let Err(e) = durable::complete_sync(&state.db, &[row]).await {
            // The answer is still given: the row is upserted with the
            // report's row by the background writer.
            tracing::error!(tenant_id = %run.tenant_id, error = %e, "a named host step's outcome could not be written durably before its answer");
        }
    }
    Ok(HostCompletion::Completed(Box::new(RunEventRecord::of(
        &run.tenant_id,
        &run.root_task_id,
        &finished,
        durable::ASYNC,
    ))))
}

/// [`write_outcomes`] of one step: its record for the reply's row.
async fn write_outcome(
    state: &crate::services::SharedState,
    step: StepEvent,
    finished: RunEvent,
) -> crate::services::run_history_durable::RunEventRecord {
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let record = RunEventRecord::of(
        &step.run.tenant_id,
        &step.run.root_task_id,
        &finished,
        durable::ASYNC,
    );
    Box::pin(write_outcomes(state, vec![(step, finished)])).await;
    record
}

/// A step's outcome, made but not yet written: parked (its task is not
/// terminal yet; its pending record), or finished.
enum Prepared {
    Parked(crate::services::run_history_durable::RunEventRecord),
    Finished(StepEvent, RunEvent),
}

/// The outcome of `step` under `answer` at `now_ms`, parked when it is
/// still pending.
async fn prepare(
    state: &crate::services::SharedState,
    step: StepEvent,
    answer: &Answer<'_>,
    now_ms: i64,
) -> Prepared {
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let outcome = outcome(answer.surface, answer.replies);
    if outcome.state == State::Pending {
        let run = step.run.clone();
        let record = RunEventRecord::of(
            &run.tenant_id,
            &run.root_task_id,
            &step.event,
            durable::ASYNC,
        );
        park_pending(state, step, answer.task_id, now_ms).await;
        return Prepared::Parked(record);
    }
    let (extracted, kid) = facts_of(&step, &outcome, answer);
    let finished = step.finished(&outcome, extracted, kid, now_ms);
    Prepared::Finished(step, finished)
}

/// Write finished events of one run: the hot copy in ONE script (an
/// outbound delegation's step and its delegate event together, so a
/// consuming call right after the reply, on any replica, sees both), then
/// the named ones durably in one transaction. A write that fails leaves the
/// events pending (fail closed; the pending repair completes them from
/// their rows later) and the reply is still returned. Returns their records
/// for the reply's row, in order.
async fn write_outcomes(
    state: &crate::services::SharedState,
    items: Vec<(StepEvent, RunEvent)>,
) -> Vec<crate::services::run_history_durable::RunEventRecord> {
    use crate::services::run_history_durable::{self as durable, RunEventRecord};
    let Some(run) = items.first().map(|(s, _)| s.run.clone()) else {
        return Vec::new();
    };
    let finished: Vec<RunEvent> = items.iter().map(|(_, f)| f.clone()).collect();
    let named: Vec<bool> = items.iter().map(|(s, _)| s.named).collect();
    let hot = match state.redis.clone() {
        Some(redis) => {
            let store = HistoryStore::new(redis);
            if items.len() == 1 {
                let (step, f) = items.into_iter().next().unwrap_or_else(|| unreachable!());
                store.complete(step, &f).await.map(|_| ())
            } else {
                store.complete_all(items).await.map(|_| ())
            }
        }
        None => {
            metrics::counter!("brutor_run_history_write_failed_total").increment(1);
            for (mut step, _) in items {
                step.disarm();
            }
            Ok(())
        }
    };
    if let Err(e) = hot {
        for f in &finished {
            tracing::error!(tenant_id = %run.tenant_id, action = %f.action, seq = f.seq, error = %e, "a step's outcome could not be written to its run's history; the event stays pending");
        }
    }
    let sync_rows: Vec<RunEventRecord> = finished
        .iter()
        .zip(&named)
        .filter(|(_, n)| **n)
        .map(|(f, _)| RunEventRecord::of(&run.tenant_id, &run.root_task_id, f, durable::SYNC))
        .collect();
    if !sync_rows.is_empty()
        && let Err(e) = durable::complete_sync(&state.db, &sync_rows).await
    {
        // The reply is still returned: the durable rows stay at their
        // decision (pending, fail closed) until the writer upserts them.
        tracing::error!(tenant_id = %run.tenant_id, rows = sync_rows.len(), error = %e, "a named step's outcome could not be written durably before its reply");
    }
    finished
        .iter()
        .map(|f| RunEventRecord::of(&run.tenant_id, &run.root_task_id, f, durable::ASYNC))
        .collect()
}

/// Complete an A2A step with the reply its surface relayed (one document
/// or the frames of a stream), before the reply: final at the first message
/// that carries a terminal task state, with facts from that terminal Task
/// when `source` is a trusted card; otherwise parked under the task id
/// until a later relayed message of the task carries one, or its AI
/// System's A2A pending timeout passes. A reply that completes a task an
/// earlier step of the tenant was parked under completes that step too.
/// Returns the records for the reply's row.
pub async fn complete_a2a(
    state: &crate::services::SharedState,
    step: Option<StepEvent>,
    tenant_id: &str,
    body: &[u8],
    source: Option<&crate::services::run_facts::TrustedSource>,
) -> Vec<crate::services::run_history_durable::RunEventRecord> {
    complete_a2a_delegated(state, step, None, tenant_id, body, source)
        .await
        .0
}

/// [`complete_a2a`] for an outbound delegation: the step and its delegate
/// event (`delegate`, with what the call judged of the delegate's reported
/// outcome) completed in ONE script before the reply, so a consuming call
/// 1 ms after the caller has the reply, on any replica, sees the outcome. A
/// step whose task is not terminal yet is parked (its delegate event is
/// final now: the outcome was reported with this reply). Returns the step's
/// records and the delegate event's record for the reply's row.
pub async fn complete_a2a_delegated(
    state: &crate::services::SharedState,
    step: Option<StepEvent>,
    delegate: Option<(&mut DelegateEvent, Reported<'_>)>,
    tenant_id: &str,
    body: &[u8],
    source: Option<&crate::services::run_facts::TrustedSource>,
) -> (
    Vec<crate::services::run_history_durable::RunEventRecord>,
    Option<crate::services::run_history_durable::RunEventRecord>,
) {
    use crate::services::a2a_task_state;
    use crate::services::run_facts::Relayed;
    let now_ms = brutor_time::UtcDateTime::now().unix_millis();
    let messages = a2a_task_state::messages_of(body);
    let task_id = messages.iter().find_map(a2a_task_state::task_id_of);
    let mut out = Vec::new();
    let mut items = Vec::new();
    if let Some(step) = step {
        let replies: Vec<Reply<'_>> = messages.iter().map(Reply::A2aMessage).collect();
        // The terminal Task the facts are read from.
        let terminal = messages.iter().find(|m| {
            a2a_task_state::of_document(m).is_some_and(|st| A2A_TERMINAL.contains(&st.as_str()))
        });
        let doc = terminal.and_then(a2a_task_state::task_of);
        let answer = Answer {
            surface: Surface::A2a,
            replies: &replies,
            source,
            result: doc.map_or(Relayed::NotJson, Relayed::Json),
            task_id: task_id.as_deref(),
        };
        match prepare(state, step, &answer, now_ms).await {
            Prepared::Parked(record) => out.push(record),
            Prepared::Finished(step, finished) => items.push((step, finished)),
        }
    }
    let delegate_at = items.len();
    if let Some((d, reported)) = delegate
        && let Some(item) = d.finish(Some(&reported), now_ms)
    {
        items.push(item);
    }
    let has_delegate = items.len() > delegate_at;
    let mut written = write_outcomes(state, items).await;
    let delegate_record = if has_delegate { written.pop() } else { None };
    out.extend(written);
    // A later message of a task an earlier step is parked under.
    if let Some(task_id) = task_id.as_deref()
        && let Some(terminal) = messages.iter().rev().find(|m| {
            a2a_task_state::of_document(m).is_some_and(|st| A2A_TERMINAL.contains(&st.as_str()))
        })
        && let Some(record) = resume_parked(
            state,
            tenant_id,
            task_id,
            a2a_task_state::task_of(terminal).unwrap_or(terminal),
            source,
        )
        .await
    {
        out.push(record);
    }
    (out, delegate_record)
}

/// An outbound delegation that failed before its reply (the call could not
/// be sent, the delegate answered nothing usable, a guardrail blocked it):
/// its step `error` and its delegate event final with only its delegation,
/// in one script. Returns the step's record and the delegate event's.
pub async fn fail_delegated(
    state: &crate::services::SharedState,
    step: Option<StepEvent>,
    delegate: Option<&mut DelegateEvent>,
) -> (
    Option<crate::services::run_history_durable::RunEventRecord>,
    Option<crate::services::run_history_durable::RunEventRecord>,
) {
    let now_ms = brutor_time::UtcDateTime::now().unix_millis();
    let mut items = Vec::new();
    let mut parked = None;
    if let Some(step) = step {
        match prepare(state, step, &Answer::failed(), now_ms).await {
            Prepared::Parked(record) => parked = Some(record),
            Prepared::Finished(step, finished) => items.push((step, finished)),
        }
    }
    let has_step = !items.is_empty();
    if let Some(d) = delegate
        && let Some(item) = d.finish(None, now_ms)
    {
        items.push(item);
    }
    let has_delegate = items.len() > usize::from(has_step);
    let mut written = write_outcomes(state, items).await.into_iter();
    let step_record = if has_step { written.next() } else { parked };
    let delegate_record = if has_delegate { written.next() } else { None };
    (step_record, delegate_record)
}

/// A dispatched step refused before it left, by a check of the gate's own
/// answer its surface makes after the gate (a policy attachment's transform
/// the surface cannot write back): its event, pending at its decision, is
/// completed `refused` in place (final at its decision's phase, no facts:
/// nothing ran), as the event of a step the gate refuses is appended; an
/// outbound delegation's delegate event is final with only its delegation.
/// One script, before the answer; a named step's durably too. Never
/// refuses: a write that fails leaves the event pending (fail closed) and
/// is counted. Returns the step's record and the delegate event's, for the
/// refusal's row.
pub async fn refuse_dispatched(
    state: &crate::services::SharedState,
    step: Option<StepEvent>,
    delegate: Option<&mut DelegateEvent>,
) -> (
    Option<crate::services::run_history_durable::RunEventRecord>,
    Option<crate::services::run_history_durable::RunEventRecord>,
) {
    let now_ms = brutor_time::UtcDateTime::now().unix_millis();
    let mut items = Vec::new();
    if let Some(mut step) = step {
        step.disarm();
        let refused = step.refused(now_ms);
        items.push((step, refused));
    }
    let has_step = !items.is_empty();
    if let Some(d) = delegate
        && let Some(item) = d.finish(None, now_ms)
    {
        items.push(item);
    }
    let has_delegate = items.len() > usize::from(has_step);
    let mut written = write_outcomes(state, items).await.into_iter();
    let step_record = if has_step { written.next() } else { None };
    let delegate_record = if has_delegate { written.next() } else { None };
    (step_record, delegate_record)
}

// ---------------------------------------------------------------------------
// A2A steps whose task is not terminal yet
// ---------------------------------------------------------------------------

/// The parked A2A events of one AI System, scored by their decision time
/// (`requested_at_ms`): the timeout is the system's setting when the sweep
/// looks, so a setting changed after a step was parked moves its deadline
/// (shortened or lengthened) with no write to the parked event.
fn park_queue_key(tenant_id: &str, ai_system_id: &str) -> String {
    format!("brutor:runhist:park:q:{{{tenant_id}}}:{ai_system_id}")
}

/// The AI Systems that have parked events (`<tenant>\n<system>`).
const PARK_SYSTEMS_KEY: &str = "brutor:runhist:park:systems";

/// Parked events a sweep has claimed and not yet finished, scored by when
/// its claim lapses: a replica that stops mid-finish leaves the event to
/// the next sweep, and a terminal message that arrives meanwhile finds it
/// claimed (the timeout passed first).
const PARK_INFLIGHT_KEY: &str = "brutor:runhist:park:inflight";

/// How long a sweep's claim on a parked event lasts.
pub const PARK_CLAIM_LEASE_MS: i64 = 60_000;

/// How many parked events one timeout sweep finishes per AI System.
pub const PARK_SWEEP_BATCH: usize = 64;

/// How often each replica looks for parked events whose timeout passed.
pub const PARK_SWEEP_SECS: u64 = 5;

fn park_key(tenant_id: &str, task_id: &str) -> String {
    format!("brutor:runhist:park:{{{tenant_id}}}:{task_id}")
}

fn park_member(tenant_id: &str, task_id: &str) -> String {
    format!("{tenant_id}\n{task_id}")
}

/// What the sweeper keeps with a parked event.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ParkedEntry {
    parked: Parked,
    /// The queue the event waits in ([`park_queue_key`]), so a terminal
    /// message takes it out of the queue in the same script.
    q: String,
}

/// Take a parked event for its task's terminal state: not one a sweep has
/// claimed (its timeout passed first).
const PARK_TAKE_LUA: &str = r#"
if redis.call('ZSCORE', KEYS[2], ARGV[1]) then return false end
local v = redis.call('GET', KEYS[1])
if not v then return false end
redis.call('DEL', KEYS[1])
local ok, e = pcall(cjson.decode, v)
if ok and type(e) == 'table' and type(e.q) == 'string' then
  redis.call('ZREM', e.q, ARGV[2])
end
return v
"#;

/// Park: the event, its place in its system's queue, the system in the
/// registry, in one script.
const PARK_PUT_LUA: &str = r#"
redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2]))
redis.call('ZADD', KEYS[2], tonumber(ARGV[3]), ARGV[4])
redis.call('SADD', KEYS[3], ARGV[5])
return 1
"#;

/// Claim the events of one system decided at or before `ARGV[1]` (now less
/// its timeout): out of the queue, into the claims, each with its value.
/// An empty queue leaves the registry.
const PARK_CLAIM_LUA: &str = r#"
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[4]))
local out = {}
for _, id in ipairs(due) do
  redis.call('ZREM', KEYS[1], id)
  local v = redis.call('GET', 'brutor:runhist:park:{' .. ARGV[5] .. '}:' .. id)
  if v then
    redis.call('ZADD', KEYS[2], tonumber(ARGV[2]) + tonumber(ARGV[3]), ARGV[5] .. '\n' .. id)
    out[#out + 1] = id
    out[#out + 1] = v
  end
end
if redis.call('ZCARD', KEYS[1]) == 0 then redis.call('SREM', KEYS[3], ARGV[6]) end
return out
"#;

/// Claims that lapsed (a replica stopped mid-finish): claimed again by
/// this sweep, each with its value.
const PARK_RECLAIM_LUA: &str = r#"
local lapsed = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[3]))
local out = {}
for _, m in ipairs(lapsed) do
  local nl = string.find(m, '\n', 1, true)
  local v = false
  if nl then
    v = redis.call('GET', 'brutor:runhist:park:{' .. string.sub(m, 1, nl - 1) .. '}:' .. string.sub(m, nl + 1))
  end
  if v then
    redis.call('ZADD', KEYS[1], tonumber(ARGV[1]) + tonumber(ARGV[2]), m)
    out[#out + 1] = m
    out[#out + 1] = v
  else
    redis.call('ZREM', KEYS[1], m)
  end
end
return out
"#;

/// A claimed event finished: gone, and its claim with it.
const PARK_DONE_LUA: &str = r#"
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return 1
"#;

macro_rules! park_script {
    ($name:ident, $lua:ident) => {
        static $name: std::sync::LazyLock<redis::Script> =
            std::sync::LazyLock::new(|| redis::Script::new($lua));
    };
}
park_script!(PARK_TAKE_SCRIPT, PARK_TAKE_LUA);
park_script!(PARK_PUT_SCRIPT, PARK_PUT_LUA);
park_script!(PARK_CLAIM_SCRIPT, PARK_CLAIM_LUA);
park_script!(PARK_RECLAIM_SCRIPT, PARK_RECLAIM_LUA);
park_script!(PARK_DONE_SCRIPT, PARK_DONE_LUA);

/// Keep a pending A2A event for its task's terminal state, or its AI
/// System's timeout (read when the sweep looks). An event whose reply named
/// no task can only end by the timeout: it is parked under its own log id.
async fn park_pending(
    state: &crate::services::SharedState,
    step: StepEvent,
    task_id: Option<&str>,
    now_ms: i64,
) {
    let requested = step.event.requested_at_ms;
    let tenant = step.run.tenant_id.clone();
    let system = step.event.ai_system_id.clone();
    let key_id = task_id
        .map(str::to_owned)
        .unwrap_or_else(|| format!("log:{}", step.event.proxy_log_id));
    let q = park_queue_key(&tenant, &system);
    let entry = ParkedEntry {
        parked: step.park(),
        q: q.clone(),
    };
    let Some(mut redis) = state.redis.clone() else {
        metrics::counter!("brutor_run_history_write_failed_total").increment(1);
        return;
    };
    let body = match serde_json::to_string(&entry) {
        Ok(b) => b,
        Err(_) => return,
    };
    // Kept a day past the longest timeout a system can set: the sweep
    // finishes it at its deadline; the key's own expiry only cleans up
    // after a lost sweep.
    let longest_ms = requested.saturating_add(A2A_PENDING_TIMEOUT_RANGE_SECS.1 * 1000);
    let ttl_ms = (longest_ms - now_ms).max(0) + RUN_TTL_SECS as i64 * 1000;
    let r: Result<i64, redis::RedisError> = PARK_PUT_SCRIPT
        .key(park_key(&tenant, &key_id))
        .key(&q)
        .key(PARK_SYSTEMS_KEY)
        .arg(body)
        .arg(ttl_ms)
        .arg(requested)
        .arg(&key_id)
        .arg(format!("{tenant}\n{system}"))
        .invoke_async(&mut redis)
        .in_time()
        .await;
    if let Err(e) = r {
        metrics::counter!("brutor_run_history_write_failed_total").increment(1);
        tracing::error!(tenant_id = %tenant, error = %e, "a pending A2A step could not be parked for its task's outcome; its event stays pending");
    }
}

/// A later relayed message of an A2A task: when it carries the task's
/// terminal state and a step of the tenant was parked under that task,
/// complete that step's event with it (any replica relays it). Returns the
/// completed record, for the row of the step that relayed the message.
pub async fn resume_parked(
    state: &crate::services::SharedState,
    tenant_id: &str,
    task_id: &str,
    message: &Value,
    source: Option<&crate::services::run_facts::TrustedSource>,
) -> Option<crate::services::run_history_durable::RunEventRecord> {
    let replies = [Reply::A2aMessage(message)];
    let outcome = outcome(Surface::A2a, &replies);
    if outcome.state != State::Final {
        return None;
    }
    let mut redis = state.redis.clone()?;
    let raw: Option<String> = PARK_TAKE_SCRIPT
        .key(park_key(tenant_id, task_id))
        .key(PARK_INFLIGHT_KEY)
        .arg(park_member(tenant_id, task_id))
        .arg(task_id)
        .invoke_async(&mut redis)
        .in_time()
        .await
        .map_err(|e| tracing::warn!(tenant_id, error = %e, "the parked A2A step of a task could not be read"))
        .ok()
        .flatten();
    let entry: ParkedEntry = serde_json::from_str(&raw?).ok()?;
    let step = entry.parked.resume().ok()?;
    let mut step = match outcome_ctx(state, &step).await {
        Some(ctx) => step.with_ctx(ctx, state),
        None => step,
    };
    // Its call left long ago.
    step.mark_sent();
    let answer = Answer {
        surface: Surface::A2a,
        replies: &replies,
        source,
        result: crate::services::run_facts::Relayed::Json(message),
        task_id: Some(task_id),
    };
    Some(complete(state, step, answer).await)
}

/// The outcome context of a resumed step: its AI System's set now.
async fn outcome_ctx(state: &crate::services::AppState, step: &StepEvent) -> Option<OutcomeCtx> {
    let keys =
        crate::services::run_facts::facts_keys(&state.encryption, &step.run.tenant_id).ok()?;
    let mut redis = state.redis.clone()?;
    let set = crate::services::run_policy::sets()
        .get(
            &state.db,
            &mut redis,
            &step.run.tenant_id,
            &step.event.ai_system_id,
            state.run_provenances.as_slice(),
            &keys,
        )
        .await
        .ok()?;
    Some(OutcomeCtx { set, keys })
}

/// One pass of the A2A pending timeout over every AI System with parked
/// events: see [`sweep_parked_system`]. Claims a lapsed sweep left behind
/// are finished first. Returns how many events it finished.
pub async fn sweep_parked(state: &crate::services::SharedState, now_ms: i64) -> usize {
    let Some(mut redis) = state.redis.clone() else {
        return 0;
    };
    let mut finished = 0;
    let lapsed: Vec<String> = match PARK_RECLAIM_SCRIPT
        .key(PARK_INFLIGHT_KEY)
        .arg(now_ms)
        .arg(PARK_CLAIM_LEASE_MS)
        .arg(PARK_SWEEP_BATCH)
        .invoke_async(&mut redis)
        .in_time()
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "the A2A pending timeout sweep could not read its lapsed claims");
            Vec::new()
        }
    };
    // Pairs: the claimed member, then its value.
    for [member, raw] in lapsed.as_chunks::<2>().0 {
        let Some((tenant, id)) = member.split_once('\n') else {
            continue;
        };
        if finish_claimed(state, tenant, id, raw, now_ms, None).await {
            finished += 1;
        }
    }
    let systems: Vec<String> = match redis::cmd("SMEMBERS")
        .arg(PARK_SYSTEMS_KEY)
        .query_async(&mut redis)
        .in_time()
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "the A2A pending timeout sweep could not read the parked systems");
            return finished;
        }
    };
    for member in systems {
        if let Some((tenant, system)) = member.split_once('\n') {
            finished += sweep_parked_system(state, tenant, system, now_ms).await;
        }
    }
    finished
}

/// One pass of the A2A pending timeout over one AI System's parked events:
/// every event decided at least the system's timeout ago, as the system is
/// set NOW, is final `error`, completed at that deadline (not when it is
/// noticed), reason `a2a_pending_timeout` — in the hot copy and durably (it
/// has no row of its own to ride on). A timeout changed after an event was
/// parked moves its deadline, shortened or lengthened. A setting that
/// cannot be read expires nothing this pass. Returns how many events it
/// finished.
pub async fn sweep_parked_system(
    state: &crate::services::SharedState,
    tenant_id: &str,
    ai_system_id: &str,
    now_ms: i64,
) -> usize {
    let Some(mut redis) = state.redis.clone() else {
        return 0;
    };
    let setting = match current_a2a_timeout(state, tenant_id, ai_system_id).await {
        Ok(setting) => setting,
        Err(e) => {
            // Undecided: its parked steps wait for the next sweep.
            tracing::warn!(tenant_id, ai_system_id, error = %e, "an AI System's A2A pending timeout cannot be read; its parked steps wait for the next sweep");
            return 0;
        }
    };
    let timeout_ms = a2a_pending_timeout_secs(setting).saturating_mul(1000);
    let claimed: Vec<String> = match PARK_CLAIM_SCRIPT
        .key(park_queue_key(tenant_id, ai_system_id))
        .key(PARK_INFLIGHT_KEY)
        .key(PARK_SYSTEMS_KEY)
        .arg(now_ms.saturating_sub(timeout_ms))
        .arg(now_ms)
        .arg(PARK_CLAIM_LEASE_MS)
        .arg(PARK_SWEEP_BATCH)
        .arg(tenant_id)
        .arg(format!("{tenant_id}\n{ai_system_id}"))
        .invoke_async(&mut redis)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(tenant_id, ai_system_id, error = %e, "the A2A pending timeout sweep could not claim the parked steps");
            return 0;
        }
    };
    let mut finished = 0;
    // Pairs: the event's id, then its value.
    for [id, raw] in claimed.as_chunks::<2>().0 {
        if finish_claimed(state, tenant_id, id, raw, now_ms, Some(setting)).await {
            finished += 1;
        }
    }
    finished
}

/// Finish one claimed parked event at its deadline, then release the claim.
/// `setting`: the system's timeout as the claim read it (`None`: read it
/// now, for a lapsed claim). Not finished (the event is left to the next
/// sweep's reclaim): a setting that cannot be read.
async fn finish_claimed(
    state: &crate::services::SharedState,
    tenant_id: &str,
    id: &str,
    raw: &str,
    now_ms: i64,
    setting: Option<Option<i64>>,
) -> bool {
    use crate::services::run_history_durable as durable;
    let done = |state: &crate::services::SharedState| {
        let mut redis = state.redis.clone();
        let (key, member) = (park_key(tenant_id, id), park_member(tenant_id, id));
        async move {
            let Some(redis) = redis.as_mut() else {
                return;
            };
            let r: Result<i64, redis::RedisError> = PARK_DONE_SCRIPT
                .key(key)
                .key(PARK_INFLIGHT_KEY)
                .arg(member)
                .invoke_async(redis)
                .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "a finished parked A2A step's claim could not be released; it lapses");
            }
        }
    };
    let Ok(entry) = serde_json::from_str::<ParkedEntry>(raw) else {
        // Not a parked event this gateway can read: never finished, gone.
        done(state).await;
        return false;
    };
    let Ok(event) = entry.parked.peek() else {
        done(state).await;
        return false;
    };
    let setting = match setting {
        Some(s) => s,
        None => match current_a2a_timeout(state, tenant_id, &event.ai_system_id).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(tenant_id, error = %e, "a lapsed claim's A2A pending timeout cannot be read; it lapses again");
                return false;
            }
        },
    };
    let A2aExpiry::Expired(expired) = a2a_pending_expiry(&event, setting, now_ms) else {
        // Claimed by an older, shorter setting and lengthened since, or not
        // a pending A2A step: back in its queue.
        if let Some(mut redis) = state.redis.clone() {
            let r: Result<i64, redis::RedisError> = PARK_PUT_SCRIPT
                .key(park_key(tenant_id, id))
                .key(&entry.q)
                .key(PARK_SYSTEMS_KEY)
                .arg(raw)
                .arg(RUN_TTL_SECS as i64 * 1000 + A2A_PENDING_TIMEOUT_RANGE_SECS.1 * 1000)
                .arg(event.requested_at_ms)
                .arg(id)
                .arg(format!("{tenant_id}\n{}", event.ai_system_id))
                .invoke_async(&mut redis)
                .await;
            if r.is_ok() {
                let _: Result<i64, _> = redis::cmd("ZREM")
                    .arg(PARK_INFLIGHT_KEY)
                    .arg(park_member(tenant_id, id))
                    .query_async(&mut redis)
                    .await;
            }
        }
        return false;
    };
    let Ok(step) = entry.parked.resume() else {
        done(state).await;
        return false;
    };
    let named = step.named();
    let run = step.run.clone();
    let record = write_outcome(state, step, *expired).await;
    if !named && let Err(e) = durable::upsert_async(&state.db, &record).await {
        // Not named: no synchronous outcome was written above, and there
        // is no row to carry it.
        tracing::error!(tenant_id = %run.tenant_id, error = %e, "a timed-out A2A step's outcome could not be written durably; its durable row stays pending");
    }
    metrics::counter!("brutor_run_history_a2a_timeout_total").increment(1);
    done(state).await;
    true
}

/// How a step parked outside the A2A queue (a batch job's model call,
/// kept with its job) ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkedEnd {
    /// Its work's outcome is known: answered (`response`) or not (`error`).
    Answered(bool),
    /// It never ended in time: final `error` at `at_ms` with `reason`.
    Expired { reason: FinalReason, at_ms: i64 },
}

/// Finish a parked step whose holder (not the A2A queue) claimed it: its
/// event completed in the hot copy and durably (a named step's outcome
/// synchronously; any other's upserted here, as it has no row of its own
/// to ride on). Returns the durable record as written.
pub async fn finish_parked(
    state: &crate::services::SharedState,
    parked: Parked,
    surface: Surface,
    end: ParkedEnd,
) -> Result<crate::services::run_history_durable::RunEventRecord, DecodeError> {
    use crate::services::run_history_durable as durable;
    let mut step = parked.resume()?;
    // Its call left long ago.
    step.mark_sent();
    let named = step.named();
    let record = match end {
        ParkedEnd::Answered(answered) => {
            let reply = if answered {
                Reply::Body {
                    body: &Value::Null,
                    result_frame: true,
                }
            } else {
                Reply::Failed
            };
            complete(
                state,
                step,
                Answer {
                    surface,
                    replies: &[reply],
                    source: None,
                    result: crate::services::run_facts::Relayed::NotJson,
                    task_id: None,
                },
            )
            .await
        }
        ParkedEnd::Expired { reason, at_ms } => {
            let mut e = step.event.clone();
            e.state = State::Final;
            e.phase = Phase::Error;
            e.completed_at_ms = Some(at_ms);
            e.facts.clear();
            e.facts_state = FactsState::None;
            e.facts_hmac_kid = None;
            e.final_reason = Some(reason);
            write_outcome(state, step, e).await
        }
    };
    if !named && let Err(e) = durable::upsert_async(&state.db, &record).await {
        tracing::error!(tenant_id = %record.tenant_id, action = %record.action, error = %e, "a parked step's outcome could not be written durably; its durable row stays pending");
    }
    Ok(record)
}

/// The AI System's A2A pending timeout as it is set now (`None`: the
/// default, also for an AI System that is gone).
async fn current_a2a_timeout(
    state: &crate::services::SharedState,
    tenant_id: &str,
    ai_system_id: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let setting = sqlx::query_scalar::<_, Option<i32>>(
        "SELECT a2a_pending_timeout_seconds FROM resource_groups WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(ai_system_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(setting.flatten().map(i64::from))
}

/// Run the A2A pending timeout sweep on this replica until shutdown
/// (every replica sweeps; a parked event is claimed by exactly one).
pub fn spawn_park_sweeper(state: crate::services::SharedState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(PARK_SWEEP_SECS));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            while sweep_parked(&state, brutor_time::UtcDateTime::now().unix_millis()).await
                >= PARK_SWEEP_BATCH
            {}
        }
    });
}

// ---------------------------------------------------------------------------
// Pending repair
// ---------------------------------------------------------------------------

/// How many long-pending events one read repairs at most (each is one
/// indexed lookup of its durable row).
pub const PENDING_REPAIR_BATCH: usize = 8;

impl HistoryStore {
    /// Repair the pending events of `history` older than
    /// `PENDING_REPAIR_SECS`: their outcome was not written to the hot copy
    /// (its `complete` failed, or the replica stopped), so it is taken from
    /// the durable record. Every row of an event's reserved log id is read
    /// (an outbound delegation has two: its step and its delegate event, seqs
    /// `s` and `s + 1`), and every one of them that is final there, of the
    /// same action and provenance, completes its hot event, in one script
    /// per log id, in the hot copy and in `history`. A row still pending, or
    /// never written, leaves its event pending (fail closed). At most
    /// [`PENDING_REPAIR_BATCH`] log ids per read. Returns the number of
    /// events completed.
    pub async fn repair_pending(
        &self,
        pool: &sqlx::PgPool,
        run: &RunRef,
        history: &mut RunHistory,
        now_ms: i64,
    ) -> usize {
        use crate::services::run_history_durable as durable;
        let mut due: Vec<String> = Vec::new();
        for e in &history.hot {
            if e.is_pending()
                && now_ms - e.requested_at_ms >= PENDING_REPAIR_SECS * 1000
                && !due.contains(&e.proxy_log_id)
            {
                due.push(e.proxy_log_id.clone());
            }
            if due.len() == PENDING_REPAIR_BATCH {
                break;
            }
        }
        let mut repaired = 0;
        for log_id in due {
            let rows = match durable::rows_by_log_id(
                pool,
                &run.tenant_id,
                &run.root_task_id,
                &log_id,
            )
            .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(tenant_id = %run.tenant_id, error = %e, "a long-pending event's durable rows could not be read");
                    continue;
                }
            };
            let mut items = Vec::new();
            let mut at = Vec::new();
            for row in &rows {
                let Ok(finished) = row.to_event() else {
                    continue;
                };
                let Some(i) = history
                    .hot
                    .iter()
                    .position(|e| e.seq == finished.seq && e.proxy_log_id == finished.proxy_log_id)
                else {
                    continue;
                };
                let pending = &history.hot[i];
                if !pending.is_pending()
                    || finished.is_pending()
                    || finished.action != pending.action
                    || finished.provenance != pending.provenance
                {
                    continue;
                }
                items.push((
                    StepEvent::appended(run.clone(), pending.clone(), false),
                    finished.clone(),
                ));
                at.push((i, finished));
            }
            if items.is_empty() {
                continue;
            }
            match self.complete_all(items).await {
                Ok(answers) => {
                    for ((i, finished), answer) in at.into_iter().zip(answers) {
                        if answer == CompleteOutcome::Completed {
                            metrics::counter!("brutor_run_history_repaired_total").increment(1);
                            history.hot[i] = finished;
                            repaired += 1;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(tenant_id = %run.tenant_id, error = %e, "a long-pending event could not be repaired from its durable rows");
                }
            }
        }
        repaired
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;
    use proptest::prelude::*;

    /// The integers a canonical (JCS) encoding keeps exactly.
    const SAFE: i64 = (1 << 53) - 1;

    fn scalar() -> impl Strategy<Value = Scalar> {
        prop_oneof![
            any::<String>().prop_map(Scalar::Str),
            (-SAFE..=SAFE).prop_map(Scalar::Int),
            // A whole number is recorded as an integer: not a round trip.
            (-1.0e12f64..1.0e12)
                .prop_filter("fractional", |f| f.fract() != 0.0)
                .prop_map(Scalar::Num),
            any::<bool>().prop_map(Scalar::Bool),
            (-SAFE..=SAFE).prop_map(Scalar::Time),
            any::<[u8; 32]>().prop_map(Scalar::Hmac),
            // A delegate's records (the `records` fact of a delegate_reported event).
            proptest::collection::vec(sealed_element(), 0..3).prop_map(Scalar::List),
        ]
    }

    fn sealed_element() -> impl Strategy<Value = SealedElement> {
        (any::<String>(), any::<[u8; 32]>(), 1u32..10_000).prop_map(|(kind, id, version)| {
            SealedElement {
                kind,
                id_hmac: format!("rid1:kr-000000000001:{}", hex::encode(id)),
                version: version.to_string(),
            }
        })
    }

    fn event() -> impl Strategy<Value = RunEvent> {
        (
            any::<u32>(),
            any::<String>(),
            any::<String>(),
            -SAFE..=SAFE,
            proptest::option::of(-SAFE..=SAFE),
            proptest::collection::btree_map(any::<String>(), scalar(), 0..6),
            proptest::collection::btree_map(any::<String>(), scalar(), 0..6),
            any::<String>(),
            0usize..3,
            proptest::collection::vec(any::<String>(), 0..3),
        )
            .prop_map(
                |(seq, action, sys, r, c, inputs, facts, log, k, acts)| RunEvent {
                    seq,
                    action,
                    ai_system_id: sys,
                    decision: [Decision::Allowed, Decision::Refused, Decision::Held][k],
                    phase: [Phase::Request, Phase::Response, Phase::Error][k],
                    state: if k == 0 { State::Pending } else { State::Final },
                    provenance: Provenance::GatewayObserved,
                    requested_at_ms: r,
                    completed_at_ms: c,
                    inputs,
                    facts,
                    facts_state: FactsState::None,
                    proxy_log_id: log,
                    inputs_hmac_kid: None,
                    facts_hmac_kid: None,
                    final_reason: None,
                    activation_ids: acts,
                },
            )
    }

    fn seq_times() -> impl Strategy<Value = Vec<SeqTime>> {
        proptest::collection::vec((any::<u32>(), -SAFE..=SAFE), 0..6)
    }

    fn entry() -> impl Strategy<Value = Entry> {
        prop_oneof![
            (
                any::<u32>(),
                proptest::option::of((any::<u32>(), -SAFE..=SAFE)),
                seq_times(),
                proptest::option::of(-SAFE..=SAFE)
            )
                .prop_map(|(inv, lt, nw, em)| Entry::Requires { inv, lt, nw, em }),
            (
                any::<u64>(),
                proptest::option::of((any::<u32>(), -SAFE..=SAFE)),
                seq_times()
            )
                .prop_map(|(c, lt, nw)| Entry::ForbidsAfter { c, lt, nw }),
            (
                any::<u64>(),
                proptest::option::of(-SAFE..=SAFE),
                seq_times(),
                seq_times()
            )
                .prop_map(|(c, mt, nw, rc)| Entry::AtMost { c, mt, nw, rc }),
        ]
    }

    proptest! {
        /// A summary entry written directly is the JCS of its JSON tree.
        #[test]
        fn entry_encode_is_the_tree_encoding(e in entry()) {
            prop_assert_eq!(e.encode(), e.encode_tree());
        }
    }

    proptest! {
        /// The correlation key written directly is the one of the JSON tree.
        #[test]
        fn ckey_of_is_the_tree_key(vals in proptest::collection::vec(scalar(), 0..5)) {
            prop_assert_eq!(ckey_of(&vals), ckey_of_tree(&vals));
        }
    }

    proptest! {
        /// The direct writer is the canonical (JCS) encoding of the event
        /// as a JSON tree, byte for byte.
        #[test]
        fn encode_event_is_the_tree_encoding(e in event()) {
            prop_assert_eq!(encode_event(&e), encode_event_tree(&e));
        }
    }

    proptest! {
        /// The typed decoder reads every encoded event as the JSON-tree
        /// decoder does, and as it was encoded.
        #[test]
        fn decode_event_matches_the_tree_decoder(e in event()) {
            let enc = encode_event(&e);
            let typed = decode_event(&enc).expect("typed");
            prop_assert_eq!(&typed, &decode_event_tree(&enc).expect("tree"));
            prop_assert_eq!(typed, e);
        }

        /// On any text, both decoders accept the same inputs and read them
        /// the same.
        #[test]
        fn both_decoders_agree_on_any_text(s in any::<String>()) {
            prop_assert_eq!(decode_event(&s).ok(), decode_event_tree(&s).ok());
        }
    }

    #[test]
    fn both_decoders_agree_on_the_edges() {
        let base = r#"{"a":"x","d":"allowed","fs":"none","l":"log","p":"request","q":7,"r":1,"s":"pending","v":"gateway_observed","y":"sys""#;
        for tail in [
            "}",
            r#","c":null}"#,
            r#","c":2}"#,
            r#","c":2.5}"#,
            r#","i":null}"#,
            r#","i":{}}"#,
            r#","i":[]}"#,
            r#","i":{"/a":null}}"#,
            r#","i":{"/a":[1]}}"#,
            r#","i":{"/a":{}}}"#,
            r#","i":{"/a":{"t":5}}}"#,
            r#","i":{"/a":{"t":5.5}}}"#,
            r#","i":{"/a":{"t":5,"h":"00"}}}"#,
            r#","i":{"/a":{"x":5}}}"#,
            r#","i":{"/a":{"h":"zz"}}}"#,
            r#","i":{"/a":{"h":"0000000000000000000000000000000000000000000000000000000000000000"}}}"#,
            r#","i":{"/a":18446744073709551615}}"#,
            r#","i":{"/a":-9223372036854775808}}"#,
            r#","i":{"/a":3.0}}"#,
            r#","i":{"/a":"é\n"}}"#,
            r#","f":{"ok":true},"unknown":{"deep":[1,2]}}"#,
            r#","q":-1}"#,
        ] {
            let s = format!("{base}{tail}");
            assert_eq!(decode_event(&s).ok(), decode_event_tree(&s).ok(), "{s}");
        }
        for missing in ["a", "d", "fs", "l", "p", "q", "r", "s", "v", "y"] {
            let v: Value = serde_json::from_str(&format!("{base}}}")).unwrap();
            let mut m = v.as_object().unwrap().clone();
            m.remove(missing);
            let s = Value::Object(m).to_string();
            assert!(decode_event(&s).is_err(), "{missing}");
            assert!(decode_event_tree(&s).is_err(), "{missing}");
        }
    }
}

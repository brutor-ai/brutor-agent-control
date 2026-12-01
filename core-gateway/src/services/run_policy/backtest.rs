// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Backtest: what a candidate run policy would have done to recorded runs
//!
//! A backtest judges a candidate policy against the AI System's runs of the
//! last 1 to 30 days, step by step, with the one judgement the gateway uses
//! live ([`super::judge_step`]). It sends nothing and writes nothing to the
//! database: a job's state, result and refused steps live in Redis, with a
//! TTL, until they expire.
//!
//! The pieces:
//!
//! * the re-decision of a recorded run ([`Redecider`]), shared with replay:
//!   each step judged over the events before it as they stood at its
//!   decision (an event whose outcome came later is pending), a step the
//!   candidate would have refused becoming, for the steps after it, the
//!   refusal it would then have been (its delegation never happened), and
//!   the history kept tiered as the hot copy keeps it (the newest events
//!   whole, the older ones folded into the clause summaries) so a long run
//!   costs what live judging costs;
//! * the arguments a judgement reads: the step's retained request body,
//!   read only when it is the body the gateway captured (its sealed content
//!   digest matches). A body that was erased, redacted, truncated or never
//!   stored is unreadable, and a step that needs it is counted in
//!   `unreadable_steps`, never as "would pass";
//! * the tally of a job ([`Tally`]) and its result body;
//! * the jobs themselves ([`JobStore`], [`spawn_job`]): queued, run at most
//!   [`BACKTEST_CONCURRENCY`] at a time per process, polled, paged and
//!   cancelled from any replica.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use brutor_time::UtcDateTime;
use serde_json::{Value, json};

use super::{
    CompiledPolicy, DependencyCards, Mode, RecordKeys, RunVerdict, StepCtx, StoredPolicy, Verdict,
};
use crate::services::run_facts::{self, Extractor, FactsKeys};
use crate::services::run_history::{
    self, ClauseFp, ClauseRead, ClauseSummary, Decision, FactsState, FoldError, Phase, Provenance,
    RunEvent, RunHistory, State,
};

// ---------------------------------------------------------------------------
// Published bounds
// ---------------------------------------------------------------------------

/// The runs a backtest reads at most (the newest first).
pub const RUN_POLICY_BACKTEST_MAX_RUNS: usize = 2000;
/// The window a backtest reads, in days.
pub const BACKTEST_MIN_WINDOW_DAYS: i64 = 1;
pub const BACKTEST_MAX_WINDOW_DAYS: i64 = 30;
/// The refused steps a result's summary carries.
pub const RUN_POLICY_BACKTEST_SAMPLES: usize = 20;
/// The jobs one process runs at once; the others wait queued.
pub const BACKTEST_CONCURRENCY: usize = 2;
/// The queued or running jobs a tenant may hold, over every replica.
pub const RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT: usize = 4;
/// The queued or running jobs one process may hold.
pub const RUN_POLICY_BACKTEST_MAX_JOBS_PER_PROCESS: usize = 16;
/// A start beyond either bound is answered `429` with this `Retry-After`.
pub const BACKTEST_START_RETRY_AFTER_SECS: u64 = 5;
/// Past this many refused steps a job fails `backtest_too_large`: the
/// samples route pages through every refused step, so a job keeps them all,
/// and a partial result would read as fewer refusals.
pub const RUN_POLICY_BACKTEST_MAX_REFUSED_STEPS: u64 = 100_000;
/// How long a job, its result and its refused steps are kept.
pub const RUN_POLICY_BACKTEST_JOB_TTL_SECS: u64 = 86_400;
/// A queued or running job with no sign of life for this long is failed
/// (`backtest_failed`): the replica that held it is gone.
pub const BACKTEST_STALE_AFTER_SECS: i64 = 60;
/// How often the process holding a job shows it is alive.
pub const BACKTEST_BEAT_SECS: u64 = 10;
/// A page of the samples route.
pub const SAMPLES_PAGE_MAX: usize = 500;
pub const SAMPLES_PAGE_DEFAULT: usize = 100;
/// The prefix of a job id (`rpbj_` and a ULID).
pub const JOB_ID_PREFIX: &str = "rpbj_";

/// The error codes of the job protocol.
pub mod codes {
    pub const NOT_FOUND: &str = "backtest_job_not_found";
    pub const NOT_FINISHED: &str = "backtest_not_finished";
    pub const UNAVAILABLE: &str = "backtest_unavailable";
    pub const FAILED: &str = "backtest_failed";
    pub const TOO_LARGE: &str = "backtest_too_large";
    pub const WINDOW: &str = "backtest_window_invalid";
    pub const CURSOR: &str = "backtest_cursor_invalid";
    pub const POLICY_ID: &str = "backtest_policy_id_mismatch";
    pub const UNREADABLE: &str = "run_policy_unreadable";
}

/// The hot events a re-decision keeps whole before it folds older ones
/// into the clause summaries (exactly as the hot copy does: a judgement
/// over the tiers is the judgement over the whole history).
const HOT_KEEP: usize = 256;

// ---------------------------------------------------------------------------
// The step's arguments: its retained request body
// ---------------------------------------------------------------------------

/// What a step's retained request body gives a judgement.
#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    /// The step's arguments as the gateway judged them (`None`: the call
    /// carried none).
    Args(Option<Value>),
    /// Erased, redacted, truncated, never stored, or not the body the
    /// gateway captured: the step cannot be judged from it.
    Unreadable,
}

/// The body of a `proxy_logs` row, read only when it is exactly what the
/// gateway captured: present, not cut by the store policy, and equal to the
/// sealed content digest (a redacted or altered body is not). Then the
/// step's arguments as its surface judged them.
pub fn body_of_row(proxy_type: &str, preview: Option<&str>, content_hash: Option<&str>) -> Body {
    use sha2::Digest as _;
    let (Some(preview), Some(hash)) = (preview, content_hash) else {
        return Body::Unreadable;
    };
    if preview.ends_with(crate::services::data_retention::TRUNCATION_MARKER)
        || hex::encode(sha2::Sha256::digest(preview.as_bytes())) != hash
    {
        return Body::Unreadable;
    }
    match serde_json::from_str::<Value>(preview) {
        Ok(v) => step_args(proxy_type, &v),
        Err(_) => Body::Unreadable,
    }
}

/// The arguments a surface judges in a request body: an MCP call's
/// `params.arguments`, a skill's `input_params`, an A2A message's data part
/// (several data parts are not one argument object: unreadable), a model
/// call's whole request.
pub fn step_args(proxy_type: &str, body: &Value) -> Body {
    use crate::constants::proxy;
    match proxy_type {
        proxy::MCP | proxy::VIRTUAL_MCP => {
            Body::Args(body.get("params").and_then(|p| p.get("arguments")).cloned())
        }
        proxy::SKILL => Body::Args(body.get("input_params").cloned()),
        proxy::A2A => {
            let Some(message) = body
                .get("params")
                .and_then(|p| p.get("message"))
                .or_else(|| body.get("message"))
            else {
                return Body::Args(None);
            };
            let parts = crate::services::data_scope::a2a_arguments(message);
            match parts.as_slice() {
                [] => Body::Args(None),
                [one] => Body::Args(Some((*one).clone())),
                _ => Body::Unreadable,
            }
        }
        proxy::LLM | proxy::BATCH => Body::Args(Some(body.clone())),
        _ => Body::Args(None),
    }
}

/// The canonical action of a recorded `proxy_logs` row on the four step
/// surfaces (`mcp:<server id>/<tool>`, `system:<tool>`, `skill:<skill id>`,
/// `a2a:<card id>`), `None` for a row that is not such a call (a model
/// call, a listing, an OAuth event).
pub fn action_of_row(
    proxy_type: &str,
    proxy_subtype: Option<&str>,
    mcp_method: Option<&str>,
    server_id: Option<&str>,
    capability: Option<&str>,
    skill_id: Option<&str>,
) -> Option<String> {
    use crate::constants::proxy;
    use crate::services::run_budget::{BookingSurface, canonical_action};
    fn present(s: Option<&str>) -> Option<&str> {
        s.filter(|v| !v.is_empty())
    }
    match proxy_type {
        proxy::MCP | proxy::VIRTUAL_MCP => {
            if mcp_method != Some("tools/call") {
                return None;
            }
            let tool = present(capability)?;
            if proxy_subtype == Some(crate::constants::proxy_subtype::SYSTEM_SERVER) {
                Some(canonical_action(BookingSurface::System, tool, None))
            } else {
                Some(canonical_action(
                    BookingSurface::Mcp,
                    present(server_id)?,
                    Some(tool),
                ))
            }
        }
        proxy::SKILL => Some(canonical_action(
            BookingSurface::Skill,
            present(skill_id)?,
            None,
        )),
        proxy::A2A => Some(canonical_action(
            BookingSurface::A2a,
            present(server_id)?,
            None,
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The re-decision of a recorded run
// ---------------------------------------------------------------------------

/// What every judgement of a re-decision shares.
pub struct Judging<'a> {
    pub policies: Vec<&'a CompiledPolicy>,
    pub keys: &'a FactsKeys,
    pub records: RecordKeys<'a>,
}

/// An event as a step decided at `t` saw it: one whose outcome was recorded
/// after `t` was still pending then (no outcome, no facts).
pub fn as_seen_at(e: &RunEvent, t: i64) -> RunEvent {
    let later = e.decision == Decision::Allowed
        && e.state == State::Final
        && e.completed_at_ms.is_some_and(|c| c > t);
    if !later {
        return e.clone();
    }
    RunEvent {
        phase: Phase::Request,
        state: State::Pending,
        completed_at_ms: None,
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        ..e.clone()
    }
}

/// The event a refused step is: refused, final, phase `error`, no facts.
pub fn refused_event(e: &RunEvent) -> RunEvent {
    RunEvent {
        decision: Decision::Refused,
        phase: Phase::Error,
        state: State::Final,
        completed_at_ms: None,
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        ..e.clone()
    }
}

/// Whether an event is one of the AI System's steps (a delegate's or a
/// host's report is an event of the run, not a step the gateway decided).
pub fn is_step(e: &RunEvent, ai_system_id: &str) -> bool {
    e.ai_system_id == ai_system_id && e.provenance == Provenance::GatewayObserved
}

/// Whether judging a step of `action` under `pol` reads the step's
/// arguments: a correlation, a summed or record argument, or a condition.
fn policy_reads_args(pol: &CompiledPolicy, action: &str) -> bool {
    if !pol.applies(action) {
        return false;
    }
    if pol.consumes.is_some() || pol.condition.is_some() {
        return true;
    }
    let conditioned = |m: &super::Matcher| m.condition.is_some() || !m.pairs.is_empty();
    match &pol.capped {
        Some(super::kinds::Capped::SumAtMost(_)) => true,
        Some(c) => !c.ref_pairs().is_empty() || capped_conditioned(c),
        None => conditioned(&pol.event) || pol.invalidated_by.as_ref().is_some_and(conditioned),
    }
}

fn capped_conditioned(c: &super::kinds::Capped) -> bool {
    use super::kinds::Capped;
    match c {
        Capped::SumAtMost(_) => true,
        Capped::Exclusive(x) => x
            .sides
            .iter()
            .any(|m| m.condition.is_some() || !m.pairs.is_empty()),
        Capped::OncePer(o) => o.per.condition.is_some() || !o.per.pairs.is_empty(),
    }
}

/// One kept event of a re-decision.
struct Kept {
    event: RunEvent,
    refused: bool,
}

/// The re-decision of one recorded run, event by event in seq order.
pub struct Redecider<'a> {
    j: &'a Judging<'a>,
    /// Whether the clauses can be folded (a freshness clause keeps every
    /// event whole: its summary is not exact).
    fold: bool,
    hot: Vec<Kept>,
    summaries: BTreeMap<ClauseFp, ClauseSummary>,
    compacted_through: u32,
    refused_logs: BTreeSet<String>,
}

impl<'a> Redecider<'a> {
    pub fn new(j: &'a Judging<'a>) -> Self {
        let fold = !j.policies.iter().any(|p| run_history::clause_is_fresh(p));
        let summaries = j
            .policies
            .iter()
            .map(|p| (p.cfp.clone(), ClauseSummary::empty(p.kind)))
            .collect();
        Self {
            j,
            fold,
            hot: Vec::new(),
            summaries,
            compacted_through: 0,
            refused_logs: BTreeSet::new(),
        }
    }

    /// Whether a policy applies to a step of `action`.
    pub fn applies(&self, action: &str) -> bool {
        self.j.policies.iter().any(|p| p.applies(action))
    }

    /// Whether judging a step of `action` reads its arguments.
    pub fn reads_args(&self, action: &str) -> bool {
        self.j.policies.iter().any(|p| policy_reads_args(p, action))
    }

    /// The inputs the policies read of `e` that its recording lacks (the
    /// recording holds only what the live policies named).
    pub fn missing_inputs(&self, e: &RunEvent) -> BTreeMap<String, bool> {
        if e.provenance != Provenance::GatewayObserved {
            return BTreeMap::new();
        }
        super::input_pointers(&self.j.policies, &e.action)
            .into_iter()
            .filter(|(p, _)| !e.inputs.contains_key(p))
            .collect()
    }

    /// Add to `e` the inputs `missing` from its arguments, as live records
    /// them (a sensitive one as its HMAC).
    pub fn complete(
        &self,
        e: &mut RunEvent,
        missing: &BTreeMap<String, bool>,
        args: Option<&Value>,
    ) {
        for (k, v) in run_facts::record_inputs(missing, args, self.j.keys) {
            e.inputs.entry(k).or_insert(v);
        }
    }

    /// Judge a step of `action` decided at `now` with `args`, over the
    /// events kept so far as they stood at `now`.
    pub fn judge(
        &self,
        action: &str,
        ai_system_id: &str,
        args: Option<&Value>,
        now: i64,
    ) -> RunVerdict {
        let ctx = StepCtx {
            action,
            ai_system_id,
            args,
            now_ms: now,
            keys: self.j.keys,
            records: self.j.records,
            live: &[],
        };
        let hot: Vec<RunEvent> = self
            .hot
            .iter()
            .map(|k| {
                if k.refused {
                    refused_event(&k.event)
                } else {
                    as_seen_at(&k.event, now)
                }
            })
            .collect();
        let summaries = if self.compacted_through == 0 {
            BTreeMap::new()
        } else {
            self.j
                .policies
                .iter()
                .map(|p| {
                    let ck: Vec<String> = super::step_ckeys(p, &ctx)
                        .into_iter()
                        .filter(|k| k != run_history::RID_KV_FIELD)
                        .collect();
                    (p.cfp.clone(), ClauseRead::of(&self.summaries[&p.cfp], &ck))
                })
                .collect()
        };
        let history = RunHistory {
            hot,
            summaries,
            compacted_through: self.compacted_through,
            ..RunHistory::default()
        };
        super::judge_step(&ctx, &history, &self.j.policies, super::HistoryState::Ok)
    }

    /// Keep `e` for the steps after it: as the refusal it would have been
    /// when `refused`. A delegate event of a refused step is dropped (the
    /// delegation never happened).
    pub fn push(&mut self, e: RunEvent, refused: bool) {
        if e.is_delegate_reported() && self.refused_logs.contains(&e.proxy_log_id) {
            return;
        }
        if refused {
            self.refused_logs.insert(e.proxy_log_id.clone());
        }
        self.hot.push(Kept { event: e, refused });
    }

    /// Fold the oldest kept events that every later step sees final
    /// (`horizon`: the earliest decision time of the steps still to come)
    /// into the clause summaries, keeping the newest whole.
    pub fn compact(&mut self, horizon: i64) -> Result<(), FoldError> {
        if !self.fold || self.hot.len() <= 2 * HOT_KEEP {
            return Ok(());
        }
        let cut = self.hot.len() - HOT_KEEP;
        let mut keep = Vec::with_capacity(self.hot.len());
        let mut folded: Vec<RunEvent> = Vec::new();
        for (i, k) in std::mem::take(&mut self.hot).into_iter().enumerate() {
            let settled = k.refused || {
                let seen = as_seen_at(&k.event, horizon);
                seen.state == State::Final && seen == k.event
            };
            if i < cut && settled {
                folded.push(if k.refused {
                    refused_event(&k.event)
                } else {
                    k.event
                });
            } else {
                keep.push(k);
            }
        }
        self.hot = keep;
        if folded.is_empty() {
            return Ok(());
        }
        let through = folded.iter().map(|e| e.seq).max().unwrap_or(0);
        for p in &self.j.policies {
            let s = self
                .summaries
                .get_mut(&p.cfp)
                .ok_or(FoldError::KindMismatch)?;
            run_history::fold(p, &p.ai_system_id, s, folded.iter(), horizon)?;
            s.through = s.through.max(through);
        }
        self.compacted_through = self.compacted_through.max(through);
        Ok(())
    }
}

/// The earliest decision time of every step from each index on: what a
/// compaction may fold against.
pub fn horizons(events: &[RunEvent]) -> Vec<i64> {
    let mut out = vec![i64::MAX; events.len() + 1];
    for i in (0..events.len()).rev() {
        out[i] = out[i + 1].min(events[i].requested_at_ms);
    }
    out
}

// ---------------------------------------------------------------------------
// One run's backtest
// ---------------------------------------------------------------------------

/// A step the candidate would have refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub root_task_id: String,
    pub seq: u32,
    pub action: String,
    pub reason: String,
    pub relied_on_seqs: Vec<u32>,
    pub requested_at_ms: i64,
    /// Allowed when it happened.
    pub newly: bool,
}

impl Sample {
    pub fn to_json(&self) -> Value {
        json!({
            "root_task_id": self.root_task_id, "seq": self.seq, "action": self.action,
            "reason": self.reason, "relied_on_seqs": self.relied_on_seqs,
            "requested_at": micros_time(self.requested_at_ms),
        })
    }
}

/// `2026-11-18T10:02:11.000000Z`.
pub fn micros_time(ms: i64) -> String {
    match UtcDateTime::from_unix_millis(ms) {
        Some(t) => t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        None => String::new(),
    }
}

/// What the candidate did to one run's steps.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunTally {
    pub steps: u64,
    pub refused: Vec<Sample>,
    pub held: u64,
    pub warned: u64,
    pub unreadable_steps: u64,
}

/// A run as the backtest reads it.
pub enum RunRead {
    /// Every event of the run, seq order.
    Events(Vec<RunEvent>),
    /// The history cannot be rebuilt (a lost row), or the run reached the
    /// hot copy's cap: never "would pass".
    Unreadable,
}

/// Backtest one run: every step of `ai_system_id`, seq order, judged under
/// the candidate (`j` holds exactly it) as if it were enforced, with the
/// counterfactual of its refusals. `body` gives a step's retained body by
/// its log id (asked only when a judgement needs it).
pub fn backtest_run(
    j: &Judging<'_>,
    ai_system_id: &str,
    root_task_id: &str,
    events: &[RunEvent],
    body: &mut dyn FnMut(&RunEvent) -> Body,
) -> Result<RunTally, FoldError> {
    let mut r = Redecider::new(j);
    let horizon = horizons(events);
    let mut tally = RunTally::default();
    // An earlier event whose inputs the candidate reads could not be read:
    // every later step the candidate judges rests on it.
    let mut tainted = false;
    for (i, recorded) in events.iter().enumerate() {
        let mut e = recorded.clone();
        let missing = r.missing_inputs(&e);
        let step = is_step(&e, ai_system_id);
        let needs_args = step && r.reads_args(&e.action);
        let read = if needs_args || !missing.is_empty() {
            Some(body(&e))
        } else {
            None
        };
        let mut refused = false;
        if step {
            tally.steps += 1;
            let unreadable = (needs_args && matches!(read, Some(Body::Unreadable)))
                || (tainted && r.applies(&e.action));
            if unreadable {
                tally.unreadable_steps += 1;
            } else if r.applies(&e.action) {
                let args = match &read {
                    Some(Body::Args(a)) => a.as_ref(),
                    _ => None,
                };
                let v = r.judge(&e.action, ai_system_id, args, e.requested_at_ms);
                if let Some(pv) = v.per_policy.first() {
                    match pv.verdict {
                        Verdict::Deny => {
                            refused = true;
                            tally.refused.push(Sample {
                                root_task_id: root_task_id.to_owned(),
                                seq: e.seq,
                                action: e.action.clone(),
                                reason: pv.reason.map(|x| x.as_str()).unwrap_or("").to_owned(),
                                relied_on_seqs: pv.relied_on.clone(),
                                requested_at_ms: e.requested_at_ms,
                                newly: e.decision == Decision::Allowed,
                            });
                        }
                        Verdict::ApprovalRequired => tally.held += 1,
                        Verdict::Warn => tally.warned += 1,
                        Verdict::Pass => {}
                    }
                }
            }
        }
        if !missing.is_empty() {
            match &read {
                Some(Body::Args(a)) => r.complete(&mut e, &missing, a.as_ref()),
                _ => tainted = true,
            }
        }
        r.push(e, refused);
        r.compact(horizon[i + 1])?;
    }
    Ok(tally)
}

// ---------------------------------------------------------------------------
// The tally of a job and its result body
// ---------------------------------------------------------------------------

/// The refused steps passed [`RUN_POLICY_BACKTEST_MAX_REFUSED_STEPS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StepsRuns {
    steps: u64,
    runs: u64,
}

impl StepsRuns {
    fn add(&mut self, steps: u64) {
        if steps > 0 {
            self.steps += steps;
            self.runs += 1;
        }
    }

    fn json(&self) -> Value {
        json!({"steps": self.steps, "runs": self.runs})
    }
}

/// Every count of a backtest, built run by run (newest run first).
#[derive(Debug, Clone)]
pub struct Tally {
    pub policy_id: String,
    pub window_days: i64,
    pub max_runs: usize,
    pub truncated: bool,
    evaluated_runs: u64,
    evaluated_steps: u64,
    refuse: StepsRuns,
    hold: StepsRuns,
    warn: StepsRuns,
    newly: StepsRuns,
    by_reason: BTreeMap<String, u64>,
    unreadable_runs: u64,
    unreadable_steps: u64,
    /// The first refused step of each reason.
    firsts: BTreeMap<String, (u64, Sample)>,
    /// The first refused steps in order (enough to fill the summary).
    head: Vec<(u64, Sample)>,
    order: u64,
}

impl Tally {
    pub fn new(policy_id: &str, window_days: i64, truncated: bool) -> Self {
        Self {
            policy_id: policy_id.to_owned(),
            window_days,
            max_runs: RUN_POLICY_BACKTEST_MAX_RUNS,
            truncated,
            evaluated_runs: 0,
            evaluated_steps: 0,
            refuse: StepsRuns::default(),
            hold: StepsRuns::default(),
            warn: StepsRuns::default(),
            newly: StepsRuns::default(),
            by_reason: BTreeMap::new(),
            unreadable_runs: 0,
            unreadable_steps: 0,
            firsts: BTreeMap::new(),
            head: Vec::new(),
            order: 0,
        }
    }

    pub fn refused_steps(&self) -> u64 {
        self.refuse.steps
    }

    /// A run whose history could not be read.
    pub fn add_unreadable(&mut self) {
        self.unreadable_runs += 1;
    }

    /// An evaluated run; `Err` when the refused steps pass the bound.
    pub fn add(&mut self, t: &RunTally) -> Result<(), TooLarge> {
        self.evaluated_runs += 1;
        self.evaluated_steps += t.steps;
        self.refuse.add(t.refused.len() as u64);
        self.newly
            .add(t.refused.iter().filter(|s| s.newly).count() as u64);
        self.hold.add(t.held);
        self.warn.add(t.warned);
        self.unreadable_steps += t.unreadable_steps;
        for s in &t.refused {
            *self.by_reason.entry(s.reason.clone()).or_default() += 1;
            let ord = self.order;
            self.order += 1;
            self.firsts
                .entry(s.reason.clone())
                .or_insert_with(|| (ord, s.clone()));
            if self.head.len() < 2 * RUN_POLICY_BACKTEST_SAMPLES + 32 {
                self.head.push((ord, s.clone()));
            }
        }
        if self.refuse.steps > RUN_POLICY_BACKTEST_MAX_REFUSED_STEPS {
            return Err(TooLarge);
        }
        Ok(())
    }

    /// The summary's samples: the first of each reason (reasons in byte
    /// order), then the rest in order, at most twenty.
    pub fn samples(&self) -> Vec<&Sample> {
        let mut out: Vec<&Sample> = self.firsts.values().map(|(_, s)| s).collect();
        let taken: BTreeSet<u64> = self.firsts.values().map(|(o, _)| *o).collect();
        for (o, s) in &self.head {
            if out.len() >= RUN_POLICY_BACKTEST_SAMPLES {
                break;
            }
            if !taken.contains(o) {
                out.push(s);
            }
        }
        out.truncate(RUN_POLICY_BACKTEST_SAMPLES);
        out
    }

    /// The result body.
    pub fn result(&self) -> Value {
        json!({
            "ok": true, "policy_id": self.policy_id, "window_days": self.window_days,
            "evaluated_runs": self.evaluated_runs, "evaluated_steps": self.evaluated_steps,
            "max_runs": self.max_runs, "truncated": self.truncated,
            "would_refuse": self.refuse.json(), "would_hold": self.hold.json(),
            "would_warn": self.warn.json(), "newly_refused": self.newly.json(),
            "by_reason": self.by_reason, "unreadable_runs": self.unreadable_runs,
            "unreadable_steps": self.unreadable_steps,
            "samples": self.samples().iter().map(|s| s.to_json()).collect::<Vec<_>>(),
        })
    }
}

// ---------------------------------------------------------------------------
// The candidate
// ---------------------------------------------------------------------------

/// The candidate a backtest judges: validated as at save, compiled by the
/// gateway's compile (with the provenances its composition registers, as
/// the live set is), judged as if enforced.
pub fn candidate(
    definition: &Value,
    extractors: &[Extractor],
    provenances: &[String],
    ai_system_id: &str,
    keys: &FactsKeys,
    cards: &DependencyCards,
) -> Result<CompiledPolicy, Value> {
    let ctx = super::RuleCtx {
        extractors,
        provenances,
        path_id: None,
        policy_count: 0,
    };
    if let Err(r) = super::validate_rule(definition, &ctx) {
        return Err(json!({"code": r.code, "problems": r.problems.iter()
            .map(|p| json!({"path": p.path, "problem": p.problem})).collect::<Vec<_>>()}));
    }
    let mut stored = StoredPolicy::from_rule(definition, 1, true);
    stored.mode = Mode::Enforce.as_str().to_owned();
    super::compile(&stored, extractors, provenances, ai_system_id, keys, cards)
        .map_err(|u| json!({"code": codes::UNREADABLE, "policy_id": u.id}))
}

// ---------------------------------------------------------------------------
// The reads (every statement, so a test prepares each against the schema)
// ---------------------------------------------------------------------------

/// The window's runs of an AI System, newest first.
pub const WINDOW_RUNS_SQL: &str = "SELECT root_task_id, started_at FROM ai_system_runs \
         WHERE tenant_id = $1 AND ai_system_id = $2 AND started_at >= $3 AND started_at <= $4 \
         ORDER BY started_at DESC, root_task_id DESC LIMIT $5";

/// The retained request bodies and their sealed digests.
pub const BODIES_SQL: &str = "SELECT id, proxy_type, request_body_preview, request_content_hash FROM proxy_logs \
         WHERE tenant_id = $1 AND id = ANY($2)";

/// An AI System's fact extractors.
pub const EXTRACTORS_SQL: &str = "SELECT action, phase, facts FROM run_fact_extractors \
         WHERE tenant_id = $1 AND group_id = $2 ORDER BY action, phase";

/// The delegate cards of an AI System's `shared_service` dependencies.
pub const CARDS_SQL: &str = "SELECT d.id, c.name FROM ai_system_dependencies d \
           JOIN agent_cards c ON c.id = d.agent_card_id AND c.tenant_id = d.tenant_id \
          WHERE d.tenant_id = $1 AND d.ai_system_id = $2 AND d.role = 'shared_service' \
          ORDER BY d.id";

/// Whether a run-policy decision was recorded for any of the steps.
pub const DECISIONS_SQL: &str = "SELECT EXISTS (SELECT 1 FROM run_policy_decisions \
                  WHERE tenant_id = $1 AND proxy_log_id = ANY($2))";

/// A contract version's run policies, fact extractors and dependencies.
pub const CLOSURE_SQL: &str = "SELECT resolved_closure->'run_policies', resolved_closure->'fact_extractors', \
                resolved_closure->'dependencies' \
           FROM ai_system_contracts WHERE tenant_id = $1 AND id = $2";

/// The delegate cards of a contract's own `shared_service` edges.
pub const CLOSURE_CARDS_SQL: &str = "SELECT d.id, c.name FROM ai_system_dependencies d \
               JOIN agent_cards c ON c.id = d.agent_card_id AND c.tenant_id = d.tenant_id \
              WHERE d.tenant_id = $1 AND d.ai_system_id = $2 AND d.role = 'shared_service' \
                AND d.agent_card_id = ANY($3) ORDER BY d.id";

/// Every statement the backtest, replay's run-policy step and the
/// proposer run.
pub const READS: &[&str] = &[
    WINDOW_RUNS_SQL,
    BODIES_SQL,
    EXTRACTORS_SQL,
    CARDS_SQL,
    DECISIONS_SQL,
    CLOSURE_SQL,
    CLOSURE_CARDS_SQL,
    super::propose::CALLS_SQL,
    super::propose::COSTS_SQL,
    crate::services::replay::executor::STEPS_SQL,
];

// ---------------------------------------------------------------------------
// Reading the database
// ---------------------------------------------------------------------------

/// The window's runs of an AI System, newest first: at most the bound, and
/// whether the window held more.
pub async fn window_runs(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    window_days: i64,
    now: UtcDateTime,
) -> Result<(Vec<(String, UtcDateTime)>, bool), sqlx::Error> {
    let since = now - brutor_time::days(window_days);
    let mut rows: Vec<(String, UtcDateTime)> = sqlx::query_as(WINDOW_RUNS_SQL)
        .bind(tenant_id)
        .bind(ai_system_id)
        .bind(since)
        .bind(now)
        .bind((RUN_POLICY_BACKTEST_MAX_RUNS + 1) as i64)
        .fetch_all(pool)
        .await?;
    let truncated = rows.len() > RUN_POLICY_BACKTEST_MAX_RUNS;
    rows.truncate(RUN_POLICY_BACKTEST_MAX_RUNS);
    Ok((rows, truncated))
}

/// A run's history rebuilt from `run_event_facts` into memory (never the
/// hot copy; nothing written). A lost row (a seq gap), a row that cannot be
/// read, or a run at the hot copy's cap is unreadable.
pub async fn read_run(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    root_task_id: &str,
) -> Result<RunRead, sqlx::Error> {
    use crate::services::run_history_durable as durable;
    let rows = match durable::load_rows(pool, tenant_id, root_task_id, None, 0, u32::MAX >> 1).await
    {
        Ok(r) => r,
        Err(durable::DurableError::Database(e)) => return Err(e),
        Err(_) => return Ok(RunRead::Unreadable),
    };
    let mut events = Vec::with_capacity(rows.len());
    for r in &rows {
        match r.to_event() {
            Ok(e) => events.push(e),
            Err(_) => return Ok(RunRead::Unreadable),
        }
    }
    Ok(judge_readable(events))
}

/// Whether rows read back make a history a backtest can judge.
pub fn judge_readable(events: Vec<RunEvent>) -> RunRead {
    let limits = run_history::Limits::published();
    let contiguous = events
        .iter()
        .enumerate()
        .all(|(i, e)| e.seq as usize == i + 1);
    let bytes: u64 = events
        .iter()
        .map(|e| run_history::encode_event(e).len() as u64)
        .sum();
    let at_cap = events.len() as u64 >= u64::from(limits.max_events) || bytes >= limits.max_bytes;
    if !contiguous || at_cap {
        RunRead::Unreadable
    } else {
        RunRead::Events(events)
    }
}

/// The retained bodies of `log_ids` (`proxy_logs.id`), each as a judgement
/// reads it; a log id with no row is absent (unreadable).
pub async fn bodies(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    log_ids: &[String],
) -> Result<BTreeMap<String, Body>, sqlx::Error> {
    if log_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(BODIES_SQL)
        .bind(tenant_id)
        .bind(log_ids)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, pt, preview, hash)| (id, body_of_row(&pt, preview.as_deref(), hash.as_deref())))
        .collect())
}

/// The log ids of a run whose bodies a judgement of `j` may need.
pub fn needed_bodies(j: &Judging<'_>, ai_system_id: &str, events: &[RunEvent]) -> Vec<String> {
    let r = Redecider::new(j);
    let ids: BTreeSet<String> = events
        .iter()
        .filter(|e| {
            (is_step(e, ai_system_id) && r.reads_args(&e.action)) || !r.missing_inputs(e).is_empty()
        })
        .map(|e| e.proxy_log_id.clone())
        .collect();
    ids.into_iter().collect()
}

/// An AI System's fact extractors and the delegate cards of its
/// `shared_service` dependencies, as the live set compiles against them
/// (the extractors of the fact sources `provenances` bring included).
pub async fn system_terms(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    ai_system_id: &str,
    provenances: &[String],
) -> Result<(Vec<Extractor>, DependencyCards), sqlx::Error> {
    let ex_rows: Vec<(String, String, Value)> = sqlx::query_as(EXTRACTORS_SQL)
        .bind(tenant_id)
        .bind(ai_system_id)
        .fetch_all(pool)
        .await?;
    let mut extractors = Vec::new();
    let sources = super::registered_sources(provenances);
    for (action, phase, facts) in ex_rows {
        // An extractor that cannot be read declares nothing: a candidate
        // naming its facts is refused at validation.
        if let Some(e) = Extractor::from_json_registered(
            &json!({"action": action, "phase": phase, "facts": facts}),
            &sources,
        ) {
            extractors.push(e);
        }
    }
    let card_rows: Vec<(String, String)> = sqlx::query_as(CARDS_SQL)
        .bind(tenant_id)
        .bind(ai_system_id)
        .fetch_all(pool)
        .await?;
    Ok((extractors, card_rows.into_iter().collect()))
}

// ---------------------------------------------------------------------------
// Replay's reads
// ---------------------------------------------------------------------------

/// A recorded run's history as replay re-decides it.
#[derive(Debug, Clone, PartialEq)]
pub enum ReplayHistory {
    Events(Vec<RunEvent>),
    /// The system kept no history when the run was recorded: no event and
    /// no run-policy decision exists for any of its steps.
    None,
    /// The history was kept and is gone (or cannot be rebuilt).
    Lost,
}

/// The recorded run's history for replay: its events, none (the run was
/// never history-keeping) or lost (decisions were recorded for its steps,
/// or rows are missing, and the events are not all there).
pub async fn replay_history(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    root_task_id: &str,
    step_ids: &[String],
) -> Result<ReplayHistory, sqlx::Error> {
    match read_run(pool, tenant_id, root_task_id).await? {
        RunRead::Unreadable => Ok(ReplayHistory::Lost),
        RunRead::Events(events) if !events.is_empty() => Ok(ReplayHistory::Events(events)),
        RunRead::Events(_) => {
            let decided: bool = sqlx::query_scalar(DECISIONS_SQL)
                .bind(tenant_id)
                .bind(step_ids)
                .fetch_one(pool)
                .await?;
            Ok(if decided {
                ReplayHistory::Lost
            } else {
                ReplayHistory::None
            })
        }
    }
}

/// The run policies of a contract version: its closure's `run_policies`
/// section, compiled by the gateway's compile against the closure's fact
/// extractors, a `consumes` dependency resolved against the closure's own
/// `shared_service` edges. `None`: the contract holds no run policy.
pub async fn closure_run_policies(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    contract_id: &str,
    ai_system_id: &str,
    keys: &FactsKeys,
) -> Result<Option<super::CompiledSet>, sqlx::Error> {
    let row: Option<(Option<Value>, Option<Value>, Option<Value>)> = sqlx::query_as(CLOSURE_SQL)
        .bind(tenant_id)
        .bind(contract_id)
        .fetch_optional(pool)
        .await?;
    let Some((policies, extractors, dependencies)) = row else {
        return Ok(None);
    };
    let stored = closure_policies(policies.as_ref());
    if stored.is_empty() {
        return Ok(None);
    }
    let extractors = closure_extractors(extractors.as_ref());
    let card_ids = closure_shared_cards(dependencies.as_ref());
    let rows: Vec<(String, String)> = if card_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(CLOSURE_CARDS_SQL)
            .bind(tenant_id)
            .bind(ai_system_id)
            .bind(&card_ids)
            .fetch_all(pool)
            .await?
    };
    let cards: DependencyCards = rows.into_iter().collect();
    Ok(Some(super::CompiledSet::compile(
        tenant_id,
        ai_system_id,
        &stored,
        extractors,
        Vec::new(),
        &[],
        keys,
        &cards,
        0,
    )))
}

/// A closure's `run_policies` entries as stored policies (an entry that is
/// not one still compiles, as unreadable: it refuses what it may apply to).
pub fn closure_policies(section: Option<&Value>) -> Vec<StoredPolicy> {
    section
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .map(|e| StoredPolicy {
                    id: e["id"].as_str().unwrap_or("").to_owned(),
                    kind: e["kind"].as_str().unwrap_or("").to_owned(),
                    definition: e.get("definition").cloned().unwrap_or(Value::Null),
                    effect: e["effect"].as_str().unwrap_or("").to_owned(),
                    mode: e["mode"].as_str().unwrap_or("").to_owned(),
                    version: 1,
                    enabled: e["enabled"].as_bool().unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A closure's `fact_extractors` (one that cannot be read declares nothing).
pub fn closure_extractors(section: Option<&Value>) -> Vec<Extractor> {
    section
        .and_then(Value::as_array)
        .map(|l| l.iter().filter_map(Extractor::from_json).collect())
        .unwrap_or_default()
}

/// The agent cards of a closure's `shared_service` edges.
pub fn closure_shared_cards(section: Option<&Value>) -> Vec<String> {
    section
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter(|d| d["role"] == "shared_service")
                .filter_map(|d| d["agent_card_id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

pub use jobs::*;

mod jobs;

/// The process's job slots and run slots.
pub struct Slots {
    pub jobs: Arc<tokio::sync::Semaphore>,
    pub runs: Arc<tokio::sync::Semaphore>,
}

/// This process's slots.
pub fn slots() -> &'static Slots {
    static SLOTS: std::sync::OnceLock<Slots> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| Slots {
        jobs: Arc::new(tokio::sync::Semaphore::new(
            RUN_POLICY_BACKTEST_MAX_JOBS_PER_PROCESS,
        )),
        runs: Arc::new(tokio::sync::Semaphore::new(BACKTEST_CONCURRENCY)),
    })
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The durable run ledger, as a degraded admission's base
//!
//! Only under `BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`, while Redis
//! cannot be reached ([`super::store`]). A run's limits are kept on the
//! shared store: its counted terms (`brutor:run:<tenant>:<run>:<field>`:
//! model calls, tokens, cost, actions and their per-surface and per-action
//! bookings), the runs each principal starts in a window
//! (`brutor:runs:...`), the runs it holds open (`brutor:openruns:...`), and
//! its delegated depth floor. A replica that never saw one of them on the
//! shared store has no headroom to divide, and before this ledger every
//! such limit was refused: in practice every call, since each one is a run
//! (and a new run is never seen before its first step).
//!
//! The audit trail (`proxy_logs`, one row per governed step, written by
//! every replica) is the durable record of every run. Each replica reads it
//! while it admits on its own store (`services::degraded_run_ledger`), and
//! keeps what one complete read gave as a [`RunLedger`]:
//!
//! * the **runs** with a step in the last [`super::RUN_TTL_SECS`] (or a
//!   human approval still pending): for each, at least what its counters
//!   hold. A run of a complete read that the read does not name has taken
//!   no step, so its counters start at 0;
//! * each **principal**'s runs: the ones it started (by when), the ones it
//!   still holds open, and the deepest delegation depth it acted at in a
//!   run that has not ended (never less than its floor).
//!
//! Every figure is an upper bound of the shared value, never below it: a
//! step the gateway refused is counted as if it had been admitted, a
//! per-action counter starts at the run's whole action count, and a row
//! the principal could be named by is counted for each such name. A wrong
//! figure here can only make a share smaller.
//!
//! The ledger lags the shared counters by the audit writer's flush (a step
//! is in `proxy_logs` within about a second of finishing); a counter this
//! replica saw on the shared store starts from the higher of the two.

use std::collections::HashMap;

/// What one run used, as its audit rows record it: never less than its
/// counters hold.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunTotals {
    /// Model calls (`calls`): every model-call row of the run.
    pub calls: i64,
    /// Tokens (`tokens`): the model calls' total tokens.
    pub tokens: i64,
    /// Cost in micro-USD (`cost`): the model calls' estimated cost and every
    /// step's declared price, each rounded up to a micro-USD.
    pub cost_micros: i64,
    /// Governed steps that are not model calls (`actions`, and the bound of
    /// every `actions.<surface>` and `actions.a:<action>` booking).
    pub actions: i64,
    /// When the run's first step began (ms): its clock.
    pub started_ms: i64,
}

impl RunTotals {
    /// The ledger's value of the run counter `field`, `None` for a field the
    /// ledger has no figure of.
    pub fn of(&self, field: &str) -> Option<i64> {
        match field {
            "calls" => Some(self.calls),
            "tokens" => Some(self.tokens),
            "cost" => Some(self.cost_micros),
            "actions" => Some(self.actions),
            f if f.starts_with("actions.") => Some(self.actions),
            _ => None,
        }
    }

    pub fn add(&mut self, other: &RunTotals) {
        self.calls += other.calls;
        self.tokens += other.tokens;
        self.cost_micros += other.cost_micros;
        self.actions += other.actions;
        self.started_ms = match (self.started_ms, other.started_ms) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => a.min(b),
        };
    }
}

/// One principal's runs, as the ledger read gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalRuns {
    /// When each run this principal started began (ms), sorted.
    pub starts_ms: Vec<i64>,
    /// The runs it acted in that have not ended (an upper bound of the
    /// runs it holds open).
    pub open: i64,
    /// The deepest delegation depth it acted at in a run that has not
    /// ended: never less than its delegated floor.
    pub floor: u32,
}

/// What one complete read of the durable run ledger gave.
#[derive(Debug, Clone, Default)]
pub struct RunLedger {
    /// The read covers every run with a step since then (ms).
    pub since_ms: i64,
    /// Each run's totals, keyed by its counters' prefix
    /// (`brutor:run:<tenant>:<run>:`, [`run_prefix`]).
    pub runs: HashMap<String, RunTotals>,
    /// Each principal's runs, keyed by [`principal_key`].
    pub principals: HashMap<String, PrincipalRuns>,
    /// Each run's strictest cost ceiling (micro-USD) and the price kinds it
    /// requires (`tool_pricing::KindSet` bits), from the envelopes of the
    /// groups that took its steps, keyed by [`run_prefix`].
    pub strictest: HashMap<String, (Option<i64>, i64)>,
}

/// The prefix of every counter of the run `run_id` in `tenant_id`.
pub fn run_prefix(tenant_id: &str, run_id: &str) -> String {
    format!("{RUN_COUNTER_PREFIX}{tenant_id}:{run_id}:")
}

const RUN_COUNTER_PREFIX: &str = "brutor:run:";
const NEW_RUNS_PREFIX: &str = "brutor:runs:";
const OPEN_RUNS_PREFIX: &str = "brutor:openruns:";

/// The name a principal's runs are kept under: `<tenant>:<principal>`, where
/// a person's session (`session:<token type>:<user>`) is kept by its user
/// alone (`session:*:<user>`): the audit row records the user, not the token
/// type, so the user's runs on every token type are counted together.
pub fn principal_key(tenant_id: &str, principal_ref: &str) -> String {
    match principal_ref
        .strip_prefix("session:")
        .and_then(|rest| rest.split_once(':'))
    {
        Some((_, user)) => format!("{tenant_id}:session:*:{user}"),
        None => format!("{tenant_id}:{principal_ref}"),
    }
}

/// The principals an audit row could be acting as: its agent, its API key,
/// its person and its credential reference (`run_identity::principal_ref`
/// names one of them). Counting the row for each keeps every figure at or
/// above the principal's own.
pub fn row_principals(
    tenant_id: &str,
    actor_agent_id: Option<&str>,
    api_key_id: Option<&str>,
    gateway_user_id: Option<&str>,
    credential_ref: Option<&str>,
) -> Vec<String> {
    let some = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(str::to_owned);
    let mut out = Vec::with_capacity(4);
    if let Some(a) = some(actor_agent_id) {
        out.push(principal_key(tenant_id, &format!("agent:{a}")));
    }
    if let Some(k) = some(api_key_id) {
        out.push(principal_key(tenant_id, &format!("api_key:{k}")));
    }
    if let Some(u) = some(gateway_user_id) {
        out.push(format!("{tenant_id}:session:*:{u}"));
    }
    if let Some(r) = some(credential_ref) {
        out.push(principal_key(tenant_id, &r));
    }
    out.sort();
    out.dedup();
    out
}

impl RunLedger {
    /// The ledger's value of the run counter `key`
    /// (`brutor:run:<tenant>:<run>:<field>`): the run's figure when the read
    /// names the run, 0 when it does not (it took no step). `None` for a key
    /// that is not a run counter the ledger has a figure of.
    pub fn run_counter(&self, key: &str) -> Option<i64> {
        let rest = key.strip_prefix(RUN_COUNTER_PREFIX)?;
        if rest.starts_with("depthfloor") {
            return None;
        }
        // The prefix that names a run of the read, if one does: a run id
        // may itself hold a `:`, so every split is tried.
        let mut field_of_unnamed = None;
        for (i, _) in key.match_indices(':').skip(3) {
            let (prefix, field) = (&key[..=i], &key[i + 1..]);
            if let Some(totals) = self.runs.get(prefix) {
                if let Some(v) = totals.of(field) {
                    return Some(v);
                }
            } else if field_of_unnamed.is_none() && RunTotals::default().of(field).is_some() {
                field_of_unnamed = Some(0);
            }
        }
        field_of_unnamed
    }

    /// The ledger's count of the runs `<principal>` started in the window
    /// the new-runs key names (`brutor:runs:<tenant>:<principal>:<window
    /// secs>:<index>`). `None` when the window began before the read covers.
    pub fn new_runs(&self, key: &str) -> Option<i64> {
        let rest = key.strip_prefix(NEW_RUNS_PREFIX)?;
        let (rest, idx) = rest.rsplit_once(':')?;
        let (owner, secs) = rest.rsplit_once(':')?;
        let (idx, secs): (i64, i64) = (idx.parse().ok()?, secs.parse().ok()?);
        let (from, to) = (
            idx.checked_mul(secs)? * 1000,
            (idx + 1).checked_mul(secs)? * 1000,
        );
        if from < self.since_ms {
            return None;
        }
        let (tenant, principal) = owner.split_once(':')?;
        let Some(runs) = self.principals.get(&principal_key(tenant, principal)) else {
            return Some(0);
        };
        Some(
            runs.starts_ms
                .iter()
                .filter(|s| **s >= from && **s < to)
                .count() as i64,
        )
    }

    /// The ledger's count of the runs `<principal>` holds open
    /// (`brutor:openruns:<tenant>:<principal>`).
    pub fn open_runs(&self, key: &str) -> Option<i64> {
        let owner = key.strip_prefix(OPEN_RUNS_PREFIX)?;
        let (tenant, principal) = owner.split_once(':')?;
        Some(
            self.principals
                .get(&principal_key(tenant, principal))
                .map_or(0, |r| r.open),
        )
    }

    /// The principal's delegated floor as the ledger bounds it: the deepest
    /// depth it acted at in a run that has not ended, 0 when it acted in
    /// none.
    pub fn floor(&self, tenant_id: &str, principal_ref: &str) -> u32 {
        self.principals
            .get(&principal_key(tenant_id, principal_ref))
            .map_or(0, |r| r.floor)
    }

    /// When the run's first step began (ms), `None` for a run the read does
    /// not name.
    pub fn run_started_ms(&self, tenant_id: &str, run_id: &str) -> Option<i64> {
        self.runs
            .get(&run_prefix(tenant_id, run_id))
            .map(|t| t.started_ms)
            .filter(|ms| *ms > 0)
    }

    /// The run's strictest cost ceiling and required price kinds the read
    /// found, `None` for a run it does not name.
    pub fn strictest(&self, tenant_id: &str, run_id: &str) -> Option<(Option<i64>, i64)> {
        self.strictest.get(&run_prefix(tenant_id, run_id)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger() -> RunLedger {
        let mut l = RunLedger {
            since_ms: 1_000_000,
            ..Default::default()
        };
        l.runs.insert(
            run_prefix("t1", "r1"),
            RunTotals {
                calls: 6,
                tokens: 600,
                cost_micros: 42,
                actions: 3,
                started_ms: 2_000_000,
            },
        );
        l.runs.insert(
            run_prefix("t1", "odd:run"),
            RunTotals {
                calls: 2,
                ..Default::default()
            },
        );
        l.principals.insert(
            principal_key("t1", "api_key:k1"),
            PrincipalRuns {
                starts_ms: vec![3_600_000, 3_600_500, 7_200_000],
                open: 2,
                floor: 3,
            },
        );
        l
    }

    #[test]
    fn a_named_run_has_its_totals_and_an_unnamed_one_starts_at_zero() {
        let l = ledger();
        assert_eq!(l.run_counter("brutor:run:t1:r1:calls"), Some(6));
        assert_eq!(l.run_counter("brutor:run:t1:r1:tokens"), Some(600));
        assert_eq!(l.run_counter("brutor:run:t1:r1:cost"), Some(42));
        assert_eq!(l.run_counter("brutor:run:t1:r1:actions"), Some(3));
        // A booking is bounded by the run's actions.
        assert_eq!(
            l.run_counter("brutor:run:t1:r1:actions.a:mcp:srv-1/t"),
            Some(3)
        );
        assert_eq!(l.run_counter("brutor:run:t1:r1:actions.mcp"), Some(3));
        // A run id holding a `:` is still found.
        assert_eq!(l.run_counter("brutor:run:t1:odd:run:calls"), Some(2));
        // A run the read does not name took no step.
        assert_eq!(l.run_counter("brutor:run:t1:r-new:calls"), Some(0));
        assert_eq!(l.run_counter("brutor:run:t2:r1:cost"), Some(0));
    }

    #[test]
    fn what_is_not_a_run_counter_has_no_figure() {
        let l = ledger();
        for key in [
            "brutor:run:t1:r1:t0",
            "brutor:run:t1:r1:cost_ceiling",
            "brutor:run:depthfloor:t1:agent:a",
            "brutor:uq:d:req:grp:g:20000",
            "brutor:run:t1",
        ] {
            assert_eq!(l.run_counter(key), None, "{key}");
        }
    }

    #[test]
    fn new_runs_are_counted_in_their_window_and_an_older_window_is_unknown() {
        let l = ledger();
        // Window of 3600 s, index 1: [3 600 000, 7 200 000) ms.
        assert_eq!(l.new_runs("brutor:runs:t1:api_key:k1:3600:1"), Some(2));
        assert_eq!(l.new_runs("brutor:runs:t1:api_key:k1:3600:2"), Some(1));
        // A principal the read does not name started none.
        assert_eq!(l.new_runs("brutor:runs:t1:agent:other:3600:1"), Some(0));
        // A window that began before the read covers is not known.
        assert_eq!(l.new_runs("brutor:runs:t1:api_key:k1:3600:0"), None);
        assert_eq!(l.new_runs("brutor:runs:t1:api_key:k1:x:1"), None);
    }

    #[test]
    fn open_runs_and_the_floor() {
        let l = ledger();
        assert_eq!(l.open_runs("brutor:openruns:t1:api_key:k1"), Some(2));
        assert_eq!(l.open_runs("brutor:openruns:t1:agent:other"), Some(0));
        assert_eq!(l.floor("t1", "api_key:k1"), 3);
        assert_eq!(l.floor("t1", "agent:other"), 0);
    }

    #[test]
    fn a_session_is_kept_by_its_user_on_every_token_type() {
        assert_eq!(
            principal_key("t1", "session:portal:u7"),
            principal_key("t1", "session:console:u7")
        );
        assert_eq!(
            row_principals("t1", Some("a1"), Some("k1"), Some("u7"), None),
            vec![
                "t1:agent:a1".to_string(),
                "t1:api_key:k1".to_string(),
                "t1:session:*:u7".to_string(),
            ]
        );
        assert_eq!(
            row_principals("t1", None, Some(""), None, Some("mcp_oauth:idp:s")),
            vec!["t1:mcp_oauth:idp:s".to_string()]
        );
    }
}

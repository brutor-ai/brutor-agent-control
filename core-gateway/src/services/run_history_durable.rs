// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The durable record of a run's history
//!
//! Every event of a run has a row in `run_event_facts`. Most rows are
//! written by the background writer in the batch of the step's
//! `proxy_logs` row. A step of an action a run policy names (a **named
//! step**) is written here, synchronously, before it acts:
//!
//! * [`append_sync`]: the decision (pending when dispatched, final when
//!   refused or held), committed before the step is dispatched or answered;
//! * [`complete_sync`]: the outcome, committed before the reply.
//!
//! Each is one transaction with `synchronous_commit = on` (whatever the
//! server default), so the commit returns after the WAL flush and, on a
//! cluster with synchronous standbys, after they confirm. A cold rebuild
//! therefore holds every event a policy can read, and a missing row is
//! either harmless (decided under a pattern every replica already wrote
//! synchronously) or waited for ([`crate::services::run_history::gap_check`]).
//!
//! ## What the surfaces rely on
//!
//! * A failed or timed-out decision write means the step is **not
//!   dispatched**: it is refused `503 RUN_HISTORY_UNAVAILABLE`, reason
//!   `durable_append_failed`, and its event is completed as `error` (a
//!   timed-out commit may still have landed; the asynchronous write of the
//!   refused step upserts the same seq to `error`, so the row converges).
//! * A failed outcome write still returns the reply (the side effect
//!   happened); the row stays at its decision, which a rebuild reads as
//!   pending (fail closed), and the asynchronous write upserts the outcome
//!   later.
//!
//! The upsert never lowers `durability` from `sync` and never turns a
//! final row back into a pending one, so the two writers can land in any
//! order.

use std::collections::BTreeMap;
use std::time::Duration;

use brutor_time::UtcDateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

use crate::services::run_history::{
    Decision, FactsState, FinalReason, Phase, Provenance, RowAt, RunEvent, Scalar, State,
    row_is_pending,
};

/// A synchronous write that has not committed within this is a failure.
pub const DURABLE_APPEND_TIMEOUT_MS: u64 = 2000;

/// `durability` of a row written before its step acted.
pub const SYNC: &str = "sync";
/// `durability` of a row the background writer wrote.
pub const ASYNC: &str = "async";

/// One row of `run_event_facts`: the event of one step, as the background
/// writer and the synchronous append write it (and the spool carries it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, sqlx::FromRow)]
pub struct RunEventRecord {
    pub tenant_id: String,
    pub root_task_id: String,
    pub seq: i32,
    pub proxy_log_id: String,
    pub decided_at: UtcDateTime,
    pub durability: String,
    pub ai_system_id: String,
    pub action: String,
    pub decision: String,
    pub phase: String,
    pub provenance: String,
    pub occurred_at: UtcDateTime,
    /// `{"<pointer>": value | {"h": hex} | {"t": ms}}`; `None` when none.
    pub inputs: Option<Value>,
    /// `{"<name>": value | {"h": hex} | {"t": ms}}`; `None` when none.
    pub facts: Option<Value>,
    pub facts_state: String,
    /// The fact-HMAC keyring version of the keyed hashes in `inputs`;
    /// `None` exactly when `inputs` holds none.
    pub inputs_hmac_kid: Option<String>,
    /// The same for `facts`.
    pub facts_hmac_kid: Option<String>,
    /// Why the gateway made the event final without its outcome.
    pub final_reason: Option<String>,
    /// The skill activations that scoped the step (`RunEvent::activation_ids`).
    #[serde(default)]
    pub activation_ids: Vec<String>,
}

fn ms(t: i64) -> UtcDateTime {
    UtcDateTime::from_unix_millis(t).unwrap_or(UtcDateTime::MIN)
}

/// The key version a row names for `m`: the event's, when `m` holds a
/// keyed hash (the schema refuses a hash without its version, and a version
/// without a hash).
fn kid_for(m: &BTreeMap<String, Scalar>, kid: &Option<String>) -> Option<String> {
    let keyed = m.values().any(Scalar::is_hmac);
    if keyed && kid.is_none() {
        tracing::error!("a run event holds a keyed hash without its key version");
    }
    kid.clone().filter(|_| keyed)
}

fn scalars(m: &BTreeMap<String, Scalar>) -> Option<Value> {
    (!m.is_empty())
        .then(|| Value::Object(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect()))
}

impl RunEventRecord {
    /// The row of `event` of run `(tenant, root)`.
    pub fn of(tenant_id: &str, root_task_id: &str, e: &RunEvent, durability: &str) -> Self {
        let pending = e.is_pending();
        // `occurred_at`: the completion for an outcome of a dispatched step,
        // the decision otherwise.
        let occurred = match (e.decision, e.state, e.completed_at_ms) {
            (Decision::Allowed, State::Final, Some(c)) => c,
            _ => e.requested_at_ms,
        };
        Self {
            tenant_id: tenant_id.to_owned(),
            root_task_id: root_task_id.to_owned(),
            seq: i32::try_from(e.seq).unwrap_or(i32::MAX),
            proxy_log_id: e.proxy_log_id.clone(),
            decided_at: ms(e.requested_at_ms),
            durability: durability.to_owned(),
            ai_system_id: e.ai_system_id.clone(),
            action: e.action.clone(),
            decision: e.decision.as_str().to_owned(),
            // A pending row is at its decision.
            phase: if pending { Phase::Request } else { e.phase }
                .as_str()
                .to_owned(),
            provenance: e.provenance.as_str().to_owned(),
            occurred_at: ms(occurred),
            inputs: scalars(&e.inputs),
            facts: if pending { None } else { scalars(&e.facts) },
            facts_state: e.facts_state.as_str().to_owned(),
            inputs_hmac_kid: kid_for(&e.inputs, &e.inputs_hmac_kid),
            facts_hmac_kid: if pending {
                None
            } else {
                kid_for(&e.facts, &e.facts_hmac_kid)
            },
            final_reason: (!pending)
                .then(|| e.final_reason.map(|r| r.as_str().to_owned()))
                .flatten(),
            activation_ids: e.activation_ids.clone(),
        }
    }

    /// The event this row records. A row of an allowed, non-model step still
    /// at `request` is pending: its outcome was lost or not yet written.
    pub fn to_event(&self) -> Result<RunEvent, DurableError> {
        let map = |v: &Option<Value>| -> Result<BTreeMap<String, Scalar>, DurableError> {
            match v {
                None | Some(Value::Null) => Ok(BTreeMap::new()),
                Some(Value::Object(m)) => m
                    .iter()
                    .map(|(k, v)| {
                        Scalar::from_json(v)
                            .map(|s| (k.clone(), s))
                            .ok_or(DurableError::Unreadable("recorded value"))
                    })
                    .collect(),
                Some(_) => Err(DurableError::Unreadable("recorded values")),
            }
        };
        event_of(
            RowCols {
                seq: self.seq,
                proxy_log_id: &self.proxy_log_id,
                decided_at: self.decided_at,
                ai_system_id: &self.ai_system_id,
                action: &self.action,
                decision: &self.decision,
                phase: &self.phase,
                provenance: &self.provenance,
                occurred_at: self.occurred_at,
                facts_state: &self.facts_state,
                inputs_hmac_kid: &self.inputs_hmac_kid,
                facts_hmac_kid: &self.facts_hmac_kid,
                final_reason: &self.final_reason,
                activation_ids: &self.activation_ids,
            },
            map(&self.inputs)?,
            map(&self.facts)?,
        )
    }
}

/// The columns of a row an event is made of ([`event_of`]).
struct RowCols<'a> {
    seq: i32,
    proxy_log_id: &'a str,
    decided_at: UtcDateTime,
    ai_system_id: &'a str,
    action: &'a str,
    decision: &'a str,
    phase: &'a str,
    provenance: &'a str,
    occurred_at: UtcDateTime,
    facts_state: &'a str,
    inputs_hmac_kid: &'a Option<String>,
    facts_hmac_kid: &'a Option<String>,
    final_reason: &'a Option<String>,
    activation_ids: &'a [String],
}

/// The event a row records, from its columns and its two maps: the one
/// reading of a row ([`RunEventRecord::to_event`], [`load_events`]).
fn event_of(
    c: RowCols<'_>,
    inputs: BTreeMap<String, Scalar>,
    facts: BTreeMap<String, Scalar>,
) -> Result<RunEvent, DurableError> {
    let bad = |what: &'static str| DurableError::Unreadable(what);
    let decision = Decision::parse(c.decision).ok_or(bad("decision"))?;
    let phase = Phase::parse(c.phase).ok_or(bad("phase"))?;
    let pending = row_is_pending(c.action, decision, phase);
    let decided = c.decided_at.unix_millis();
    let final_dispatched = decision == Decision::Allowed && !pending;
    Ok(RunEvent {
        seq: u32::try_from(c.seq).map_err(|_| bad("seq"))?,
        action: c.action.to_owned(),
        ai_system_id: c.ai_system_id.to_owned(),
        decision,
        phase,
        state: if pending {
            State::Pending
        } else {
            State::Final
        },
        provenance: Provenance::parse(c.provenance).ok_or(bad("provenance"))?,
        requested_at_ms: decided,
        completed_at_ms: (final_dispatched && !c.action.starts_with("model:"))
            .then(|| c.occurred_at.unix_millis()),
        inputs,
        facts,
        facts_state: FactsState::parse(c.facts_state).ok_or(bad("facts_state"))?,
        proxy_log_id: c.proxy_log_id.to_owned(),
        inputs_hmac_kid: c.inputs_hmac_kid.clone(),
        facts_hmac_kid: c.facts_hmac_kid.clone(),
        final_reason: match c.final_reason {
            None => None,
            Some(r) => Some(FinalReason::parse(r).ok_or(bad("final_reason"))?),
        },
        activation_ids: c.activation_ids.to_vec(),
    })
}

/// A row as a rebuild reads it: the two maps as their JSON text, read
/// straight into scalars (no JSON tree per row).
#[derive(sqlx::FromRow)]
struct EventRow {
    seq: i32,
    proxy_log_id: String,
    decided_at: UtcDateTime,
    ai_system_id: String,
    action: String,
    decision: String,
    phase: String,
    provenance: String,
    occurred_at: UtcDateTime,
    inputs: Option<String>,
    facts: Option<String>,
    facts_state: String,
    inputs_hmac_kid: Option<String>,
    facts_hmac_kid: Option<String>,
    final_reason: Option<String>,
    activation_ids: Vec<String>,
}

/// Every row of a run in seq order (a cold rebuild), each with its seq and
/// decision time and the event it records: [`load_rows`] and
/// [`RunEventRecord::to_event`] in one read.
pub async fn load_events(
    pool: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
) -> Result<Vec<(i32, i64, RunEvent)>, DurableError> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT seq, proxy_log_id, decided_at, ai_system_id, action, decision, phase, provenance, \
                occurred_at, inputs::text AS inputs, facts::text AS facts, facts_state, \
                inputs_hmac_kid, facts_hmac_kid, final_reason, activation_ids \
           FROM run_event_facts WHERE tenant_id = $1 AND root_task_id = $2 AND seq > 0 ORDER BY seq",
    )
    .bind(tenant_id)
    .bind(root_task_id)
    .fetch_all(pool)
    .await?;
    let map = |t: &Option<String>| -> Result<BTreeMap<String, Scalar>, DurableError> {
        match t.as_deref() {
            None | Some("null") => Ok(BTreeMap::new()),
            Some(text) => crate::services::run_history::scalars_from_text(text)
                .map_err(|_| DurableError::Unreadable("recorded values")),
        }
    };
    rows.iter()
        .map(|r| {
            let e = event_of(
                RowCols {
                    seq: r.seq,
                    proxy_log_id: &r.proxy_log_id,
                    decided_at: r.decided_at,
                    ai_system_id: &r.ai_system_id,
                    action: &r.action,
                    decision: &r.decision,
                    phase: &r.phase,
                    provenance: &r.provenance,
                    occurred_at: r.occurred_at,
                    facts_state: &r.facts_state,
                    inputs_hmac_kid: &r.inputs_hmac_kid,
                    facts_hmac_kid: &r.facts_hmac_kid,
                    final_reason: &r.final_reason,
                    activation_ids: &r.activation_ids,
                },
                map(&r.inputs)?,
                map(&r.facts)?,
            )?;
            Ok((r.seq, r.decided_at.unix_millis(), e))
        })
        .collect()
}

/// A durable write or read that did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum DurableError {
    #[error("the run history row could not be written: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the run history row was not committed within {DURABLE_APPEND_TIMEOUT_MS} ms")]
    Timeout,
    #[error("a run history row cannot be read: {0}")]
    Unreadable(&'static str),
}

/// The upsert both writers use. A row never goes back from final to
/// pending, and never from `sync` to `async`; and a row is only ever
/// updated by its own step (the same reserved log id). After a cold
/// rebuild the run's next seq follows the newest durable row, so a row of
/// an unnamed action still in another replica's spool may arrive with a
/// seq a newer step has taken: it then changes nothing (`rows_affected`
/// 0) and the writer counts it, never overwriting the newer event.
pub const UPSERT_SQL: &str = "INSERT INTO run_event_facts \
    (tenant_id, root_task_id, seq, proxy_log_id, decided_at, durability, ai_system_id, action, \
     decision, phase, provenance, occurred_at, inputs, facts, facts_state, inputs_hmac_kid, \
     facts_hmac_kid, final_reason, activation_ids) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) \
    ON CONFLICT (tenant_id, root_task_id, seq) DO UPDATE SET \
      durability = CASE WHEN run_event_facts.durability = 'sync' OR EXCLUDED.durability = 'sync' \
                        THEN 'sync' ELSE 'async' END, \
      proxy_log_id = EXCLUDED.proxy_log_id, \
      decided_at = EXCLUDED.decided_at, \
      ai_system_id = EXCLUDED.ai_system_id, \
      action = EXCLUDED.action, \
      provenance = EXCLUDED.provenance, \
      inputs = EXCLUDED.inputs, \
      inputs_hmac_kid = EXCLUDED.inputs_hmac_kid, \
      activation_ids = EXCLUDED.activation_ids, \
      decision = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                            AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                      THEN run_event_facts.decision ELSE EXCLUDED.decision END, \
      phase = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                         AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                   THEN run_event_facts.phase ELSE EXCLUDED.phase END, \
      occurred_at = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                               AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                         THEN run_event_facts.occurred_at ELSE EXCLUDED.occurred_at END, \
      facts = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                         AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                   THEN run_event_facts.facts ELSE EXCLUDED.facts END, \
      facts_state = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                               AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                         THEN run_event_facts.facts_state ELSE EXCLUDED.facts_state END, \
      facts_hmac_kid = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                                  AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                            THEN run_event_facts.facts_hmac_kid ELSE EXCLUDED.facts_hmac_kid END, \
      final_reason = CASE WHEN (EXCLUDED.decision = 'allowed' AND EXCLUDED.phase = 'request' \
                                AND EXCLUDED.action NOT LIKE 'model:%' AND run_event_facts.phase <> 'request') \
                          THEN run_event_facts.final_reason ELSE EXCLUDED.final_reason END \
    WHERE run_event_facts.proxy_log_id = EXCLUDED.proxy_log_id";

/// Bind one row to [`UPSERT_SQL`] (both writers, the same order).
pub fn bind_upsert<'q>(
    q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    r: &'q RunEventRecord,
    durability: &'q str,
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    q.bind(&r.tenant_id)
        .bind(&r.root_task_id)
        .bind(r.seq)
        .bind(&r.proxy_log_id)
        .bind(r.decided_at)
        .bind(durability)
        .bind(&r.ai_system_id)
        .bind(&r.action)
        .bind(&r.decision)
        .bind(&r.phase)
        .bind(&r.provenance)
        .bind(r.occurred_at)
        .bind(&r.inputs)
        .bind(&r.facts)
        .bind(&r.facts_state)
        .bind(&r.inputs_hmac_kid)
        .bind(&r.facts_hmac_kid)
        .bind(&r.final_reason)
        .bind(&r.activation_ids)
}

async fn write_sync(pool: &PgPool, rows: &[RunEventRecord]) -> Result<(), DurableError> {
    let work = async {
        let mut conn = pool.acquire().await?;
        // Never `off` or `local`, whatever the server's default: the commit
        // returns once it is durable (and, with synchronous standbys, once
        // they confirm). Set on the session, which keeps it: `on` is the
        // strict value for anything else that runs on the connection.
        sqlx::query("SET synchronous_commit = on")
            .execute(&mut *conn)
            .await?;
        match rows {
            // One step: one statement, its own transaction, one commit.
            [row] => {
                bind_upsert(sqlx::query(UPSERT_SQL), row, SYNC)
                    .execute(&mut *conn)
                    .await?;
            }
            // The model-emitted calls of one response: all or none.
            _ => {
                let mut tx = sqlx::Acquire::begin(&mut *conn).await?;
                for r in rows {
                    bind_upsert(sqlx::query(UPSERT_SQL), r, SYNC)
                        .execute(&mut *tx)
                        .await?;
                }
                tx.commit().await?;
            }
        }
        Ok::<(), DurableError>(())
    };
    match tokio::time::timeout(Duration::from_millis(DURABLE_APPEND_TIMEOUT_MS), work).await {
        Ok(r) => r,
        Err(_) => Err(DurableError::Timeout),
    }
}

/// Write one row asynchronously-durable, outside a batch: the outcome of a
/// step that has no row of its own to ride on (an A2A step finished by its
/// pending timeout). Never lowers a `sync` row.
pub async fn upsert_async(pool: &PgPool, row: &RunEventRecord) -> Result<(), DurableError> {
    let work = async {
        bind_upsert(sqlx::query(UPSERT_SQL), row, ASYNC)
            .execute(pool)
            .await?;
        Ok::<(), DurableError>(())
    };
    match tokio::time::timeout(Duration::from_millis(DURABLE_APPEND_TIMEOUT_MS), work).await {
        Ok(r) => r,
        Err(_) => Err(DurableError::Timeout),
    }
}

/// Commit the decision rows of named steps (one step, or the model-emitted
/// calls of one response) before they act. An error means: do not
/// dispatch.
pub async fn append_sync(pool: &PgPool, rows: &[RunEventRecord]) -> Result<(), DurableError> {
    let out = write_sync(pool, rows).await;
    if out.is_err() {
        metrics::counter!("brutor_run_history_durable_failed_total", "phase" => "decision")
            .increment(1);
    }
    out
}

/// Commit a named step's outcomes before its reply, in one transaction (an
/// outbound delegation's step and its delegate event). An error is counted; the
/// reply is still returned and the row is upserted later by the background
/// writer.
pub async fn complete_sync(pool: &PgPool, rows: &[RunEventRecord]) -> Result<(), DurableError> {
    let out = write_sync(pool, rows).await;
    if out.is_err() {
        metrics::counter!("brutor_run_history_durable_failed_total", "phase" => "outcome")
            .increment(1);
    }
    out
}

const SELECT_COLUMNS: &str = "tenant_id, root_task_id, seq, proxy_log_id, decided_at, durability, \
    ai_system_id, action, decision, phase, provenance, occurred_at, inputs, facts, facts_state, \
    inputs_hmac_kid, facts_hmac_kid, final_reason, activation_ids";

/// The rows of a run in seq order (the primary key's range scan): every
/// row when `actions` is `None` (a cold rebuild), else only those actions'
/// rows (a clause backfill, the run-action index) with seq in
/// `(after, through]`.
pub async fn load_rows(
    pool: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
    actions: Option<&[String]>,
    after: u32,
    through: u32,
) -> Result<Vec<RunEventRecord>, DurableError> {
    let rows: Vec<RunEventRecord> = match actions {
        None => {
            // The text is built from constants only; every value is bound.
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SELECT_COLUMNS} FROM run_event_facts \
                 WHERE tenant_id = $1 AND root_task_id = $2 AND seq > $3 AND seq <= $4 ORDER BY seq"
            )))
            .bind(tenant_id)
            .bind(root_task_id)
            .bind(i64::from(after))
            .bind(i64::from(through))
            .fetch_all(pool)
            .await?
        }
        Some(actions) => {
            // The text is built from constants only; every value is bound.
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {SELECT_COLUMNS} FROM run_event_facts \
                 WHERE tenant_id = $1 AND root_task_id = $2 AND action = ANY($3) \
                   AND seq > $4 AND seq <= $5 ORDER BY seq"
            )))
            .bind(tenant_id)
            .bind(root_task_id)
            .bind(actions)
            .bind(i64::from(after))
            .bind(i64::from(through))
            .fetch_all(pool)
            .await?
        }
    };
    Ok(rows)
}

/// One page of a run's rows in seq order, after `after`: what the events
/// route shows.
pub async fn load_page(
    pool: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
    after: u32,
    limit: i64,
) -> Result<Vec<RunEventRecord>, DurableError> {
    // The text is built from constants only; every value is bound.
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT_COLUMNS} FROM run_event_facts \
         WHERE tenant_id = $1 AND root_task_id = $2 AND seq > $3 ORDER BY seq LIMIT $4"
    )))
    .bind(tenant_id)
    .bind(root_task_id)
    .bind(i64::from(after))
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// The seq and decision time of every row of a run in `(after, through]`:
/// what the lost-row check reads (every action, so a gap is a gap).
pub async fn row_positions(
    pool: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
    after: u32,
    through: u32,
) -> Result<Vec<RowAt>, DurableError> {
    let rows: Vec<(i32, UtcDateTime)> = sqlx::query_as(
        "SELECT seq, decided_at FROM run_event_facts \
         WHERE tenant_id = $1 AND root_task_id = $2 AND seq > $3 AND seq <= $4 ORDER BY seq",
    )
    .bind(tenant_id)
    .bind(root_task_id)
    .bind(i64::from(after))
    .bind(i64::from(through))
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(s, d)| {
            Ok(RowAt {
                seq: u32::try_from(s).map_err(|_| DurableError::Unreadable("seq"))?,
                decided_at_ms: d.unix_millis(),
            })
        })
        .collect()
}

/// Every durable row of one step's reserved log id in its run, seq order:
/// what the repair of a long-pending event reads. A step has one row, an
/// outbound delegation two (its step and its delegate event, seqs `s` and
/// `s + 1`).
pub async fn rows_by_log_id(
    pool: &PgPool,
    tenant_id: &str,
    root_task_id: &str,
    proxy_log_id: &str,
) -> Result<Vec<RunEventRecord>, DurableError> {
    // The text is built from constants only; every value is bound.
    let rows: Vec<RunEventRecord> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT_COLUMNS} FROM run_event_facts \
         WHERE tenant_id = $1 AND root_task_id = $2 AND proxy_log_id = $3 ORDER BY seq"
    )))
    .bind(tenant_id)
    .bind(root_task_id)
    .bind(proxy_log_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(decision: Decision, state: State, phase: Phase, action: &str) -> RunEvent {
        RunEvent {
            seq: 3,
            action: action.into(),
            ai_system_id: "sys".into(),
            decision,
            phase,
            state,
            provenance: Provenance::GatewayObserved,
            requested_at_ms: 1_000,
            completed_at_ms: (state == State::Final && decision == Decision::Allowed)
                .then_some(2_000),
            inputs: BTreeMap::from([("/a".into(), Scalar::Str("x".into()))]),
            facts: BTreeMap::from([("v".into(), Scalar::Time(5))]),
            facts_state: FactsState::Extracted,
            proxy_log_id: "log-3".into(),
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            activation_ids: Vec::new(),
        }
    }

    #[test]
    fn a_row_round_trips_its_event() {
        for e in [
            ev(Decision::Allowed, State::Final, Phase::Response, "mcp:s/t"),
            ev(Decision::Refused, State::Final, Phase::Error, "mcp:s/t"),
            ev(Decision::Held, State::Final, Phase::Request, "mcp:s/t"),
        ] {
            let r = RunEventRecord::of("t", "r", &e, ASYNC);
            let mut want = e.clone();
            if e.decision != Decision::Allowed {
                want.completed_at_ms = None;
            }
            assert_eq!(r.to_event().unwrap(), want);
        }
    }

    #[test]
    fn a_pending_row_is_at_its_decision_and_reads_back_pending() {
        let e = ev(Decision::Allowed, State::Pending, Phase::Request, "mcp:s/t");
        let r = RunEventRecord::of("t", "r", &e, SYNC);
        assert_eq!(r.phase, "request");
        assert_eq!(r.facts, None);
        let back = r.to_event().unwrap();
        assert!(back.is_pending());
        assert_eq!(back.completed_at_ms, None);
    }

    #[test]
    fn a_model_call_row_is_final_at_request() {
        let mut e = ev(Decision::Allowed, State::Final, Phase::Request, "model:f");
        e.completed_at_ms = None;
        e.facts.clear();
        let back = RunEventRecord::of("t", "r", &e, ASYNC).to_event().unwrap();
        assert_eq!(back.state, State::Final);
        assert_eq!(back, e);
    }

    #[test]
    fn the_upsert_never_lowers_durability_nor_finality() {
        assert!(
            UPSERT_SQL
                .contains("run_event_facts.durability = 'sync' OR EXCLUDED.durability = 'sync'")
        );
        assert!(
            UPSERT_SQL
                .matches("run_event_facts.phase <> 'request'")
                .count()
                >= 5
        );
    }
}

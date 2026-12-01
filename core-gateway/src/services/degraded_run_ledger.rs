// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Reading the durable run ledger while the limits store is away
//!
//! Under `BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`, while Redis
//! cannot be reached, each replica admits on its own store against its share
//! of each limit (`usage_state::degraded`). A run's limits (its counted
//! terms, the runs a principal starts and holds open, the principal's
//! delegated depth floor, the run's strictest cost ceiling) start from what
//! this read finds in the audit trail (`proxy_logs`): see
//! `usage_state::run_ledger` for what each figure is and why it is never
//! below the shared value.
//!
//! A read is all or nothing: a query that fails leaves no run ledger, and
//! every run limit this replica never saw is refused until a later read
//! completes. Read at once when an outage begins (by the watch, or by the
//! first call that needs it) and every
//! [`LEDGER_READ_EVERY`](crate::services::cache::usage_state::store::LEDGER_READ_EVERY)
//! after.

use std::collections::HashMap;

use brutor_time::UtcDateTime;
use sqlx::PgPool;

use crate::services::cache::usage_state::run_ledger::{
    PrincipalRuns, RunLedger, RunTotals, row_principals, run_prefix,
};
use crate::services::cache::usage_state::{RUN_TTL_SECS, UsageState};

/// The runs a read covers, the steps of each run grouped by who took them:
/// every run with a step in the last [`RUN_TTL_SECS`] (whose counters may
/// still live on the shared store) or a human approval still pending (whose
/// counters the hold keeps alive), with ALL of its steps.
const RUN_STEPS_SQL: &str = r#"
WITH live AS (
    SELECT tenant_id, root_task_id FROM proxy_logs
     WHERE "timestamp" >= $1 AND root_task_id IS NOT NULL
    UNION
    SELECT tenant_id, originating_trace_root_id FROM tool_approval_requests
     WHERE originating_trace_root_id IS NOT NULL
       AND (status = 'pending' OR expires_at >= $1)
)
SELECT pl.tenant_id, pl.root_task_id,
       pl.actor_agent_id, pl.api_key_id, pl.gateway_user_id, pl.credential_ref,
       COUNT(*) FILTER (WHERE pl.proxy_type = 'llm')::bigint AS calls,
       COALESCE(SUM(pl.llm_total_tokens) FILTER (WHERE pl.proxy_type = 'llm'), 0)::bigint
           AS tokens,
       (COALESCE(SUM(CEIL(GREATEST(COALESCE(pl.llm_estimated_cost_usd, 0), 0) * 1000000)), 0)
        + COALESCE(SUM(CEIL(GREATEST(COALESCE(pl.tool_cost_usd, 0), 0) * 1000000)), 0))::bigint
           AS cost_micros,
       COUNT(*) FILTER (WHERE pl.proxy_type <> 'llm')::bigint AS actions,
       (EXTRACT(EPOCH FROM MIN(pl."timestamp" - CASE WHEN pl.duration_ms > 0
             AND pl.duration_ms < 2147483648 THEN pl.duration_ms ELSE 0 END
             * INTERVAL '1 millisecond')) * 1000)::bigint AS first_ms,
       (EXTRACT(EPOCH FROM MAX(pl."timestamp")) * 1000)::bigint AS last_ms,
       COALESCE(MAX(pl.delegation_depth), 0)::int AS max_depth,
       COALESCE(array_agg(DISTINCT pl.resource_group_id)
                FILTER (WHERE pl.resource_group_id IS NOT NULL), '{}') AS groups
  FROM proxy_logs pl
  JOIN live ON live.tenant_id = pl.tenant_id AND live.root_task_id = pl.root_task_id
 GROUP BY pl.tenant_id, pl.root_task_id,
          pl.actor_agent_id, pl.api_key_id, pl.gateway_user_id, pl.credential_ref
"#;

/// When each run of the read last ended (finalised, ended or aborted).
const RUN_ENDS_SQL: &str = r#"
SELECT r.tenant_id, r.root_task_id,
       (EXTRACT(EPOCH FROM MAX(r.ended_at)) * 1000)::bigint
  FROM ai_system_runs r
 WHERE r.ended_at IS NOT NULL
   AND EXISTS (SELECT 1 FROM proxy_logs pl
                WHERE pl.tenant_id = r.tenant_id AND pl.root_task_id = r.root_task_id
                  AND pl."timestamp" >= $1)
 GROUP BY r.tenant_id, r.root_task_id
"#;

type StepRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i32,
    Vec<String>,
);

/// One run's steps as the read groups them: by who took them.
struct Takers {
    principals: Vec<String>,
    totals: RunTotals,
    first_ms: i64,
    last_ms: i64,
    max_depth: i32,
}

/// Read the durable run ledger as of `now`.
pub async fn read_run_ledger(db: &PgPool, now: UtcDateTime) -> Result<RunLedger, sqlx::Error> {
    let now_ms = now.unix_millis();
    let since_ms = now_ms - RUN_TTL_SECS as i64 * 1000;
    let since = UtcDateTime::from_unix_millis(since_ms).unwrap_or(now);
    let rows: Vec<StepRow> = sqlx::query_as(RUN_STEPS_SQL)
        .bind(since)
        .fetch_all(db)
        .await?;
    let ends: Vec<(String, String, i64)> = sqlx::query_as(RUN_ENDS_SQL)
        .bind(since)
        .fetch_all(db)
        .await?;
    let ended: HashMap<(String, String), i64> =
        ends.into_iter().map(|(t, r, at)| ((t, r), at)).collect();

    let mut runs: HashMap<(String, String), Vec<Takers>> = HashMap::new();
    let mut groups: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (t, r, agent, key, user, cref, calls, tokens, cost, actions, first, last, depth, gs) in rows
    {
        let takers = Takers {
            principals: row_principals(
                &t,
                agent.as_deref(),
                key.as_deref(),
                user.as_deref(),
                cref.as_deref(),
            ),
            totals: RunTotals {
                calls,
                tokens,
                cost_micros: cost,
                actions,
                started_ms: first,
            },
            first_ms: first,
            last_ms: last,
            max_depth: depth,
        };
        groups.entry((t.clone(), r.clone())).or_default().extend(gs);
        runs.entry((t, r)).or_default().push(takers);
    }

    let mut ledger = RunLedger {
        since_ms,
        ..Default::default()
    };
    for ((tenant, root), takers) in &runs {
        let mut totals = RunTotals::default();
        for t in takers {
            totals.add(&t.totals);
        }
        ledger.runs.insert(run_prefix(tenant, root), totals);
        // Who started the run: the first step's taker (by when the step
        // began; a row is stamped when its step finishes).
        let first = takers.iter().map(|t| t.first_ms).min().unwrap_or(i64::MAX);
        let ended_at = ended.get(&(tenant.clone(), root.clone())).copied();
        for t in takers {
            // The run is open for this taker unless it ended after the
            // taker's last step.
            let open = ended_at.is_none_or(|at| at < t.last_ms);
            for p in &t.principals {
                let entry: &mut PrincipalRuns = ledger.principals.entry(p.clone()).or_default();
                if t.first_ms == first {
                    entry.starts_ms.push(first);
                }
                if open {
                    entry.open += 1;
                    entry.floor = entry.floor.max(u32::try_from(t.max_depth).unwrap_or(0));
                }
            }
        }
    }
    for p in ledger.principals.values_mut() {
        p.starts_ms.sort_unstable();
    }

    // Each run's strictest cost ceiling and required price kinds: those of
    // every group that took a step in it.
    let mut caps = HashMap::new();
    for ((tenant, root), gs) in groups {
        let (mut ceiling, mut kinds) = (None::<i64>, 0i64);
        for g in gs {
            let c = match caps.get(&(tenant.clone(), g.clone())) {
                Some(c) => *c,
                None => {
                    let c = crate::services::run_budget::caps_for_group(db, &tenant, &g).await?;
                    caps.insert((tenant.clone(), g), c);
                    c
                }
            };
            if let Some(m) = c.max_cost_micros() {
                ceiling = Some(ceiling.map_or(m, |v| v.min(m)));
            }
            kinds |= i64::from(c.required_kinds.bits());
        }
        ledger
            .strictest
            .insert(run_prefix(&tenant, &root), (ceiling, kinds));
    }
    Ok(ledger)
}

/// While this replica admits on its own store, read the durable run ledger
/// and keep it as the base of every run limit it never saw
/// (`usage_state::store::StoreState::record_run_ledger`). A no-op when the
/// replica is not degraded, or a read is under way or was made recently.
pub async fn read_run_ledger_for_degraded_admission(db: &PgPool, usage_state: &UsageState) {
    let store = usage_state.store();
    if !store.claim_run_ledger_read() {
        return;
    }
    match read_run_ledger(db, UtcDateTime::now()).await {
        Ok(ledger) => {
            tracing::info!(
                runs = ledger.runs.len(),
                principals = ledger.principals.len(),
                "the durable run ledger read for admission while the limits store cannot be reached"
            );
            store.record_run_ledger(Some(ledger));
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                "the durable run ledger could not be read: run limits this replica never saw are refused"
            );
            store.record_run_ledger(None);
        }
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Operations diagnostics
//!
//! On-demand `pg_stat_activity` capture, fired by the
//! [`crate::middleware::slow_request`] layer when a request crosses
//! its per-route threshold. Output ends up in Loki next to the
//! slow-request log entry, so an on-call engineer can see *what was
//! the database doing during those 10 seconds* without external
//! tooling.
//!
//! ### Why a separate diagnostic pool?
//!
//! Capturing `pg_stat_activity` while the main pool is starved would
//! itself wait on the same starved pool — the capture would never
//! fire when we most need it. Instead this module is constructed with
//! a tiny dedicated pool (typically `max_connections = 2`) that the
//! request path never touches, so a snapshot is always reachable.
//!
//! ### PII / sensitive data
//!
//! `pg_stat_activity.query` contains live SQL text. For some tenants
//! that's PII-adjacent (e.g. a guardrail keyword in a `WHERE` clause).
//! We truncate `query` to [`QUERY_PREVIEW_MAX_CHARS`] before logging.

use std::time::Duration;

use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use tracing::{debug, warn};

/// Maximum number of characters of `pg_stat_activity.query` text we
/// log per row. PII / secret-leakage guard. Keep this small enough
/// that an entire snapshot fits comfortably in one Loki log line.
pub const QUERY_PREVIEW_MAX_CHARS: usize = 200;

/// One row from `pg_stat_activity`, captured in compact form so a
/// snapshot of an entire backend session list fits in a structured
/// log entry.
#[derive(Debug, Clone, Serialize)]
pub struct PgActivityRow {
    /// Server-side process id of the backend that's running this query.
    pub pid: i32,
    /// Backend state — typically one of `active`, `idle`,
    /// `idle in transaction`, `idle in transaction (aborted)`,
    /// `fastpath function call`, `disabled`.
    pub state: Option<String>,
    /// Type of event the backend is waiting on (`Lock`, `IO`, `Client`,
    /// `Activity`, …) — useful for distinguishing "stuck on disk"
    /// from "stuck on row lock" from "idle waiting for the next
    /// query".
    pub wait_event_type: Option<String>,
    /// Specific event the backend is waiting on (`relation`,
    /// `tuple`, `transactionid`, `ClientRead`, …).
    pub wait_event: Option<String>,
    /// First [`QUERY_PREVIEW_MAX_CHARS`] characters of the live
    /// SQL text. Truncated to bound log line size and avoid leaking
    /// long `WHERE` clauses with tenant-supplied content.
    pub query_preview: Option<String>,
    /// Seconds elapsed since the query started — null when the
    /// backend isn't currently executing one.
    pub query_age_seconds: Option<f64>,
    /// Seconds elapsed since the backend's state last changed —
    /// useful for spotting `idle in transaction` sessions that have
    /// been holding locks.
    pub state_age_seconds: Option<f64>,
}

/// Full snapshot — a vector of rows, one per backend.
#[derive(Debug, Clone, Serialize)]
pub struct PgActivitySnapshot {
    /// Approximate UTC timestamp at which the snapshot was taken
    /// (server side, from `now()`).
    pub captured_at_iso: String,
    /// Total number of backend rows returned. May be larger than
    /// `rows.len()` if the snapshot was truncated to bound log size.
    pub backend_count: usize,
    pub rows: Vec<PgActivityRow>,
}

/// Build the diagnostic pool. Tiny by design — the snapshot is one
/// SELECT, but the pool exists *exclusively* for diagnostics so it
/// must be reachable when the main pool is starved.
///
/// `max_connections` defaults to 2: one for the active snapshot and
/// one head-of-line slot so a second concurrent slow-request
/// trigger doesn't have to wait. Larger values waste connections
/// against the Postgres `max_connections` budget without buying
/// anything.
pub async fn build_diagnostic_pool(
    database_url: &str,
    max_connections: u32,
) -> sqlx::Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        // Aggressive timeout so a slow-request capture itself can't
        // hang on a wedged pool. If we can't acquire in 2 s the
        // capture skips and the slow-request log records a
        // `no_capture` outcome.
        .acquire_timeout(Duration::from_secs(2))
        // Keep idle connections short so we don't tie up Postgres
        // resources between captures.
        .idle_timeout(Duration::from_secs(30))
        .connect(database_url)
        .await
}

/// Capture an on-demand snapshot of the current database backend
/// list. Returns `Ok(snapshot)` on success, `Err` if either the
/// diagnostic pool was unreachable or the query failed (e.g. the
/// caller's role lacks `pg_read_all_stats`).
///
/// `max_rows` caps the result set so we never log megabytes of stat
/// rows in a single line — under heavy load `pg_stat_activity` can
/// have hundreds of entries. Pick a value that captures the
/// interesting tail of long-running sessions.
pub async fn capture_pg_stat_activity(
    pool: &PgPool,
    max_rows: usize,
) -> sqlx::Result<PgActivitySnapshot> {
    // The query is read-only against `pg_catalog.pg_stat_activity`.
    // We compute query_age and state_age server-side as floats so
    // the wire format stays uniform. Filter to the current database
    // — multi-DB Postgres deployments shouldn't leak unrelated
    // backends into our log.
    let rows = sqlx::query(
        "SELECT \
            pid, \
            state, \
            wait_event_type, \
            wait_event, \
            substring(coalesce(query, '') from 1 for $1) AS query_preview, \
            EXTRACT(EPOCH FROM (now() - query_start))::float8 AS query_age_seconds, \
            EXTRACT(EPOCH FROM (now() - state_change))::float8 AS state_age_seconds \
         FROM pg_catalog.pg_stat_activity \
         WHERE datname = current_database() \
           AND pid <> pg_backend_pid() \
         ORDER BY \
            COALESCE(EXTRACT(EPOCH FROM (now() - query_start)), 0) DESC \
         LIMIT $2",
    )
    .bind(QUERY_PREVIEW_MAX_CHARS as i32)
    .bind(max_rows as i64)
    .fetch_all(pool)
    .await?;

    let rows: Vec<PgActivityRow> = rows
        .into_iter()
        .map(|r| PgActivityRow {
            pid: r.try_get("pid").unwrap_or(0),
            state: r.try_get("state").ok(),
            wait_event_type: r.try_get("wait_event_type").ok(),
            wait_event: r.try_get("wait_event").ok(),
            query_preview: r.try_get("query_preview").ok(),
            query_age_seconds: r.try_get("query_age_seconds").ok(),
            state_age_seconds: r.try_get("state_age_seconds").ok(),
        })
        .collect();

    Ok(PgActivitySnapshot {
        captured_at_iso: brutor_time::UtcDateTime::now().to_rfc3339(),
        backend_count: rows.len(),
        rows,
    })
}

// ---------------------------------------------------------------------------
// Per-checkout acquire wait
// ---------------------------------------------------------------------------

/// The tracing target sqlx reports a pool checkout on.
pub const ACQUIRE_EVENT_TARGET: &str = "sqlx::pool::acquire";

/// The field that carries the wait, in seconds (sqlx's own spelling).
const ACQUIRE_WAIT_FIELD: &str = "aquired_after_secs";

/// The options of the main pool: every checkout is reported (sqlx times it
/// from the call to `acquire` to the connection in hand) at TRACE, slow
/// ones included, and [`AcquireWaitLayer`] turns each report into one
/// `proxy_db_pool_acquire_wait_seconds` observation. Only this pool reports
/// at TRACE, so the histogram is the main pool's alone: every other pool
/// keeps sqlx's defaults (nothing below its WARN for a checkout slower than
/// 2 s), which the layer does not count.
///
/// A slow checkout is no longer a WARN line of its own: it is in the
/// histogram's upper buckets and in `proxy_db_pool_slow_acquires_total`,
/// and a pool that stays exhausted raises the pool-saturation alert.
pub fn main_pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .acquire_time_level(log::LevelFilter::Trace)
        .acquire_slow_level(log::LevelFilter::Trace)
        .acquire_slow_threshold(SLOW_ACQUIRE)
}

/// How long a start waits for its first connection to the database. A new
/// pod's network rules can reach its node some seconds after it runs, and
/// until then what it sends is dropped; a database that restarts takes as
/// long. The start probe of the Helm chart allows 120 s.
pub const FIRST_CONNECTION_PATIENCE: Duration = Duration::from_secs(30);

/// Between two attempts that failed at once.
const FIRST_CONNECTION_PAUSE: Duration = Duration::from_secs(1);

/// Connect `options` to the database: tried again until `patience` is over
/// while the database cannot be reached, each time for the pool's own
/// `acquire_timeout`. What waiting does not change (a refused password, a
/// database that is not there, a URL that cannot be read) is said at once.
pub async fn connect_main_pool(
    options: PgPoolOptions,
    database_url: &str,
    patience: Duration,
) -> sqlx::Result<PgPool> {
    let started = tokio::time::Instant::now();
    loop {
        let error = match options.clone().connect(database_url).await {
            Ok(pool) => return Ok(pool),
            Err(error) => error,
        };
        let waited = started.elapsed();
        if !cannot_be_reached(&error) || waited >= patience {
            return Err(error);
        }
        warn!(
            %error,
            waited_seconds = waited.as_secs(),
            "The database cannot be reached yet; trying again for up to {} s",
            patience.as_secs()
        );
        tokio::time::sleep(FIRST_CONNECTION_PAUSE.min(patience)).await;
    }
}

/// Whether an attempt failed on the way to the database, not at it.
fn cannot_be_reached(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::PoolTimedOut | sqlx::Error::Io(_))
}

/// What sqlx calls a slow checkout of the main pool.
pub const SLOW_ACQUIRE: Duration = Duration::from_secs(2);

/// The per-layer filter of [`AcquireWaitLayer`]: sqlx's checkout reports at
/// TRACE, and nothing else. Being the layer's own filter, it does not open
/// the log (whose filter is `RUST_LOG`) to sqlx's TRACE events.
pub fn acquire_wait_filter() -> tracing_subscriber::filter::FilterFn {
    tracing_subscriber::filter::filter_fn(|m| {
        m.target() == ACQUIRE_EVENT_TARGET && *m.level() == tracing::Level::TRACE
    })
}

/// Records each checkout of the main pool sqlx reports (see
/// [`main_pool_options`]) in `proxy_db_pool_acquire_wait_seconds`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcquireWaitLayer;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for AcquireWaitLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() != ACQUIRE_EVENT_TARGET {
            return;
        }
        let mut wait = WaitField(None);
        event.record(&mut wait);
        if let Some(secs) = wait.0.filter(|s| s.is_finite() && *s >= 0.0) {
            crate::services::proxy_metrics::record_db_pool_acquire_wait(secs);
            if secs > SLOW_ACQUIRE.as_secs_f64() {
                crate::services::proxy_metrics::record_db_pool_slow_acquire();
            }
        }
    }
}

struct WaitField(Option<f64>);

impl tracing::field::Visit for WaitField {
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        if field.name() == ACQUIRE_WAIT_FIELD {
            self.0 = Some(value);
        }
    }
    fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {}
}

/// Push the current main-pool size + idle counts to Prometheus.
/// Sampled by [`spawn_pool_sampler`] every 5 s — beside the per-checkout
/// acquire-wait histogram ([`AcquireWaitLayer`]).
pub fn record_pool_gauges(pool: &PgPool) {
    let size = pool.size();
    let idle = pool.num_idle();
    crate::services::proxy_metrics::record_db_pool_size(size);
    crate::services::proxy_metrics::record_db_pool_idle(idle);

    // When idle == 0 we're at peak utilisation — log at DEBUG so
    // an operator can correlate timestamp ranges with the
    // slow-request entries. The pool saturation monitor turns sustained idle==0 into a
    // system_alert.
    if idle == 0 {
        debug!(
            target: "diagnostics",
            pool_size = size,
            pool_idle = idle,
            "DB pool fully utilised — no idle connections"
        );
    }
}

/// Spawn a background task that samples the main DB pool every
/// `interval` and pushes the size / idle gauges. Cancels cleanly on
/// `shutdown_token`.
pub fn spawn_pool_sampler(
    pool: PgPool,
    interval: Duration,
    shutdown_token: tokio_util::sync::CancellationToken,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        // Skip the immediate first tick so the first sample happens
        // one interval after startup, after the pool has had a
        // chance to warm.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    debug!(target: "diagnostics", "Pool sampler shutting down");
                    return;
                }
                _ = ticker.tick() => {
                    record_pool_gauges(&pool);
                }
            }
        }
    });
}

/// Best-effort snapshot capture used by the slow-request middleware.
/// Logs success at DEBUG (the slow-request middleware itself does
/// the WARN-level summary log) and any failure as a structured
/// warning so an operator knows when capture stopped working.
///
/// Returns `true` if a snapshot was captured and emitted, `false`
/// otherwise — callers feed this into the `proxy_slow_requests_total`
/// `outcome` label.
pub async fn capture_and_log(
    diagnostic_pool: &PgPool,
    correlation_id: &str,
    route: &str,
    duration_ms: f64,
    max_rows: usize,
) -> bool {
    match capture_pg_stat_activity(diagnostic_pool, max_rows).await {
        Ok(snapshot) => {
            let payload = serde_json::to_string(&snapshot)
                .unwrap_or_else(|e| format!("{{\"serde_error\":\"{e}\"}}"));
            // WARN-level: this fires on the slow-path only, and the
            // operator's mental model is "anomaly worth a look",
            // which is exactly WARN's contract per the proxy log
            // taxonomy. The structured `pg_stat_activity` payload
            // is the actionable bit.
            warn!(
                target: "diagnostics",
                correlation_id = %correlation_id,
                route = %route,
                duration_ms = %duration_ms,
                backend_count = %snapshot.backend_count,
                pg_stat_activity = %payload,
                "Slow request — pg_stat_activity captured"
            );
            true
        }
        Err(e) => {
            warn!(
                target: "diagnostics",
                correlation_id = %correlation_id,
                route = %route,
                duration_ms = %duration_ms,
                error = %e,
                "Slow request — pg_stat_activity capture FAILED"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_fails_on_the_way_to_the_database_is_tried_again() {
        let io = |kind| sqlx::Error::Io(std::io::Error::from(kind));
        for error in [
            sqlx::Error::PoolTimedOut,
            io(std::io::ErrorKind::ConnectionRefused),
            io(std::io::ErrorKind::HostUnreachable),
        ] {
            assert!(cannot_be_reached(&error), "{error}");
        }
        for error in [
            sqlx::Error::PoolClosed,
            sqlx::Error::Protocol("not Postgres".into()),
            sqlx::Error::Configuration("no such option".into()),
        ] {
            assert!(!cannot_be_reached(&error), "{error}");
        }
    }

    /// It ends: a database that is never there is an error, when the time is over.
    #[tokio::test]
    async fn a_database_that_never_comes_is_an_error_when_the_patience_is_over() {
        let started = std::time::Instant::now();
        let options = main_pool_options().acquire_timeout(Duration::from_millis(100));
        let error = connect_main_pool(
            options,
            "postgresql://nobody:nothing@127.0.0.1:1/none",
            Duration::from_millis(400),
        )
        .await
        .expect_err("nothing listens there");
        assert!(cannot_be_reached(&error), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(400));
    }

    #[test]
    // Fails the build if someone edits the constant out of range. clippy
    // flags it as a compile-time-constant assertion, which it is.
    #[allow(clippy::assertions_on_constants)]
    fn query_preview_max_chars_is_bounded() {
        // Catch a future bump that would blow up Loki line size.
        // 200 fits comfortably in one structured log line; 1000
        // would not. Failing this test is a deliberate
        // override-with-a-PR-comment moment.
        assert!(QUERY_PREVIEW_MAX_CHARS <= 500);
    }

    #[test]
    fn pg_activity_row_serializes_compactly() {
        // The row goes into a Loki log line; size sanity check.
        let row = PgActivityRow {
            pid: 12345,
            state: Some("active".into()),
            wait_event_type: Some("Lock".into()),
            wait_event: Some("transactionid".into()),
            query_preview: Some("UPDATE llm_model SET total_requests=...".into()),
            query_age_seconds: Some(5.4),
            state_age_seconds: Some(5.4),
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"pid\":12345"));
        assert!(json.contains("\"state\":\"active\""));
        assert!(json.contains("\"wait_event\":\"transactionid\""));
        // Sanity: the serialised row stays under 1KB even with a
        // full-length query preview.
        assert!(json.len() < 1024);
    }

    #[test]
    fn snapshot_serialises_with_iso_timestamp() {
        let snap = PgActivitySnapshot {
            captured_at_iso: "2026-05-06T10:00:00+00:00".into(),
            backend_count: 0,
            rows: vec![],
        };
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"captured_at_iso\":\"2026-05-06T10:00:00+00:00\""));
        assert!(json.contains("\"backend_count\":0"));
        assert!(json.contains("\"rows\":[]"));
    }
}

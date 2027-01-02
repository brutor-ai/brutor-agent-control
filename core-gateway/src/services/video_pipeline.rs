// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
//! Video-generation async pipeline.
//!
//! Drives `video_generation_jobs` rows through their lifecycle:
//!
//! ```text
//!   pending  ── submit ──▶  submitted  ── poll ──▶  succeeded
//!      │             │           │           │
//!      │             └── failed  │           └── failed
//!      │ cancel (not sent)       │ cancel
//!      ▼                         ▼
//!   cancelled  ◀── provider stopped ──  cancelling ── provider finished ──▶ succeeded
//! ```
//!
//! A cancel reaches the provider: a job it has is `cancelling` until the
//! provider has stopped it (`cancelled`) or says it had already finished
//! (`succeeded`: the clip was made and billed, and is kept).
//!
//! Runs as a single tokio task that ticks every
//! `VIDEO_PIPELINE_TICK_SECS`. Per tick:
//!
//! 1. Pull a small batch of `pending` rows. For each:
//!    - Call the provider's submit API to enqueue.
//!    - On 2xx → set `provider_request_id` and flip to
//!      `submitted`.
//!    - On error → flip to `failed` with the error body.
//! 2. Pull a small batch of `submitted` rows. For each:
//!    - Call the provider's status endpoint.
//!    - On `COMPLETED` → fetch the video bytes, persist via the
//!      Files API, set `output_file_id`, compute cost from the
//!      requested duration, flip to `succeeded`.
//!    - On `FAILED` → flip to `failed` with the error body.
//!    - On in-progress → leave the row untouched; we'll see it
//!      again next tick.
//!
//! Bounded per-tick batches keep DB locks short and prevent a
//! provider outage from running us through every queued row in
//! one go.
//!
//! Every replica of the gateway runs this pipeline. A tick works on a row
//! only while it holds the row's claim (`claimed_by`, `claim_expires_at`):
//! it takes the claim with one conditional `UPDATE` before it calls the
//! provider for the row and lets it go after, and no other tick takes a row
//! whose claim has not expired. So a job is sent, polled and cancelled by
//! one replica at a time, and never sent twice. A replica that stops while
//! it holds a claim leaves it to expire ([`CLAIM_SECS`]); every provider
//! call is bounded ([`MAX_CALL_SECS`]) so the work on a row ends before
//! its claim does.
//!
//! A replica can still stop after the provider accepted a job and before it
//! recorded the provider's id, and a submit's answer can be lost (no
//! readable answer, a server error). fal's queue takes no idempotency key,
//! so the pipeline records the submission (`submit_started_at`, and the body
//! in `submit_input`) before it calls the provider. A job with a recorded
//! submission and no provider id is never sent again: it is looked up in the
//! provider's list of requests ([`VideoProvider::find_submitted`]); found,
//! its id is recorded and the job goes on; not found within
//! [`RECONCILE_WINDOW`], the job fails (or a cancel of it ends) without a
//! second send.
//!
//! Provider abstraction: the [`VideoProvider`] trait wraps the
//! two operations we need. fal.ai is the only first-class
//! provider today (`FalProvider`). Replicate / Runway / Pika are
//! staged for follow-ups; the dispatch site uses
//! `model.provider` to pick the adapter.

use crate::services::upstream_send::{self, ProviderAuth, ProviderClient, Row, UpstreamRequest};
use std::sync::Arc;
use std::time::Duration;

use brutor_time::{SignedDuration, UtcDateTime};
use bytes::Bytes;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::routes::images::parse_provider_error_message;
use crate::services::lanes::Lanes;
use crate::services::media_storage::{MediaKind, ObjectKey, Storage};
use crate::services::plan_pause;
use crate::services::tenant_gate::{TenantGate, Work, held_by_gate_sql, held_sql};
use crate::services::tenant_limits::{Share, Shares, Taken};

/// Default cadence — 10 s gives a snappy "in-progress" feel
/// without burning provider quota on a low-traffic dev cluster.
pub const DEFAULT_TICK_SECS: u64 = 10;

/// How many rows we touch per tick per phase. Two phases
/// (submit, poll) so the worst case is `2 × MAX_BATCH` provider
/// calls per tick.
pub const MAX_BATCH: i64 = 25;

/// How long a tick holds the claim on a row: longer than the provider calls
/// of one row can take (a handful, each at most [`MAX_CALL_SECS`]).
pub const CLAIM_SECS: f64 = 1800.0;

/// The longest a single provider call of the pipeline may take: the model
/// row's `timeout`, at most this.
pub const MAX_CALL_SECS: u64 = 300;

/// The bounded per-call timeout of a model row.
fn call_timeout_secs(timeout: Option<f64>) -> u64 {
    (timeout.unwrap_or(60.0).max(1.0) as u64).min(MAX_CALL_SECS)
}

/// Which `pending` rows a tick may take: not those of a tenant whose work
/// waits (`tenant_gate::held_sql`), nor one accepted in a group that is held
/// back (`plan_pause::held_sql`), unless the job's submission is recorded:
/// it may be at the provider and is only looked up there, never sent.
fn may_go(gate: &dyn TenantGate) -> String {
    format!(
        "(submit_started_at IS NOT NULL OR NOT ({} OR {}))",
        held_sql(gate, "video_generation_jobs.tenant_id"),
        plan_pause::held_sql("video_generation_jobs.resource_group_id", None)
    )
}

/// Which `submitted` rows a tick may read back: a job the provider has is
/// read whatever became of its tenant, unless the gate says that nothing is
/// finished either.
fn may_be_read(gate: &dyn TenantGate) -> String {
    format!(
        "NOT {}",
        held_by_gate_sql(gate, Work::Finish, "video_generation_jobs.tenant_id")
    )
}

/// Every row: a job somebody asked to stop is cancelled at the provider
/// whatever became of its tenant.
const ANY: &str = "true";

/// The ids of up to [`MAX_BATCH`] rows in `status` that meet `condition` and
/// no tick holds, oldest first by `order` (a column name of the table).
/// Of `tenant` alone, unless it is `None`.
async fn unclaimed(
    db: &PgPool,
    tenant: Option<&str>,
    status: &str,
    condition: &str,
    order: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let sql = format!(
        "SELECT id FROM video_generation_jobs \
         WHERE status = $1 AND (claim_expires_at IS NULL OR claim_expires_at <= NOW()) \
           AND ($3::text IS NULL OR tenant_id = $3) \
           AND {condition} \
         ORDER BY {order} ASC LIMIT $2"
    );
    // The text is built from constants only; every value is bound.
    sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql))
        .bind(status)
        .bind(MAX_BATCH)
        .bind(tenant)
        .fetch_all(db)
        .await
}

/// Take the claim on row `id` for `token`, if the row is still in
/// `status`, meets `condition` and no other tick holds it; the row's `columns`, or `None`. One
/// statement: two replicas asking at once, one gets the row.
async fn claim<T>(
    db: &PgPool,
    id: &str,
    status: &str,
    condition: &str,
    token: &str,
    columns: &str,
) -> Result<Option<T>, sqlx::Error>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
{
    let sql = format!(
        "UPDATE video_generation_jobs \
         SET claimed_by = $2, claim_expires_at = NOW() + make_interval(secs => $3) \
         WHERE id = $1 AND status = $4 \
           AND (claim_expires_at IS NULL OR claim_expires_at <= NOW()) \
           AND {condition} \
         RETURNING {columns}"
    );
    // The text is built from constants only; every value is bound.
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(token)
        .bind(CLAIM_SECS)
        .bind(status)
        .fetch_optional(db)
        .await
}

/// Let go of the claim `token` holds on `held`, if any.
async fn release(db: &PgPool, held: &mut Option<String>, token: &str) {
    let Some(id) = held.take() else {
        return;
    };
    let released = sqlx::query(
        "UPDATE video_generation_jobs SET claimed_by = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND claimed_by = $2",
    )
    .bind(&id)
    .bind(token)
    .execute(db)
    .await;
    // Not let go: the claim expires on its own (`CLAIM_SECS`).
    if let Err(e) = released {
        crate::services::db_errors::record(&e);
    }
}

/// A claim token of one tick's phase: no other tick has it.
fn claim_token() -> String {
    format!("video-{}", uuid::Uuid::new_v4().simple())
}

const PENDING_COLUMNS: &str = "id, tenant_id, model_id, prompt, resolution, duration_seconds, submit_started_at, submit_input";
const SUBMITTED_COLUMNS: &str = "id, tenant_id, actor_id, chat_id, model_id, duration_seconds, \
     provider_request_id, updated_at, submit_started_at, submit_input";

/// How long after a submission began the provider's list is searched for
/// it. An accepted request is listed well within it; one still not listed
/// after it was not accepted, or cannot be told apart, and is not sent
/// again either way.
pub const RECONCILE_WINDOW: SignedDuration = SignedDuration::from_hours(1);

/// How far before a recorded submission the provider's list is read from:
/// the provider's clock and the database's may differ.
const RECONCILE_SKEW: SignedDuration = SignedDuration::from_mins(5);

/// After this long with no progress, a stuck `submitted` job is
/// flagged `failed` so it stops eating poller cycles. Operators
/// can re-submit by clearing the row.
pub const STUCK_AFTER: SignedDuration = SignedDuration::from_hours(1);

/// Default video retention — same 30 days as the rest of the
/// Files-API media types.
const DEFAULT_RETENTION_DAYS: i64 = 30;

// ---------------------------------------------------------------------------
// Provider abstraction
// ---------------------------------------------------------------------------

/// Outcome of a `submit_job` call.
pub struct SubmitOutcome {
    /// Upstream queue id. Saved into the row so the next tick
    /// can poll status.
    pub provider_request_id: String,
}

/// Why a submit did not give a provider id.
#[derive(Debug)]
pub enum SubmitError {
    /// The provider did not take the job: it refused it, or nothing was
    /// sent.
    NotAccepted(String),
    /// It may have: the answer was lost (no answer, a server error, one
    /// that cannot be read). The job is looked up in the provider's list.
    Unknown(String),
}

/// Outcome of a `poll_status` call.
pub enum StatusOutcome {
    /// Still working — leave the row in `submitted`.
    InProgress,
    /// Done. We've already fetched the bytes; the pipeline
    /// persists them via the Files API.
    Completed {
        bytes: Bytes,
        mime_type: String,
        /// Empirical clip duration if the provider reported it.
        /// Falls back to the requested duration on the row.
        duration_seconds: Option<f64>,
    },
    /// Provider says the job failed.
    Failed { error: String },
}

/// What the provider said to a cancel.
#[derive(Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The job is stopped (or the provider no longer has it).
    Cancelled,
    /// The provider is stopping it; it may still finish. Poll to learn which.
    Requested,
    /// It had finished before the cancel arrived.
    Finished,
    /// The provider has no way to cancel a job: why.
    Unsupported(&'static str),
}

/// Per-provider implementation. Keep it small — pipeline holds
/// the DB and the row, providers only know how to talk to their
/// own queue API.
#[async_trait::async_trait]
pub trait VideoProvider: Send + Sync {
    /// The body [`submit`](Self::submit) sends for the job, recorded before
    /// the call.
    fn submit_input(&self, ctx: &ProviderCtx<'_>) -> Value;

    /// Send the job, with the body [`submit_input`](Self::submit_input) gave.
    async fn submit(
        &self,
        ctx: &ProviderCtx<'_>,
        input: &Value,
    ) -> Result<SubmitOutcome, SubmitError>;

    /// The ids of the provider's requests for the model sent with `input`
    /// since `since`, oldest first: where a submission whose answer was
    /// lost went. An error when the list cannot be read whole.
    async fn find_submitted(
        &self,
        ctx: &ProviderCtx<'_>,
        input: &Value,
        since: UtcDateTime,
    ) -> Result<Vec<String>, String>;

    async fn poll(
        &self,
        ctx: &ProviderCtx<'_>,
        provider_request_id: &str,
    ) -> Result<StatusOutcome, String>;

    /// Cancel the job at the provider.
    async fn cancel(
        &self,
        ctx: &ProviderCtx<'_>,
        provider_request_id: &str,
    ) -> Result<CancelOutcome, String>;
}

/// The statement that cancels a video job, shared by every cancel route
/// (the gateway's `DELETE /v1/proxy/llm/video/jobs/{id}` and the Control
/// Plane's admin route, which runs the same SQL): a job not yet sent becomes
/// `cancelled`, a job the provider has becomes `cancelling` and the pipeline
/// cancels it there. A job whose submission was recorded and whose answer was
/// lost may be at the provider: it is `cancelling`, and the pipeline finds it
/// in the provider's list. Only an in-flight job changes.
pub const CANCEL_SET_SQL: &str = "status = CASE WHEN status = 'pending' AND provider_request_id IS NULL \
     AND submit_started_at IS NULL THEN 'cancelled' ELSE 'cancelling' END, \
     completed_at = CASE WHEN status = 'pending' AND provider_request_id IS NULL \
     AND submit_started_at IS NULL THEN CURRENT_TIMESTAMP ELSE completed_at END, \
     updated_at = CURRENT_TIMESTAMP";

/// Read-only view of the row + the model being used. Passed to
/// provider adapters so they don't take a copy of the world.
pub struct ProviderCtx<'a> {
    /// The provider client: every send with the row's key is the final
    /// send's (`upstream_send`).
    pub http: &'a ProviderClient,
    pub model_id: &'a str,
    /// The row's `extra_headers`, which go with every call (filtered).
    pub extra_headers: Option<&'a Value>,
    pub model_provider: &'a str,
    pub model_name: &'a str,
    pub api_url: Option<&'a str>,
    pub api_key: Option<&'a str>,
    pub prompt: &'a str,
    pub resolution: Option<&'a str>,
    pub duration_seconds: Option<i32>,
    pub timeout_secs: u64,
}

impl ProviderCtx<'_> {
    /// The row whose credential and extra headers the calls carry.
    fn row(&self) -> Row<'_> {
        Row::Columns {
            id: self.model_id,
            provider: self.model_provider,
            extra_headers: self.extra_headers,
        }
    }

    /// Asks again about a request where the provider said to ask. A model in a
    /// private network of the tenant's may name its own host and port there, and
    /// no other address in one.
    async fn where_it_said<F: Future>(&self, request_id: &str, ask: F) -> F::Output {
        let base = self.base().unwrap_or_default();
        let policy = match request_id.starts_with("http") {
            true => crate::services::outbound_policy::beside(&base, request_id),
            false => crate::services::outbound_policy::of_this_work(),
        };
        crate::services::outbound_policy::under(policy, ask).await
    }

    /// Where this model's video API is: the row's `api_url`, or the known
    /// base of the row's own provider (`providers::upstream_base_for`).
    fn base(&self) -> Result<String, String> {
        crate::services::providers::upstream_base_for(
            self.model_provider,
            self.model_name,
            self.api_url,
            crate::services::providers::ProviderApi::Video,
        )
    }
}

// ---------------------------------------------------------------------------
// Pipeline tick
// ---------------------------------------------------------------------------

/// Whose jobs a phase drives.
#[derive(Clone, Copy, Default)]
struct Turn<'a> {
    /// `None`: everybody's, one after the other.
    of: Option<(&'a Shares, &'a str)>,
}

impl Turn<'_> {
    fn tenant(&self) -> Option<&str> {
        self.of.map(|(_, tenant_id)| tenant_id)
    }

    /// A part of the tenant's share of video jobs; `None`: none is free, and
    /// the jobs wait for the next tick.
    async fn share(&self, db: &PgPool) -> Option<Taken> {
        match self.of {
            None => Some(Taken::default()),
            Some((shares, tenant_id)) => shares.take(db, tenant_id, Share::VIDEO_JOBS).await,
        }
    }
}

/// The three things a tick does for a tenant, each in a lane of its own
/// (`services::lanes`): a provider that takes minutes to accept a job does
/// not keep the tenant's finished ones from being fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Submit,
    Fetch,
    Cancel,
}

impl Phase {
    const ALL: [Phase; 3] = [Phase::Submit, Phase::Fetch, Phase::Cancel];

    fn rows(self, gate: &dyn TenantGate) -> (&'static str, String) {
        match self {
            Phase::Submit => ("pending", may_go(gate)),
            Phase::Fetch => ("submitted", may_be_read(gate)),
            Phase::Cancel => ("cancelling", ANY.to_string()),
        }
    }
}

/// What the pipeline works with.
#[derive(Clone)]
struct Pipeline {
    db: PgPool,
    gate: Arc<dyn TenantGate>,
    shares: Shares,
    storage: Arc<dyn Storage>,
    http: ProviderClient,
    encryption: crate::services::encryption::EncryptionService,
}

/// How many lanes a phase has in this process, of all tenants together.
const LANES: usize = 32;

impl Pipeline {
    /// The tenants with rows `phase` may take now.
    async fn tenants(&self, phase: Phase) -> Result<Vec<String>, sqlx::Error> {
        let (status, condition) = phase.rows(self.gate.as_ref());
        // The text is built from constants only; every value is bound.
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT tenant_id FROM video_generation_jobs \
             WHERE status = $1 AND (claim_expires_at IS NULL OR claim_expires_at <= NOW()) \
               AND {condition}"
        )))
        .bind(status)
        .fetch_all(&self.db)
        .await
    }

    /// One look at the tenant's rows of `phase`.
    async fn drive(&self, phase: Phase, tenant_id: &str) {
        let turn = Turn {
            of: Some((&self.shares, tenant_id)),
        };
        let (db, gate, http, encryption) =
            (&self.db, self.gate.as_ref(), &self.http, &self.encryption);
        let work = async {
            match phase {
                Phase::Submit => drive_pending(db, gate, http, encryption, turn).await,
                Phase::Fetch => {
                    drive_submitted(db, gate, self.storage.clone(), http, encryption, turn).await
                }
                Phase::Cancel => {
                    drive_cancelling(db, self.storage.clone(), http, encryption, turn).await
                }
            }
        };
        if let Err(err) = self.shares.run(db, tenant_id, work).await {
            tracing::warn!(?phase, "video pipeline failed: {err}");
        }
    }

    /// See that every tenant with work has its lane.
    async fn tick(&self, lanes: &[(Phase, Lanes)]) {
        for (phase, lanes) in lanes {
            let tenants = match self.tenants(*phase).await {
                Ok(tenants) => tenants,
                Err(err) => {
                    tracing::warn!(
                        ?phase,
                        "video pipeline: whose jobs wait cannot be read: {err}"
                    );
                    continue;
                }
            };
            for tenant_id in tenants {
                let (pipeline, phase, of) = (self.clone(), *phase, tenant_id.clone());
                lanes.drive(&tenant_id, 1, move || {
                    let (pipeline, of) = (pipeline.clone(), of.clone());
                    async move {
                        pipeline.drive(phase, &of).await;
                        // The rest of its rows, and the rows that are not
                        // done yet, are the next tick's.
                        false
                    }
                });
            }
        }
    }
}

/// Run one full tick for everybody, one job after the other. Pulled out so
/// unit/integration tests can drive the loop synchronously.
pub async fn run_once(
    db: &PgPool,
    gate: &dyn TenantGate,
    storage: Arc<dyn Storage>,
    http: &ProviderClient,
    encryption: &crate::services::encryption::EncryptionService,
) {
    if let Err(err) = drive_pending(db, gate, http, encryption, Turn::default()).await {
        tracing::warn!("video pipeline: drive_pending failed: {err}");
    }
    if let Err(err) =
        drive_submitted(db, gate, storage.clone(), http, encryption, Turn::default()).await
    {
        tracing::warn!("video pipeline: drive_submitted failed: {err}");
    }
    if let Err(err) = drive_cancelling(db, storage, http, encryption, Turn::default()).await {
        tracing::warn!("video pipeline: drive_cancelling failed: {err}");
    }
}

/// Spawn the pipeline loop on the runtime. Returns the join
/// handle for completeness; the task only exits at shutdown.
pub fn spawn_loop(
    db: PgPool,
    gate: Arc<dyn TenantGate>,
    shares: Shares,
    storage: Arc<dyn Storage>,
    http: ProviderClient,
    encryption: crate::services::encryption::EncryptionService,
    tick_secs: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let secs = tick_secs.max(1);
        let pipeline = Pipeline {
            db,
            gate,
            shares,
            storage,
            http,
            encryption,
        };
        let lanes = Phase::ALL.map(|phase| (phase, Lanes::new("video", LANES)));
        let mut ticker = tokio::time::interval(Duration::from_secs(secs));
        // Skip the immediate first tick — boot races with other
        // services and we don't want to enqueue load there.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            pipeline.tick(&lanes).await;
        }
    })
}

// ---------------------------------------------------------------------------
// Submit pending rows
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct PendingRow {
    id: String,
    tenant_id: String,
    model_id: Option<String>,
    prompt: String,
    resolution: Option<String>,
    duration_seconds: Option<i32>,
    submit_started_at: Option<UtcDateTime>,
    submit_input: Option<Value>,
}

async fn drive_pending(
    db: &PgPool,
    gate: &dyn TenantGate,
    http: &ProviderClient,
    encryption: &crate::services::encryption::EncryptionService,
    turn: Turn<'_>,
) -> Result<(), sqlx::Error> {
    let token = claim_token();
    let mut held: Option<String> = None;
    let may_go = may_go(gate);
    // For as long as this lane works. What the provider has already is
    // fetched and cancelled whatever the share is now.
    let Some(share) = turn.share(db).await else {
        return Ok(());
    };
    for candidate in unclaimed(db, turn.tenant(), "pending", &may_go, "created_at").await? {
        release(db, &mut held, &token).await;
        let Some(row) =
            claim::<PendingRow>(db, &candidate, "pending", &may_go, &token, PENDING_COLUMNS)
                .await?
        else {
            // Another replica has it, or it is no longer pending.
            continue;
        };
        held = Some(row.id.clone());
        let Some(model_id) = row.model_id.clone() else {
            mark_failed(db, &row.id, "model_id is null").await;
            continue;
        };
        let model = match load_model(db, &row.tenant_id, &model_id, encryption).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                mark_failed(db, &row.id, "model row missing").await;
                continue;
            }
            // A failed read is not a missing model: marking the job
            // failed would be permanent. Left for the next tick.
            Err(e) => {
                crate::services::db_errors::record(&e);
                continue;
            }
        };
        // The model's endpoint must be a permitted destination.
        if let Some(denied) = model.api_url.as_deref().and_then(outbound_denied) {
            mark_failed(db, &row.id, &denied).await;
            continue;
        }
        let provider = pick_provider(&model.provider);
        let provider = match provider {
            Some(p) => p,
            None => {
                mark_failed(
                    db,
                    &row.id,
                    &format!("no video provider implementation for {:?}", model.provider),
                )
                .await;
                continue;
            }
        };

        let api_key = match model.decrypted_api_key(encryption) {
            Ok(key) => key,
            Err(refusal) => {
                mark_failed(db, &row.id, &refusal).await;
                continue;
            }
        };
        let ctx = ProviderCtx {
            http,
            model_id: &model.id,
            extra_headers: model.extra_headers.as_ref(),
            model_provider: &model.provider,
            model_name: &model.model_name,
            api_url: model.api_url.as_deref(),
            api_key: api_key.as_deref(),
            prompt: &row.prompt,
            resolution: row.resolution.as_deref(),
            duration_seconds: row.duration_seconds,
            timeout_secs: call_timeout_secs(model.timeout),
        };

        // A submission already recorded is never sent again: the provider's
        // list says where it went.
        if let Some(started) = row.submit_started_at {
            match reconcile(
                db,
                provider.as_ref(),
                &ctx,
                &row.id,
                started,
                row.submit_input.as_ref(),
            )
            .await
            {
                Reconciliation::Found(id) => {
                    tracing::info!(job_id = %row.id, provider_request_id = %id, "video job found at the provider");
                }
                Reconciliation::NotYet => {}
                Reconciliation::Absent(why) => {
                    mark_failed(
                        db,
                        &row.id,
                        &format!(
                            "{why}. It was not sent again, so that it is not made and billed \
                             twice; submit it again if the provider has not made it."
                        ),
                    )
                    .await;
                }
            }
            continue;
        }

        let input = provider.submit_input(&ctx);
        // Recorded before the call, under this tick's claim: after it, a
        // stop of this replica leaves the job to be found, not resent.
        let recorded = sqlx::query(
            "UPDATE video_generation_jobs SET submit_started_at = NOW(), submit_input = $3 \
             WHERE id = $1 AND claimed_by = $2 AND status = 'pending' \
               AND submit_started_at IS NULL AND provider_request_id IS NULL",
        )
        .bind(&row.id)
        .bind(&token)
        .bind(&input)
        .execute(db)
        .await;
        match recorded {
            Ok(done) if done.rows_affected() == 1 => {}
            // Cancelled, or taken by another tick, in between: not sent.
            Ok(_) => continue,
            Err(e) => {
                crate::services::db_errors::record(&e);
                continue;
            }
        }

        match provider.submit(&ctx, &input).await {
            Ok(out) => {
                // A cancel that came while the job was being sent: the
                // provider has it now, so it is cancelled there
                // (`cancelling`), whatever the cancel had recorded.
                let _ = sqlx::query(
                    r#"
                    UPDATE video_generation_jobs
                    SET status = CASE WHEN status = 'pending' THEN 'submitted'
                                      WHEN status IN ('cancelled', 'cancelling') THEN 'cancelling'
                                      ELSE status END,
                        completed_at = CASE WHEN status = 'cancelled' THEN NULL
                                            ELSE completed_at END,
                        provider_request_id = $1,
                        updated_at = NOW()
                    WHERE id = $2
                    "#,
                )
                .bind(&out.provider_request_id)
                .bind(&row.id)
                .execute(db)
                .await;
                tracing::info!(
                    job_id = %row.id,
                    provider = %model.provider,
                    "video job submitted"
                );
            }
            Err(SubmitError::NotAccepted(err)) => {
                tracing::warn!(
                    job_id = %row.id,
                    provider = %model.provider,
                    "video submit failed: {err}"
                );
                mark_failed(db, &row.id, &format!("submit failed: {err}")).await;
            }
            Err(SubmitError::Unknown(err)) => {
                tracing::warn!(
                    job_id = %row.id,
                    provider = %model.provider,
                    "video submit answer lost; the job is looked up at the provider: {err}"
                );
                let truncated: String = err.chars().take(500).collect();
                let _ = sqlx::query("UPDATE video_generation_jobs SET error = $2 WHERE id = $1")
                    .bind(&row.id)
                    .bind(format!(
                        "submitting: the provider's answer was lost ({truncated}); the job is \
                         looked up in the provider's list, not sent again"
                    ))
                    .execute(db)
                    .await;
            }
        }
    }
    release(db, &mut held, &token).await;
    share.give_back().await;
    Ok(())
}

/// What the provider's list said of a recorded submission.
enum Reconciliation {
    /// The provider has it: its id is recorded on the job.
    Found(String),
    /// Not listed yet: looked for again on a later tick.
    NotYet,
    /// Not listed within [`RECONCILE_WINDOW`], or the list cannot be read:
    /// why.
    Absent(String),
}

/// Find the job `job_id`, whose submission began at `started` with `input`,
/// in the provider's list, and record the provider's id on it.
async fn reconcile(
    db: &PgPool,
    provider: &dyn VideoProvider,
    ctx: &ProviderCtx<'_>,
    job_id: &str,
    started: UtcDateTime,
    input: Option<&Value>,
) -> Reconciliation {
    let past_window = UtcDateTime::now() - started > RECONCILE_WINDOW;
    let Some(input) = input else {
        return Reconciliation::Absent(
            "the job's submission was recorded without its body, so the provider's list \
             cannot be searched for it"
                .into(),
        );
    };
    match provider
        .find_submitted(ctx, input, started - RECONCILE_SKEW)
        .await
    {
        Ok(ids) => {
            for id in ids {
                match adopt(db, job_id, &id).await {
                    Ok(true) => return Reconciliation::Found(id),
                    // Another job's: the next one.
                    Ok(false) => {}
                    Err(e) => {
                        crate::services::db_errors::record(&e);
                        return Reconciliation::NotYet;
                    }
                }
            }
            if past_window {
                Reconciliation::Absent(format!(
                    "the provider's answer to this job's submission was lost, and the provider \
                     lists no request of it {} minutes after it was sent",
                    RECONCILE_WINDOW.as_mins()
                ))
            } else {
                Reconciliation::NotYet
            }
        }
        Err(err) if past_window => Reconciliation::Absent(format!(
            "the provider's answer to this job's submission was lost, and its list of requests \
             could not be read: {}",
            err.chars().take(300).collect::<String>()
        )),
        Err(err) => {
            tracing::warn!(
                job_id,
                "video job lookup at the provider failed (will retry): {err}"
            );
            Reconciliation::NotYet
        }
    }
}

/// Record provider request `id` on job `job_id`, unless a job has it
/// already; whether it was recorded. Serialised per id, so two jobs never
/// take the same request.
async fn adopt(db: &PgPool, job_id: &str, id: &str) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("video-provider-request:{id}"))
        .execute(&mut *tx)
        .await?;
    // A job records the request's own URL (`…/requests/{id}`) or its id.
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM video_generation_jobs \
          WHERE provider_request_id = $1 \
             OR right(provider_request_id, length($1) + 10) = '/requests/' || $1)",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if taken {
        tx.rollback().await?;
        return Ok(false);
    }
    let done = sqlx::query(
        "UPDATE video_generation_jobs \
         SET provider_request_id = $2, \
             status = CASE WHEN status = 'pending' THEN 'submitted' ELSE status END, \
             error = NULL, updated_at = NOW() \
         WHERE id = $1 AND provider_request_id IS NULL",
    )
    .bind(job_id)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(done.rows_affected() == 1)
}

// ---------------------------------------------------------------------------
// Poll submitted rows
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct SubmittedRow {
    id: String,
    tenant_id: String,
    actor_id: Option<String>,
    chat_id: Option<String>,
    model_id: Option<String>,
    duration_seconds: Option<i32>,
    provider_request_id: Option<String>,
    updated_at: UtcDateTime,
    submit_started_at: Option<UtcDateTime>,
    submit_input: Option<Value>,
}

async fn drive_submitted(
    db: &PgPool,
    gate: &dyn TenantGate,
    storage: Arc<dyn Storage>,
    http: &ProviderClient,
    encryption: &crate::services::encryption::EncryptionService,
    turn: Turn<'_>,
) -> Result<(), sqlx::Error> {
    let may_be_read = may_be_read(gate);
    let token = claim_token();
    let mut held: Option<String> = None;
    let now = UtcDateTime::now();
    for candidate in unclaimed(db, turn.tenant(), "submitted", &may_be_read, "updated_at").await? {
        release(db, &mut held, &token).await;
        let Some(row) = claim::<SubmittedRow>(
            db,
            &candidate,
            "submitted",
            &may_be_read,
            &token,
            SUBMITTED_COLUMNS,
        )
        .await?
        else {
            continue;
        };
        held = Some(row.id.clone());
        // Stuck-job tripwire — provider is silent for too long.
        if now - row.updated_at > STUCK_AFTER {
            mark_failed(db, &row.id, "no progress for 1h — flagging stuck").await;
            continue;
        }

        let Some(provider_request_id) = row.provider_request_id.clone() else {
            mark_failed(db, &row.id, "submitted without provider_request_id").await;
            continue;
        };
        let Some(model_id) = row.model_id.clone() else {
            mark_failed(db, &row.id, "model_id is null").await;
            continue;
        };
        let model = match load_model(db, &row.tenant_id, &model_id, encryption).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                mark_failed(db, &row.id, "model row missing").await;
                continue;
            }
            // A failed read is not a missing model: marking the job
            // failed would be permanent. Left for the next tick.
            Err(e) => {
                crate::services::db_errors::record(&e);
                continue;
            }
        };
        // The model's endpoint must be a permitted destination.
        if let Some(denied) = model.api_url.as_deref().and_then(outbound_denied) {
            mark_failed(db, &row.id, &denied).await;
            continue;
        }
        let provider = match pick_provider(&model.provider) {
            Some(p) => p,
            None => {
                mark_failed(
                    db,
                    &row.id,
                    &format!("provider {:?} not wired", model.provider),
                )
                .await;
                continue;
            }
        };

        let api_key = match model.decrypted_api_key(encryption) {
            Ok(key) => key,
            Err(refusal) => {
                mark_failed(db, &row.id, &refusal).await;
                continue;
            }
        };
        let ctx = ProviderCtx {
            http,
            model_id: &model.id,
            extra_headers: model.extra_headers.as_ref(),
            model_provider: &model.provider,
            model_name: &model.model_name,
            api_url: model.api_url.as_deref(),
            api_key: api_key.as_deref(),
            prompt: "",
            resolution: None,
            duration_seconds: row.duration_seconds,
            timeout_secs: call_timeout_secs(model.timeout),
        };

        match ctx
            .where_it_said(
                &provider_request_id,
                provider.poll(&ctx, &provider_request_id),
            )
            .await
        {
            Ok(StatusOutcome::InProgress) => {
                // Clear any prior `error` from a transient poll
                // failure — the upstream is responsive now, so a
                // stale "polling: HTTP 502" string from earlier
                // would confuse the operator.
                let _ = sqlx::query(
                    r#"
                    UPDATE video_generation_jobs
                    SET updated_at = NOW(),
                        error = NULL
                    WHERE id = $1
                    "#,
                )
                .bind(&row.id)
                .execute(db)
                .await;
            }
            Ok(StatusOutcome::Completed {
                bytes,
                mime_type,
                duration_seconds,
            }) => {
                if let Err(err) = finalize_completed(
                    db,
                    storage.clone(),
                    &row,
                    &model,
                    bytes,
                    &mime_type,
                    duration_seconds,
                )
                .await
                {
                    mark_failed(db, &row.id, &format!("finalize: {err}")).await;
                }
            }
            Ok(StatusOutcome::Failed { error }) => {
                mark_failed(db, &row.id, &error).await;
            }
            Err(err) => {
                tracing::warn!(
                    job_id = %row.id,
                    "video poll failed (will retry): {err}"
                );
                // Surface the last upstream error to the row's
                // `error` column so `GET /v1/proxy/llm/video/jobs/{id}`
                // exposes it while the row stays at status='submitted'
                // and continues retrying. Without this the portal
                // (and operators) saw an opaque "still submitted"
                // loop for up to STUCK_AFTER (1h) when the upstream
                // was actually erroring on every poll. Truncate to
                // 500 chars so a verbose stack trace doesn't bloat
                // every poll response.
                let truncated: String = err.chars().take(500).collect();
                let _ = sqlx::query(
                    r#"
                    UPDATE video_generation_jobs
                    SET updated_at = NOW(),
                        error = $1
                    WHERE id = $2
                    "#,
                )
                .bind(format!("polling: {truncated}"))
                .bind(&row.id)
                .execute(db)
                .await;
            }
        }
    }
    release(db, &mut held, &token).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Cancel at the provider
// ---------------------------------------------------------------------------

async fn drive_cancelling(
    db: &PgPool,
    storage: Arc<dyn Storage>,
    http: &ProviderClient,
    encryption: &crate::services::encryption::EncryptionService,
    turn: Turn<'_>,
) -> Result<(), sqlx::Error> {
    let token = claim_token();
    let mut held: Option<String> = None;
    let now = UtcDateTime::now();
    for candidate in unclaimed(db, turn.tenant(), "cancelling", ANY, "updated_at").await? {
        release(db, &mut held, &token).await;
        let Some(row) =
            claim::<SubmittedRow>(db, &candidate, "cancelling", ANY, &token, SUBMITTED_COLUMNS)
                .await?
        else {
            continue;
        };
        held = Some(row.id.clone());
        if row.provider_request_id.is_none() && row.submit_started_at.is_none() {
            // Never sent: nothing at the provider.
            mark_cancelled(db, &row.id, None).await;
            continue;
        }
        if row.provider_request_id.is_some() && now - row.updated_at > STUCK_AFTER {
            mark_cancelled(
                db,
                &row.id,
                Some("the provider did not confirm the cancel within an hour; it may still have made and billed the clip"),
            )
            .await;
            continue;
        }
        let model = match row.model_id.as_deref() {
            Some(model_id) => match load_model(db, &row.tenant_id, model_id, encryption).await {
                Ok(model) => model,
                Err(e) => {
                    crate::services::db_errors::record(&e);
                    continue;
                }
            },
            None => None,
        };
        let Some(model) = model else {
            mark_cancelled(
                db,
                &row.id,
                Some("the model was deleted, so the cancel could not be sent to the provider; it may still make and bill the clip"),
            )
            .await;
            continue;
        };
        let provider = pick_provider(&model.provider);
        let api_key = model.decrypted_api_key(encryption);
        let (Some(provider), Ok(api_key)) = (provider, api_key) else {
            mark_cancelled(
                db,
                &row.id,
                Some("the model can no longer call its provider, so the cancel could not be sent; it may still make and bill the clip"),
            )
            .await;
            continue;
        };
        if let Some(denied) = model.api_url.as_deref().and_then(outbound_denied) {
            mark_cancelled(db, &row.id, Some(&denied)).await;
            continue;
        }
        let ctx = ProviderCtx {
            http,
            model_id: &model.id,
            extra_headers: model.extra_headers.as_ref(),
            model_provider: &model.provider,
            model_name: &model.model_name,
            api_url: model.api_url.as_deref(),
            api_key: api_key.as_deref(),
            prompt: "",
            resolution: None,
            duration_seconds: row.duration_seconds,
            timeout_secs: call_timeout_secs(model.timeout),
        };
        // Sent, and the answer lost: the provider's list says whether there
        // is anything to cancel.
        let provider_request_id = match row.provider_request_id.clone() {
            Some(id) => id,
            None => {
                let started = row.submit_started_at.unwrap_or(now);
                match reconcile(
                    db,
                    provider.as_ref(),
                    &ctx,
                    &row.id,
                    started,
                    row.submit_input.as_ref(),
                )
                .await
                {
                    Reconciliation::Found(id) => id,
                    Reconciliation::NotYet => continue,
                    Reconciliation::Absent(why) => {
                        mark_cancelled(
                            db,
                            &row.id,
                            Some(&format!("{why}; nothing was cancelled there")),
                        )
                        .await;
                        continue;
                    }
                }
            }
        };
        match ctx
            .where_it_said(
                &provider_request_id,
                provider.cancel(&ctx, &provider_request_id),
            )
            .await
        {
            Ok(CancelOutcome::Cancelled) => {
                tracing::info!(job_id = %row.id, "video job cancelled at the provider");
                mark_cancelled(db, &row.id, None).await;
            }
            Ok(CancelOutcome::Unsupported(why)) => mark_cancelled(db, &row.id, Some(why)).await,
            // Stopping, or already finished: the provider's status says
            // which way it went.
            Ok(CancelOutcome::Requested | CancelOutcome::Finished) => {
                match ctx
                    .where_it_said(
                        &provider_request_id,
                        provider.poll(&ctx, &provider_request_id),
                    )
                    .await
                {
                    Ok(StatusOutcome::InProgress) => {
                        let _ = sqlx::query(
                            "UPDATE video_generation_jobs SET updated_at = NOW() \
                              WHERE id = $1 AND status = 'cancelling'",
                        )
                        .bind(&row.id)
                        .execute(db)
                        .await;
                    }
                    Ok(StatusOutcome::Completed {
                        bytes,
                        mime_type,
                        duration_seconds,
                    }) => {
                        tracing::info!(job_id = %row.id, "video job finished before the cancel took effect");
                        if let Err(err) = finalize_completed(
                            db,
                            storage.clone(),
                            &row,
                            &model,
                            bytes,
                            &mime_type,
                            duration_seconds,
                        )
                        .await
                        {
                            mark_failed(db, &row.id, &format!("finalize: {err}")).await;
                        } else {
                            let _ = sqlx::query(
                                "UPDATE video_generation_jobs SET error = $2 WHERE id = $1",
                            )
                            .bind(&row.id)
                            .bind(CANCEL_TOO_LATE)
                            .execute(db)
                            .await;
                        }
                    }
                    Ok(StatusOutcome::Failed { .. }) => mark_cancelled(db, &row.id, None).await,
                    Err(err) => {
                        tracing::warn!(job_id = %row.id, "video cancel: status read failed (will retry): {err}");
                    }
                }
            }
            Err(err) => {
                tracing::warn!(job_id = %row.id, "video cancel failed at the provider (will retry): {err}");
                let truncated: String = err.chars().take(500).collect();
                let _ = sqlx::query(
                    "UPDATE video_generation_jobs SET error = $2 WHERE id = $1 AND status = 'cancelling'",
                )
                .bind(&row.id)
                .bind(format!("cancelling: {truncated}"))
                .execute(db)
                .await;
            }
        }
    }
    release(db, &mut held, &token).await;
    Ok(())
}

/// The note on a job whose cancel arrived after the provider had made the
/// clip: it is kept (it was billed).
pub const CANCEL_TOO_LATE: &str =
    "the cancel arrived after the provider had finished the clip; it was billed and is kept";

/// A cancelling job ends `cancelled`, with `note` when the provider could not
/// be told (or did not confirm).
async fn mark_cancelled(db: &PgPool, job_id: &str, note: Option<&str>) {
    let _ = sqlx::query(
        r#"
        UPDATE video_generation_jobs
        SET status = 'cancelled',
            error = COALESCE($2, error),
            updated_at = NOW(),
            completed_at = NOW()
        WHERE id = $1 AND status = 'cancelling'
        "#,
    )
    .bind(job_id)
    .bind(note)
    .execute(db)
    .await;
}

async fn finalize_completed(
    db: &PgPool,
    storage: Arc<dyn Storage>,
    row: &SubmittedRow,
    model: &ModelLite,
    bytes: Bytes,
    mime_type: &str,
    reported_duration: Option<f64>,
) -> Result<(), String> {
    let now = UtcDateTime::now();
    let file_id = format!("file_{}", ulid::Ulid::new());
    let ext = ext_for_mime(mime_type);
    let key = ObjectKey::build(&row.tenant_id, MediaKind::Video, &file_id, &ext, now)
        .map_err(|e| format!("object key: {e}"))?;

    storage
        .put(key.as_str(), bytes.clone(), mime_type)
        .await
        .map_err(|e| format!("storage put: {e}"))?;

    let size_bytes = bytes.len() as i64;
    let content_hash = sha256_hex(&bytes);
    let res = sqlx::query(
        r#"
        INSERT INTO media_files (
            id, tenant_id, kind, mime_type, size_bytes, content_hash,
            object_key, chat_id, model_id, actor_id,
            created_at, expires_at
        )
        VALUES ($1,$2,'video',$3,$4,$5,$6,$7,$8,$9,$10,$11)
        "#,
    )
    .bind(&file_id)
    .bind(&row.tenant_id)
    .bind(mime_type)
    .bind(size_bytes)
    .bind(&content_hash)
    .bind(key.as_str())
    .bind(&row.chat_id)
    .bind(&model.id)
    .bind(&row.actor_id)
    .bind(now)
    .bind(now + brutor_time::days(DEFAULT_RETENTION_DAYS))
    .execute(db)
    .await;
    if let Err(err) = res {
        // Best-effort cleanup of the orphan object.
        let _ = storage.delete(key.as_str()).await;
        return Err(format!("media_files insert: {err}"));
    }

    let duration = reported_duration
        .or_else(|| row.duration_seconds.map(|d| d as f64))
        .unwrap_or(0.0);
    let cost = model.cost_per_video_second.unwrap_or(0.0) * duration;

    let _ = sqlx::query(
        r#"
        UPDATE video_generation_jobs
        SET status = 'succeeded',
            output_file_id = $1,
            cost_usd = $2,
            updated_at = NOW(),
            completed_at = NOW()
        WHERE id = $3
        "#,
    )
    .bind(&file_id)
    .bind(cost)
    .bind(&row.id)
    .execute(db)
    .await;

    tracing::info!(
        job_id = %row.id,
        file_id = %file_id,
        duration_secs = duration,
        cost_usd = cost,
        "video job succeeded"
    );
    Ok(())
}

async fn mark_failed(db: &PgPool, job_id: &str, error: &str) {
    let _ = sqlx::query(
        r#"
        UPDATE video_generation_jobs
        SET status = 'failed',
            error = $1,
            updated_at = NOW(),
            completed_at = NOW()
        WHERE id = $2
        "#,
    )
    .bind(error)
    .bind(job_id)
    .execute(db)
    .await;
}

// ---------------------------------------------------------------------------
// Model loader (the pipeline doesn't share the route's
// `model_cache` because we run on a separate task; we just read
// straight from the DB on each pass).
// ---------------------------------------------------------------------------

/// Compile-time guard against the "ship the ciphertext" bug.
///
/// The `api_key_ciphertext` column is Fernet-at-rest. Earlier
/// versions of `load_model` returned a raw `String` field named
/// `api_key`, and callers that forgot to decrypt it (or where the
/// decrypt step was removed during refactoring) silently shipped
/// ciphertext as the upstream `Authorization: Key …` header — fal
/// rejected those calls as *"Cannot access application 'fal-ai/
/// luma-dream-machine'. Authentication is required to access this
/// application."*, which looks like operator misconfiguration but
/// is really a Brutor decrypt bug.
///
/// This struct now uses two defences:
///
///   1. **Field is named `api_key_ciphertext`** — anyone reading
///      the code sees "this is encrypted" before they touch the
///      value.
///   2. **The only public accessor is `decrypted_api_key()`** —
///      which forces an `&EncryptionService` argument. Forgetting
///      to decrypt is a compile error, not a runtime surprise.
///
/// The previous `decrypt_optional` call inside `load_model` was a
/// runtime safety net. This typestate makes that safety net
/// load-bearing — removing it from the read path no longer
/// compiles.
#[derive(sqlx::FromRow)]
struct ModelLite {
    id: String,
    tenant_id: String,
    provider: String,
    model_name: String,
    api_url: Option<String>,
    /// Sealed for its row at rest. Use `decrypted_api_key()` —
    /// never read this field directly.
    #[sqlx(rename = "api_key")]
    api_key_ciphertext: Option<String>,
    timeout: Option<f64>,
    cost_per_video_second: Option<f64>,
    /// The row's extra headers, sent with every call (filtered).
    extra_headers: Option<Value>,
}

impl ModelLite {
    /// Decrypt the api_key for upstream forwarding. The presence
    /// of this method (and the absence of any other accessor on
    /// `api_key_ciphertext`) is what prevents the "ship the
    /// ciphertext" regression — call sites have no way to obtain
    /// a plaintext bearer without going through here, and an
    /// `&EncryptionService` is non-trivial to fabricate, so a
    /// future contributor can't reintroduce the bug "by accident".
    ///
    /// `Err` when a stored key does not open for its row: the job is failed
    /// with `provider_credential_missing`, never sent without its key or
    /// with the stored value.
    fn decrypted_api_key(
        &self,
        enc: &crate::services::encryption::EncryptionService,
    ) -> Result<Option<String>, String> {
        let Some(stored) = self.api_key_ciphertext.as_deref().filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        enc.decrypt_row(
            crate::services::encryption::Row::new(
                "llm_model",
                "api_key",
                &self.id,
                Some(&self.tenant_id),
            ),
            stored,
        )
        .map(Some)
        .map_err(|e| {
            tracing::error!(model_id = %self.id, "the stored api_key of a video model does not open ({e})");
            format!(
                "provider_credential_missing: the stored credential of model '{}' cannot be \
                 decrypted with this gateway's keyring; save it again",
                self.id
            )
        })
    }
}

/// `Some(reason)` when `url` is not a permitted outbound destination.
/// Applied to the model's endpoint and to every URL a provider hands back
/// to ask again (fal's `status_url`, `response_url`; the clip itself is a link,
/// `outbound_policy::check_link`): a tenant-configured or
/// compromised upstream could answer with `http://169.254.169.254/…`, which
/// the DNS resolver never sees.
fn outbound_denied(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    crate::services::outbound_policy::check_url(url)
        .err()
        .map(|denied| {
            tracing::warn!(host = %denied.host, reason = denied.reason, "video URL refused by outbound policy");
            denied.to_string()
        })
}

async fn load_model(
    db: &PgPool,
    tenant_id: &str,
    model_id: &str,
    _encryption: &crate::services::encryption::EncryptionService,
) -> Result<Option<ModelLite>, sqlx::Error> {
    // The provider slug is not `llm_model.provider`: providers are in
    // The provider slug is not `llm_model.provider`: providers are in a
    // (`provider_id`). Most code paths now stamp the slug from
    // `ProviderCache` after a slug-less SELECT, but the video pipeline
    // — being a background poller, not a request-path consumer — never
    // got rewired and was still selecting the dropped column. The
    // sqlx column-not-found error short-circuited as
    // `fetch_optional → Ok(None)`, which the caller mistook for a
    // missing row and surfaced as "model row missing" (job-side
    // failure status, no upstream call). Joining `llm_providers` here
    // is a one-line fix that restores the slug without inventing a
    // new ProviderCache plumbing path; we only need it for
    // `pick_provider`'s string match.
    sqlx::query_as::<_, ModelLite>(
        r#"
        SELECT m.id, m.tenant_id, p.key AS provider, m.model_name, m.api_url, m.api_key,
               m.timeout, m.cost_per_video_second, m.extra_headers
        FROM llm_model m
        JOIN llm_providers p ON p.id = m.provider_id
        WHERE m.id = $1 AND m.tenant_id = $2
        "#,
    )
    .bind(model_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
    // No decrypt step here — the row is intentionally returned
    // with the ciphertext intact. Decryption happens at the use
    // site via `ModelLite::decrypted_api_key`, which forces the
    // caller to thread an `&EncryptionService`. See the doc
    // comment on `ModelLite` for why this is structured as
    // type-system-enforced rather than a here-be-dragons runtime
    // call inside the loader.
}

// ---------------------------------------------------------------------------
// Provider dispatch
// ---------------------------------------------------------------------------

fn pick_provider(name: &str) -> Option<Box<dyn VideoProvider>> {
    match name.to_lowercase().as_str() {
        "fal" | "fal_ai" => Some(Box::new(fal::FalProvider)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// fal.ai provider
// ---------------------------------------------------------------------------

mod fal {
    use super::*;

    pub struct FalProvider;

    /// The most pages of fal's request list read for one lookup (100 a
    /// page).
    const MAX_LIST_PAGES: usize = 20;

    /// The model's fal app path. `fal-ai/` is fal's namespace and stays; the
    /// legacy `fal_ai/` prefix is metadata.
    fn app_path(model_name: &str) -> &str {
        model_name.strip_prefix("fal_ai/").unwrap_or(model_name)
    }

    /// Whether the input fal recorded holds every field the gateway sent,
    /// with the same value (fal may add the app's defaults).
    pub(super) fn input_matches(sent: &Value, recorded: &Value) -> bool {
        match (sent.as_object(), recorded.as_object()) {
            (Some(sent), Some(recorded)) => sent.iter().all(|(k, v)| recorded.get(k) == Some(v)),
            _ => sent == recorded,
        }
    }

    #[async_trait::async_trait]
    impl VideoProvider for FalProvider {
        fn submit_input(&self, ctx: &ProviderCtx<'_>) -> Value {
            let path = app_path(ctx.model_name);
            let mut body = json!({ "prompt": ctx.prompt });
            if let Some(res) = ctx.resolution {
                body["resolution"] = json!(res);
            }
            if let Some(dur) = ctx.duration_seconds {
                // Per-model duration encoding. Fal's older endpoints
                // (e.g. the deprecated luma-dream-machine, kling)
                // accept a bare integer; the newer Luma Ray 2 family
                // (`ray-2-flash`, `ray-2`) requires a stringified
                // suffix form (`"5s"` / `"9s"`) and 422s otherwise:
                //
                //   {"type":"literal_error","loc":["body","duration"],
                //    "msg":"Input should be '5s' or '9s'"}
                //
                // We branch on the model path so adding new
                // suffix-style models is one-line: just append to
                // the predicate.
                let needs_suffix = path.contains("ray-2") // ray-2-flash, ray-2
                    || path.contains("ray2");
                body["duration"] = if needs_suffix {
                    json!(format!("{dur}s"))
                } else {
                    json!(dur)
                };
            }
            body
        }

        async fn submit(
            &self,
            ctx: &ProviderCtx<'_>,
            body: &Value,
        ) -> Result<SubmitOutcome, SubmitError> {
            // Nothing sent before the request leaves: a failure here is no
            // acceptance.
            let api_key = ctx.api_key.ok_or_else(|| {
                SubmitError::NotAccepted("fal model has no api_key configured".to_string())
            })?;
            let base = ctx.base().map_err(SubmitError::NotAccepted)?;
            let url = crate::services::providers::join_api_url(
                &base,
                &format!("/{}", app_path(ctx.model_name)),
            );

            let request = UpstreamRequest::post(
                &url,
                ctx.row(),
                ProviderAuth::Scheme {
                    scheme: "Key",
                    credential: api_key,
                },
            )
            .json(body)
            .timeout(Duration::from_secs(ctx.timeout_secs.max(30)));
            let resp = upstream_send::send(ctx.http, request)
                .await
                // A request that was not sent or not connected was not
                // taken; once it left, fal may have taken it.
                .map_err(|e| {
                    let msg = format!("submit send: {e}");
                    if e.possibly_processed() {
                        SubmitError::Unknown(msg)
                    } else {
                        SubmitError::NotAccepted(msg)
                    }
                })?;
            let status = resp.status();
            let text = resp
                .text()
                .await
                .map_err(|e| SubmitError::Unknown(format!("read: {e}")))?;
            // A server error or a timeout at fal's edge says nothing of
            // whether the queue took the job.
            if status.is_server_error() || status.as_u16() == 408 {
                return Err(SubmitError::Unknown(format!(
                    "submit {status}: {}",
                    text.chars().take(300).collect::<String>()
                )));
            }
            if !status.is_success() {
                // Surface the inner provider message verbatim
                // when fal gives us one (safety / quota / auth /
                // unsupported-resolution). Same extraction used
                // by the image route — fal returns the same
                // ``{"error": {"message": "..."}}`` envelope as
                // OpenAI for the most part.
                if let Some(msg) = parse_provider_error_message(&text) {
                    return Err(SubmitError::NotAccepted(msg));
                }
                return Err(SubmitError::NotAccepted(format!("submit {status}: {text}")));
            }
            // Accepted, and the answer cannot be read: the job is fal's.
            let parsed: Value = serde_json::from_str(&text)
                .map_err(|e| SubmitError::Unknown(format!("parse submit: {e}")))?;
            // Log the full submit URL + response body so operators
            // can see what URL fal handed us back. fal's recent
            // URL migrations have shifted some models to nested
            // sub-routes, and a stale `response_url` from submit
            // is the difference between "result fetch works" and
            // "deprecation 500 every poll" — without this log the
            // root cause is invisible.
            tracing::info!(
                target: "fal.submit",
                model = ctx.model_name,
                submit_url = %url,
                submit_body = %text,
                "fal video submit OK"
            );
            let request_id = parsed
                .get("request_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SubmitError::Unknown("submit response missing request_id".to_string())
                })?;
            // Fal's queue API returns `response_url` / `status_url`
            // alongside `request_id`; those URLs are the canonical
            // forward-compatible endpoints for this specific request.
            // Older code constructed `{base}/{model_path}/requests/{id}`
            // ourselves, but fal has migrated several models (e.g.
            // luma-dream-machine) to new URL paths and the rebuilt
            // URL hits an `internal_server_error` deprecation page:
            //   "This endpoint is deprecated and no longer supported."
            // Persist the full `response_url` instead — `poll` below
            // uses it verbatim, and `<response_url>/status` is the
            // documented status endpoint shape that fal guarantees.
            //
            // Back-compat: if fal omits `response_url` (older deploys,
            // self-hosted forks), fall through to the request_id and
            // `poll` reconstructs the legacy URL.
            let provider_id = parsed
                .get("response_url")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| request_id.to_string());
            Ok(SubmitOutcome {
                provider_request_id: provider_id,
            })
        }

        /// fal's list of the model's requests (`GET /v1/models/requests/by-endpoint`
        /// of its Platform API, with the inputs): fal's queue takes no
        /// idempotency key, so this is where a submission whose answer was lost
        /// is found. A request matches when its input holds every field the
        /// gateway sent, with the same value.
        async fn find_submitted(
            &self,
            ctx: &ProviderCtx<'_>,
            input: &Value,
            since: UtcDateTime,
        ) -> Result<Vec<String>, String> {
            let api_key = ctx
                .api_key
                .ok_or_else(|| "fal model has no api_key configured".to_string())?;
            let base = crate::services::providers::upstream_base_for(
                ctx.model_provider,
                ctx.model_name,
                ctx.api_url,
                crate::services::providers::ProviderApi::VideoJobs,
            )?;
            let url =
                crate::services::providers::join_api_url(&base, "/v1/models/requests/by-endpoint");
            if let Some(denied) = outbound_denied(&url) {
                return Err(denied);
            }
            let endpoint = app_path(ctx.model_name);
            let start = since.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true);
            let mut found: Vec<(String, String)> = Vec::new();
            let mut cursor: Option<String> = None;
            for _ in 0..MAX_LIST_PAGES {
                let mut query: Vec<(&str, &str)> = vec![
                    ("endpoint_id", endpoint),
                    ("start", &start),
                    ("expand", "payloads"),
                    ("limit", "100"),
                ];
                if let Some(c) = cursor.as_deref() {
                    query.push(("cursor", c));
                }
                let request = UpstreamRequest::get(
                    &url,
                    ctx.row(),
                    ProviderAuth::Scheme {
                        scheme: "Key",
                        credential: api_key,
                    },
                )
                .query(&query)
                .timeout(Duration::from_secs(ctx.timeout_secs.max(15)));
                let resp = upstream_send::send(ctx.http, request)
                    .await
                    .map_err(|e| format!("list send: {e}"))?;
                let status = resp.status();
                let text = resp.text().await.map_err(|e| format!("list read: {e}"))?;
                if !status.is_success() {
                    return Err(format!(
                        "list {status}: {}",
                        text.chars().take(300).collect::<String>()
                    ));
                }
                let page: Value =
                    serde_json::from_str(&text).map_err(|e| format!("list parse: {e}"))?;
                let items = page
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "list answer has no items".to_string())?;
                for item in items {
                    let (Some(id), Some(sent)) = (
                        item.get("request_id").and_then(Value::as_str),
                        item.get("json_input"),
                    ) else {
                        continue;
                    };
                    if input_matches(input, sent) {
                        let at = item
                            .get("sent_at")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        found.push((at, id.to_string()));
                    }
                }
                let more = page
                    .get("has_more")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                cursor = page
                    .get("next_cursor")
                    .and_then(Value::as_str)
                    .map(String::from);
                if !more {
                    found.sort();
                    return Ok(found.into_iter().map(|(_, id)| id).collect());
                }
                if cursor.is_none() {
                    return Err("the list says there is more and gives no cursor".into());
                }
            }
            Err(format!(
                "the list holds more than {MAX_LIST_PAGES} pages of requests since the submission"
            ))
        }

        async fn poll(
            &self,
            ctx: &ProviderCtx<'_>,
            provider_request_id: &str,
        ) -> Result<StatusOutcome, String> {
            let api_key = ctx
                .api_key
                .ok_or_else(|| "fal model has no api_key configured".to_string())?;
            // `provider_request_id` may carry one of two shapes,
            // depending on whether the row was submitted before or
            // after the response_url-capture fix:
            //   - URL form: `https://queue.fal.run/.../requests/{id}`
            //     (use verbatim; status URL = `{url}/status`)
            //   - bare id  : `abc123` (legacy; reconstruct with the
            //     model_path prefix — works for models that haven't
            //     been migrated and keeps in-flight pre-fix rows
            //     completing).
            let (response_url, status_url) = if provider_request_id.starts_with("http://")
                || provider_request_id.starts_with("https://")
            {
                let response = provider_request_id.to_string();
                let status = format!("{response}/status");
                (response, status)
            } else {
                // Same FAL slug rule as `submit`: only the
                // legacy `fal_ai/` prefix is metadata.
                // `fal-ai/` is the real namespace and must stay.
                let path = ctx
                    .model_name
                    .strip_prefix("fal_ai/")
                    .unwrap_or(ctx.model_name);
                let base = ctx.base()?;
                let base = base.as_str();
                let response = crate::services::providers::join_api_url(
                    base,
                    &format!("/{path}/requests/{provider_request_id}"),
                );
                let status = crate::services::providers::join_api_url(
                    base,
                    &format!("/{path}/requests/{provider_request_id}/status"),
                );
                (response, status)
            };

            if let Some(denied) = outbound_denied(&status_url) {
                return Err(denied);
            }
            let request = UpstreamRequest::get(
                &status_url,
                ctx.row(),
                ProviderAuth::Scheme {
                    scheme: "Key",
                    credential: api_key,
                },
            )
            .timeout(Duration::from_secs(ctx.timeout_secs.max(15)));
            let resp = upstream_send::send(ctx.http, request)
                .await
                .map_err(|e| format!("status send: {e}"))?;
            let status_code = resp.status();
            let text = resp.text().await.map_err(|e| format!("read: {e}"))?;
            if !status_code.is_success() {
                return Err(format!("status {status_code}: {text}"));
            }
            let parsed: Value =
                serde_json::from_str(&text).map_err(|e| format!("parse status: {e}"))?;
            let phase = parsed
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN");
            match phase {
                "IN_QUEUE" | "IN_PROGRESS" => Ok(StatusOutcome::InProgress),
                "COMPLETED" => {
                    // Use the response URL we captured at submit
                    // time (or rebuilt above for legacy rows). The
                    // earlier code re-derived it here from the model
                    // path, which broke for models fal had migrated
                    // to a new URL pattern (`internal_server_error`
                    // deprecation response, surfacing in the proxy
                    // logs as repeated "video poll failed (will
                    // retry): result fetch: ..." warnings).
                    // Robust result extraction. Three strategies in
                    // order of preference:
                    //
                    // 1. **Inline** — newer fal video models return
                    //    the result body directly inside the status
                    //    response under `response` (or `result`)
                    //    when status is `COMPLETED`. Using it
                    //    sidesteps the separate result-fetch HTTP
                    //    round-trip entirely, AND avoids fal's
                    //    deprecation warning for models that have
                    //    migrated their result endpoint.
                    //
                    // 2. **response_url** — the canonical pattern
                    //    we already capture at submit time. Works
                    //    for the bulk of fal's catalogue.
                    //
                    // 3. **fallback=true** — if (2) responds with
                    //    fal's deprecation envelope (literal text:
                    //    "endpoint is deprecated"), retry with
                    //    `?fallback=true` per the hint fal includes
                    //    in that error: "You can still enable
                    //    fallbacks to use this endpoint." Some
                    //    providers leave the legacy URL reachable
                    //    behind this flag during the migration
                    //    window.
                    let result: Value = if let Some(inline) = parsed
                        .get("response")
                        .or_else(|| parsed.get("result"))
                        .filter(|v| v.is_object())
                    {
                        inline.clone()
                    } else {
                        let request = UpstreamRequest::get(
                            &response_url,
                            ctx.row(),
                            ProviderAuth::Scheme {
                                scheme: "Key",
                                credential: api_key,
                            },
                        )
                        .timeout(Duration::from_secs(ctx.timeout_secs.max(60)));
                        let resp = upstream_send::send(ctx.http, request)
                            .await
                            .map_err(|e| format!("result send: {e}"))?;
                        let primary_status = resp.status();
                        let primary_body = resp.text().await.unwrap_or_default();
                        let needs_fallback = !primary_status.is_success()
                            && (primary_body.contains("endpoint is deprecated")
                                || primary_body.contains("enable fallbacks"));
                        if primary_status.is_success() {
                            serde_json::from_str(&primary_body)
                                .map_err(|e| format!("parse result: {e}"))?
                        } else if needs_fallback {
                            let fallback_url = if response_url.contains('?') {
                                format!("{response_url}&fallback=true")
                            } else {
                                format!("{response_url}?fallback=true")
                            };
                            let request = UpstreamRequest::get(
                                &fallback_url,
                                ctx.row(),
                                ProviderAuth::Scheme {
                                    scheme: "Key",
                                    credential: api_key,
                                },
                            )
                            .header("x-fal-fallback", "true")
                            .timeout(Duration::from_secs(ctx.timeout_secs.max(60)));
                            let resp2 = upstream_send::send(ctx.http, request)
                                .await
                                .map_err(|e| format!("result fallback send: {e}"))?;
                            if !resp2.status().is_success() {
                                let body = resp2.text().await.unwrap_or_default();
                                return Err(format!("result fetch (incl. fallback): {body}"));
                            }
                            resp2
                                .json()
                                .await
                                .map_err(|e| format!("parse fallback result: {e}"))?
                        } else {
                            return Err(format!("result fetch: {primary_body}"));
                        }
                    };

                    // Most fal video models surface the clip at
                    // `video.url` (Luma) or top-level `url`. Fall
                    // back to the first nested string-url we find.
                    let video_url = result
                        .get("video")
                        .and_then(|v| v.get("url"))
                        .and_then(|v| v.as_str())
                        .or_else(|| result.get("url").and_then(|v| v.as_str()))
                        .ok_or_else(|| "result has no video URL".to_string())?
                        .to_string();
                    if let Err(denied) = crate::services::outbound_policy::check_link(&video_url) {
                        tracing::warn!(host = %denied.host, reason = denied.reason, "video link refused by outbound policy");
                        return Err(denied.to_string());
                    }
                    let duration = result
                        .get("video")
                        .and_then(|v| v.get("duration"))
                        .and_then(|v| v.as_f64())
                        .or_else(|| result.get("duration_seconds").and_then(|v| v.as_f64()));

                    // The finished video is a public CDN URL: fetched
                    // without the provider key, so it may redirect.
                    let bytes_resp = crate::services::outbound_policy::public_fetch_client()
                        .get(&video_url)
                        .timeout(Duration::from_secs(ctx.timeout_secs.max(120)))
                        .send()
                        .await
                        .map_err(|e| format!("video fetch send: {e}"))?;
                    if !bytes_resp.status().is_success() {
                        return Err(format!("video fetch HTTP {}", bytes_resp.status()));
                    }
                    let mime_type = bytes_resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("video/mp4")
                        .to_string();
                    let bytes = bytes_resp
                        .bytes()
                        .await
                        .map_err(|e| format!("video read: {e}"))?;
                    Ok(StatusOutcome::Completed {
                        bytes,
                        mime_type,
                        duration_seconds: duration,
                    })
                }
                "FAILED" | "CANCELLED" => {
                    let err = parsed
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("provider reported failure");
                    Ok(StatusOutcome::Failed {
                        error: err.to_string(),
                    })
                }
                other => Err(format!("unknown fal status {other:?}: {text}")),
            }
        }

        /// fal's queue cancel, `PUT …/requests/{id}/cancel`: `200` the queued
        /// request was removed, `202` the running one was told to stop (it
        /// may still finish), `400 ALREADY_COMPLETED`, `404` it is gone.
        async fn cancel(
            &self,
            ctx: &ProviderCtx<'_>,
            provider_request_id: &str,
        ) -> Result<CancelOutcome, String> {
            let api_key = ctx
                .api_key
                .ok_or_else(|| "fal model has no api_key configured".to_string())?;
            let cancel_url = if provider_request_id.starts_with("http://")
                || provider_request_id.starts_with("https://")
            {
                // The request's own URL (owner and app only, as fal
                // requires for the cancel).
                format!("{}/cancel", provider_request_id.trim_end_matches('/'))
            } else {
                // A bare id: fal's queue path is `{owner}/{app}`, without
                // the model's sub-path (a longer path answers 405).
                let path = ctx
                    .model_name
                    .strip_prefix("fal_ai/")
                    .unwrap_or(ctx.model_name);
                let app: Vec<&str> = path.split('/').take(2).collect();
                crate::services::providers::join_api_url(
                    &ctx.base()?,
                    &format!("/{}/requests/{provider_request_id}/cancel", app.join("/")),
                )
            };
            if let Some(denied) = outbound_denied(&cancel_url) {
                return Err(denied);
            }
            let request = UpstreamRequest::new(
                reqwest::Method::PUT,
                &cancel_url,
                ctx.row(),
                ProviderAuth::Scheme {
                    scheme: "Key",
                    credential: api_key,
                },
            )
            .timeout(Duration::from_secs(ctx.timeout_secs.max(15)));
            let resp = upstream_send::send(ctx.http, request)
                .await
                .map_err(|e| format!("cancel send: {e}"))?;
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            let phase = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();
            match (status, phase.as_str()) {
                (200, _) | (404, _) => Ok(CancelOutcome::Cancelled),
                (202, _) => Ok(CancelOutcome::Requested),
                (400, "ALREADY_COMPLETED") => Ok(CancelOutcome::Finished),
                _ => Err(format!(
                    "cancel {status}: {}",
                    text.chars().take(300).collect::<String>()
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ext_for_mime(mime: &str) -> String {
    match mime.to_ascii_lowercase().split(';').next().unwrap_or("") {
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "video/quicktime" => "mov",
        _ => "bin",
    }
    .to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fal may record the input with its app's defaults added; a field the
    /// gateway sent with another value, or not at all, is another request.
    #[test]
    fn a_fal_request_matches_when_it_holds_every_field_sent() {
        let sent = json!({"prompt": "a red apple", "duration": 5});
        assert!(fal::input_matches(
            &sent,
            &json!({"prompt": "a red apple", "duration": 5})
        ));
        assert!(fal::input_matches(
            &sent,
            &json!({"prompt": "a red apple", "duration": 5, "aspect_ratio": "16:9"})
        ));
        assert!(!fal::input_matches(
            &sent,
            &json!({"prompt": "a red apple", "duration": 9})
        ));
        assert!(!fal::input_matches(
            &sent,
            &json!({"prompt": "a red apple"})
        ));
        assert!(!fal::input_matches(&sent, &Value::Null));
    }

    // ---- ModelLite typestate regression coverage. Pins the
    //     "you can only get the plaintext via decrypted_api_key"
    //     guarantee so a future contributor can't add a getter
    //     that returns the ciphertext directly.

    fn make_model(api_key_ciphertext: Option<String>) -> ModelLite {
        ModelLite {
            id: "llm-test".into(),
            tenant_id: "ten-test".into(),
            provider: "fal_ai".into(),
            model_name: "fal_ai/fal-ai/luma-dream-machine".into(),
            api_url: None,
            api_key_ciphertext,
            timeout: None,
            cost_per_video_second: None,
            extra_headers: None,
        }
    }

    /// The row `make_model`'s key is sealed for.
    fn row() -> crate::services::encryption::Row<'static> {
        crate::services::encryption::Row::new("llm_model", "api_key", "llm-test", Some("ten-test"))
    }

    #[test]
    fn decrypted_api_key_round_trips_real_ciphertext() {
        let enc = crate::services::encryption::EncryptionService::new("video-pipeline-test-key");
        let plaintext = "fal-real-key-uuid:secret-half";
        let ciphertext = enc.encrypt_row(row(), plaintext).unwrap();
        let model = make_model(Some(ciphertext));

        let recovered = model.decrypted_api_key(&enc).unwrap();
        assert_eq!(recovered.as_deref(), Some(plaintext));
    }

    /// A clear value in the column, a key of another installation, or one
    /// sealed for another model is refused with `provider_credential_missing`
    /// (the job is failed): never sent as stored, never sent without a key.
    #[test]
    fn decrypted_api_key_refuses_what_does_not_open_for_the_row() {
        let enc = crate::services::encryption::EncryptionService::new("any-key");
        let other_install = crate::services::encryption::EncryptionService::new("another-key")
            .encrypt_row(row(), "fal-key")
            .unwrap();
        let other_model = enc
            .encrypt_row(
                crate::services::encryption::Row::new(
                    "llm_model",
                    "api_key",
                    "llm-other",
                    Some("ten-test"),
                ),
                "fal-key",
            )
            .unwrap();
        for stored in ["plaintext-fal-key".to_string(), other_install, other_model] {
            let model = make_model(Some(stored.clone()));
            let refusal = model.decrypted_api_key(&enc).unwrap_err();
            assert!(
                refusal.starts_with("provider_credential_missing"),
                "{refusal}"
            );
            assert!(!refusal.contains(&stored));
        }
    }

    #[test]
    fn decrypted_api_key_passes_none_through() {
        let enc = crate::services::encryption::EncryptionService::new("any-key");
        assert_eq!(make_model(None).decrypted_api_key(&enc), Ok(None));
        assert_eq!(
            make_model(Some(String::new())).decrypted_api_key(&enc),
            Ok(None)
        );
    }

    /// The only accessor of the stored key opens it: the field is module
    /// private, and this test uses the accessor, so removing or renaming it
    /// is a visible refactor.
    #[test]
    fn modellite_safe_accessor_is_the_only_documented_path() {
        let enc = crate::services::encryption::EncryptionService::new("test");
        let model = make_model(Some(enc.encrypt_row(row(), "k").unwrap()));
        let ok: Result<Option<String>, String> = model.decrypted_api_key(&enc);
        assert_eq!(ok, Ok(Some("k".into())));
    }

    #[test]
    fn ext_for_mime_handles_known_video_types() {
        assert_eq!(ext_for_mime("video/mp4"), "mp4");
        assert_eq!(ext_for_mime("video/mp4; codecs=avc1"), "mp4");
        assert_eq!(ext_for_mime("video/webm"), "webm");
        assert_eq!(ext_for_mime("video/quicktime"), "mov");
        assert_eq!(ext_for_mime("text/plain"), "bin");
    }

    #[test]
    fn pick_provider_returns_some_for_fal() {
        assert!(pick_provider("fal_ai").is_some());
        assert!(pick_provider("FAL").is_some());
    }

    #[test]
    fn pick_provider_returns_none_for_unknown() {
        // OpenAI's video API was shut down: no provider of that name.
        assert!(pick_provider("openai").is_none());
        assert!(pick_provider("anthropic").is_none());
        assert!(pick_provider("").is_none());
    }

    #[test]
    fn sha256_hex_is_stable() {
        assert_eq!(sha256_hex(b"hi"), sha256_hex(b"hi"));
        assert_eq!(sha256_hex(b"hi").len(), 64);
    }
}

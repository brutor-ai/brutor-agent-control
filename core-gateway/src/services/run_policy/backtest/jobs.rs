// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Backtest jobs: their state in Redis, their runner, their bounds.
//!
//! A job is a Redis hash under the run-state keyspace, one hash tag per
//! tenant, with its tenant's set of queued and running jobs and its refused
//! steps beside it; every key carries the job TTL. Every change of state is
//! one script, so a cancel, a finish and a stale-job failure never race:
//!
//! * a start fails the tenant's jobs that showed no sign of life for
//!   [`BACKTEST_STALE_AFTER_SECS`] and admits the new one only while the
//!   tenant holds fewer than [`RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT`]
//!   (the process bound is its own semaphore);
//! * the runner beats while it holds the job, records its progress after
//!   every run, and stops at the first answer that the job is no longer
//!   its to run (cancelled, or failed as stale);
//! * a read fails a stale job before answering, so any replica tells the
//!   truth about a job whose replica died.

use std::collections::{BTreeMap, HashMap};

use crate::services::cache::usage_state::store::StoreConn;
use base64::Engine as _;
use brutor_time::UtcDateTime;
use serde_json::{Value, json};
use sha2::Digest as _;

use super::{
    BACKTEST_BEAT_SECS, BACKTEST_STALE_AFTER_SECS, Body, JOB_ID_PREFIX, Judging,
    RUN_POLICY_BACKTEST_JOB_TTL_SECS, RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT, RunRead, Tally,
    codes, micros_time,
};
use crate::services::run_facts::FactsKeys;
use crate::services::run_policy::{CompiledPolicy, RecordKeys};
use crate::services::tenant_limits::{self, Share, Shares};

/// The job states.
pub mod state {
    pub const QUEUED: &str = "queued";
    pub const RUNNING: &str = "running";
    pub const SUCCEEDED: &str = "succeeded";
    pub const FAILED: &str = "failed";
    pub const CANCELLED: &str = "cancelled";
}

/// The refused steps a single script call appends.
const PUSH_CHUNK: usize = 1000;

/// The job store's keys: its own namespace, never the run history's (a
/// job reads the history; it writes none of it).
fn prefix(tenant_id: &str) -> String {
    format!("brutor:rpbacktest:{{{tenant_id}}}:")
}

struct Keys {
    job: String,
    active: String,
    tmp: String,
    samples: String,
}

fn keys(tenant_id: &str, job_id: &str) -> Keys {
    let p = prefix(tenant_id);
    Keys {
        job: format!("{p}job:{job_id}"),
        active: format!("{p}active"),
        tmp: format!("{p}tmp:{job_id}"),
        samples: format!("{p}samples:{job_id}"),
    }
}

/// Whether `id` can name a job (`^[A-Za-z0-9_-]{1,64}$`).
pub fn job_id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn failure(code: &str, detail: &str) -> String {
    json!({"code": code, "detail": detail}).to_string()
}

fn stale_error() -> String {
    failure(
        codes::FAILED,
        "the backtest stopped: the gateway that ran it is gone; start it again",
    )
}

const START: &str = r#"
local now = tonumber(ARGV[1])
local stale = tonumber(ARGV[2])
local max = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local prefix = ARGV[5]
for _, j in ipairs(redis.call('ZRANGE', KEYS[2], 0, -1)) do
  local jk = prefix .. 'job:' .. j
  local st = redis.call('HGET', jk, 'state')
  local beat = tonumber(redis.call('HGET', jk, 'beat') or '0') or 0
  if st ~= 'queued' and st ~= 'running' then
    redis.call('ZREM', KEYS[2], j)
  elseif now - beat > stale then
    redis.call('HSET', jk, 'state', 'failed', 'error', ARGV[6], 'finished_at', ARGV[7])
    redis.call('DEL', prefix .. 'tmp:' .. j)
    redis.call('ZREM', KEYS[2], j)
  end
end
if redis.call('ZCARD', KEYS[2]) >= max then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 9))
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('ZADD', KEYS[2], now, ARGV[8])
redis.call('EXPIRE', KEYS[2], ttl)
return 1
"#;

const PROGRESS: &str = r#"
local st = redis.call('HGET', KEYS[1], 'state')
if st ~= 'queued' and st ~= 'running' then return st or 'missing' end
redis.call('HSET', KEYS[1], 'beat', ARGV[1])
if ARGV[6] == '1' then
  redis.call('HSET', KEYS[1], 'state', 'running')
  st = 'running'
end
if ARGV[4] ~= '' then redis.call('HSET', KEYS[1], 'runs_done', ARGV[4]) end
if ARGV[5] ~= '' then redis.call('HSET', KEYS[1], 'runs_total', ARGV[5]) end
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[3])
redis.call('EXPIRE', KEYS[2], ARGV[2])
if #ARGV > 6 then
  -- The refused steps in order: a hash from position (0, 1, ...) to step,
  -- appended at its length in this one script.
  local n = redis.call('HLEN', KEYS[3])
  local fields = {}
  for i = 7, #ARGV do
    fields[#fields + 1] = tostring(n + i - 7)
    fields[#fields + 1] = ARGV[i]
  end
  redis.call('HSET', KEYS[3], unpack(fields))
  redis.call('EXPIRE', KEYS[3], ARGV[2])
end
return st
"#;

const FINISH: &str = r#"
local st = redis.call('HGET', KEYS[1], 'state')
redis.call('ZREM', KEYS[2], ARGV[1])
if st ~= 'queued' and st ~= 'running' then
  redis.call('DEL', KEYS[3])
  return st or 'missing'
end
redis.call('HSET', KEYS[1], 'state', ARGV[2], 'result', ARGV[3], 'error', ARGV[4], 'finished_at', ARGV[5])
if ARGV[2] == 'succeeded' and redis.call('EXISTS', KEYS[3]) == 1 then
  redis.call('RENAME', KEYS[3], KEYS[4])
  redis.call('EXPIRE', KEYS[4], ARGV[6])
else
  redis.call('DEL', KEYS[3])
end
return ARGV[2]
"#;

const CANCEL: &str = r#"
local st = redis.call('HGET', KEYS[1], 'state')
if not st then return 0 end
if st == 'queued' or st == 'running' then
  redis.call('HSET', KEYS[1], 'state', 'cancelled', 'finished_at', ARGV[2])
  redis.call('DEL', KEYS[3])
  redis.call('ZREM', KEYS[2], ARGV[1])
end
return 1
"#;

const STALE: &str = r#"
local st = redis.call('HGET', KEYS[1], 'state')
if st == 'queued' or st == 'running' then
  local beat = tonumber(redis.call('HGET', KEYS[1], 'beat') or '0') or 0
  if tonumber(ARGV[2]) - beat > tonumber(ARGV[3]) then
    redis.call('HSET', KEYS[1], 'state', 'failed', 'error', ARGV[4], 'finished_at', ARGV[5])
    redis.call('DEL', KEYS[3])
    redis.call('ZREM', KEYS[2], ARGV[1])
  end
end
return redis.call('HGETALL', KEYS[1])
"#;

fn script(src: &'static str) -> &'static redis::Script {
    use std::sync::OnceLock;
    static START_S: OnceLock<redis::Script> = OnceLock::new();
    static PROGRESS_S: OnceLock<redis::Script> = OnceLock::new();
    static FINISH_S: OnceLock<redis::Script> = OnceLock::new();
    static CANCEL_S: OnceLock<redis::Script> = OnceLock::new();
    static STALE_S: OnceLock<redis::Script> = OnceLock::new();
    let cell = match src {
        START => &START_S,
        PROGRESS => &PROGRESS_S,
        FINISH => &FINISH_S,
        CANCEL => &CANCEL_S,
        _ => &STALE_S,
    };
    cell.get_or_init(|| redis::Script::new(src))
}

/// A job as the routes answer it.
fn view(h: &HashMap<String, String>) -> Option<Value> {
    let get = |k: &str| h.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let int = |k: &str| get(k).and_then(|v| v.parse::<u64>().ok());
    let doc = |k: &str| get(k).and_then(|v| serde_json::from_str::<Value>(v).ok());
    let state = get("state")?;
    Some(json!({
        "job_id": get("job_id")?, "ai_system_id": get("ai_system_id")?,
        "policy_id": get("policy_id")?, "window_days": int("window_days")?,
        "state": state,
        "progress": {"runs_done": int("runs_done").unwrap_or(0), "runs_total": int("runs_total")},
        "result": if state == state::SUCCEEDED { doc("result") } else { None },
        "error": if state == state::FAILED { doc("error") } else { None },
        "created_at": get("created_at")?,
        "finished_at": get("finished_at"),
    }))
}

/// A page cursor: the offset and a tag binding it to its job.
pub fn cursor(job_id: &str, offset: u64) -> String {
    let tag = hex::encode(sha2::Sha256::digest(
        format!("{job_id}:{offset}").as_bytes(),
    ));
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{offset}.{}", &tag[..16]))
}

/// The offset a cursor of `job_id` names; `None` for any other string.
pub fn cursor_offset(job_id: &str, cursor_text: &str) -> Option<u64> {
    if cursor_text.is_empty()
        || cursor_text.len() > 256
        || !cursor_text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor_text)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (offset, _) = text.split_once('.')?;
    let offset: u64 = offset.parse().ok()?;
    (cursor(job_id, offset) == cursor_text).then_some(offset)
}

/// Where the jobs live.
#[derive(Clone)]
pub struct JobStore {
    redis: StoreConn,
}

/// A start the tenant's bound refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

impl JobStore {
    pub fn new(redis: StoreConn) -> Self {
        Self { redis }
    }

    fn conn(&self) -> StoreConn {
        self.redis.clone()
    }

    /// Admit and record a queued job.
    pub async fn create(
        &self,
        tenant_id: &str,
        job_id: &str,
        ai_system_id: &str,
        policy_id: &str,
        window_days: i64,
        now_ms: i64,
    ) -> Result<Result<Value, Busy>, redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let created_at = micros_time(now_ms);
        let fields = [
            ("job_id", job_id.to_owned()),
            ("ai_system_id", ai_system_id.to_owned()),
            ("policy_id", policy_id.to_owned()),
            ("window_days", window_days.to_string()),
            ("state", state::QUEUED.to_owned()),
            ("runs_done", "0".to_owned()),
            ("runs_total", String::new()),
            ("result", String::new()),
            ("error", String::new()),
            ("created_at", created_at),
            ("finished_at", String::new()),
            ("beat", now_ms.to_string()),
        ];
        let mut inv = script(START).key(&k.job);
        inv.key(&k.active)
            .arg(now_ms)
            .arg(BACKTEST_STALE_AFTER_SECS * 1000)
            .arg(RUN_POLICY_BACKTEST_MAX_JOBS_PER_TENANT)
            .arg(RUN_POLICY_BACKTEST_JOB_TTL_SECS)
            .arg(prefix(tenant_id))
            .arg(stale_error())
            .arg(micros_time(now_ms))
            .arg(job_id);
        for (f, v) in &fields {
            inv.arg(*f).arg(v);
        }
        let admitted: i64 = inv.invoke_async(&mut self.conn()).await?;
        if admitted != 1 {
            return Ok(Err(Busy));
        }
        let h: HashMap<String, String> = fields
            .iter()
            .map(|(f, v)| ((*f).to_owned(), v.clone()))
            .collect();
        Ok(Ok(view(&h).unwrap_or(Value::Null)))
    }

    /// The job, after failing it when it went stale; `None`: no such job
    /// of the tenant.
    pub async fn get(
        &self,
        tenant_id: &str,
        job_id: &str,
    ) -> Result<Option<Value>, redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let now = UtcDateTime::now().unix_millis();
        let h: HashMap<String, String> = script(STALE)
            .key(&k.job)
            .key(&k.active)
            .key(&k.tmp)
            .arg(job_id)
            .arg(now)
            .arg(BACKTEST_STALE_AFTER_SECS * 1000)
            .arg(stale_error())
            .arg(micros_time(now))
            .invoke_async(&mut self.conn())
            .await?;
        Ok(view(&h))
    }

    /// Cancel a queued or running job; the job as it then is.
    pub async fn cancel(
        &self,
        tenant_id: &str,
        job_id: &str,
    ) -> Result<Option<Value>, redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let now = UtcDateTime::now().unix_millis();
        let found: i64 = script(CANCEL)
            .key(&k.job)
            .key(&k.active)
            .key(&k.tmp)
            .arg(job_id)
            .arg(micros_time(now))
            .invoke_async(&mut self.conn())
            .await?;
        if found == 0 {
            return Ok(None);
        }
        self.get(tenant_id, job_id).await
    }

    /// One page of every refused step, from `offset`, and the total.
    pub async fn samples(
        &self,
        tenant_id: &str,
        job_id: &str,
        offset: u64,
        limit: usize,
    ) -> Result<(Vec<Value>, u64), redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let mut conn = self.conn();
        let total: u64 = redis::cmd("HLEN")
            .arg(&k.samples)
            .query_async(&mut conn)
            .await?;
        if offset >= total || limit == 0 {
            return Ok((Vec::new(), total));
        }
        let end = (offset + limit as u64).min(total);
        let raw: Vec<Option<String>> = redis::cmd("HMGET")
            .arg(&k.samples)
            .arg((offset..end).collect::<Vec<u64>>())
            .query_async(&mut conn)
            .await?;
        let page = raw
            .iter()
            .map(|s| {
                s.as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null)
            })
            .collect();
        Ok((page, total))
    }

    /// Record a sign of life, progress and refused steps; the job's state
    /// afterwards (anything but `running` or `queued`: stop).
    async fn progress(
        &self,
        tenant_id: &str,
        job_id: &str,
        done: Option<u64>,
        total: Option<u64>,
        running: bool,
        samples: &[String],
    ) -> Result<String, redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let now = UtcDateTime::now().unix_millis();
        let mut inv = script(PROGRESS).key(&k.job);
        inv.key(&k.active)
            .key(&k.tmp)
            .arg(now)
            .arg(RUN_POLICY_BACKTEST_JOB_TTL_SECS)
            .arg(job_id)
            .arg(done.map(|d| d.to_string()).unwrap_or_default())
            .arg(total.map(|d| d.to_string()).unwrap_or_default())
            .arg(if running { "1" } else { "0" });
        for s in samples {
            inv.arg(s);
        }
        inv.invoke_async(&mut self.conn()).await
    }

    async fn finish(
        &self,
        tenant_id: &str,
        job_id: &str,
        outcome: &str,
        result: &str,
        error: &str,
    ) -> Result<String, redis::RedisError> {
        let k = keys(tenant_id, job_id);
        let now = UtcDateTime::now().unix_millis();
        script(FINISH)
            .key(&k.job)
            .key(&k.active)
            .key(&k.tmp)
            .key(&k.samples)
            .arg(job_id)
            .arg(outcome)
            .arg(result)
            .arg(error)
            .arg(micros_time(now))
            .arg(RUN_POLICY_BACKTEST_JOB_TTL_SECS)
            .invoke_async(&mut self.conn())
            .await
    }
}

/// The database reads a job made for its window: the work it did, which
/// the window's bound (C-23: at most [`super::RUN_POLICY_BACKTEST_MAX_RUNS`]
/// runs) bounds, whatever the time it took. Each read is one statement: the
/// window's runs once, each run's history once, and each run's retained
/// bodies in at most one batch, never a read per step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WindowReads {
    /// Statements that read the window's runs.
    pub window: u64,
    /// Statements that read a run's history.
    pub histories: u64,
    /// Statements that read retained bodies.
    pub body_batches: u64,
    /// The most bodies one of those statements asked for.
    pub largest_body_batch: u64,
    /// The bodies they asked for in all.
    pub bodies: u64,
}

impl WindowReads {
    fn body_batch(&mut self, n: usize) {
        if n == 0 {
            // `bodies` sends no statement for an empty set.
            return;
        }
        self.body_batches += 1;
        self.largest_body_batch = self.largest_body_batch.max(n as u64);
        self.bodies += n as u64;
    }
}

/// The reads of the jobs this process finished, by job id: what a test reads
/// to bound a window's work. Not compiled into the gateway.
#[cfg(any(test, feature = "db-tests"))]
fn finished_reads() -> &'static std::sync::Mutex<HashMap<String, WindowReads>> {
    static READS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, WindowReads>>> =
        std::sync::OnceLock::new();
    READS.get_or_init(Default::default)
}

/// The reads of job `job_id`, once it has run to its end in this process.
/// Not compiled into the gateway.
#[cfg(any(test, feature = "db-tests"))]
pub fn reads_of(job_id: &str) -> Option<WindowReads> {
    finished_reads()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(job_id)
        .copied()
}

/// What a job judges.
pub struct JobSpec {
    pub tenant_id: String,
    pub job_id: String,
    pub ai_system_id: String,
    pub window_days: i64,
    pub candidate: CompiledPolicy,
    pub keys: FactsKeys,
    /// The keyring a `consumes` candidate matches sealed records under: the
    /// gateway's own, as the live step reads them (a key version that cannot
    /// be had fails the correlation closed, never a pass).
    pub encryption: crate::services::encryption::EncryptionService,
}

/// A new job id: `rpbj_` and a ULID.
pub fn new_job_id() -> String {
    format!("{JOB_ID_PREFIX}{}", ulid::Ulid::new())
}

/// Why a start was not admitted.
#[derive(Debug)]
pub enum StartRefused {
    /// The tenant or the process already holds its bound of jobs.
    Busy,
    Redis(redis::RedisError),
}

/// Admit, record and start a job: the process bound first (a slot held
/// for the job's whole life), then the tenant's, in Redis.
pub async fn start_job(
    store: &JobStore,
    db: &sqlx::PgPool,
    spec: JobSpec,
    shares: Shares,
) -> Result<Value, StartRefused> {
    let Ok(permit) = super::slots().jobs.clone().try_acquire_owned() else {
        return Err(StartRefused::Busy);
    };
    let now = UtcDateTime::now().unix_millis();
    let job = match store
        .create(
            &spec.tenant_id,
            &spec.job_id,
            &spec.ai_system_id,
            &spec.candidate.id,
            spec.window_days,
            now,
        )
        .await
    {
        Ok(Ok(job)) => job,
        Ok(Err(Busy)) => return Err(StartRefused::Busy),
        Err(e) => return Err(StartRefused::Redis(e)),
    };
    let store = store.clone();
    let db = db.clone();
    tokio::spawn(async move {
        let _permit = permit;
        run_job(&store, &db, &spec, &shares).await;
    });
    Ok(job)
}

/// Aborts the task it holds when dropped (the beat dies with its job, a
/// panic included, so a dead job goes stale).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run a job to its end.
async fn run_job(store: &JobStore, db: &sqlx::PgPool, spec: &JobSpec, shares: &Shares) {
    let beat = {
        let store = store.clone();
        let (tenant, id) = (spec.tenant_id.clone(), spec.job_id.clone());
        AbortOnDrop(tokio::spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_secs(BACKTEST_BEAT_SECS));
            loop {
                tick.tick().await;
                match store.progress(&tenant, &id, None, None, false, &[]).await {
                    Ok(s) if s == state::QUEUED || s == state::RUNNING => {}
                    Ok(_) => return,
                    Err(e) => tracing::warn!(error = %e, "backtest job beat failed"),
                }
            }
        }))
    };
    // The tenant's share first: what waits for it waits in no slot of
    // everybody's. A job that was cancelled meanwhile ends in `execute`.
    let share = tenant_limits::wait_for(
        shares,
        db,
        &spec.tenant_id,
        Share::BACKTESTS,
        std::time::Duration::from_secs(1),
    )
    .await;
    let Ok(_slot) = super::slots().runs.clone().acquire_owned().await else {
        return;
    };
    let mut reads = WindowReads::default();
    let outcome = execute(store, db, spec, &mut reads).await;
    share.give_back().await;
    drop(beat);
    tracing::debug!(
        job_id = %spec.job_id,
        window_reads = reads.window,
        history_reads = reads.histories,
        body_batches = reads.body_batches,
        largest_body_batch = reads.largest_body_batch,
        bodies = reads.bodies,
        "backtest job read its window"
    );
    // Recorded before the job's end is, so a test that sees the end sees
    // them.
    #[cfg(any(test, feature = "db-tests"))]
    finished_reads()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(spec.job_id.clone(), reads);
    let (state_, result, error) = match outcome {
        Ok(Executed::Done(result)) => (state::SUCCEEDED, result.to_string(), String::new()),
        Ok(Executed::Stopped) => return,
        Ok(Executed::TooLarge) => (
            state::FAILED,
            String::new(),
            failure(
                codes::TOO_LARGE,
                "the rule would refuse more than 100000 calls in this window; backtest a shorter window",
            ),
        ),
        Err(e) => {
            tracing::warn!(job_id = %spec.job_id, error = %e, "backtest job failed");
            (
                state::FAILED,
                String::new(),
                failure(
                    codes::FAILED,
                    "the run history could not be read; start the backtest again",
                ),
            )
        }
    };
    if let Err(e) = store
        .finish(&spec.tenant_id, &spec.job_id, state_, &result, &error)
        .await
    {
        tracing::warn!(job_id = %spec.job_id, error = %e, "backtest job could not record its end");
    }
}

enum Executed {
    Done(Value),
    /// Cancelled, or failed as stale, meanwhile.
    Stopped,
    TooLarge,
}

#[derive(Debug, thiserror::Error)]
enum ExecError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Redis(#[from] redis::RedisError),
}

async fn execute(
    store: &JobStore,
    db: &sqlx::PgPool,
    spec: &JobSpec,
    reads: &mut WindowReads,
) -> Result<Executed, ExecError> {
    let (tenant, id) = (spec.tenant_id.as_str(), spec.job_id.as_str());
    let live = |s: &str| s == state::RUNNING;
    if !live(&store.progress(tenant, id, None, None, true, &[]).await?) {
        return Ok(Executed::Stopped);
    }
    reads.window += 1;
    let (runs, truncated) = super::window_runs(
        db,
        tenant,
        &spec.ai_system_id,
        spec.window_days,
        UtcDateTime::now(),
    )
    .await?;
    let total = runs.len() as u64;
    if !live(
        &store
            .progress(tenant, id, Some(0), Some(total), false, &[])
            .await?,
    ) {
        return Ok(Executed::Stopped);
    }
    let record_keys = crate::services::record_id::keys_of(&spec.encryption);
    let j = Judging {
        policies: vec![&spec.candidate],
        keys: &spec.keys,
        records: RecordKeys {
            keys: &record_keys,
            tenant_id: tenant,
        },
    };
    let mut tally = Tally::new(&spec.candidate.id, spec.window_days, truncated);
    for (i, (root, _)) in runs.iter().enumerate() {
        let mut fresh: Vec<String> = Vec::new();
        reads.histories += 1;
        match super::read_run(db, tenant, root).await? {
            RunRead::Unreadable => tally.add_unreadable(),
            RunRead::Events(events) => {
                let needed = super::needed_bodies(&j, &spec.ai_system_id, &events);
                reads.body_batch(needed.len());
                let found: BTreeMap<String, Body> = super::bodies(db, tenant, &needed).await?;
                let mut body = |e: &crate::services::run_history::RunEvent| {
                    found
                        .get(&e.proxy_log_id)
                        .cloned()
                        .unwrap_or(Body::Unreadable)
                };
                match super::backtest_run(&j, &spec.ai_system_id, root, &events, &mut body) {
                    // A fold the summaries cannot hold (a published limit).
                    Err(_) => tally.add_unreadable(),
                    Ok(t) => {
                        if tally.add(&t).is_err() {
                            return Ok(Executed::TooLarge);
                        }
                        fresh = t.refused.iter().map(|s| s.to_json().to_string()).collect();
                    }
                }
            }
        }
        for chunk in fresh.chunks(PUSH_CHUNK) {
            if !live(&store.progress(tenant, id, None, None, false, chunk).await?) {
                return Ok(Executed::Stopped);
            }
        }
        let done = i as u64 + 1;
        if !live(
            &store
                .progress(tenant, id, Some(done), None, false, &[])
                .await?,
        ) {
            return Ok(Executed::Stopped);
        }
    }
    Ok(Executed::Done(tally.result()))
}

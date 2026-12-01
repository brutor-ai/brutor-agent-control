// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The run barrier: ending a run waits for its accepted steps
//!
//! A run's totals are aggregated from its steps' `proxy_logs` rows. A step's
//! row is handed to the background writer when the step is done (before a
//! plain response is returned; when a stream ends) and written in a later
//! batch, possibly by another replica than the one that ends the run. An
//! explicit end that aggregated at once could leave out steps the client
//! already had answers for, and the idle sweep would reopen the run later
//! with the right totals: cost under-reported in between, the run marked
//! reopened and closed by `idle`.
//!
//! So an explicit end first waits, bounded, until every step accepted before
//! it is in Postgres. A step not yet in Postgres is in exactly one of:
//!
//! 1. **a replica's custody**: its writer's queue, a batch it holds while
//!    the database refuses, or its local spill. The writer's
//!    [`WatermarkTracker`] knows these rows by run.
//! 2. **the shared Redis spool**, or a replayer's processing list for it,
//!    where a replica parked a batch its database did not take.
//!
//! The end asks the shared spool (one script over its lists), then every
//! live replica (this one directly, the others over Redis pub/sub), then the
//! spool again: a row moving between the two places during the check is
//! seen in one of them. Each replica answers once it holds no step of the
//! run, or says it still does when the wait runs out. A replica that has
//! a pin on its tracker (rows moving into its custody it cannot see yet)
//! answers as one that holds them.
//!
//! **Membership.** Every replica whose barrier is listening keeps a lease in
//! a Redis sorted set (scored in Redis server time, so replica clocks never
//! matter), renewed every [`HEARTBEAT`] and lapsing after [`MEMBER_LEASE`].
//! A replica leaves it when its writer has drained. The end waits for an
//! answer from every member; one that does not answer (it stopped without
//! draining) holds the end until its lease lapses or the wait runs out.
//!
//! **Refusal.** When the wait runs out, or Redis cannot be asked, the end
//! finalises nothing and is refused with 503 and `Retry-After`
//! ([`NotWritten`]). Nothing is lost: the steps land, and a retried end, or
//! the idle sweep, accounts for them.
//!
//! A step whose call is still running when the end arrives (a stream not yet
//! finished) has no row yet: it is not a step accepted before the end, and
//! when it lands it reopens the run as any late step does.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::services::cache::usage_state::audit_watermark::WatermarkTracker;
use crate::services::cache::usage_state::store::StoreConn;
use crate::services::usage_spool::SpoolKeys;

/// How long `POST /v1/runs/{h}/end` waits for the run's accepted steps to
/// be written before it refuses.
pub const DEFAULT_END_WAIT: Duration = Duration::from_secs(10);

/// The `Retry-After` of a refused end, in seconds.
pub const RETRY_AFTER_SECS: u32 = 5;

/// How often a listening replica renews its membership.
pub const HEARTBEAT: Duration = Duration::from_secs(5);

/// How long a membership lasts without a renewal.
pub const MEMBER_LEASE: Duration = Duration::from_secs(15);

/// How early a replica answers "still held" before the asker's deadline, so
/// that the answer arrives while the asker still listens.
const ANSWER_MARGIN: Duration = Duration::from_millis(150);

/// How often the end looks at the spool again while a step of the run
/// waits there.
const SPOOL_RECHECK: Duration = Duration::from_millis(250);

/// The code of a refused end.
pub const NOT_WRITTEN_CODE: &str = "run_steps_not_written";

/// Script prologue: the Redis server's clock in milliseconds, as `now`.
const NOW: &str = r#"
if redis.replicate_commands then redis.replicate_commands() end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
"#;

/// KEYS: members. ARGV: member id, lease ms. Join, or renew.
const JOIN: &str = r#"
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[2]), ARGV[1])
return 1
"#;

/// KEYS: members. Drops lapsed members and answers the live ones.
const LIVE: &str = r#"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
return redis.call('ZRANGE', KEYS[1], 0, -1)
"#;

/// KEYS: the spool's audit lists, then the replayers' registry. ARGV: the
/// two needles an item of the run carries. Answers 1 when an item on an
/// audit list, or on any replayer's processing list for it, carries both.
///
/// The processing lists are named from the registry inside the script, so
/// that a batch moving from a list to a processing list cannot pass between
/// two reads. A false match (the needles inside a body) only makes the end
/// wait longer; a miss is impossible, because the needles are the exact JSON
/// the spool encodes the two fields as.
const SPOOL_HOLDS: &str = r#"
local function holds(list)
  local len = redis.call('LLEN', list)
  local i = 0
  while i < len do
    local items = redis.call('LRANGE', list, i, i + 499)
    for _, it in ipairs(items) do
      if string.find(it, ARGV[1], 1, true) and string.find(it, ARGV[2], 1, true) then
        return true
      end
    end
    i = i + 500
  end
  return false
end
local workers = redis.call('ZRANGE', KEYS[#KEYS], 0, -1)
for s = 1, #KEYS - 1 do
  if holds(KEYS[s]) then return 1 end
  for _, w in ipairs(workers) do
    if holds(KEYS[s] .. ':processing:' .. w) then return 1 end
  end
end
return 0
"#;

fn script(body: &str) -> redis::Script {
    redis::Script::new(&format!("{NOW}{body}"))
}

/// Why an end could not account for every accepted step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotWritten {
    /// Replicas (by member id; `this` for the one asked) still hold steps of
    /// the run, or did not answer, when the wait ran out.
    Held { replicas: Vec<String> },
    /// A step of the run still waits on the shared spool.
    Spooled,
    /// The replicas or the spool could not be asked.
    Unreachable(String),
}

impl std::fmt::Display for NotWritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { replicas } => write!(
                f,
                "steps of the run are not yet written by: {}",
                replicas.join(", ")
            ),
            Self::Spooled => write!(f, "steps of the run still wait on the audit spool"),
            Self::Unreachable(e) => write!(f, "the replicas cannot be asked: {e}"),
        }
    }
}

/// A question to every replica.
#[derive(Debug, Serialize, Deserialize)]
struct Ask {
    req: String,
    from: String,
    tenant_id: String,
    root_task_id: String,
    wait_ms: u64,
}

/// A replica's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Answer {
    req: String,
    member: String,
    clear: bool,
}

/// One replica's side of the barrier: its member id, whether it is
/// listening, and the questions it asked that wait for answers.
#[derive(Debug)]
pub struct RunBarrier {
    member: String,
    listening: AtomicBool,
    waiting: Mutex<HashMap<String, mpsc::UnboundedSender<Answer>>>,
    stop: CancellationToken,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Default for RunBarrier {
    fn default() -> Self {
        Self {
            member: crate::services::instance_lease::mint_instance_id(),
            listening: AtomicBool::new(false),
            waiting: Mutex::new(HashMap::new()),
            stop: CancellationToken::new(),
            task: Mutex::new(None),
        }
    }
}

/// Removes an asker's entry when it stops waiting, however it stops.
struct Waiting<'a> {
    barrier: &'a RunBarrier,
    req: String,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.barrier.lock_waiting().remove(&self.req);
    }
}

impl RunBarrier {
    pub fn member(&self) -> &str {
        &self.member
    }

    /// Whether this replica is subscribed and a member.
    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }

    fn lock_waiting(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, mpsc::UnboundedSender<Answer>>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Start listening: answer the other replicas, and hear their answers.
    /// Idempotent.
    pub fn spawn(
        self: &Arc<Self>,
        client: redis::Client,
        store: StoreConn,
        keys: Arc<SpoolKeys>,
        tracker: Arc<WatermarkTracker>,
    ) {
        let mut task = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.is_some() {
            return;
        }
        *task = Some(tokio::spawn(listen(
            self.clone(),
            client,
            store,
            keys,
            tracker,
        )));
    }

    /// Stop listening and leave the membership. Called once the writer has
    /// drained: from then on this replica holds nothing an end could wait
    /// for.
    pub async fn leave(&self, timeout: Duration) {
        self.stop.cancel();
        let task = self.task.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = task
            && tokio::time::timeout(timeout, t).await.is_err()
        {
            tracing::warn!("run barrier: did not leave in time; its membership lapses");
        }
    }
}

/// The background task's entry (`tasks::run_barrier_listener`): start
/// `writer`'s run barrier listening over `client`.
pub fn spawn_listener(
    writer: &crate::services::background_writer::BackgroundWriter,
    client: redis::Client,
) {
    writer.spawn_run_barrier(client);
}

fn channel_ask(keys: &SpoolKeys) -> String {
    format!("{}:ask", keys.run_barrier)
}

fn channel_answers(keys: &SpoolKeys, member: &str) -> String {
    format!("{}:answer:{member}", keys.run_barrier)
}

fn members_key(keys: &SpoolKeys) -> String {
    format!("{}:members", keys.run_barrier)
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

async fn join(store: &mut StoreConn, keys: &SpoolKeys, member: &str) -> Result<(), String> {
    script(JOIN)
        .key(members_key(keys))
        .arg(member)
        .arg(ms(MEMBER_LEASE))
        .invoke_async::<i64>(store)
        .await
        .map(|_| ())
        .map_err(|e| format!("run barrier membership: {e}"))
}

async fn quit(store: &mut StoreConn, keys: &SpoolKeys, member: &str) {
    let r: Result<i64, _> = redis::cmd("ZREM")
        .arg(members_key(keys))
        .arg(member)
        .query_async(store)
        .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "run barrier: membership not withdrawn; it lapses");
    }
}

/// The listener: subscribes, keeps the membership while subscribed,
/// answers questions and routes answers. Reconnects with backoff.
async fn listen(
    barrier: Arc<RunBarrier>,
    client: redis::Client,
    mut store: StoreConn,
    keys: Arc<SpoolKeys>,
    tracker: Arc<WatermarkTracker>,
) {
    use futures::StreamExt;
    let ask = channel_ask(&keys);
    let answers = channel_answers(&keys, &barrier.member);
    let mut backoff = Duration::from_millis(500);
    loop {
        if barrier.stop.is_cancelled() {
            break;
        }
        let subscribed = async {
            let mut ps = client.get_async_pubsub().await?;
            ps.subscribe(&ask).await?;
            ps.subscribe(&answers).await?;
            Ok::<_, redis::RedisError>(ps)
        };
        let mut ps = match tokio::time::timeout(Duration::from_secs(10), subscribed).await {
            Ok(Ok(ps)) => ps,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "run barrier: cannot subscribe; retrying");
                if sleep_or_stop(&barrier.stop, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
            Err(_) => {
                tracing::warn!("run barrier: subscribe timed out; retrying");
                if sleep_or_stop(&barrier.stop, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        // A member only once it can hear: an asker counts on its answer.
        if let Err(e) = join(&mut store, &keys, &barrier.member).await {
            tracing::warn!(error = %e, "run barrier: cannot join; retrying");
            if sleep_or_stop(&barrier.stop, backoff).await {
                break;
            }
            continue;
        }
        barrier.listening.store(true, Ordering::Release);
        backoff = Duration::from_millis(500);
        let mut beat = tokio::time::interval(HEARTBEAT);
        beat.tick().await;
        let mut stream = ps.on_message();
        loop {
            tokio::select! {
                _ = barrier.stop.cancelled() => break,
                _ = beat.tick() => {
                    if let Err(e) = join(&mut store, &keys, &barrier.member).await {
                        tracing::warn!(error = %e, "run barrier: membership not renewed");
                    }
                }
                msg = stream.next() => {
                    let Some(msg) = msg else { break };
                    let Ok(payload) = msg.get_payload::<String>() else { continue };
                    if msg.get_channel_name() == answers {
                        match serde_json::from_str::<Answer>(&payload) {
                            Ok(a) => {
                                if let Some(tx) = barrier.lock_waiting().get(&a.req) {
                                    let _ = tx.send(a);
                                }
                            }
                            Err(e) => tracing::warn!(error = %e, "run barrier: malformed answer"),
                        }
                    } else {
                        match serde_json::from_str::<Ask>(&payload) {
                            Ok(q) if q.from != barrier.member => {
                                tokio::spawn(answer(
                                    q,
                                    barrier.member.clone(),
                                    store.clone(),
                                    keys.clone(),
                                    tracker.clone(),
                                ));
                            }
                            Ok(_) => {}
                            Err(e) => tracing::warn!(error = %e, "run barrier: malformed question"),
                        }
                    }
                }
            }
        }
        barrier.listening.store(false, Ordering::Release);
        // Not listening: not a member (an asker would wait for nothing).
        quit(&mut store, &keys, &barrier.member).await;
        if barrier.stop.is_cancelled() {
            break;
        }
        tracing::warn!("run barrier: subscription ended; reconnecting");
    }
    barrier.listening.store(false, Ordering::Release);
}

async fn sleep_or_stop(stop: &CancellationToken, d: Duration) -> bool {
    tokio::select! {
        _ = stop.cancelled() => true,
        _ = tokio::time::sleep(d) => false,
    }
}

/// Answer one question: once this replica holds no step of the run, or
/// just before the asker's wait runs out.
async fn answer(
    q: Ask,
    member: String,
    mut store: StoreConn,
    keys: Arc<SpoolKeys>,
    tracker: Arc<WatermarkTracker>,
) {
    let wait = Duration::from_millis(q.wait_ms).saturating_sub(ANSWER_MARGIN);
    let clear = tracker
        .wait_run_clear(&q.tenant_id, &q.root_task_id, Instant::now() + wait)
        .await;
    let a = Answer {
        req: q.req,
        member,
        clear,
    };
    let Ok(payload) = serde_json::to_string(&a) else {
        return;
    };
    let r: Result<i64, _> = redis::cmd("PUBLISH")
        .arg(channel_answers(&keys, &q.from))
        .arg(payload)
        .query_async(&mut store)
        .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "run barrier: answer not sent");
    }
}

/// Whether a step of run `(tenant, root)` waits on the shared spool.
async fn spool_holds(
    store: &mut StoreConn,
    keys: &SpoolKeys,
    tenant: &str,
    root: &str,
) -> Result<bool, NotWritten> {
    let needle =
        |field: &str, value: &str| serde_json::to_string(value).map(|v| format!("\"{field}\":{v}"));
    let (Ok(t), Ok(r)) = (needle("tenant_id", tenant), needle("root_task_id", root)) else {
        return Err(NotWritten::Unreachable("run key not encodable".into()));
    };
    script(SPOOL_HOLDS)
        .key(&keys.audit_spool)
        .key(&keys.audit_stamped)
        .key(&keys.workers)
        .arg(t)
        .arg(r)
        .invoke_async::<i64>(store)
        .await
        .map(|n| n > 0)
        .map_err(|e| NotWritten::Unreachable(format!("audit spool: {e}")))
}

/// Wait until every step of run `(tenant, root)` accepted before this call is
/// in Postgres, for at most `wait`.
///
/// `redis` is the writer's store; without one the gateway is the only
/// replica and has no spool, and only its own custody is asked.
pub async fn await_run_steps(
    barrier: &RunBarrier,
    tracker: &WatermarkTracker,
    redis: Option<&StoreConn>,
    keys: &SpoolKeys,
    tenant: &str,
    root: &str,
    wait: Duration,
) -> Result<(), NotWritten> {
    let deadline = Instant::now() + wait;
    let Some(redis) = redis else {
        return if tracker.wait_run_clear(tenant, root, deadline).await {
            Ok(())
        } else {
            Err(NotWritten::Held {
                replicas: vec![barrier.member.clone()],
            })
        };
    };
    let mut store = redis.clone();
    loop {
        // Spool, replicas, spool: a row moving between a replica and the
        // spool during the check is seen in one of the three looks.
        if !spool_holds(&mut store, keys, tenant, root).await? {
            replicas_clear(barrier, tracker, &mut store, keys, tenant, root, deadline).await?;
            if !spool_holds(&mut store, keys, tenant, root).await? {
                return Ok(());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(NotWritten::Spooled);
        }
        tokio::time::sleep(SPOOL_RECHECK.min(deadline - now)).await;
    }
}

/// This replica, then every other live member, holds no step of the run.
async fn replicas_clear(
    barrier: &RunBarrier,
    tracker: &WatermarkTracker,
    store: &mut StoreConn,
    keys: &SpoolKeys,
    tenant: &str,
    root: &str,
    deadline: Instant,
) -> Result<(), NotWritten> {
    if !tracker.wait_run_clear(tenant, root, deadline).await {
        return Err(NotWritten::Held {
            replicas: vec![barrier.member.clone()],
        });
    }
    let live: Vec<String> = script(LIVE)
        .key(members_key(keys))
        .invoke_async(store)
        .await
        .map_err(|e| NotWritten::Unreachable(format!("run barrier membership: {e}")))?;
    let mut owed: HashSet<String> = live.into_iter().filter(|m| *m != barrier.member).collect();
    if owed.is_empty() {
        return Ok(());
    }
    // Their answers come to this replica's subscription.
    if !barrier.is_listening() {
        return Err(NotWritten::Unreachable(
            "this replica is not listening for the other replicas' answers".into(),
        ));
    }
    let req = ulid::Ulid::new().to_string();
    let (tx, mut rx) = mpsc::unbounded_channel();
    barrier.lock_waiting().insert(req.clone(), tx);
    let _waiting = Waiting {
        barrier,
        req: req.clone(),
    };
    let q = Ask {
        req,
        from: barrier.member.clone(),
        tenant_id: tenant.to_string(),
        root_task_id: root.to_string(),
        wait_ms: ms(deadline.saturating_duration_since(Instant::now())),
    };
    let payload = serde_json::to_string(&q)
        .map_err(|e| NotWritten::Unreachable(format!("question not encodable: {e}")))?;
    let _: i64 = redis::cmd("PUBLISH")
        .arg(channel_ask(keys))
        .arg(payload)
        .query_async(store)
        .await
        .map_err(|e| NotWritten::Unreachable(format!("run barrier question: {e}")))?;
    let mut held = Vec::new();
    while !owed.is_empty() {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(a)) => {
                if owed.remove(&a.member) && !a.clear {
                    held.push(a.member);
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    held.extend(owed);
    if held.is_empty() {
        Ok(())
    } else {
        held.sort();
        Err(NotWritten::Held { replicas: held })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn without_redis_only_this_replicas_custody_is_asked() {
        let b = RunBarrier::default();
        let t = WatermarkTracker::new();
        let keys = SpoolKeys::default();
        t.accepted_in_run("a", 1, Some(("t", "r")));
        let r = await_run_steps(&b, &t, None, &keys, "t", "r", Duration::from_millis(30)).await;
        assert_eq!(
            r,
            Err(NotWritten::Held {
                replicas: vec![b.member().to_string()]
            })
        );
        assert_eq!(
            await_run_steps(&b, &t, None, &keys, "t", "other", Duration::from_millis(30)).await,
            Ok(()),
            "another run's steps hold nothing"
        );
        t.written("a");
        assert_eq!(
            await_run_steps(&b, &t, None, &keys, "t", "r", Duration::from_millis(30)).await,
            Ok(())
        );
    }
}

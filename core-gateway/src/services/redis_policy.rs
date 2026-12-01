// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whether the Redis the limits and the run state live on may lose them.
//!
//! Every usage limit is a counter in Redis (`usage_state::admission`), and
//! so are the run budgets, the run caps and the run history the run
//! policies judge. A Redis whose `maxmemory-policy` evicts keys drops them
//! under memory pressure: a dropped counter starts again from zero (the
//! limit is silently reset), and a run history that lost one of its lists
//! is judged with events missing. The keys carry a TTL, so `volatile-*`
//! evicts them as surely as `allkeys-*`. Only `noeviction` keeps them (a
//! full Redis then refuses writes, and the gateway refuses the requests it
//! cannot count).
//!
//! The gateway is ready only on a Redis whose policy is `noeviction`:
//!
//! * it reads `INFO memory` (the policy, `used_memory`, `maxmemory`) at
//!   start and again every [`RECHECK_EVERY`]. Managed services that forbid
//!   or rename `CONFIG` still answer `INFO`; where `INFO` does not give the
//!   policy, it asks `CONFIG GET maxmemory-policy`;
//! * where the server gives neither, the operator states the policy
//!   (`BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction`): without that statement
//!   the gateway is not ready, and says why. A policy the server does report
//!   wins over the statement;
//! * a Redis that does not answer at all is not ready either;
//! * a change at runtime flips readiness.
//!
//! Fullness does not change readiness (a full `noeviction` Redis refuses
//! writes, and every call whose limits cannot be admitted is refused, so
//! nothing fails open), but from [`NEARLY_FULL_PERCENT`] of a non-zero
//! `maxmemory` the state is reported as not reliable: calls are about to be
//! refused.
//!
//! Whenever the state is not reliable (an evicting or unknown policy, or a
//! nearly full Redis) each check logs one `error` line, sets the metric
//! `brutor_redis_state_reliable` to 0 and raises (or refreshes) the system
//! alert `redis_state_unreliable`, which is resolved when it is put right.
//! `/ready` answers 503 while the gateway is not ready; `/health` reports
//! the policy, where it came from, the memory, whether the state is
//! reliable and why not.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use brutor_time::UtcDateTime;
use serde::Serialize;

/// How often the policy and the memory are read again.
pub const RECHECK_EVERY: Duration = Duration::from_secs(30);
/// How long one read may take.
pub const READ_DEADLINE: Duration = Duration::from_secs(5);
/// The only policy that keeps the counters.
pub const NOEVICTION: &str = "noeviction";
/// From this share of a non-zero `maxmemory`, the state is not reliable.
pub const NEARLY_FULL_PERCENT: u8 = 90;
/// The metric: 1 while the state is reliable, 0 otherwise.
pub const STATE_RELIABLE_METRIC: &str = "brutor_redis_state_reliable";

/// Where the policy the gateway acts on came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The server reported it (`INFO memory`, or `CONFIG GET`).
    Observed,
    /// The server would not say; the operator stated it
    /// (`BRUTOR_REDIS_MAXMEMORY_POLICY`).
    Asserted,
}

/// What reading the policy gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// The server's policy.
    Policy(String),
    /// The server answered, but not with a policy: it refused `INFO` and
    /// `CONFIG` (an unknown or forbidden command), or the answers had
    /// another shape.
    Refused(String),
    /// The server did not answer (connection, timeout).
    NoAnswer(String),
}

/// What the server says of its memory (`INFO memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Memory {
    /// `used_memory`, in bytes.
    pub used_bytes: u64,
    /// `maxmemory`, in bytes; 0 is no limit.
    pub max_bytes: u64,
    /// `used_bytes` as a share of `max_bytes`, rounded down; `None`
    /// without a limit.
    pub used_percent: Option<u8>,
}

impl Memory {
    pub fn new(used_bytes: u64, max_bytes: u64) -> Self {
        let used_percent = (max_bytes > 0).then(|| {
            let percent = u128::from(used_bytes) * 100 / u128::from(max_bytes);
            u8::try_from(percent).unwrap_or(u8::MAX)
        });
        Self {
            used_bytes,
            max_bytes,
            used_percent,
        }
    }
}

/// One read of the server: the policy, and the memory when `INFO` gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub read: Read,
    pub memory: Option<Memory>,
}

impl From<Read> for Observation {
    fn from(read: Read) -> Self {
        Self { read, memory: None }
    }
}

/// The fields of an `INFO memory` answer this module reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfoMemory {
    pub maxmemory_policy: Option<String>,
    pub used_memory: Option<u64>,
    pub maxmemory: Option<u64>,
}

impl InfoMemory {
    /// The memory, when both numbers are there.
    pub fn memory(&self) -> Option<Memory> {
        Some(Memory::new(self.used_memory?, self.maxmemory?))
    }
}

/// Parse an `INFO` answer (`key:value` lines, `#` section headers, CRLF or
/// LF). A field that is absent or not a number stays `None`.
pub fn parse_info_memory(text: &str) -> InfoMemory {
    let mut info = InfoMemory::default();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "maxmemory_policy" if !value.is_empty() => {
                info.maxmemory_policy = Some(value.to_string());
            }
            "used_memory" => info.used_memory = value.parse().ok(),
            "maxmemory" => info.maxmemory = value.parse().ok(),
            _ => {}
        }
    }
    info
}

/// How far the state on Redis can be relied on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reliability {
    /// `noeviction`, and below [`NEARLY_FULL_PERCENT`] of `maxmemory`.
    Ok,
    /// A policy that evicts (or one that cannot be known): the gateway is
    /// not ready.
    Evicting(String),
    /// `noeviction`, at this share of `maxmemory`: still ready, about to
    /// refuse calls.
    NearlyFull(u8),
}

/// The gateway's readiness and the state's reliability as the Redis
/// decides them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub ready: bool,
    /// The policy in force, when it is known.
    pub policy: Option<String>,
    pub source: Option<Source>,
    /// Why the gateway is not ready.
    pub reason: Option<String>,
    /// Whether the limits, budgets and run state on Redis can be relied on:
    /// false while the gateway is not ready and while Redis is nearly full.
    pub run_state_reliable: bool,
    /// What the server says of its memory, when it said.
    pub memory: Option<Memory>,
    /// Why the state is not reliable although the gateway is ready.
    pub warning: Option<String>,
    /// When the policy was last read; `None` before the first read.
    pub checked_at: Option<UtcDateTime>,
}

impl Status {
    /// Before the first read: not ready.
    pub fn unchecked() -> Self {
        Self {
            ready: false,
            policy: None,
            source: None,
            reason: Some("the Redis maxmemory-policy has not been read yet".to_string()),
            run_state_reliable: false,
            memory: None,
            warning: None,
            checked_at: None,
        }
    }

    /// The reliability this status reports.
    pub fn reliability(&self) -> Reliability {
        if !self.ready {
            return Reliability::Evicting(
                self.policy.clone().unwrap_or_else(|| "unknown".to_string()),
            );
        }
        match self.memory.and_then(|m| m.used_percent) {
            Some(p) if p >= NEARLY_FULL_PERCENT => Reliability::NearlyFull(p),
            _ => Reliability::Ok,
        }
    }
}

/// The readiness one read gives, with the policy the operator stated, if
/// any. The memory, when the server reported it, decides the reliability of
/// a ready gateway.
pub fn judge(observed: &Observation, stated: Option<&str>, at: UtcDateTime) -> Status {
    let mut status = judge_policy(&observed.read, stated, at);
    status.memory = observed.memory;
    if status.ready
        && let Reliability::NearlyFull(p) = status.reliability()
    {
        status.run_state_reliable = false;
        let m = observed.memory.unwrap_or(Memory::new(0, 0));
        status.warning = Some(format!(
            "Redis (REDIS_URL) is at {p} % of its maxmemory ({} of {} bytes). With \
                 noeviction a full Redis refuses writes, and the gateway then refuses every \
                 call whose limits, budgets or run state it cannot record. Raise maxmemory \
                 or free memory",
            m.used_bytes, m.max_bytes
        ));
    }
    status
}

fn judge_policy(read: &Read, stated: Option<&str>, at: UtcDateTime) -> Status {
    let asserted = stated.is_some_and(|p| p.trim().eq_ignore_ascii_case(NOEVICTION));
    let ready = |source| Status {
        ready: true,
        policy: Some(NOEVICTION.to_string()),
        source: Some(source),
        reason: None,
        run_state_reliable: true,
        memory: None,
        warning: None,
        checked_at: Some(at),
    };
    let not_ready = |policy: Option<String>, source, reason: String| Status {
        ready: false,
        policy,
        source,
        reason: Some(reason),
        run_state_reliable: false,
        memory: None,
        warning: None,
        checked_at: Some(at),
    };
    match read {
        Read::Policy(p) if p.eq_ignore_ascii_case(NOEVICTION) => ready(Source::Observed),
        Read::Policy(p) => not_ready(
            Some(p.clone()),
            Some(Source::Observed),
            format!(
                "Redis (REDIS_URL) has maxmemory-policy {p}: under memory pressure it evicts \
                 keys, and an evicted usage limit, run budget or run history key is lost, so \
                 the limit is silently reset or the run judged with events missing. Set \
                 maxmemory-policy noeviction{}",
                if stated.is_some() {
                    " (BRUTOR_REDIS_MAXMEMORY_POLICY states a policy, but the server reports \
                     this one, and the server wins)"
                } else {
                    ""
                }
            ),
        ),
        Read::Refused(_) if asserted => ready(Source::Asserted),
        Read::Refused(why) => match stated.map(str::trim).filter(|p| !p.is_empty()) {
            Some(other) => not_ready(
                Some(other.to_string()),
                Some(Source::Asserted),
                format!(
                    "BRUTOR_REDIS_MAXMEMORY_POLICY states maxmemory-policy {other}: under \
                     memory pressure such a Redis evicts the usage limit counters and the run \
                     state, which silently resets the limits. Run the Redis with noeviction \
                     and state BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction"
                ),
            ),
            None => not_ready(
                None,
                None,
                format!(
                    "the Redis maxmemory-policy cannot be read ({why}). A managed Redis that \
                     forbids INFO and CONFIG must run with maxmemory-policy noeviction; once \
                     you have confirmed it does, set BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction"
                ),
            ),
        },
        Read::NoAnswer(why) => not_ready(
            None,
            None,
            format!("Redis (REDIS_URL) did not answer the maxmemory-policy read: {why}"),
        ),
    }
}

/// The value of a `CONFIG GET maxmemory-policy` answer: `[name, value]`
/// (RESP2) or `{name: value}` (RESP3). Anything else is no policy.
pub fn policy_of_config_get(answer: &redis::Value) -> Option<String> {
    use redis::Value;
    let text = |v: &Value| match v {
        Value::BulkString(bytes) => String::from_utf8(bytes.clone()).ok(),
        Value::SimpleString(s) => Some(s.clone()),
        _ => None,
    };
    match answer {
        Value::Array(items) if items.len() == 2 => text(&items[1]),
        Value::Map(pairs) if pairs.len() == 1 => text(&pairs[0].1),
        _ => None,
    }
}

/// The text of an `INFO` answer: a bulk string (RESP2) or a verbatim
/// string (RESP3).
pub fn text_of_info(answer: &redis::Value) -> Option<String> {
    use redis::Value;
    match answer {
        Value::BulkString(bytes) => String::from_utf8(bytes.clone()).ok(),
        Value::SimpleString(s) => Some(s.clone()),
        Value::VerbatimString { text, .. } => Some(text.clone()),
        _ => None,
    }
}

/// How one command's answer ended.
enum Asked {
    Answer(redis::Value),
    Refused(String),
    NoAnswer(String),
}

async fn ask(
    manager: &mut (impl redis::aio::ConnectionLike + Send),
    cmd: &redis::Cmd,
    what: &str,
) -> Asked {
    match tokio::time::timeout(READ_DEADLINE, cmd.query_async::<redis::Value>(manager)).await {
        Ok(Ok(value)) => Asked::Answer(value),
        Ok(Err(e)) if e.is_io_error() || e.is_timeout() || e.is_connection_dropped() => {
            Asked::NoAnswer(e.category().to_string())
        }
        Ok(Err(e)) => Asked::Refused(format!("{what} refused: {}", e.category())),
        Err(_) => Asked::NoAnswer(format!("no answer within {}s", READ_DEADLINE.as_secs())),
    }
}

/// Read the server's policy and memory once: `INFO memory`, then, where it
/// gives no policy, `CONFIG GET maxmemory-policy`.
pub async fn read(manager: &mut (impl redis::aio::ConnectionLike + Send)) -> Observation {
    let mut info_cmd = redis::cmd("INFO");
    info_cmd.arg("memory");
    let (info, info_refusal) = match ask(manager, &info_cmd, "INFO memory").await {
        Asked::NoAnswer(why) => return Read::NoAnswer(why).into(),
        Asked::Answer(value) => match text_of_info(&value) {
            Some(text) => (parse_info_memory(&text), None),
            None => (
                InfoMemory::default(),
                Some("INFO memory answered no text".to_string()),
            ),
        },
        Asked::Refused(why) => (InfoMemory::default(), Some(why)),
    };
    let memory = info.memory();
    if let Some(policy) = info.maxmemory_policy {
        return Observation {
            read: Read::Policy(policy),
            memory,
        };
    }
    let mut config_cmd = redis::cmd("CONFIG");
    config_cmd.arg("GET").arg("maxmemory-policy");
    let read = match ask(manager, &config_cmd, "CONFIG GET").await {
        Asked::Answer(value) => match policy_of_config_get(&value) {
            Some(policy) => Read::Policy(policy),
            // An empty answer is what a server that renamed or hid the
            // parameter gives.
            None => Read::Refused(format!(
                "{}CONFIG GET maxmemory-policy answered no policy",
                info_refusal.map(|r| format!("{r}; ")).unwrap_or_default()
            )),
        },
        Asked::Refused(why) => Read::Refused(format!(
            "{}{why}",
            info_refusal
                .map(|r| format!("{r}; "))
                .unwrap_or_else(|| "INFO memory gave no maxmemory_policy; ".to_string())
        )),
        Asked::NoAnswer(why) => Read::NoAnswer(why),
    };
    Observation { read, memory }
}

/// The system alert for a state that is not reliable.
pub fn alert(status: &Status) -> crate::services::system_alerts::SystemAlertInput {
    crate::services::system_alerts::SystemAlertInput::redis_state_unreliable(
        &status.reliability(),
        status.policy.as_deref(),
        status.memory,
        status
            .reason
            .clone()
            .or_else(|| status.warning.clone())
            .unwrap_or_default(),
    )
}

/// The readiness the gateway reports, shared by the watch and the routes.
#[derive(Debug)]
pub struct RedisPolicy {
    status: RwLock<Status>,
    stated: RwLock<Option<String>>,
}

impl RedisPolicy {
    /// Not yet read; `stated` is the policy the operator stated, if any.
    pub fn new(stated: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            status: RwLock::new(Status::unchecked()),
            stated: RwLock::new(stated.filter(|s| !s.trim().is_empty())),
        })
    }

    /// The statement from the environment (`BRUTOR_REDIS_MAXMEMORY_POLICY`).
    pub fn from_env() -> Arc<Self> {
        Self::new(
            crate::env_vars::process().string(&crate::env_vars::BRUTOR_REDIS_MAXMEMORY_POLICY),
        )
    }

    /// A test's operator statement.
    #[cfg(any(test, feature = "db-tests"))]
    pub fn set_stated_for_tests(&self, stated: Option<&str>) {
        *self.stated.write().unwrap_or_else(|e| e.into_inner()) = stated.map(str::to_string);
    }

    pub fn status(&self) -> Status {
        self.status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_ready(&self) -> bool {
        self.status().ready
    }

    /// Judge one read and keep it. Returns the status it replaced and the
    /// new one.
    pub fn record(&self, observed: &Observation) -> (Status, Status) {
        let stated = self
            .stated
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let next = judge(observed, stated.as_deref(), UtcDateTime::now());
        let mut slot = self.status.write().unwrap_or_else(|e| e.into_inner());
        let before = std::mem::replace(&mut *slot, next.clone());
        (before, next)
    }

    /// Read the policy and the memory, keep what they give, and act on it:
    /// while the state is not reliable, every check logs one error line,
    /// sets the metric to 0 and raises the system alert (refreshing it);
    /// when it is reliable again, an info line and the alert resolved.
    pub async fn check(
        &self,
        manager: &mut (impl redis::aio::ConnectionLike + Send),
        db: &sqlx::PgPool,
    ) {
        let observed = read(manager).await;
        let (before, now) = self.record(&observed);
        metrics::gauge!(STATE_RELIABLE_METRIC).set(if now.run_state_reliable { 1.0 } else { 0.0 });
        if !now.run_state_reliable {
            let why = now
                .reason
                .clone()
                .or_else(|| now.warning.clone())
                .unwrap_or_default();
            if now.ready {
                tracing::error!("Redis state not reliable: {why}");
            } else {
                tracing::error!("Not ready: {why}");
            }
            crate::services::system_alerts::spawn_raise(db.clone(), alert(&now));
        } else if before.checked_at.is_none() || !before.run_state_reliable {
            tracing::info!(
                policy = now.policy.as_deref().unwrap_or(NOEVICTION),
                source = ?now.source,
                "Redis maxmemory-policy is noeviction and memory is below {NEARLY_FULL_PERCENT} %: ready"
            );
            let db = db.clone();
            let resolved = alert(&now);
            tokio::spawn(async move {
                if let Err(e) = crate::services::system_alerts::resolve_recovered(
                    &db,
                    &resolved,
                    "Redis runs with noeviction and has memory to spare again",
                )
                .await
                {
                    tracing::error!(error = %e, "could not resolve the Redis state alert");
                }
            });
        }
    }

    /// Check now, then every [`RECHECK_EVERY`] until shutdown.
    pub fn spawn_watch(
        self: Arc<Self>,
        manager: impl redis::aio::ConnectionLike + Send + 'static,
        db: sqlx::PgPool,
        shutdown: tokio_util::sync::CancellationToken,
    ) {
        self.spawn_watch_every(manager, db, shutdown, RECHECK_EVERY);
    }

    /// Check now, then every `every` until shutdown.
    pub fn spawn_watch_every(
        self: Arc<Self>,
        mut manager: impl redis::aio::ConnectionLike + Send + 'static,
        db: sqlx::PgPool,
        shutdown: tokio_util::sync::CancellationToken,
        every: Duration,
    ) {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => self.check(&mut manager, &db).await,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> UtcDateTime {
        UtcDateTime::from_unix(1_790_000_000, 0).unwrap()
    }

    fn policy(p: &str) -> Observation {
        Read::Policy(p.into()).into()
    }

    fn with_memory(p: &str, used: u64, max: u64) -> Observation {
        Observation {
            read: Read::Policy(p.into()),
            memory: Some(Memory::new(used, max)),
        }
    }

    #[test]
    fn only_noeviction_is_ready() {
        for stated in [None, Some("noeviction")] {
            let s = judge(&policy("noeviction"), stated, at());
            assert!(s.ready && s.run_state_reliable && s.source == Some(Source::Observed));
            assert_eq!(s.reliability(), Reliability::Ok);
            assert!(judge(&policy("NoEviction"), stated, at()).ready);
            for evicting in [
                "allkeys-lru",
                "volatile-lru",
                "allkeys-lfu",
                "volatile-lfu",
                "allkeys-random",
                "volatile-random",
                "volatile-ttl",
                "something-new",
            ] {
                let s = judge(&policy(evicting), stated, at());
                assert!(!s.ready && !s.run_state_reliable, "{evicting}");
                assert_eq!(s.reliability(), Reliability::Evicting(evicting.into()));
                let reason = s.reason.unwrap();
                assert!(reason.contains(evicting) && reason.contains("noeviction"));
            }
        }
    }

    #[test]
    fn a_forbidden_config_needs_the_operators_statement() {
        let refused: Observation = Read::Refused("CONFIG GET refused: NOPERM".into()).into();
        let s = judge(&refused, None, at());
        assert!(!s.ready);
        assert!(
            s.reason
                .as_deref()
                .unwrap()
                .contains("BRUTOR_REDIS_MAXMEMORY_POLICY=noeviction")
        );
        for stated in ["noeviction", "NOEVICTION", " noeviction "] {
            let s = judge(&refused, Some(stated), at());
            assert!(s.ready && s.run_state_reliable, "{stated:?}");
            assert_eq!(s.source, Some(Source::Asserted));
        }
        // A stated evicting policy is not ready either, and a blank one is
        // no statement.
        let s = judge(&refused, Some("allkeys-lru"), at());
        assert!(!s.ready && s.reason.unwrap().contains("allkeys-lru"));
        assert!(!judge(&refused, Some("  "), at()).ready);
    }

    #[test]
    fn the_server_wins_over_the_statement_and_silence_is_not_ready() {
        let s = judge(&policy("allkeys-lru"), Some("noeviction"), at());
        assert!(!s.ready);
        assert!(s.reason.unwrap().contains("the server wins"));
        // A statement does not stand in for a Redis that does not answer.
        let silent: Observation = Read::NoAnswer("timeout".into()).into();
        assert!(!judge(&silent, Some("noeviction"), at()).ready);
        assert!(!Status::unchecked().ready);
        assert!(!Status::unchecked().run_state_reliable);
    }

    #[test]
    fn a_runtime_change_flips_readiness() {
        let p = RedisPolicy::new(None);
        let (_, s) = p.record(&policy("noeviction"));
        assert!(s.ready && p.is_ready());
        let (before, s) = p.record(&policy("allkeys-lru"));
        assert!(before.ready && !s.ready && !p.is_ready());
        p.record(&policy("noeviction"));
        assert!(p.is_ready());
    }

    #[test]
    fn from_ninety_percent_the_state_is_not_reliable_but_ready() {
        // Below, at and above the line; a limit of 0 is no limit.
        for (used, max, reliable, pct) in [
            (899, 1000, true, Some(89)),
            (900, 1000, false, Some(90)),
            (1000, 1000, false, Some(100)),
            (1500, 1000, false, Some(150)),
            (u64::MAX, 1, false, Some(255)),
            (10_000_000, 0, true, None),
        ] {
            let s = judge(&with_memory("noeviction", used, max), None, at());
            assert!(s.ready, "{used}/{max}");
            assert_eq!(s.run_state_reliable, reliable, "{used}/{max}");
            assert_eq!(s.memory.unwrap().used_percent, pct, "{used}/{max}");
            if reliable {
                assert!(s.warning.is_none());
                assert_eq!(s.reliability(), Reliability::Ok);
            } else {
                let w = s.warning.clone().unwrap();
                assert!(w.contains("refuses writes") && w.contains(" %"), "{w}");
                assert!(matches!(s.reliability(), Reliability::NearlyFull(_)));
            }
        }
        // An evicting policy is judged as such, full or not.
        let s = judge(&with_memory("allkeys-lru", 950, 1000), None, at());
        assert!(!s.ready);
        assert_eq!(s.reliability(), Reliability::Evicting("allkeys-lru".into()));
        assert!(s.warning.is_none());
    }

    #[test]
    fn info_memory_is_parsed_from_either_line_ending() {
        let crlf = "# Memory\r\nused_memory:1043560\r\nused_memory_human:1019.10K\r\n\
                    maxmemory:536870912\r\nmaxmemory_human:512.00M\r\n\
                    maxmemory_policy:noeviction\r\n";
        let info = parse_info_memory(crlf);
        assert_eq!(info.maxmemory_policy.as_deref(), Some("noeviction"));
        assert_eq!(info.used_memory, Some(1_043_560));
        assert_eq!(info.maxmemory, Some(536_870_912));
        assert_eq!(info.memory().unwrap().used_percent, Some(0));
        let lf = crlf.replace("\r\n", "\n");
        assert_eq!(parse_info_memory(&lf), info);
        // A section without the policy, or with numbers that are not.
        let partial = parse_info_memory("used_memory:12\nmaxmemory:x\nmaxmemory_policy:\n");
        assert_eq!(partial.maxmemory_policy, None);
        assert_eq!(partial.used_memory, Some(12));
        assert_eq!(partial.memory(), None);
        assert_eq!(parse_info_memory(""), InfoMemory::default());
    }

    #[test]
    fn answers_in_either_protocol() {
        use redis::Value;
        let resp2 = Value::Array(vec![
            Value::BulkString(b"maxmemory-policy".to_vec()),
            Value::BulkString(b"allkeys-lru".to_vec()),
        ]);
        assert_eq!(policy_of_config_get(&resp2).as_deref(), Some("allkeys-lru"));
        let resp3 = Value::Map(vec![(
            Value::BulkString(b"maxmemory-policy".to_vec()),
            Value::SimpleString("noeviction".into()),
        )]);
        assert_eq!(policy_of_config_get(&resp3).as_deref(), Some("noeviction"));
        assert_eq!(policy_of_config_get(&Value::Array(vec![])), None);
        assert_eq!(policy_of_config_get(&Value::Nil), None);

        assert_eq!(
            text_of_info(&Value::BulkString(b"maxmemory_policy:noeviction".to_vec())).as_deref(),
            Some("maxmemory_policy:noeviction")
        );
        assert_eq!(
            text_of_info(&Value::VerbatimString {
                format: redis::VerbatimFormat::Text,
                text: "maxmemory_policy:noeviction".into(),
            })
            .as_deref(),
            Some("maxmemory_policy:noeviction")
        );
        assert_eq!(text_of_info(&Value::Nil), None);
    }

    #[test]
    fn the_alert_names_what_is_wrong() {
        let s = judge(&policy("allkeys-lru"), None, at());
        let a = alert(&s);
        assert_eq!(a.error_code.as_deref(), Some("redis_state_unreliable"));
        assert!(a.title.contains("allkeys-lru"), "{}", a.title);
        let s = judge(&with_memory("noeviction", 950, 1000), None, at());
        let a = alert(&s);
        assert_eq!(a.error_code.as_deref(), Some("redis_state_unreliable"));
        assert!(a.title.contains("95 %"), "{}", a.title);
        assert!(a.message.contains("refuses writes"));
        // The same dedup key whatever the cause, so resolving one resolves
        // the alert.
        let ok = judge(&policy("noeviction"), None, at());
        assert_eq!(alert(&ok).error_code, a.error_code);
        assert_eq!(alert(&ok).source, a.source);
    }
}

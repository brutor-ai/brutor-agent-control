// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Retries: idempotent requests only, with jittered exponential backoff,
//! within the command's time budget (`--timeout`).
//!
//! A request is idempotent when its method is `GET`, `HEAD` or `OPTIONS`, or
//! when the API document marks the operation idempotent. An idempotent
//! request is retried on a connection failure (refused, reset, timed out)
//! and on 429, 502, 503 and 504, honouring the server's `Retry-After`. A
//! non-idempotent write is never retried, whatever happened: a lost answer
//! to a `POST` may mean it was applied (`apply` is safe to re-run by hand
//! because a second plan is empty).
//!
//! [`Retrier`] is the decision, transport-agnostic: the transport asks it,
//! after each failed attempt, whether and how long to wait. It never sleeps
//! past the deadline: a wait that would end after it ends the retries.

use std::time::{Duration, Instant, SystemTime};

/// Whether an operation may be sent twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idempotency {
    /// Safe to repeat.
    Idempotent,
    /// Never repeated.
    NonIdempotent,
}

impl Idempotency {
    /// The idempotency of `method`, or of an operation the API document
    /// marks idempotent (`marked`).
    pub fn of(method: &str, marked: bool) -> Self {
        if marked
            || ["GET", "HEAD", "OPTIONS"]
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            Idempotency::Idempotent
        } else {
            Idempotency::NonIdempotent
        }
    }
}

/// How an attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No answer: the connection was refused, reset or timed out.
    Connection,
    /// The server answered with a refusal status.
    Status {
        /// The status.
        status: u16,
        /// The wait the server asked for (`Retry-After`).
        retry_after: Option<Duration>,
    },
    /// Anything else (TLS, an answer that cannot be read): never retried.
    Permanent,
}

impl Failure {
    /// Whether this failure is worth another attempt of an idempotent request.
    pub fn is_transient(self) -> bool {
        match self {
            Failure::Connection => true,
            Failure::Status { status, .. } => matches!(status, 429 | 502 | 503 | 504),
            Failure::Permanent => false,
        }
    }
}

/// The backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// The first wait (before jitter).
    pub base: Duration,
    /// The longest wait the backoff computes (a `Retry-After` may be longer).
    pub cap: Duration,
    /// The most attempts, the first included.
    pub max_attempts: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_millis(250),
            cap: Duration::from_secs(8),
            max_attempts: 5,
        }
    }
}

/// A source of jitter: a value in `0..=max`.
pub trait Jitter {
    /// A value in `0..=max`.
    fn pick(&mut self, max: u64) -> u64;
}

/// Jitter from the standard library's per-process random hash keys.
#[derive(Debug, Default)]
pub struct StdJitter {
    counter: u64,
}

impl Jitter for StdJitter {
    fn pick(&mut self, max: u64) -> u64 {
        use std::hash::{BuildHasher, Hasher};
        self.counter = self.counter.wrapping_add(1);
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(self.counter);
        if max == u64::MAX {
            h.finish()
        } else {
            h.finish() % (max + 1)
        }
    }
}

/// The retry decisions of one request.
#[derive(Debug)]
pub struct Retrier<J: Jitter = StdJitter> {
    policy: RetryPolicy,
    idempotency: Idempotency,
    deadline: Instant,
    attempts: u32,
    jitter: J,
}

impl Retrier<StdJitter> {
    /// The decisions for a request that must be done by `deadline`.
    pub fn new(policy: RetryPolicy, idempotency: Idempotency, deadline: Instant) -> Self {
        Self::with_jitter(policy, idempotency, deadline, StdJitter::default())
    }
}

impl<J: Jitter> Retrier<J> {
    /// The same, with this jitter (tests).
    pub fn with_jitter(
        policy: RetryPolicy,
        idempotency: Idempotency,
        deadline: Instant,
        jitter: J,
    ) -> Self {
        Self {
            policy,
            idempotency,
            deadline,
            attempts: 1,
            jitter,
        }
    }

    /// The attempts made so far (the first included).
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// After a failed attempt at `now`: how long to wait before the next one,
    /// or `None` to give up (and report `failure`).
    pub fn next_delay(&mut self, failure: Failure, now: Instant) -> Option<Duration> {
        if self.idempotency != Idempotency::Idempotent
            || !failure.is_transient()
            || self.attempts >= self.policy.max_attempts
        {
            return None;
        }
        let delay = match failure {
            Failure::Status {
                retry_after: Some(wait),
                ..
            } => wait,
            _ => self.backoff(),
        };
        let remaining = self.deadline.checked_duration_since(now)?;
        if delay >= remaining {
            return None;
        }
        self.attempts += 1;
        Some(delay)
    }

    /// Equal jitter: half the exponential step, plus a random part of the other half.
    fn backoff(&mut self) -> Duration {
        let exp = self.attempts.saturating_sub(1).min(20);
        let step = self
            .policy
            .base
            .saturating_mul(1u32 << exp)
            .min(self.policy.cap);
        let ms = u64::try_from(step.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(ms / 2 + self.jitter.pick(ms - ms / 2))
    }
}

/// The longest `Retry-After` honoured; a longer one ends the retries through
/// the deadline anyway.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);

/// Read a `Retry-After` value: seconds, or an HTTP date (relative to `now`).
pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    let wait = if let Ok(secs) = value.parse::<u64>() {
        Duration::from_secs(secs)
    } else {
        let at = httpdate::parse_http_date(value).ok()?;
        at.duration_since(now).unwrap_or(Duration::ZERO)
    };
    Some(wait.min(MAX_RETRY_AFTER))
}

/// Run `attempt` until it succeeds or the [`Retrier`] gives up, sleeping with
/// `sleep` in between (a blocking transport; an async one runs the same loop
/// around [`Retrier::next_delay`]).
pub fn run_blocking<T, E, J: Jitter>(
    retrier: &mut Retrier<J>,
    now: &mut dyn FnMut() -> Instant,
    sleep: &mut dyn FnMut(Duration),
    mut attempt: impl FnMut(u32) -> Result<T, (Failure, E)>,
) -> Result<T, E> {
    loop {
        match attempt(retrier.attempts()) {
            Ok(v) => return Ok(v),
            Err((failure, e)) => match retrier.next_delay(failure, now()) {
                Some(d) => sleep(d),
                None => return Err(e),
            },
        }
    }
}

/// Read a duration flag: `30s`, `2m`, `500ms`, `1h`, or seconds (`45`).
pub fn parse_duration(value: &str) -> Result<Duration, String> {
    let v = value.trim();
    let (digits, unit) = v.split_at(v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len()));
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("{value:?} is not a duration (30s, 2m, 500ms, 1h, or seconds)"))?;
    let d = match unit {
        "" | "s" => Duration::from_secs(n),
        "ms" => Duration::from_millis(n),
        "m" => Duration::from_secs(n.saturating_mul(60)),
        "h" => Duration::from_secs(n.saturating_mul(3600)),
        _ => {
            return Err(format!(
                "{value:?} is not a duration (30s, 2m, 500ms, 1h, or seconds)"
            ));
        }
    };
    if d.is_zero() {
        return Err("the duration must be more than zero".to_owned());
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most jitter, always.
    struct Max;
    impl Jitter for Max {
        fn pick(&mut self, max: u64) -> u64 {
            max
        }
    }

    fn retrier(idem: Idempotency, budget: Duration) -> (Retrier<Max>, Instant) {
        let now = Instant::now();
        (
            Retrier::with_jitter(RetryPolicy::default(), idem, now + budget, Max),
            now,
        )
    }

    fn status(status: u16) -> Failure {
        Failure::Status {
            status,
            retry_after: None,
        }
    }

    #[test]
    fn idempotency_by_method_or_mark() {
        assert_eq!(Idempotency::of("GET", false), Idempotency::Idempotent);
        assert_eq!(Idempotency::of("head", false), Idempotency::Idempotent);
        assert_eq!(Idempotency::of("POST", false), Idempotency::NonIdempotent);
        assert_eq!(Idempotency::of("POST", true), Idempotency::Idempotent);
        // PUT and DELETE are retried only when the document marks them.
        assert_eq!(Idempotency::of("PUT", false), Idempotency::NonIdempotent);
        assert_eq!(Idempotency::of("DELETE", false), Idempotency::NonIdempotent);
    }

    #[test]
    fn a_write_is_never_retried() {
        let (mut r, now) = retrier(Idempotency::NonIdempotent, Duration::from_secs(60));
        for f in [Failure::Connection, status(503), status(429)] {
            assert_eq!(r.next_delay(f, now), None);
        }
    }

    #[test]
    fn only_transient_failures_are_retried() {
        for s in [400, 401, 403, 404, 409, 422, 500, 501] {
            let (mut r, now) = retrier(Idempotency::Idempotent, Duration::from_secs(60));
            assert_eq!(r.next_delay(status(s), now), None, "{s}");
        }
        let (mut r, now) = retrier(Idempotency::Idempotent, Duration::from_secs(60));
        assert_eq!(r.next_delay(Failure::Permanent, now), None);
        for f in [
            Failure::Connection,
            status(429),
            status(502),
            status(503),
            status(504),
        ] {
            let (mut r, now) = retrier(Idempotency::Idempotent, Duration::from_secs(60));
            assert!(r.next_delay(f, now).is_some(), "{f:?}");
        }
    }

    #[test]
    fn backoff_grows_jittered_and_capped() {
        let (mut r, now) = retrier(Idempotency::Idempotent, Duration::from_secs(600));
        let delays: Vec<u128> = std::iter::from_fn(|| r.next_delay(Failure::Connection, now))
            .map(|d| d.as_millis())
            .collect();
        // Max jitter: the full step, 250ms doubling; 4 retries after the first attempt.
        assert_eq!(delays, [250, 500, 1000, 2000]);
        assert_eq!(r.attempts(), 5);

        struct Zero;
        impl Jitter for Zero {
            fn pick(&mut self, _: u64) -> u64 {
                0
            }
        }
        let now = Instant::now();
        let policy = RetryPolicy {
            max_attempts: 10,
            ..RetryPolicy::default()
        };
        let mut r = Retrier::with_jitter(
            policy,
            Idempotency::Idempotent,
            now + Duration::from_secs(600),
            Zero,
        );
        let delays: Vec<u128> = std::iter::from_fn(|| r.next_delay(Failure::Connection, now))
            .map(|d| d.as_millis())
            .collect();
        // No jitter: half the step, never more than half the cap.
        assert_eq!(delays, [125, 250, 500, 1000, 2000, 4000, 4000, 4000, 4000]);
    }

    #[test]
    fn std_jitter_stays_in_range() {
        let mut j = StdJitter::default();
        for _ in 0..1000 {
            assert!(j.pick(10) <= 10);
        }
        assert_eq!(j.pick(0), 0);
    }

    #[test]
    fn retry_after_is_honoured_and_never_past_the_deadline() {
        let (mut r, now) = retrier(Idempotency::Idempotent, Duration::from_secs(10));
        let ask = |secs| Failure::Status {
            status: 429,
            retry_after: Some(Duration::from_secs(secs)),
        };
        assert_eq!(r.next_delay(ask(3), now), Some(Duration::from_secs(3)));
        assert_eq!(r.next_delay(ask(30), now), None);
        // Past the deadline, nothing.
        let later = now + Duration::from_secs(11);
        assert_eq!(r.next_delay(Failure::Connection, later), None);
    }

    #[test]
    fn retry_after_values() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_784_000_000);
        assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after(" 0 ", now), Some(Duration::ZERO));
        let date = httpdate::fmt_http_date(now + Duration::from_secs(42));
        assert_eq!(parse_retry_after(&date, now), Some(Duration::from_secs(42)));
        let past = httpdate::fmt_http_date(now - Duration::from_secs(42));
        assert_eq!(parse_retry_after(&past, now), Some(Duration::ZERO));
        assert_eq!(parse_retry_after("99999999", now), Some(MAX_RETRY_AFTER));
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-1", now), None);
    }

    #[test]
    fn the_blocking_driver() {
        let start = Instant::now();
        let clock = std::cell::Cell::new(start);
        let mut slept = Vec::new();
        let mut r = Retrier::with_jitter(
            RetryPolicy::default(),
            Idempotency::Idempotent,
            start + Duration::from_secs(60),
            Max,
        );
        let got: Result<u32, &str> = run_blocking(
            &mut r,
            &mut || clock.get(),
            &mut |d| {
                slept.push(d);
                clock.set(clock.get() + d);
            },
            |n| {
                if n < 3 {
                    Err((status(503), "busy"))
                } else {
                    Ok(n)
                }
            },
        );
        assert_eq!(got, Ok(3));
        assert_eq!(slept.len(), 2);

        let mut r = Retrier::with_jitter(
            RetryPolicy::default(),
            Idempotency::NonIdempotent,
            start + Duration::from_secs(60),
            Max,
        );
        let mut calls = 0;
        let got: Result<(), &str> = run_blocking(&mut r, &mut Instant::now, &mut |_| {}, |_| {
            calls += 1;
            Err((Failure::Connection, "down"))
        });
        assert_eq!((got, calls), (Err("down"), 1));
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("45"), Ok(Duration::from_secs(45)));
        assert_eq!(parse_duration("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        for bad in ["", "s", "1d", "-1s", "1.5s", "0", "0s"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }
}

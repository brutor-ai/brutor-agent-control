// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Freshness
//!
//! A matcher may require the event it counts to be fresh at the step:
//!
//! * `fresh_until: {"fact": f}`: the event counts only while `now < time(f)`;
//! * `max_age: {"from_fact": f, "seconds": n}` (1 to 86 400): only while
//!   `now - time(f) <= n` seconds (a future `time(f)` has a negative age and
//!   counts).
//!
//! `f` is a `timestamp` fact of the matcher's action and phase. An event
//! without it, or with a value that is not a time, never counts (fail
//! closed). Both members together: both must hold. With `within`: AND.
//!
//! A pending event has no facts yet. It never satisfies a fresh positive
//! matcher (`requires`' event, `once_per`'s `per`); on a negative one (a
//! prohibition, a cap, an invalidation) its freshness is unknown and is taken
//! to hold, so it counts against.
//!
//! Everything here reads one quantity, the event's **deadline**: the first
//! millisecond at which it no longer counts. `now` only grows, so an event
//! past its deadline never counts again, which is what lets the run
//! history's summaries keep a deadline instead of the facts.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::services::run_facts::{Extractor, FactType};
use crate::services::run_history::{RunEvent, Scalar};

/// The bounds of `max_age.seconds`.
pub const MAX_AGE_MIN_SECS: i64 = 1;
pub const MAX_AGE_MAX_SECS: i64 = 86_400;

/// The freshness members of one compiled matcher.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fresh {
    /// The fact whose time the event counts until.
    pub fresh_until: Option<String>,
    /// The fact the age is taken from, and the oldest age in ms.
    pub max_age: Option<(String, i64)>,
}

/// When an event stops counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Deadline {
    /// It never counted: a freshness fact is absent or not a time.
    Stale,
    /// The first ms at which it no longer counts.
    At(i64),
    /// No freshness member and no window: it always counts.
    Never,
}

impl Deadline {
    /// Whether an event with this deadline counts at `now`.
    pub fn live(self, now_ms: i64) -> bool {
        match self {
            Self::Stale => false,
            Self::At(t) => now_ms < t,
            Self::Never => true,
        }
    }

    /// The earlier of two deadlines.
    pub fn min(self, other: Self) -> Self {
        std::cmp::min(self, other)
    }

    /// The stored form: the ms, `null` for never. A stale event is never
    /// stored (it can never count).
    pub fn to_json(self) -> Value {
        match self {
            Self::At(t) => Value::from(t),
            Self::Never | Self::Stale => Value::Null,
        }
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        match v {
            Value::Null => Some(Self::Never),
            v => v.as_i64().map(Self::At),
        }
    }

    /// The deadline a `within` (ms) gives an event of gateway time `t`:
    /// `t >= now - within` holds while `now < t + within + 1`.
    pub fn of_window(t: i64, within_ms: Option<i64>) -> Self {
        within_ms.map_or(Self::Never, |w| {
            Self::At(t.saturating_add(w).saturating_add(1))
        })
    }
}

impl Fresh {
    /// The members of a matcher as written (validated).
    pub fn of(m: &Value) -> Self {
        Self {
            fresh_until: m["fresh_until"]["fact"].as_str().map(str::to_owned),
            max_age: m["max_age"]["from_fact"].as_str().and_then(|f| {
                m["max_age"]["seconds"]
                    .as_i64()
                    .map(|s| (f.to_owned(), s.saturating_mul(1000)))
            }),
        }
    }

    pub fn is_set(&self) -> bool {
        self.fresh_until.is_some() || self.max_age.is_some()
    }

    /// The deadline the facts give (the window aside).
    pub fn deadline(&self, facts: &BTreeMap<String, Scalar>) -> Deadline {
        let mut d = Deadline::Never;
        if let Some(f) = &self.fresh_until {
            match facts.get(f) {
                Some(Scalar::Time(t)) => d = d.min(Deadline::At(*t)),
                _ => return Deadline::Stale,
            }
        }
        if let Some((f, ms)) = &self.max_age {
            match facts.get(f) {
                // now - t <= ms  <=>  now < t + ms + 1
                Some(Scalar::Time(t)) => {
                    d = d.min(Deadline::At(t.saturating_add(*ms).saturating_add(1)))
                }
                _ => return Deadline::Stale,
            }
        }
        d
    }

    /// Whether the freshness members let `e` count at `now`. `negative`:
    /// the matcher counts against (a pending event then counts).
    pub fn holds(&self, e: &RunEvent, now_ms: i64, negative: bool) -> bool {
        if !self.is_set() {
            return true;
        }
        if e.is_pending() {
            return negative;
        }
        self.deadline(&e.facts).live(now_ms)
    }

    /// The members as the clause fingerprint names them.
    pub fn clause_members(&self) -> (Value, Value) {
        (
            self.fresh_until.as_ref().map_or(Value::Null, |f| json!(f)),
            self.max_age
                .as_ref()
                .map_or(Value::Null, |(f, ms)| json!([f, ms])),
        )
    }
}

/// The problem texts freshness adds.
pub mod problems {
    pub const FRESH_UNTIL_NOT_TIMESTAMP: &str = "fresh_until_not_timestamp";
    pub const MAX_AGE_NOT_TIMESTAMP: &str = "max_age_not_timestamp";
    pub const MAX_AGE_INVALID: &str = "max_age_invalid";
}

/// Validate the freshness members of a matcher of `action` and `phase` (both
/// valid) against the system's extractors.
pub(crate) fn validate(
    m: &Map<String, Value>,
    base: &str,
    exs: &[Extractor],
    action: &str,
    phase: &str,
    p: &mut super::Probs,
) {
    use super::pm;
    let mut add = |path: String, problem: &'static str| p.add(path, problem);
    let fact_ty = |name: &Value| -> Option<FactType> {
        let name = name.as_str()?;
        exs.iter()
            .filter(|e| e.action == action && e.phase.as_str() == phase)
            .find_map(|e| e.fact(name))
            .map(|f| f.ty)
    };
    if let Some(fu) = m.get("fresh_until") {
        match fu.as_object() {
            None => add(format!("{base}/fresh_until"), pm::OBJECT),
            Some(o) => {
                for k in o.keys().filter(|k| *k != "fact") {
                    add(format!("{base}/fresh_until/{k}"), pm::UNKNOWN_MEMBER);
                }
                match o.get("fact") {
                    None => add(format!("{base}/fresh_until/fact"), pm::REQUIRED),
                    Some(f) => match fact_ty(f) {
                        None => add(format!("{base}/fresh_until/fact"), pm::FACT_UNDECLARED),
                        Some(FactType::Timestamp) => {}
                        Some(_) => add(
                            format!("{base}/fresh_until/fact"),
                            problems::FRESH_UNTIL_NOT_TIMESTAMP,
                        ),
                    },
                }
            }
        }
    }
    if let Some(ma) = m.get("max_age") {
        match ma.as_object() {
            None => add(format!("{base}/max_age"), pm::OBJECT),
            Some(o) => {
                for k in o
                    .keys()
                    .filter(|k| !matches!(k.as_str(), "from_fact" | "seconds"))
                {
                    add(format!("{base}/max_age/{k}"), pm::UNKNOWN_MEMBER);
                }
                for k in ["from_fact", "seconds"] {
                    if !o.contains_key(k) {
                        add(format!("{base}/max_age/{k}"), pm::REQUIRED);
                    }
                }
                if let Some(s) = o.get("seconds") {
                    let ok = !s.is_boolean()
                        && s.as_i64()
                            .is_some_and(|n| (MAX_AGE_MIN_SECS..=MAX_AGE_MAX_SECS).contains(&n))
                        && (s.is_i64() || s.is_u64());
                    if !ok {
                        add(format!("{base}/max_age/seconds"), problems::MAX_AGE_INVALID);
                    }
                }
                if let Some(f) = o.get("from_fact") {
                    match fact_ty(f) {
                        None => add(format!("{base}/max_age/from_fact"), pm::FACT_UNDECLARED),
                        Some(FactType::Timestamp) => {}
                        Some(_) => add(
                            format!("{base}/max_age/from_fact"),
                            problems::MAX_AGE_NOT_TIMESTAMP,
                        ),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::run_history::{Decision, FactsState, Phase, Provenance, State};

    fn ev(facts: &[(&str, Scalar)], pending: bool) -> RunEvent {
        RunEvent {
            seq: 1,
            action: "mcp:u/approve".into(),
            ai_system_id: "s".into(),
            decision: Decision::Allowed,
            phase: if pending {
                Phase::Request
            } else {
                Phase::Response
            },
            state: if pending {
                State::Pending
            } else {
                State::Final
            },
            provenance: Provenance::GatewayObserved,
            requested_at_ms: 0,
            completed_at_ms: Some(1),
            inputs: BTreeMap::new(),
            facts: facts
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
            facts_state: FactsState::Extracted,
            inputs_hmac_kid: None,
            facts_hmac_kid: None,
            final_reason: None,
            proxy_log_id: "l".into(),
            activation_ids: Vec::new(),
        }
    }

    #[test]
    fn fresh_until_is_exclusive_of_its_instant() {
        let f = Fresh {
            fresh_until: Some("valid_until".into()),
            max_age: None,
        };
        let e = ev(&[("valid_until", Scalar::Time(1_000))], false);
        assert!(f.holds(&e, 999, false));
        assert!(!f.holds(&e, 1_000, false));
        assert_eq!(f.deadline(&e.facts), Deadline::At(1_000));
    }

    #[test]
    fn max_age_counts_at_its_limit_and_not_one_ms_after() {
        let f = Fresh {
            fresh_until: None,
            max_age: Some(("at".into(), 60_000)),
        };
        let e = ev(&[("at", Scalar::Time(1_000))], false);
        assert!(f.holds(&e, 61_000, false));
        assert!(!f.holds(&e, 61_001, false));
        // A future time has a negative age.
        assert!(f.holds(&e, 0, false));
        assert_eq!(f.deadline(&e.facts), Deadline::At(61_001));
    }

    #[test]
    fn an_absent_or_untyped_fact_never_counts() {
        let f = Fresh {
            fresh_until: Some("valid_until".into()),
            max_age: None,
        };
        assert!(!f.holds(&ev(&[], false), 0, false));
        assert!(!f.holds(&ev(&[], false), 0, true));
        assert!(!f.holds(
            &ev(&[("valid_until", Scalar::Str("x".into()))], false),
            0,
            true
        ));
        assert_eq!(f.deadline(&BTreeMap::new()), Deadline::Stale);
    }

    #[test]
    fn a_pending_event_counts_only_against() {
        let f = Fresh {
            fresh_until: Some("valid_until".into()),
            max_age: Some(("at".into(), 1)),
        };
        assert!(!f.holds(&ev(&[], true), 0, false));
        assert!(f.holds(&ev(&[], true), 0, true));
    }

    #[test]
    fn both_members_take_the_earlier_deadline_and_windows_order() {
        let f = Fresh {
            fresh_until: Some("u".into()),
            max_age: Some(("a".into(), 10_000)),
        };
        let e = ev(
            &[("u", Scalar::Time(50_000)), ("a", Scalar::Time(0))],
            false,
        );
        assert_eq!(f.deadline(&e.facts), Deadline::At(10_001));
        assert!(Deadline::Stale < Deadline::At(i64::MIN));
        assert!(Deadline::At(i64::MAX) < Deadline::Never);
        assert_eq!(Deadline::of_window(100, Some(5)), Deadline::At(106));
        assert_eq!(Deadline::of_window(100, None), Deadline::Never);
        assert_eq!(Deadline::from_json(&Value::Null), Some(Deadline::Never));
        assert_eq!(Deadline::At(7).to_json(), json!(7));
    }
}

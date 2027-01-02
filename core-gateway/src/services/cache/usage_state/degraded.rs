// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Admission on this replica's own store, against its share of each limit
//!
//! Only under `BRUTOR_LIMITS_WITHOUT_REDIS=divide_by_replicas`, and only
//! while Redis cannot be reached ([`super::store`]). With `n` live replicas,
//! each admits against its share:
//!
//! * a **counter** (quota, budget, run or session cap, fixed window) starts
//!   from the highest of the value this replica last saw on the shared
//!   counter and the durable ledger's value (a quota counter's
//!   `store::LedgerBases`, a run counter's [`super::run_ledger`]): that is
//!   its `base`, kept for the rest of the outage, and it may grow by
//!   `(limit - base) / n`, the headroom there was, divided. A counter with
//!   neither (a session cap never seen here, a counter no completed ledger
//!   read knows) has no known headroom: the admission is refused as
//!   unavailable, never admitted on a guess. An accounting-only counter (no
//!   limit) is counted and refuses nothing;
//! * a **token bucket** (a per-minute rate) holds `capacity / n` and refills
//!   at `refill / n`;
//! * an **in-flight slot** allows `max / n` calls at once;
//! * a **member set** (distinct runs a credential starts) allows
//!   `(max - seen) / n` new members, and so does an **open-run set** (the
//!   runs a principal holds open) for new entries, `seen` being the highest
//!   of what this replica last saw and what the run ledger counts; a
//!   refresh of an open entry needs no share;
//! * a **delegated depth floor** is the run ledger's bound of it
//!   (`depth_floor`); a new binding is refused;
//! * a **cooldown** is this replica's own.
//!
//! Every share rounds down, so the replicas together admit at most the
//! headroom. The call's audit row says it was admitted so
//! (`pre_action_state.limits_store`: the mode and the replica count).

use super::UsageState;
use super::admission::{Admission, Dim, DimKind, Verdict};

/// Why a degraded admission could not be made: it is refused as
/// unavailable.
fn unknown_headroom(key: &str) -> redis::RedisError {
    redis::RedisError::from((
        redis::ErrorKind::IoError,
        "the limits store cannot be reached",
        format!(
            "no headroom is known on this replica for {key}: it was never seen on the shared counter, \
             and no read of the durable ledger knows it"
        ),
    ))
}

fn share(v: f64, n: u32) -> f64 {
    (v / n as f64).max(0.0)
}

impl UsageState {
    /// Admit `adm` on this replica's store, each limit divided by the live
    /// replicas. `Err` when the replica count or a counter's headroom is not
    /// known: the caller refuses.
    pub(super) fn admit_degraded(
        &self,
        adm: &Admission,
        now: i64,
    ) -> Result<Verdict, redis::RedisError> {
        let n = self.store.replicas().ok_or_else(|| {
            redis::RedisError::from((
                redis::ErrorKind::IoError,
                "the limits store cannot be reached",
                "the live replicas have not been counted yet".to_string(),
            ))
        })?;
        // A run's history is one shared order: no replica keeps a share of
        // it. A step an enforced policy applies to is refused; any other is
        // admitted unrecorded.
        let hist = adm
            .dims
            .iter()
            .position(|d| matches!(d.kind, DimKind::History { .. }));
        if let Some(i) = hist
            && let DimKind::History { spec, .. } = &adm.dims[i].kind
            && spec["enforced"].as_bool().unwrap_or(true)
        {
            return Ok(Verdict::Refused {
                dim: i,
                current: 0.0,
                retry_after_ms: 0,
                history: vec!["unavailable".into()],
            });
        }
        // A delegated depth floor is one shared state, never a replica's
        // own: a step that binds one cannot be admitted here.
        if let Some(d) = adm
            .dims
            .iter()
            .find(|d| matches!(d.kind, DimKind::DepthFloor { .. }))
        {
            return Err(redis::RedisError::from((
                redis::ErrorKind::IoError,
                "the limits store cannot be reached",
                format!(
                    "the delegated depth floor {} is shared state: no replica binds it on its own",
                    d.kind.key()
                ),
            )));
        }
        let run_ledger = self.store.run_ledger();
        let mut tx = self.mem.lock(now);
        let mut dims = Vec::with_capacity(adm.dims.len());
        for d in &adm.dims {
            let kind = match &d.kind {
                DimKind::History { .. } | DimKind::DepthFloor { .. } => continue,
                DimKind::Counter {
                    key,
                    limit,
                    ttl_secs,
                } => {
                    let limit = match limit {
                        None => None,
                        Some(l) => {
                            let base = match self.store.degraded_base.get(key).map(|b| *b) {
                                Some(b) => b,
                                None => {
                                    let seen = self
                                        .store
                                        .last_seen
                                        .get(key)
                                        .filter(|s| s.expires_ms > now)
                                        .map(|s| s.value.ceil() as i64);
                                    let local = tx.exists(key).then(|| tx.get_int(key));
                                    // The durable ledger's value: the base
                                    // of a counter never seen here (a quota
                                    // counter's usage ledger, a run counter's
                                    // run ledger).
                                    let ledger = self.store.ledger_base(key).or_else(|| {
                                        run_ledger.as_ref().and_then(|l| l.run_counter(key))
                                    });
                                    let base = match (seen, local, ledger) {
                                        (None, None, None) => return Err(unknown_headroom(key)),
                                        (s, l, g) => {
                                            s.unwrap_or(0).max(l.unwrap_or(0)).max(g.unwrap_or(0))
                                        }
                                    };
                                    tx.set_int(key, base, Some(*ttl_secs as i64 * 1000));
                                    self.store.degraded_base.insert(key.clone(), base);
                                    base
                                }
                            };
                            Some(base + share((*l - base) as f64, n).floor() as i64)
                        }
                    };
                    DimKind::Counter {
                        key: key.clone(),
                        limit,
                        ttl_secs: *ttl_secs,
                    }
                }
                DimKind::Bucket {
                    key,
                    capacity,
                    refill_per_sec,
                } => DimKind::Bucket {
                    key: key.clone(),
                    capacity: share(*capacity, n).floor(),
                    refill_per_sec: share(*refill_per_sec, n),
                },
                DimKind::Cooldown { key } => DimKind::Cooldown { key: key.clone() },
                DimKind::Slot { key, max } => DimKind::Slot {
                    key: key.clone(),
                    max: share(*max as f64, n).floor() as i64,
                },
                DimKind::Members {
                    key,
                    member,
                    max,
                    ttl_secs,
                } => {
                    let seen = self.set_base(key, now, || {
                        run_ledger.as_ref().and_then(|l| l.new_runs(key))
                    })?;
                    DimKind::Members {
                        key: key.clone(),
                        member: member.clone(),
                        max: share((*max - seen) as f64, n).floor() as i64,
                        ttl_secs: *ttl_secs,
                    }
                }
                // An open-run set is divided as a member set is: this
                // replica may add `(max - seen) / n` entries. A refresh adds
                // nothing and refuses nothing, so it needs no headroom.
                DimKind::Open {
                    key,
                    member,
                    max,
                    ttl_ms,
                    mode,
                } => {
                    let max = match mode {
                        super::admission::OpenMode::Refresh => *max,
                        super::admission::OpenMode::Enter => {
                            let seen = self.set_base(key, now, || {
                                run_ledger.as_ref().and_then(|l| l.open_runs(key))
                            })?;
                            share((*max - seen) as f64, n).floor() as i64
                        }
                    };
                    DimKind::Open {
                        key: key.clone(),
                        member: member.clone(),
                        max,
                        ttl_ms: *ttl_ms,
                        mode: *mode,
                    }
                }
            };
            dims.push(Dim {
                kind,
                measure: d.measure,
                cooldown_on_refuse: d.cooldown_on_refuse.clone(),
                // Its base is known, or it was refused above.
                founded: false,
            });
        }
        // The same admission (its hold, its shape), each dimension its share.
        let mut local = adm.clone();
        local.dims = dims;
        let mut verdict = super::admission::mem_admit(&mut tx, &local);
        drop(tx);
        if let Some(h) = hist {
            match &mut verdict {
                Verdict::Admitted {
                    observed, history, ..
                } => {
                    observed.insert(h.min(observed.len()), 0.0);
                    *history = vec!["unavailable".into()];
                }
                Verdict::Refused { dim, .. } if *dim >= h => *dim += 1,
                Verdict::Refused { .. } => {}
            }
        }
        if let Verdict::Admitted { .. } = verdict {
            if let Some(id) = &adm.hold_id {
                self.store.degraded_holds.insert(id.clone(), ());
            }
            crate::middleware::run_end::record_limits_store(serde_json::json!({
                "mode": self.store.mode().as_str(),
                "replicas": n,
            }));
        }
        Ok(verdict)
    }

    /// The members a set (new runs, open runs) held as this outage's
    /// degraded admissions base on it: the highest of what this replica last
    /// saw on the shared set and what the durable run ledger counts
    /// (`ledger`), kept for the rest of the outage. `Err` when neither is
    /// known: no headroom, refused.
    fn set_base(
        &self,
        key: &str,
        now: i64,
        ledger: impl FnOnce() -> Option<i64>,
    ) -> Result<i64, redis::RedisError> {
        if let Some(b) = self.store.degraded_base.get(key) {
            return Ok(*b);
        }
        let seen = self
            .store
            .last_seen
            .get(key)
            .filter(|s| s.expires_ms > now)
            .map(|s| s.value.ceil() as i64);
        let base = match (seen, ledger()) {
            (None, None) => return Err(unknown_headroom(key)),
            (s, l) => s.unwrap_or(0).max(l.unwrap_or(0)),
        };
        self.store.degraded_base.insert(key.to_string(), base);
        Ok(base)
    }

    /// A run's usage while this replica admits on its own store: each
    /// counter as this replica's own store holds it (its degraded base plus
    /// what it admitted here), else as the durable run ledger knows it; the
    /// run's clock from its first step in the ledger (or this replica's own
    /// start of it), with no pause subtracted (a run is never younger here
    /// than it is). `None` when the run is not known: no run ledger read
    /// completed, so its usage cannot be read.
    pub(super) fn degraded_run_usage(
        &self,
        tenant_id: &str,
        run_id: &str,
        start_clock: bool,
        now_ms: i64,
    ) -> Option<super::RunUsage> {
        let ledger = self.store.run_ledger()?;
        let key = |field: &str| UsageState::run_key(tenant_id, run_id, field);
        let mut tx = self.mem.lock(now_ms);
        let mut counter = |field: &str| -> Option<i64> {
            let k = key(field);
            if tx.exists(&k) {
                return Some(tx.get_int(&k));
            }
            let seen = self
                .store
                .last_seen
                .get(&k)
                .filter(|s| s.expires_ms > now_ms)
                .map(|s| s.value.ceil() as i64);
            Some(seen.unwrap_or(0).max(ledger.run_counter(&k)?))
        };
        let (calls, tokens, micros) = (counter("calls")?, counter("tokens")?, counter("cost")?);
        let t0_key = key("t0");
        if start_clock && !tx.exists(&t0_key) {
            tx.set_int(&t0_key, now_ms, Some(super::RUN_TTL_SECS as i64 * 1000));
        }
        let local = tx.exists(&t0_key).then(|| tx.get_int(&t0_key));
        let started = match (ledger.run_started_ms(tenant_id, run_id), local) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Some(super::RunUsage {
            calls,
            tokens,
            cost_usd: micros as f64 / 1_000_000.0,
            age_secs: started.map_or(0, |t0| (now_ms - t0).max(0) / 1000),
            started_ms: started.unwrap_or(0),
            paused_ms: 0,
        })
    }

    /// A hold this replica admitted on its own store.
    pub(super) fn is_degraded_hold(&self, hold_id: &str) -> bool {
        self.store.degraded_holds.contains_key(hold_id)
    }

    /// Remember the shared-store values an admission was decided against.
    pub(super) fn saw_admission(&self, adm: &Admission, verdict: &Verdict) {
        let observe = |i: usize, v: f64| match &adm.dims[i].kind {
            DimKind::Counter { key, ttl_secs, .. } | DimKind::Members { key, ttl_secs, .. } => {
                self.store.saw(key, v, *ttl_secs)
            }
            DimKind::Open { key, ttl_ms, .. } => {
                self.store.saw(key, v, (*ttl_ms / 1000).max(1) as u64)
            }
            _ => {}
        };
        match verdict {
            // What the counter holds now: what it held, and what this
            // admission reserved on it.
            Verdict::Admitted {
                observed,
                out_tokens,
                ..
            } => {
                for (i, v) in observed.iter().enumerate().take(adm.dims.len()) {
                    let d = &adm.dims[i];
                    let reserved = match &d.kind {
                        DimKind::Counter { .. } => {
                            let (base, per) = adm.shape.linear(d.measure, false);
                            ((base + per * *out_tokens as f64) - 1e-9).ceil().max(0.0)
                        }
                        // The member may have been new: counted, the
                        // conservative reading.
                        DimKind::Members { .. } => 1.0,
                        DimKind::Open {
                            mode: super::admission::OpenMode::Enter,
                            ..
                        } => 1.0,
                        _ => 0.0,
                    };
                    observe(i, *v + reserved);
                }
            }
            // A counter that was not there: nothing was seen.
            Verdict::Refused { current, .. } if *current < 0.0 => {}
            Verdict::Refused { dim, current, .. } if *dim < adm.dims.len() => {
                observe(*dim, *current)
            }
            Verdict::Refused { .. } => {}
        }
    }

    /// The live replicas were counted.
    pub fn record_replica_census(&self, live: u32) {
        self.store.record_census(live);
    }
}

#[cfg(test)]
mod tests {
    use super::super::admission::{Measure, Shape};
    use super::super::now_epoch_ms;
    use super::super::store::{WithoutRedis, deadline_error};
    use super::*;

    fn shape() -> Shape {
        Shape {
            in_tokens: 0,
            in_estimate: 0,
            out_tokens: 0,
            min_out: 0,
            choices: 1,
            in_micros_per_token: 0.0,
            out_micros_per_token: 0.0,
            flat_micros: 0,
        }
    }

    fn degraded(n: u32) -> UsageState {
        let s = UsageState::new(None).without_redis(WithoutRedis::DivideByReplicas);
        s.store.record_census(n);
        s.store.note_unreachable(&deadline_error());
        s
    }

    fn count(key: &str, limit: i64) -> Admission {
        Admission {
            hold_id: None,
            dims: vec![Dim::counter(key.into(), Some(limit), 3600, Measure::One)],
            shape: shape(),
        }
    }

    fn admitted(v: &Verdict) -> bool {
        matches!(v, Verdict::Admitted { .. })
    }

    #[test]
    fn a_counter_gets_its_share_of_the_headroom_last_seen() {
        let s = degraded(4);
        // Seen at 60 of 100: 40 left, 10 for each of four replicas.
        s.store.saw("q", 60.0, 3600);
        let now = now_epoch_ms();
        let ok = (0..20)
            .filter(|_| admitted(&s.admit_degraded(&count("q", 100), now).unwrap()))
            .count();
        assert_eq!(ok, 10);
    }

    #[test]
    fn a_counter_never_seen_is_refused_not_guessed() {
        let s = degraded(2);
        assert!(
            s.admit_degraded(&count("never", 100), now_epoch_ms())
                .is_err()
        );
    }

    /// A delegated depth binding is shared state: no replica admits one on
    /// its own, whatever headroom the rest of the admission has.
    #[test]
    fn a_depth_binding_is_refused_not_kept_per_replica() {
        let s = degraded(2);
        let mut adm = count("q", 100);
        s.store.saw("q", 0.0, 3600);
        assert!(admitted(&s.admit_degraded(&adm, now_epoch_ms()).unwrap()));
        adm.dims
            .push(Dim::depth_floor("t1", "agent:c", "r1", 3, 3600));
        assert!(s.admit_degraded(&adm, now_epoch_ms()).is_err());
    }

    #[test]
    fn no_census_no_share() {
        let s = UsageState::new(None).without_redis(WithoutRedis::DivideByReplicas);
        s.store.saw("q", 0.0, 3600);
        assert!(s.admit_degraded(&count("q", 100), now_epoch_ms()).is_err());
    }

    #[test]
    fn a_bucket_and_a_slot_are_divided_and_round_down() {
        let s = degraded(3);
        let now = now_epoch_ms();
        let bucket = Admission {
            hold_id: None,
            dims: vec![Dim::bucket("b".into(), 10.0, 0.0, Measure::One)],
            shape: shape(),
        };
        let ok = (0..10)
            .filter(|_| admitted(&s.admit_degraded(&bucket, now).unwrap()))
            .count();
        assert_eq!(ok, 3, "floor(10 / 3)");
        let slot = |id: &str| Admission {
            hold_id: Some(id.into()),
            dims: vec![Dim::slot("s".into(), 2)],
            shape: shape(),
        };
        assert!(
            !admitted(&s.admit_degraded(&slot("h1"), now).unwrap()),
            "floor(2 / 3) = 0 slots"
        );
    }

    use super::super::QuotaWindow;
    use super::super::store::LedgerBases;

    fn day_key(counter: &str) -> String {
        UsageState::usage_key_at(counter, QuotaWindow::Day, brutor_time::UtcDateTime::now())
    }

    fn admitted_of(s: &UsageState, adm: &Admission, tries: usize) -> usize {
        let now = now_epoch_ms();
        (0..tries)
            .filter(|_| admitted(&s.admit_degraded(adm, now).unwrap()))
            .count()
    }

    fn today_complete() -> Vec<(&'static str, i64)> {
        vec![("d", QuotaWindow::Day.index(brutor_time::UtcDateTime::now()))]
    }

    #[test]
    fn a_quota_counter_never_seen_starts_from_the_ledger() {
        let s = degraded(2);
        let key = day_key("cost:grp:g1");
        assert!(
            s.admit_degraded(&count(&key, 100), now_epoch_ms()).is_err(),
            "before any ledger read: refused"
        );
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 60)],
            complete: Vec::new(),
        });
        // 60 of 100 in the ledger: 40 left, 20 for each of two replicas.
        assert_eq!(admitted_of(&s, &count(&key, 100), 30), 20);
    }

    #[test]
    fn a_group_counter_a_complete_read_did_not_name_starts_at_zero() {
        let s = degraded(2);
        s.store.record_ledger(LedgerBases {
            values: Vec::new(),
            complete: today_complete(),
        });
        // No ledger row for the group today: 0 used, 50 for each replica.
        for family in ["req:grp:g2", "tok:grp:g2:mdl:m", "skx:grp:g2:skl:s"] {
            assert_eq!(
                admitted_of(&s, &count(&day_key(family), 100), 60),
                50,
                "{family}"
            );
        }
    }

    #[test]
    fn what_no_ledger_read_knows_is_refused() {
        let s = degraded(2);
        // An incomplete read: a counter it did not name is not known.
        s.store.record_ledger(LedgerBases {
            values: Vec::new(),
            complete: Vec::new(),
        });
        assert!(
            s.admit_degraded(&count(&day_key("req:grp:g3"), 100), now_epoch_ms())
                .is_err()
        );

        let s = degraded(2);
        s.store.record_ledger(LedgerBases {
            values: Vec::new(),
            complete: today_complete(),
        });
        let now = now_epoch_ms();
        for key in [
            // Counters read only where their limits are configured: a
            // complete read that did not name one says nothing of it.
            day_key("req:sub:g3"),
            day_key("cost:ten:t:mdl:m"),
            day_key("skx:sub:g3"),
            // The month the read did not cover.
            UsageState::usage_key_at(
                "req:grp:g3",
                QuotaWindow::Month,
                brutor_time::UtcDateTime::now(),
            ),
            // Yesterday's window.
            format!(
                "brutor:uq:d:req:grp:g3:{}",
                QuotaWindow::Day.index(brutor_time::UtcDateTime::now()) - 1
            ),
            // Not a quota counter: a run cap.
            "brutor:run:t:r:cost".to_string(),
        ] {
            assert!(s.admit_degraded(&count(&key, 100), now).is_err(), "{key}");
        }
    }

    #[test]
    fn the_highest_of_what_was_seen_and_the_ledger_is_the_base() {
        let s = degraded(1);
        let key = day_key("req:grp:g4");
        s.store.saw(&key, 70.0, 3600);
        // The ledger lags the shared counter: what was seen wins.
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 50)],
            complete: today_complete(),
        });
        assert_eq!(admitted_of(&s, &count(&key, 100), 50), 30);

        let s = degraded(1);
        let key = day_key("req:grp:g5");
        s.store.saw(&key, 20.0, 3600);
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 90)],
            complete: Vec::new(),
        });
        assert_eq!(admitted_of(&s, &count(&key, 100), 50), 10);
    }

    #[test]
    fn a_later_read_never_lowers_a_base_and_the_bases_end_with_the_outage() {
        let s = degraded(1);
        let key = day_key("req:grp:g6");
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 40)],
            complete: Vec::new(),
        });
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 10)],
            complete: Vec::new(),
        });
        assert_eq!(s.store.ledger_base(&key), Some(40));
        s.store.note_reachable();
        assert_eq!(s.store.ledger_base(&key), None);
        // A read that lands after the store answered again is dropped.
        s.store.record_ledger(LedgerBases {
            values: vec![(key.clone(), 40)],
            complete: today_complete(),
        });
        assert_eq!(s.store.ledger_base(&key), None);
    }

    #[test]
    fn a_read_is_claimed_once_while_degraded() {
        let s = degraded(2);
        assert!(s.store.claim_ledger_read());
        assert!(!s.store.claim_ledger_read(), "one read at a time");
        s.store.record_ledger(LedgerBases::default());
        assert!(
            !s.store.claim_ledger_read(),
            "not again within the read interval"
        );
        let reachable = UsageState::new(None).without_redis(WithoutRedis::DivideByReplicas);
        assert!(
            !reachable.store.claim_ledger_read(),
            "not degraded: no read"
        );
    }

    #[test]
    fn a_degraded_hold_is_known_as_one() {
        let s = degraded(1);
        s.store.saw("q", 0.0, 3600);
        let mut adm = count("q", 5);
        adm.hold_id = Some("h-deg".into());
        assert!(admitted(&s.admit_degraded(&adm, now_epoch_ms()).unwrap()));
        assert!(s.is_degraded_hold("h-deg"));
    }

    // -----------------------------------------------------------------
    // The run ledger: the base of a run's limits
    // -----------------------------------------------------------------

    use super::super::run_ledger::{
        PrincipalRuns, RunLedger, RunTotals, principal_key, run_prefix,
    };

    /// A complete read of the run ledger naming the run `r1` of `t1` at
    /// `calls` model calls, and the principal `api_key:k1` with `open` open
    /// runs and the starts `starts`.
    fn run_ledger(calls: i64, open: i64, starts: Vec<i64>, floor: u32) -> RunLedger {
        let mut l = RunLedger {
            since_ms: now_epoch_ms() - 86_400_000,
            ..Default::default()
        };
        l.runs.insert(
            run_prefix("t1", "r1"),
            RunTotals {
                calls,
                ..Default::default()
            },
        );
        l.principals.insert(
            principal_key("t1", "api_key:k1"),
            PrincipalRuns {
                starts_ms: starts,
                open,
                floor,
            },
        );
        l
    }

    fn run_calls(run: &str, limit: i64) -> Admission {
        count(&format!("brutor:run:t1:{run}:calls"), limit)
    }

    #[test]
    fn a_run_counter_never_seen_starts_from_the_run_ledger() {
        let s = degraded(2);
        assert!(
            s.admit_degraded(&run_calls("r1", 10), now_epoch_ms())
                .is_err(),
            "before any run ledger read: refused, never guessed"
        );
        s.store
            .record_run_ledger(Some(run_ledger(6, 0, Vec::new(), 0)));
        // 6 of 10 in the ledger: 4 left, 2 for each of two replicas.
        assert_eq!(admitted_of(&s, &run_calls("r1", 10), 10), 2);
        // A run the complete read does not name took no step: 0, 5 each.
        assert_eq!(admitted_of(&s, &run_calls("r-new", 10), 10), 5);
    }

    #[test]
    fn an_incomplete_run_ledger_read_knows_nothing() {
        let s = degraded(2);
        s.store
            .record_run_ledger(Some(run_ledger(6, 0, Vec::new(), 0)));
        s.store.record_run_ledger(None);
        assert!(
            s.admit_degraded(&run_calls("r-new", 10), now_epoch_ms())
                .is_err()
        );
        assert_eq!(s.degraded_floor("t1", "api_key:k1"), None);
    }

    /// Adversarial: one run's steps split across two replicas, each with its
    /// own store, cannot take more than the run's ceiling between them.
    #[test]
    fn a_run_split_across_replicas_cannot_exceed_its_ceiling() {
        for (used, limit, n) in [(6, 10, 2), (0, 10, 3), (9, 10, 2), (1, 100, 4)] {
            let replicas: Vec<UsageState> = (0..n).map(|_| degraded(n)).collect();
            for r in &replicas {
                r.store
                    .record_run_ledger(Some(run_ledger(used, 0, Vec::new(), 0)));
            }
            let admitted: usize = replicas
                .iter()
                .map(|r| admitted_of(r, &run_calls("r1", limit), limit as usize + 5))
                .sum();
            assert!(
                used + admitted as i64 <= limit,
                "{used} used + {admitted} admitted over {n} replicas exceeds {limit}"
            );
            assert_eq!(admitted as i64, n as i64 * ((limit - used) / n as i64));
        }
    }

    /// Adversarial: a replica that restarted (a new process, nothing seen)
    /// starts the run from its durable usage, not from 0, and a later read
    /// (one that also finds what this replica admitted in the outage) never
    /// gives it a share again.
    #[test]
    fn a_restart_or_a_later_read_does_not_reset_the_share() {
        let restarted = degraded(2);
        restarted
            .store
            .record_run_ledger(Some(run_ledger(6, 0, Vec::new(), 0)));
        assert_eq!(admitted_of(&restarted, &run_calls("r1", 10), 10), 2);
        // The next read finds the two admitted here in the ledger too.
        restarted
            .store
            .record_run_ledger(Some(run_ledger(8, 0, Vec::new(), 0)));
        assert_eq!(admitted_of(&restarted, &run_calls("r1", 10), 10), 0);
        // The bases end with the outage.
        restarted.store.note_reachable();
        assert!(restarted.store.run_ledger().is_none());
    }

    #[test]
    fn the_replica_count_divides_a_run_counter_as_every_counter() {
        // The count is read at each admission, as for every divided
        // counter: a replica that finds fewer replicas live takes the larger
        // share of the same base.
        let s = degraded(4);
        s.store
            .record_run_ledger(Some(run_ledger(2, 0, Vec::new(), 0)));
        assert_eq!(admitted_of(&s, &run_calls("r1", 10), 10), 2);
        s.store.record_census(2);
        assert_eq!(
            admitted_of(&s, &run_calls("r1", 10), 10),
            2,
            "4 of 8 in all"
        );
    }

    #[test]
    fn the_new_and_open_runs_of_a_principal_start_from_the_run_ledger() {
        let now = now_epoch_ms();
        let window = 3600;
        let idx = now / 1000 / window;
        let started = idx * window * 1000;
        let new_runs = |run: &str| Admission {
            hold_id: None,
            dims: vec![Dim::members(
                format!("brutor:runs:t1:api_key:k1:{window}:{idx}"),
                run.into(),
                10,
                window as u64 * 2,
            )],
            shape: shape(),
        };
        let open = |run: &str| Admission {
            hold_id: None,
            dims: vec![Dim::open(
                "brutor:openruns:t1:api_key:k1".into(),
                run.into(),
                10,
                86_400_000,
                super::super::admission::OpenMode::Enter,
            )],
            shape: shape(),
        };
        let s = degraded(2);
        assert!(s.admit_degraded(&new_runs("a"), now).is_err(), "no read");
        assert!(s.admit_degraded(&open("a"), now).is_err(), "no read");
        // 4 runs started this window and 6 open: (10 - 4) / 2 = 3 new runs,
        // (10 - 6) / 2 = 2 open.
        s.store
            .record_run_ledger(Some(run_ledger(0, 6, vec![started; 4], 0)));
        let ok = (0..6)
            .filter(|i| admitted(&s.admit_degraded(&new_runs(&format!("n{i}")), now).unwrap()))
            .count();
        assert_eq!(ok, 3);
        let ok = (0..6)
            .filter(|i| admitted(&s.admit_degraded(&open(&format!("o{i}")), now).unwrap()))
            .count();
        assert_eq!(ok, 2);
    }

    #[test]
    fn a_principal_the_read_does_not_name_has_no_runs_and_no_floor() {
        let s = degraded(2);
        assert_eq!(s.degraded_floor("t1", "agent:new"), None, "no read");
        s.store
            .record_run_ledger(Some(run_ledger(0, 0, Vec::new(), 3)));
        assert_eq!(s.degraded_floor("t1", "agent:new"), Some(0));
        assert_eq!(s.degraded_floor("t1", "api_key:k1"), Some(3));
        let reachable = UsageState::new(None).without_redis(WithoutRedis::DivideByReplicas);
        reachable
            .store
            .record_run_ledger(Some(run_ledger(0, 0, Vec::new(), 3)));
        assert_eq!(
            reachable.degraded_floor("t1", "api_key:k1"),
            None,
            "not degraded: the shared floor, never the ledger's"
        );
    }

    #[test]
    fn a_run_ledger_read_is_claimed_once_while_degraded() {
        let s = degraded(2);
        assert!(s.store.claim_run_ledger_read());
        assert!(!s.store.claim_run_ledger_read(), "one read at a time");
        s.store.record_run_ledger(None);
        assert!(
            !s.store.claim_run_ledger_read(),
            "not again within the interval"
        );
        assert!(
            s.store.claim_ledger_read(),
            "the quota ledger's read is claimed apart"
        );
        let reachable = UsageState::new(None).without_redis(WithoutRedis::DivideByReplicas);
        assert!(!reachable.store.claim_run_ledger_read());
    }

    #[test]
    fn a_runs_usage_reads_its_own_store_then_the_run_ledger() {
        let s = degraded(2);
        let now = now_epoch_ms();
        assert!(
            s.degraded_run_usage("t1", "r1", true, now).is_none(),
            "no read: the run's usage cannot be read"
        );
        let mut l = run_ledger(6, 0, Vec::new(), 0);
        l.runs.get_mut(&run_prefix("t1", "r1")).unwrap().started_ms = now - 90_000;
        s.store.record_run_ledger(Some(l));
        let u = s.degraded_run_usage("t1", "r1", true, now).unwrap();
        assert_eq!((u.calls, u.tokens), (6, 0));
        assert_eq!(
            u.age_secs, 90,
            "the clock of its first step, no pause subtracted"
        );
        // What this replica admitted on its share is what it reads next.
        assert_eq!(admitted_of(&s, &run_calls("r1", 10), 10), 2);
        assert_eq!(
            s.degraded_run_usage("t1", "r1", false, now).unwrap().calls,
            8
        );
        // A run the read does not name: nothing used, its clock starts here.
        let fresh = s.degraded_run_usage("t1", "r-new", true, now).unwrap();
        assert_eq!((fresh.calls, fresh.age_secs, fresh.started_ms), (0, 0, now));
    }
}

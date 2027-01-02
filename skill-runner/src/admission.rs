// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! How many requests run scripts at once: at most
//! `BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS` in all and
//! `BRUTOR_SKILL_RUNNER_MAX_CONCURRENT_RUNS_PER_TENANT` for one tenant, so
//! one tenant cannot take every slot. A request waits up to [`QUEUE_WAIT`]
//! for a slot, then is refused `503 runner_busy` (nothing ran; the Core
//! Gateway may send it again with a new token).
//!
//! The sandbox self-test takes a slot too ([`Admission::self_test_slot`]):
//! its probes start as many processes as a run may, so the runs and the
//! self-test together are never more than `max_concurrent_runs`, the number
//! the host's process limit is sized on (under gVisor every process of a
//! sandbox costs the host about two of its own, and gVisor stops when the
//! host refuses it one).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

/// The longest a request waits for a slot.
pub const QUEUE_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Admission {
    max_total: usize,
    max_per_tenant: usize,
    running: Mutex<Running>,
    freed: Notify,
    /// Told when a request finds every slot taken.
    wanted: Notify,
}

#[derive(Debug, Default)]
struct Running {
    total: usize,
    per_tenant: HashMap<String, usize>,
}

/// A slot, given back when dropped.
#[derive(Debug)]
pub struct Slot {
    admission: Arc<Admission>,
    /// The tenant whose run holds it; `None`: the self-test's.
    tenant: Option<String>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut r = self
            .admission
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        r.total -= 1;
        if let Some(tenant) = &self.tenant
            && let Some(n) = r.per_tenant.get_mut(tenant)
        {
            *n -= 1;
            if *n == 0 {
                r.per_tenant.remove(tenant);
            }
        }
        drop(r);
        self.admission.freed.notify_waiters();
    }
}

impl Admission {
    pub fn new(max_total: usize, max_per_tenant: usize) -> Self {
        Self {
            max_total: max_total.max(1),
            max_per_tenant: max_per_tenant.clamp(1, max_total.max(1)),
            running: Mutex::new(Running::default()),
            freed: Notify::new(),
            wanted: Notify::new(),
        }
    }

    fn try_take(self: &Arc<Self>, tenant: &str) -> Option<Slot> {
        let mut r = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let mine = r.per_tenant.get(tenant).copied().unwrap_or(0);
        if r.total >= self.max_total || mine >= self.max_per_tenant {
            return None;
        }
        r.total += 1;
        *r.per_tenant.entry(tenant.to_string()).or_insert(0) += 1;
        Some(Slot {
            admission: self.clone(),
            tenant: Some(tenant.to_string()),
        })
    }

    fn try_take_for_self_test(self: &Arc<Self>) -> Option<Slot> {
        let mut r = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if r.total >= self.max_total {
            return None;
        }
        r.total += 1;
        Some(Slot {
            admission: self.clone(),
            tenant: None,
        })
    }

    /// A slot for the sandbox self-test, counted with the runs (no tenant's):
    /// waits for one however long that takes, as the self-test must run.
    pub async fn self_test_slot(self: &Arc<Self>) -> Slot {
        loop {
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.try_take_for_self_test() {
                return slot;
            }
            freed.await;
        }
    }

    /// A slot for work of the runner's own that can wait (a scanner's
    /// check): only one that is free now, with none waiting for it.
    pub fn idle_slot(self: &Arc<Self>) -> Option<Slot> {
        self.try_take_for_self_test()
    }

    /// A request waits for what an idle slot's holder has.
    pub fn want(&self) {
        self.wanted.notify_waiters();
    }

    /// Ends at the next [`Admission::want`] after the first poll, also when
    /// a request finds every slot taken: whoever holds an idle slot gives it
    /// back then.
    pub async fn wanted(&self) {
        self.wanted.notified().await;
    }

    /// A slot for `tenant`, waiting at most `wait`; `None` when none freed
    /// up in time.
    pub async fn slot(self: &Arc<Self>, tenant: &str, wait: Duration) -> Option<Slot> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Registered before the check, so a slot freed in between wakes it.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.try_take(tenant) {
                return Some(slot);
            }
            if self.running() >= self.max_total {
                self.want();
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return None;
            }
        }
    }

    /// Slots in use (all tenants).
    pub fn running(&self) -> usize {
        self.running.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `f` is still pending after a poll.
    async fn pending(f: &mut (impl std::future::Future + Unpin)) -> bool {
        tokio::time::timeout(Duration::from_millis(1), f)
            .await
            .is_err()
    }

    /// Work of the runner's own takes only a free slot, and is told as soon
    /// as a request waits for one.
    #[tokio::test]
    async fn an_idle_slot_is_given_back_to_a_request_that_waits() {
        let a = Arc::new(Admission::new(1, 1));
        let idle = a.idle_slot().expect("a free slot");
        assert!(a.idle_slot().is_none());
        let holder = {
            let a = a.clone();
            tokio::spawn(async move {
                a.wanted().await;
                drop(idle);
            })
        };
        tokio::task::yield_now().await;
        let got = a.slot("t", Duration::from_secs(5)).await;
        assert!(got.is_some(), "the request ran");
        holder.await.unwrap();
        // A tenant at its own limit, with a slot free, wants none.
        let a = Arc::new(Admission::new(2, 1));
        let _mine = a.slot("t", Duration::ZERO).await.unwrap();
        let mut wanted = Box::pin(a.wanted());
        assert!(pending(&mut wanted).await);
        assert!(a.slot("t", Duration::from_millis(5)).await.is_none());
        assert!(pending(&mut wanted).await);
    }

    #[tokio::test]
    async fn one_tenant_cannot_take_every_slot() {
        let a = Arc::new(Admission::new(3, 2));
        let t1 = a.slot("t-1", Duration::ZERO).await.unwrap();
        let t2 = a.slot("t-1", Duration::ZERO).await.unwrap();
        assert!(
            a.slot("t-1", Duration::from_millis(20)).await.is_none(),
            "a third slot for the same tenant"
        );
        let other = a.slot("t-2", Duration::ZERO).await.unwrap();
        assert!(
            a.slot("t-3", Duration::from_millis(20)).await.is_none(),
            "all slots taken"
        );
        assert_eq!(a.running(), 3);
        drop((t2, other));
        assert_eq!(a.running(), 1);
        drop(t1);
        assert_eq!(a.running(), 0);
    }

    #[tokio::test]
    async fn the_self_test_takes_a_run_slot_of_its_own() {
        // Its probes start as many processes as a run may: it counts as one
        // run, so the runs and the self-test together never pass
        // max_concurrent_runs (the host's process budget is sized on it).
        let a = Arc::new(Admission::new(2, 2));
        let run = a.slot("t-1", Duration::ZERO).await.unwrap();
        let probe = a.self_test_slot().await;
        assert_eq!(a.running(), 2);
        assert!(
            a.slot("t-2", Duration::from_millis(20)).await.is_none(),
            "a run beside a run and the self-test"
        );
        drop(probe);
        let other = a.slot("t-2", Duration::ZERO).await.unwrap();
        // With every slot taken the self-test waits for one, however long.
        let waiting = {
            let a = a.clone();
            tokio::spawn(async move {
                let _probe = a.self_test_slot().await;
                a.running()
            })
        };
        tokio::time::sleep(QUEUE_WAIT.min(Duration::from_millis(100))).await;
        assert!(!waiting.is_finished(), "the self-test ran past every slot");
        drop(run);
        assert_eq!(waiting.await.unwrap(), 2);
        drop(other);
        assert_eq!(a.running(), 0);
    }

    #[tokio::test]
    async fn a_waiting_request_gets_the_slot_freed_for_it() {
        let a = Arc::new(Admission::new(1, 1));
        let held = a.slot("t-1", Duration::ZERO).await.unwrap();
        let waiter = {
            let a = a.clone();
            tokio::spawn(async move { a.slot("t-2", Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        assert!(waiter.await.unwrap());
    }
}

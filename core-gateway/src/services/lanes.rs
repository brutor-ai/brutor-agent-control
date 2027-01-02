// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Lanes: background work where one tenant's stuck job delays nobody else
//!
//! A worker that takes the oldest jobs of everybody and does them one after
//! the other makes every tenant wait for the slowest endpoint of any. Here
//! each tenant that has work gets a lane of its own ([`Lanes::drive`]): what
//! is slow in a lane is behind nobody but that tenant. A lane that is still
//! busy when the next tick comes is left to it, so a tick never waits.
//!
//! The lanes of all tenants together are bounded ([`Lanes::new`]), because the
//! process is. A tenant has at most as many as its share says, so it takes
//! many tenants with stuck work to fill them; a lane ends after its turn
//! ([`TURN`]) and whoever waits comes before it.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

/// How long a lane goes on taking jobs before it makes room. What it is doing
/// then it finishes.
pub const TURN: Duration = Duration::from_secs(30);

/// The lanes of one worker of this process.
#[derive(Clone)]
pub struct Lanes {
    worker: &'static str,
    places: Arc<Semaphore>,
    open: Arc<Mutex<HashMap<String, usize>>>,
}

/// A tenant's lane, until it is dropped.
struct Lane {
    open: Arc<Mutex<HashMap<String, usize>>>,
    tenant_id: String,
}

impl Drop for Lane {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.tenant_id) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.tenant_id);
            }
        }
    }
}

/// Counts a working lane down, a panic included.
struct Busy(&'static str);

impl Busy {
    fn new(worker: &'static str) -> Self {
        metrics::gauge!("brutor_worker_lanes", "worker" => worker).increment(1.0);
        Self(worker)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        metrics::gauge!("brutor_worker_lanes", "worker" => self.0).decrement(1.0);
    }
}

impl Lanes {
    /// `places`: how many lanes work at the same time, of all tenants
    /// together. `worker` names them in the metrics.
    pub fn new(worker: &'static str, places: usize) -> Self {
        Self {
            worker,
            places: Arc::new(Semaphore::new(places.max(1))),
            open: Arc::default(),
        }
    }

    /// The tenants with a lane now, and how many each has.
    pub fn open(&self) -> HashMap<String, usize> {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn enter(&self, tenant_id: &str, most: usize) -> Option<Lane> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.get(tenant_id).copied().unwrap_or(0) >= most {
            return None;
        }
        *open.entry(tenant_id.to_string()).or_default() += 1;
        Some(Lane {
            open: self.open.clone(),
            tenant_id: tenant_id.to_string(),
        })
    }

    /// See that `tenant_id` has up to `most` lanes, each taking one job after
    /// the other with `next` until it says that there is none (`false`) or its
    /// turn is over. Returns at once.
    pub fn drive<N, F>(&self, tenant_id: &str, most: usize, next: N)
    where
        N: Fn() -> F + Clone + Send + 'static,
        F: Future<Output = bool> + Send + 'static,
    {
        while let Some(lane) = self.enter(tenant_id, most) {
            let (places, next, worker) = (self.places.clone(), next.clone(), self.worker);
            tokio::spawn(async move {
                let _lane = lane;
                let Ok(_place) = places.acquire_owned().await else {
                    return;
                };
                let _busy = Busy::new(worker);
                let began = Instant::now();
                while next().await && began.elapsed() < TURN {}
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn until(what: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !what() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("in time");
    }

    #[tokio::test]
    async fn a_stuck_lane_is_behind_nobody_else_and_has_no_second_one() {
        let lanes = Lanes::new("test", 4);
        let taken = Arc::new(AtomicUsize::new(0));
        for _ in 0..25 {
            let taken = taken.clone();
            lanes.drive("a", 2, move || {
                let taken = taken.clone();
                async move {
                    taken.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<bool>().await
                }
            });
        }
        let done = Arc::new(AtomicUsize::new(0));
        let of_b = done.clone();
        lanes.drive("b", 1, move || {
            let of_b = of_b.clone();
            async move { of_b.fetch_add(1, Ordering::SeqCst) < 2 }
        });
        until(|| done.load(Ordering::SeqCst) == 3).await;
        until(|| !lanes.open().contains_key("b")).await;
        assert_eq!(taken.load(Ordering::SeqCst), 2);
        assert_eq!(lanes.open(), HashMap::from([("a".to_string(), 2)]));
    }

    #[tokio::test]
    async fn a_job_that_panics_gives_its_lane_back() {
        let lanes = Lanes::new("test", 1);
        lanes.drive("a", 1, || async { panic!("a job") });
        until(|| lanes.open().is_empty()).await;
        let done = Arc::new(AtomicUsize::new(0));
        let ran = done.clone();
        lanes.drive("a", 1, move || {
            ran.fetch_add(1, Ordering::SeqCst);
            async { false }
        });
        until(|| done.load(Ordering::SeqCst) == 1).await;
    }

    #[tokio::test]
    async fn no_share_no_lane() {
        let lanes = Lanes::new("test", 1);
        lanes.drive("a", 0, || async { panic!("nothing may run") });
        assert!(lanes.open().is_empty());
    }
}

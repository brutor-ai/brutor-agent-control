// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A bound on the audit rows one caller can make the gateway write
//!
//! Some rows are written on behalf of callers the gateway has not
//! identified yet: a refused token exchange, a credential exchange whose
//! request was dropped before it finished. A caller can produce those at any
//! rate, and a row each would let it grow the audit chain without limit. A
//! [`RowBound`] admits at most `per_caller` such rows for one caller (its
//! tenant and address) and `per_tenant` for one tenant in one window; past
//! that the event is counted, not written, and the next row written for that
//! caller states how many went unrecorded (`Admit::Write::unrecorded_before`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Whether a bounded row may be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Write it; `unrecorded_before` events of this caller went unrecorded
    /// since its previous row.
    Write { unrecorded_before: u64 },
    /// Count it only.
    Count,
}

/// The limits of one bound.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// What the rows record, for the operator's log lines.
    pub what: &'static str,
    pub window: Duration,
    /// The most rows for one caller (tenant and address) in one window.
    pub per_caller: usize,
    /// The most rows for one tenant in one window, whatever the addresses.
    pub per_tenant: usize,
    /// The most callers tracked at once; an event of a caller that does not
    /// fit is counted and not written.
    pub max_tracked: usize,
}

/// One caller's (or one tenant's) window.
#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    written: usize,
    unrecorded: u64,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            written: 0,
            unrecorded: 0,
        }
    }

    /// Start a new window when this one is over; what went unrecorded is
    /// carried to the next row.
    fn roll(&mut self, now: Instant, length: Duration) {
        if now.duration_since(self.started) >= length {
            self.started = now;
            self.written = 0;
        }
    }
}

#[derive(Default)]
struct Windows {
    callers: HashMap<(String, String), Window>,
    tenants: HashMap<String, Window>,
}

/// A row bound of this process: per caller (tenant and address) and per
/// tenant.
pub struct RowBound {
    limits: Limits,
    windows: Mutex<Windows>,
}

impl RowBound {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            windows: Mutex::new(Windows::default()),
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Admit one row of the caller `(tenant_id, client_ip)` at `now`.
    pub fn admit(&self, tenant_id: &str, client_ip: Option<&str>, now: Instant) -> Admit {
        let l = &self.limits;
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        let Windows { callers, tenants } = &mut *windows;
        let key = (
            tenant_id.to_owned(),
            client_ip.unwrap_or_default().to_owned(),
        );
        if !callers.contains_key(&key) && callers.len() >= l.max_tracked {
            // Forget the callers whose window is over and who owe no count.
            callers.retain(|_, w| now.duration_since(w.started) < l.window || w.unrecorded > 0);
            tenants.retain(|_, w| now.duration_since(w.started) < l.window || w.unrecorded > 0);
            if callers.len() >= l.max_tracked {
                tracing::error!(
                    tracked = callers.len(),
                    "{} not recorded: the tracking table is full",
                    l.what
                );
                return Admit::Count;
            }
        }
        let tenant = tenants
            .entry(key.0.clone())
            .or_insert_with(|| Window::new(now));
        tenant.roll(now, l.window);
        let window = callers.entry(key).or_insert_with(|| Window::new(now));
        window.roll(now, l.window);
        if window.written >= l.per_caller || tenant.written >= l.per_tenant {
            window.unrecorded += 1;
            if window.unrecorded == 1 {
                tracing::warn!(
                    %tenant_id,
                    client_ip = ?client_ip,
                    "{} past the row bound: counted, not written, until the window ends",
                    l.what
                );
            }
            return Admit::Count;
        }
        window.written += 1;
        tenant.written += 1;
        Admit::Write {
            unrecorded_before: std::mem::take(&mut window.unrecorded),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound(per_caller: usize, per_tenant: usize, max_tracked: usize) -> RowBound {
        RowBound::new(Limits {
            what: "test rows",
            window: Duration::from_secs(60),
            per_caller,
            per_tenant,
            max_tracked,
        })
    }

    #[test]
    fn a_caller_past_its_bound_is_counted_and_its_next_row_says_how_many() {
        let b = bound(2, 100, 10);
        let t0 = Instant::now();
        let ip = Some("10.0.0.1");
        assert_eq!(
            b.admit("t", ip, t0),
            Admit::Write {
                unrecorded_before: 0
            }
        );
        assert_eq!(
            b.admit("t", ip, t0),
            Admit::Write {
                unrecorded_before: 0
            }
        );
        assert_eq!(b.admit("t", ip, t0), Admit::Count);
        assert_eq!(b.admit("t", ip, t0), Admit::Count);
        // Another address of the tenant has its own window.
        assert_eq!(
            b.admit("t", Some("10.0.0.2"), t0),
            Admit::Write {
                unrecorded_before: 0
            }
        );
        let later = t0 + Duration::from_secs(61);
        assert_eq!(
            b.admit("t", ip, later),
            Admit::Write {
                unrecorded_before: 2
            }
        );
    }

    #[test]
    fn a_tenant_past_its_bound_is_counted_whatever_the_address() {
        let b = bound(10, 2, 10);
        let t0 = Instant::now();
        assert!(matches!(b.admit("t", Some("a"), t0), Admit::Write { .. }));
        assert!(matches!(b.admit("t", Some("b"), t0), Admit::Write { .. }));
        assert_eq!(b.admit("t", Some("c"), t0), Admit::Count);
        assert!(matches!(b.admit("u", Some("c"), t0), Admit::Write { .. }));
    }

    #[test]
    fn a_full_tracking_table_counts_a_new_caller() {
        let b = bound(10, 100, 1);
        let t0 = Instant::now();
        assert!(matches!(b.admit("t", Some("a"), t0), Admit::Write { .. }));
        assert_eq!(b.admit("t", Some("b"), t0), Admit::Count);
        // Once the first window is over, its caller is forgotten.
        let later = t0 + Duration::from_secs(61);
        assert!(matches!(
            b.admit("t", Some("b"), later),
            Admit::Write { .. }
        ));
    }
}

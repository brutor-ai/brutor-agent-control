// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whether each extension can serve (`/ready`, `/health`).
//!
//! An extension whose own machinery cannot run (a worker process that
//! cannot start, or has died) refuses what it judges, fail closed; a gateway
//! that still answers ready would keep receiving traffic it can only
//! refuse. The builder asks every extension for its check once its state is
//! installed ([`crate::builder::Extension::readiness`]) and keeps them here,
//! in composition order. `/ready` answers 503 with the reasons while any
//! check fails; `/health` reports each. A Community gateway holds none.

use std::sync::Arc;

use serde::Serialize;

/// One extension's readiness. Asked on every `/ready` and `/health`, so it
/// reads state the extension keeps current (an atomic, a flag its own
/// supervisor sets): it never blocks, waits on I/O or starts work.
pub trait Readiness: Send + Sync {
    /// `None` while the extension can serve; otherwise why it cannot, in
    /// words an operator reads (no secret, no request data).
    fn not_ready(&self) -> Option<String>;
}

/// What `/health` reports for one extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtensionStatus {
    pub ready: bool,
    pub reason: Option<String>,
}

/// The checks of a composition, by extension, in composition order.
#[derive(Clone, Default)]
pub struct ExtensionReadiness {
    checks: Vec<(&'static str, Arc<dyn Readiness>)>,
}

impl std::fmt::Debug for ExtensionReadiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.checks.iter().map(|(name, _)| name))
            .finish()
    }
}

impl ExtensionReadiness {
    /// Add `extension`'s check (the builder, once per extension).
    pub fn register(&mut self, extension: &'static str, check: Arc<dyn Readiness>) {
        self.checks.push((extension, check));
    }

    /// Each extension's status, in composition order.
    pub fn statuses(&self) -> Vec<(&'static str, ExtensionStatus)> {
        self.checks
            .iter()
            .map(|(name, check)| {
                let reason = check.not_ready();
                (
                    *name,
                    ExtensionStatus {
                        ready: reason.is_none(),
                        reason,
                    },
                )
            })
            .collect()
    }

    /// `None` when every extension can serve; otherwise each one that
    /// cannot, as `name: reason`, joined by `; `.
    pub fn not_ready(&self) -> Option<String> {
        let reasons: Vec<String> = self
            .statuses()
            .into_iter()
            .filter_map(|(name, s)| s.reason.map(|r| format!("{name}: {r}")))
            .collect();
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Flag(AtomicBool);
    impl Readiness for Flag {
        fn not_ready(&self) -> Option<String> {
            self.0.load(Ordering::Acquire).then(|| "down".to_owned())
        }
    }

    #[test]
    fn no_check_is_ready_and_every_failing_one_is_named_in_order() {
        let mut r = ExtensionReadiness::default();
        assert_eq!(r.not_ready(), None);
        let a = Arc::new(Flag(AtomicBool::new(false)));
        let b = Arc::new(Flag(AtomicBool::new(true)));
        let c = Arc::new(Flag(AtomicBool::new(true)));
        r.register("a", a.clone());
        r.register("b", b.clone());
        r.register("c", c.clone());
        assert_eq!(r.not_ready().as_deref(), Some("b: down; c: down"));
        b.0.store(false, Ordering::Release);
        c.0.store(false, Ordering::Release);
        assert_eq!(r.not_ready(), None);
        a.0.store(true, Ordering::Release);
        let statuses = r.statuses();
        assert_eq!(
            statuses[0],
            (
                "a",
                ExtensionStatus {
                    ready: false,
                    reason: Some("down".into())
                }
            )
        );
        assert!(statuses[1].1.ready && statuses[2].1.ready);
    }
}

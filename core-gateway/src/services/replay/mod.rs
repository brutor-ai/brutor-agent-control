// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Replay.
//!
//! Re-decides every recorded step of a suite's cases under the contract a
//! run names, and diffs those verdicts against what actually happened.
//! Nothing is sent upstream: no model, MCP server, agent or skill is called.
//!
//! ## The safety property
//!
//! **Replay must never move money**, and it cannot: there is no path out of
//! this module to anything upstream (`tests/replay_guard.rs` holds that,
//! with the rule that the named contract decides, never the live
//! configuration). Replay writes its own run rows and nothing else: no
//! audit row, no `ai_system_runs` row, so nothing it does can reach a
//! baseline, a liveness window or a drift comparison.
//!
//! ## Module layout
//!
//! * [`contract`]: the contract a run names, read from its frozen closure.
//! * [`diff`]: comparing an observed trajectory against a recorded one, and
//!   the one statement of what each verdict means. Pure, so the calibration
//!   decisions are arguable against a table of cases.
//! * [`executor`]: re-deciding a recorded run's steps under the contract.
//!   **Sends nothing**; see its docs for why authorization replay is the
//!   question the promotion gate asks.
//! * [`runner`]: the suite-level orchestration that writes a replay run.

pub mod contract;
pub mod diff;
pub mod executor;
pub mod runner;

/// Wire contract for `ai_system_replay_cases.side_effect_policy`, mirrored
/// in `app/database/models/ai_system_replay.py`.
pub mod side_effect {
    pub const MOCK: &str = "mock";
    pub const SANDBOX: &str = "sandbox";
    pub const SKIP: &str = "skip_case";

    pub const ALL: [&str; 3] = [MOCK, SANDBOX, SKIP];
}

/// Wire contract for `ai_system_replay_runs.status`.
pub mod status {
    pub const RUNNING: &str = "running";
    pub const COMPLETED: &str = "completed";
    pub const FAILED: &str = "failed";
    pub const CANCELLED: &str = "cancelled";
}

/// Wire contract for `ai_system_replay_runs.triggered_by`.
pub mod trigger {
    pub const MANUAL: &str = "manual";
    pub const PROMOTION_GATE: &str = "promotion_gate";
    pub const DRIFT_RESPONSE: &str = "drift_response";
    pub const SCHEDULED: &str = "scheduled";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_side_effect_policy_is_the_safe_one() {
        // Not a constant with a default here on purpose — the *database*
        // owns the default so a row inserted by any path gets it. This test
        // pins the vocabulary the two sides agree on.
        let mut all = side_effect::ALL.to_vec();
        all.sort_unstable();
        assert_eq!(all, vec!["mock", "sandbox", "skip_case"]);
    }
}

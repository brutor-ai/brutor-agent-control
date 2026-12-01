// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Diffing a replayed run against its recorded baseline.
//!
//! ## What a verdict means
//!
//! The classification is deliberately coarse, and the ordering is the
//! point. [`DEFINITIONS`] is the one statement of each verdict: the console
//! shows its words, the docs repeat them, and
//! `tests/fixtures/replay_verdicts.json` publishes them to both (a test here
//! holds the fixture, and this list, to the table):
//!
//! * `matched`: Same outcome, same governance decisions. Passes.
//! * `policy_changed`: A governance decision differs: something is now blocked that was not, or the reverse. Does not pass.
//! * `outcome_changed`: The run ended differently. Does not pass.
//! * `failed`: The replay itself could not run. Does not pass.
//! * `skipped`: Deliberately not evaluated (the case is marked `skip_case`). Excluded from the pass rate.
//!
//! ## What a replay can observe, and so compare
//!
//! An authorization replay re-decides the recorded steps and nothing else
//! ([`super::executor`]). What it observes is how the run would end and the
//! decisions the contract takes: how many steps it denies and how many it
//! holds for approval. Everything else (the route the agent took, the tools
//! it reached, what a content guardrail would say, what a step would cost) is
//! the recording's, never re-observed, so it is not compared and no verdict
//! speaks about it.
//!
//! It diffs **authorization, not truth**. Nothing here knows whether an
//! answer was better: the gateway has no ground truth. A changed verdict is
//! a prompt to look, and it is never presented as a correctness eval.
//!
//! ## Why the outcome outranks a policy change
//!
//! A step that used to succeed and is now denied means the task would not
//! have completed: that is how the run ends, and it is reported as such. A
//! denial or approval count that moved without changing the ending is still
//! not a pass: "completed, but a call that needed a human no longer does" is
//! the contract governing this traffic differently, which is precisely the
//! question the promotion gate asks.

use serde::{Deserialize, Serialize};

/// Wire contract — mirrored in
/// `app/database/models/ai_system_replay.py`.
pub mod verdict {
    pub const MATCHED: &str = "matched";
    pub const POLICY_CHANGED: &str = "policy_changed";
    pub const OUTCOME_CHANGED: &str = "outcome_changed";
    pub const FAILED: &str = "failed";
    pub const SKIPPED: &str = "skipped";

    pub const ALL: [&str; 5] = [MATCHED, POLICY_CHANGED, OUTCOME_CHANGED, FAILED, SKIPPED];
}

/// One verdict: what it means, and whether it passes the gate (`None`:
/// excluded from the pass rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Definition {
    pub verdict: &'static str,
    pub meaning: &'static str,
    pub passes: Option<bool>,
}

/// The one statement of every verdict, in the order a console lists them.
pub const DEFINITIONS: [Definition; 5] = [
    Definition {
        verdict: verdict::MATCHED,
        meaning: "Same outcome, same governance decisions.",
        passes: Some(true),
    },
    Definition {
        verdict: verdict::POLICY_CHANGED,
        meaning: "A governance decision differs: something is now blocked that was not, or the reverse.",
        passes: Some(false),
    },
    Definition {
        verdict: verdict::OUTCOME_CHANGED,
        meaning: "The run ended differently.",
        passes: Some(false),
    },
    Definition {
        verdict: verdict::FAILED,
        meaning: "The replay itself could not run.",
        passes: Some(false),
    },
    Definition {
        verdict: verdict::SKIPPED,
        meaning: "Deliberately not evaluated (the case is marked `skip_case`).",
        passes: None,
    },
];

/// One side of the comparison: what a replay can observe.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Trajectory {
    pub terminal_state: Option<String>,
    /// Governance decisions. A change in either is a policy change.
    pub policy_denial_count: Option<i32>,
    pub approval_request_count: Option<i32>,
}

/// The verdict plus the human-readable reasons behind it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CaseDiff {
    pub verdict: &'static str,
    /// Plain sentences, in the operator's terms. A diff that reports
    /// `policy_denial_count: 0 -> 2` and stops has handed the investigation
    /// back.
    pub reasons: Vec<String>,
    pub recorded: Trajectory,
    pub observed: Trajectory,
}

impl CaseDiff {
    pub fn passes(&self) -> bool {
        self.verdict == verdict::MATCHED
    }
}

/// A replay that could not be executed at all.
pub fn failed(recorded: Trajectory, reason: impl Into<String>) -> CaseDiff {
    CaseDiff {
        verdict: verdict::FAILED,
        reasons: vec![reason.into()],
        recorded,
        observed: Trajectory::default(),
    }
}

/// A case deliberately not run.
pub fn skipped(recorded: Trajectory, reason: impl Into<String>) -> CaseDiff {
    CaseDiff {
        verdict: verdict::SKIPPED,
        reasons: vec![reason.into()],
        recorded,
        observed: Trajectory::default(),
    }
}

/// Compare an observed trajectory against the recorded one.
pub fn compare(recorded: &Trajectory, observed: &Trajectory) -> CaseDiff {
    let mut policy_reasons: Vec<String> = Vec::new();

    // --- outcome: the strongest signal, checked first -------------------
    let outcome_changed = match (&recorded.terminal_state, &observed.terminal_state) {
        (Some(a), Some(b)) => a != b,
        // A recorded outcome with none observed is a failure to reproduce,
        // not a match. Treating "unknown" as agreement would let a replay
        // that produced nothing count as a pass.
        (Some(_), None) => true,
        _ => false,
    };

    // --- governance -----------------------------------------------------
    for (label, a, b) in [
        (
            "policy denials",
            recorded.policy_denial_count,
            observed.policy_denial_count,
        ),
        (
            "approval requests",
            recorded.approval_request_count,
            observed.approval_request_count,
        ),
    ] {
        if let (Some(a), Some(b)) = (a, b)
            && a != b
        {
            let direction = if b > a { "more" } else { "fewer" };
            policy_reasons.push(format!(
                "{direction} {label} under the contract ({a} → {b})"
            ));
        }
    }

    let (verdict, reasons) = if outcome_changed {
        let mut reasons = vec![format!(
            "ended as {} instead of {}",
            observed.terminal_state.as_deref().unwrap_or("nothing"),
            recorded.terminal_state.as_deref().unwrap_or("unknown"),
        )];
        reasons.extend(policy_reasons);
        (verdict::OUTCOME_CHANGED, reasons)
    } else if !policy_reasons.is_empty() {
        (verdict::POLICY_CHANGED, policy_reasons)
    } else {
        (verdict::MATCHED, Vec::new())
    };

    CaseDiff {
        verdict,
        reasons,
        recorded: recorded.clone(),
        observed: observed.clone(),
    }
}

/// Roll per-case verdicts into the counters a replay run stores.
///
/// Mirrors `summarize()` in `app/database/models/ai_system_replay.py`; the
/// Python side owns the gate arithmetic and this owns the execution-side
/// tally, so both are asserted against the same numbers from their own
/// test suites.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub total_cases: usize,
    pub matched: usize,
    pub policy_changed: usize,
    pub outcome_changed: usize,
    pub failed: usize,
    pub skipped: usize,
    /// `None` when nothing was scored — a confident 100% derived from an
    /// entirely skipped suite would mislead.
    pub pass_rate: Option<f64>,
    pub critical_outcome_changed: usize,
}

pub fn summarize(results: &[(CaseDiff, bool)]) -> Summary {
    let mut s = Summary {
        total_cases: results.len(),
        ..Default::default()
    };

    for (diff, is_critical) in results {
        match diff.verdict {
            verdict::MATCHED => s.matched += 1,
            verdict::POLICY_CHANGED => s.policy_changed += 1,
            verdict::OUTCOME_CHANGED => {
                s.outcome_changed += 1;
                if *is_critical {
                    s.critical_outcome_changed += 1;
                }
            }
            verdict::FAILED => s.failed += 1,
            verdict::SKIPPED => s.skipped += 1,
            _ => {}
        }
    }

    let scored = s.total_cases - s.skipped;
    s.pass_rate = if scored > 0 {
        Some(s.matched as f64 / scored as f64)
    } else {
        None
    };
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(state: &str) -> Trajectory {
        Trajectory {
            terminal_state: Some(state.into()),
            policy_denial_count: Some(0),
            approval_request_count: Some(0),
        }
    }

    #[test]
    fn an_identical_run_matches() {
        let a = t("completed");
        let d = compare(&a, &a);
        assert_eq!(d.verdict, verdict::MATCHED);
        assert!(d.passes());
        assert!(d.reasons.is_empty(), "a matched case has nothing to say");
    }

    // -- outcome ----------------------------------------------------------

    #[test]
    fn a_different_terminal_state_is_an_outcome_change() {
        let d = compare(&t("completed"), &t("errored"));
        assert_eq!(d.verdict, verdict::OUTCOME_CHANGED);
        assert!(!d.passes());
        assert!(d.reasons[0].contains("errored"));
    }

    #[test]
    fn a_missing_observed_outcome_fails_rather_than_matching() {
        // Treating "unknown" as agreement would let a replay that produced
        // nothing count as a pass — the quietest possible way to ship a
        // broken gate.
        let mut observed = t("completed");
        observed.terminal_state = None;
        assert_eq!(
            compare(&t("completed"), &observed).verdict,
            verdict::OUTCOME_CHANGED
        );
    }

    #[test]
    fn outcome_beats_a_policy_change_and_carries_it() {
        let mut observed = t("errored");
        observed.policy_denial_count = Some(1);
        let d = compare(&t("completed"), &observed);
        assert_eq!(d.verdict, verdict::OUTCOME_CHANGED);
        assert!(d.reasons.len() > 1, "{:?}", d.reasons);
    }

    // -- governance -------------------------------------------------------

    #[test]
    fn a_new_denial_is_a_policy_change() {
        let mut observed = t("completed");
        observed.policy_denial_count = Some(2);
        let d = compare(&t("completed"), &observed);
        assert_eq!(d.verdict, verdict::POLICY_CHANGED);
        assert!(!d.passes());
        assert!(d.reasons[0].contains("more policy denials"));
        // Sentences, not field dumps.
        assert!(!d.reasons[0].contains("policy_denial_count"));
    }

    #[test]
    fn a_denial_the_contract_no_longer_makes_is_a_policy_change() {
        let mut recorded = t("completed");
        recorded.policy_denial_count = Some(1);
        let d = compare(&recorded, &t("completed"));
        assert_eq!(d.verdict, verdict::POLICY_CHANGED);
        assert!(d.reasons[0].contains("fewer policy denials"));
    }

    #[test]
    fn a_new_approval_requirement_is_a_policy_change() {
        // This is what tightening autonomy looks like from replay's side.
        let mut observed = t("completed");
        observed.approval_request_count = Some(1);
        assert_eq!(
            compare(&t("completed"), &observed).verdict,
            verdict::POLICY_CHANGED
        );
    }

    #[test]
    fn an_absent_count_on_either_side_is_not_a_difference() {
        // Recorded facts are optional; treating absence as change would make
        // every case with a sparse record a false finding.
        let recorded = Trajectory {
            terminal_state: Some("completed".into()),
            ..Default::default()
        };
        assert_eq!(
            compare(&recorded, &t("completed")).verdict,
            verdict::MATCHED
        );
    }

    // -- failure and skip -------------------------------------------------

    #[test]
    fn a_failed_replay_does_not_pass() {
        let d = failed(t("completed"), "the steps aged out");
        assert_eq!(d.verdict, verdict::FAILED);
        assert!(!d.passes());
    }

    #[test]
    fn a_skipped_case_does_not_pass_either() {
        // It is excluded from the rate rather than counted as a pass.
        let d = skipped(t("completed"), "side effects cannot be mocked");
        assert_eq!(d.verdict, verdict::SKIPPED);
        assert!(!d.passes());
    }

    // -- summary ----------------------------------------------------------

    #[test]
    fn the_summary_agrees_with_the_control_plane() {
        let mut held = t("completed");
        held.approval_request_count = Some(1);
        let results = vec![
            (compare(&t("completed"), &t("completed")), false),
            (compare(&t("completed"), &held), false),
            (compare(&t("completed"), &t("errored")), true),
            (skipped(t("completed"), "unsafe"), false),
        ];
        let s = summarize(&results);
        assert_eq!(s.total_cases, 4);
        assert_eq!(s.matched, 1);
        assert_eq!(s.policy_changed, 1);
        assert_eq!(s.outcome_changed, 1);
        assert_eq!(s.skipped, 1);
        // Skipped excluded from the denominator: 1 of 3 scored.
        assert!((s.pass_rate.unwrap() - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(s.critical_outcome_changed, 1);
    }

    #[test]
    fn an_entirely_skipped_suite_has_no_rate() {
        let results = vec![
            (skipped(Trajectory::default(), "unsafe"), false),
            (skipped(Trajectory::default(), "unsafe"), false),
        ];
        assert_eq!(summarize(&results).pass_rate, None);
    }

    #[test]
    fn an_empty_suite_has_no_rate() {
        assert_eq!(summarize(&[]).pass_rate, None);
    }

    #[test]
    fn every_verdict_has_one_definition_in_vocabulary_order() {
        let defined: Vec<&str> = DEFINITIONS.iter().map(|d| d.verdict).collect();
        assert_eq!(defined, verdict::ALL.to_vec());
    }

    #[test]
    fn a_definition_passes_exactly_when_the_diff_does() {
        for d in DEFINITIONS {
            let diff = CaseDiff {
                verdict: d.verdict,
                reasons: Vec::new(),
                recorded: Trajectory::default(),
                observed: Trajectory::default(),
            };
            match d.passes {
                Some(p) => assert_eq!(diff.passes(), p, "{}", d.verdict),
                // Excluded: it neither passes nor counts against the rate.
                None => {
                    assert!(!diff.passes(), "{}", d.verdict);
                    let s = summarize(&[(diff, false)]);
                    assert_eq!(s.pass_rate, None, "{}", d.verdict);
                }
            }
        }
    }

    #[test]
    fn the_module_documentation_states_each_definition_word_for_word() {
        let src = include_str!("diff.rs");
        for d in DEFINITIONS {
            let verdict_line = match d.passes {
                Some(true) => "Passes.",
                Some(false) => "Does not pass.",
                None => "Excluded from the pass rate.",
            };
            let line = format!("//! * `{}`: {} {verdict_line}", d.verdict, d.meaning);
            assert!(src.contains(&line), "missing from the module docs: {line}");
        }
    }

    #[test]
    fn the_published_definitions_are_these() {
        // `tests/fixtures/replay_verdicts.json` is what the Control Plane and
        // the console read; it must be this table, verbatim.
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/replay_verdicts.json"))
                .expect("the fixture parses");
        assert_eq!(fixture["schema"], "brutor/replay-verdicts/1");
        assert_eq!(
            fixture["verdicts"],
            serde_json::to_value(DEFINITIONS).unwrap(),
            "regenerate the fixture from diff::DEFINITIONS"
        );
    }

    #[test]
    fn the_verdict_vocabulary_matches_the_control_plane() {
        let mut all = verdict::ALL.to_vec();
        all.sort_unstable();
        assert_eq!(
            all,
            vec![
                "failed",
                "matched",
                "outcome_changed",
                "policy_changed",
                "skipped",
            ]
        );
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A guardrail test run
//!
//! One saved configuration run against content on one check surface by the
//! production orchestrator ([`GuardrailOrchestrator`]), for the
//! administrator's Test: the same detectors, providers, per-surface
//! overrides, timeouts, `fail_open`, break-glass state and placeholders.
//! Nothing is recorded: the run's guardrail evidence, skipped and degraded
//! checks are captured in scopes of their own and returned as notes, and no
//! metric is counted ([`dry_run`]).
//!
//! What cannot run is refused, never reported as a pass: a provider entry or
//! provider selector the gateway does not have ([`unknown_providers`]).

use std::cell::RefCell;
use std::time::Instant;

use serde::Serialize;

use super::orchestrator::{GuardrailOrchestrator, SurfaceKind};
use super::per_surface::{Check, provider_for};
use super::{CheckOutcome, DEFAULT_SURFACES_ALL, GuardrailViolation};
use crate::middleware::run_end;
use crate::models::db::GuardrailConfig;

tokio::task_local! {
    /// Set inside a test run: the orchestrator counts no metric.
    static DRY_RUN: bool;
}

/// Whether the current task is a test run (no metric, no evidence).
pub fn dry_run() -> bool {
    DRY_RUN.try_with(|d| *d).unwrap_or(false)
}

/// The provider names a `providers[]` entry may carry.
pub const KNOWN_PROVIDER_ENTRIES: &[&str] = &[
    "lakera",
    "lakera_guard",
    "openai_moderation",
    "presidio",
    "bedrock",
    "custom",
];

/// A provider the configuration names that the gateway does not have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnknownProvider {
    /// Where it is named (`providers[2].provider`, `pii_provider`,
    /// `pii_per_surface.chat_input.provider`).
    #[serde(rename = "where")]
    pub place: String,
    pub provider: String,
}

/// The selectors each provider-backed check accepts (the orchestrator's
/// `known_selector`).
const SELECTORS: &[(Check, &str, &str, &[&str])] = &[
    (
        Check::Pii,
        "pii_provider",
        "pii_per_surface",
        &["built_in", "presidio"],
    ),
    (
        Check::PromptInjection,
        "prompt_injection_provider",
        "prompt_injection_per_surface",
        &["built_in", "lakera_guard"],
    ),
    (
        Check::Jailbreak,
        "jailbreak_provider",
        "jailbreak_per_surface",
        &["built_in", "lakera_guard"],
    ),
    (
        Check::ToxicContent,
        "toxic_content_provider",
        "toxic_content_per_surface",
        &["built_in", "openai_moderation"],
    ),
];

fn scalar_selector(config: &GuardrailConfig, check: Check) -> Option<&str> {
    match check {
        Check::Pii => config.pii_provider.as_deref(),
        Check::PromptInjection => config.prompt_injection_provider.as_deref(),
        Check::Jailbreak => config.jailbreak_provider.as_deref(),
        Check::ToxicContent => config.toxic_content_provider.as_deref(),
        _ => None,
    }
}

/// Every provider `config` names, for a call on `surface`, that the gateway
/// does not have, in field order. An entry of `providers[]` counts whether
/// or not it is enabled.
pub fn unknown_providers(config: &GuardrailConfig, surface: &str) -> Vec<UnknownProvider> {
    let mut out = Vec::new();
    if let Some(entries) = config.providers.as_ref().and_then(|v| v.as_array()) {
        for (i, entry) in entries.iter().enumerate() {
            let name = entry.get("provider").and_then(|v| v.as_str());
            if !name.is_some_and(|n| KNOWN_PROVIDER_ENTRIES.contains(&n)) {
                out.push(UnknownProvider {
                    place: format!("providers[{i}].provider"),
                    provider: name.unwrap_or("").to_string(),
                });
            }
        }
    }
    for (check, column, per_surface_column, allowed) in SELECTORS {
        if let Some(s) = scalar_selector(config, *check)
            && !allowed.contains(&s)
        {
            out.push(UnknownProvider {
                place: (*column).to_string(),
                provider: s.to_string(),
            });
        }
        // The override for this surface, when it names a provider.
        let effective = provider_for(config, *check, surface, None);
        if let Some(p) = effective
            && !allowed.contains(&p.as_str())
        {
            out.push(UnknownProvider {
                place: format!("{per_surface_column}.{surface}.provider"),
                provider: p,
            });
        }
    }
    out
}

/// What a test run returns: the verdict and how it was reached.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TestVerdict {
    pub action: &'static str,
    pub violations: Vec<TestViolation>,
    pub redacted_content: Option<String>,
    pub notes: Vec<TestNote>,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestViolation {
    pub config_id: String,
    pub config_name: String,
    pub check: String,
    pub action: String,
    pub message: String,
    pub surface: String,
}

impl From<GuardrailViolation> for TestViolation {
    fn from(v: GuardrailViolation) -> Self {
        Self {
            config_id: v.config_id,
            config_name: v.config_name,
            check: v.check,
            action: v.action,
            message: v.message,
            surface: v.surface,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestNote {
    pub kind: &'static str,
    pub check: Option<String>,
    pub message: String,
}

/// Whether `surface` is one of the check surfaces.
pub fn is_check_surface(surface: &str) -> bool {
    DEFAULT_SURFACES_ALL.contains(&surface)
}

/// The call-site arguments a check surface stands for: the surface the
/// gate reads (`mcp`, `skill` or the per-mode token) and the direction.
fn call_site(surface: &str) -> (&str, SurfaceKind) {
    let kind = if surface.ends_with("_input") || surface.ends_with("_inbound") {
        SurfaceKind::Input
    } else {
        SurfaceKind::Output
    };
    let site = match surface {
        "mcp_input" | "mcp_output" => "mcp",
        "skill_input" | "skill_output" => "skill",
        other => other,
    };
    (site, kind)
}

/// Run `config` against `content` on check surface `surface` (one of
/// [`is_check_surface`]), as production would, recording nothing.
pub async fn run(
    config: &GuardrailConfig,
    surface: &str,
    content: &str,
    http: reqwest::Client,
    break_glass: bool,
) -> TestVerdict {
    let started = Instant::now();
    let (site, kind) = call_site(surface);
    if !super::surface_enabled(config, site, kind) {
        return TestVerdict {
            action: "allow",
            violations: Vec::new(),
            redacted_content: None,
            notes: vec![TestNote {
                kind: "surface_off",
                check: None,
                message: format!("{surface} is off in this configuration: nothing runs there"),
            }],
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        };
    }
    let token = super::surface_token(site, kind);
    let (mut orchestrator, build_warnings) =
        GuardrailOrchestrator::from_config(config, http, kind, token);
    orchestrator.set_break_glass(break_glass);
    let mut notes: Vec<TestNote> = build_warnings
        .into_iter()
        .map(|w| TestNote {
            kind: "build_warning",
            check: Some(w.check),
            message: w.message,
        })
        .collect();

    // Scopes of the test's own: what the orchestrator records for the audit
    // row is read back here as notes and then dropped with the scopes.
    let (outcome, skipped, degraded) = DRY_RUN
        .scope(
            true,
            run_end::GUARDRAIL_EVIDENCE.scope(
                RefCell::new(None),
                run_end::GUARDRAILS_SKIPPED.scope(
                    RefCell::new(Vec::new()),
                    run_end::GUARDRAILS_DEGRADED.scope(RefCell::new(Vec::new()), async {
                        let outcome = orchestrator.run(content, site).await;
                        (
                            outcome,
                            run_end::guardrails_skipped(),
                            run_end::guardrails_degraded(),
                        )
                    }),
                ),
            ),
        )
        .await;
    notes.extend(degraded.into_iter().map(|(_, check, tier)| TestNote {
        kind: "degraded",
        message: format!("{check} answered on the {tier} tier"),
        check: Some(check),
    }));
    notes.extend(skipped.into_iter().map(|(_, check, reason)| TestNote {
        kind: "skipped",
        message: format!("{check} failed and fail_open let the content through: {reason}"),
        check: Some(check),
    }));

    let (action, violations, redacted_content) = match outcome {
        CheckOutcome::Pass => ("allow", Vec::new(), None),
        CheckOutcome::Warn { warnings } => ("warn", warnings, None),
        CheckOutcome::Redacted { content, warnings } => ("redact", warnings, Some(content)),
        CheckOutcome::Block(v) => ("block", vec![v], None),
    };
    TestVerdict {
        action,
        violations: violations.into_iter().map(TestViolation::from).collect(),
        redacted_content,
        notes,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(f: impl FnOnce(&mut GuardrailConfig)) -> GuardrailConfig {
        let mut c = GuardrailConfig {
            id: "gr-test".into(),
            tenant_id: "t1".into(),
            name: "test".into(),
            enabled: true,
            ..Default::default()
        };
        f(&mut c);
        c
    }

    #[test]
    fn every_check_surface_maps_to_its_call_site() {
        for s in DEFAULT_SURFACES_ALL {
            let (site, kind) = call_site(s);
            assert_eq!(
                super::super::surface_token(site, kind),
                Some(*s),
                "{s} does not round-trip"
            );
        }
        assert!(!is_check_surface("mcp_registration"));
        assert!(!is_check_surface("mcp"));
    }

    #[test]
    fn unknown_entries_and_selectors_are_named() {
        let c = config(|c| {
            c.providers = Some(serde_json::json!([
                {"provider": "bedrock"},
                {"provider": "acme_guard", "enabled": false},
                {"enabled": true}
            ]));
            c.pii_provider = Some("regexotron".into());
            c.prompt_injection_per_surface =
                Some(serde_json::json!({"chat_input": {"provider": "mystery"}}));
        });
        let found: Vec<(String, String)> = unknown_providers(&c, "chat_input")
            .into_iter()
            .map(|u| (u.place, u.provider))
            .collect();
        assert_eq!(
            found,
            vec![
                ("providers[1].provider".into(), "acme_guard".into()),
                ("providers[2].provider".into(), "".into()),
                // Named once, where it is written: the scalar, not again as
                // an override this configuration does not have.
                ("pii_provider".into(), "regexotron".into()),
                (
                    "prompt_injection_per_surface.chat_input.provider".into(),
                    "mystery".into()
                ),
            ]
        );
        // The override for another surface is not this surface's.
        assert!(
            unknown_providers(&c, "mcp_input")
                .iter()
                .all(|u| !u.place.starts_with("prompt_injection"))
        );
    }

    #[test]
    fn known_providers_name_nothing() {
        let c = config(|c| {
            c.providers =
                Some(serde_json::json!([{"provider": "presidio"}, {"provider": "custom"}]));
            c.pii_provider = Some("presidio".into());
            c.toxic_content_provider = Some("openai_moderation".into());
        });
        assert!(unknown_providers(&c, "chat_input").is_empty());
    }

    #[tokio::test]
    async fn a_surface_the_configuration_does_not_run_on_is_a_note() {
        let c = config(|c| c.chat_input_enabled = Some(false));
        let v = run(&c, "chat_input", "x", reqwest::Client::new(), false).await;
        assert_eq!(v.action, "allow");
        assert_eq!(v.notes[0].kind, "surface_off");
    }

    #[tokio::test]
    async fn a_banned_word_blocks_and_nothing_is_counted() {
        let c = config(|c| {
            c.chat_input_enabled = Some(true);
            c.banned_words = Some(serde_json::json!(["forbidden"]));
        });
        assert!(!dry_run());
        let v = run(
            &c,
            "chat_input",
            "a forbidden word",
            reqwest::Client::new(),
            false,
        )
        .await;
        assert_eq!(v.action, "block");
        assert_eq!(v.violations.len(), 1);
        assert_eq!(v.violations[0].config_id, c.id);
        assert!(!dry_run());
    }

    #[tokio::test]
    async fn an_unbuildable_provider_is_a_build_warning_and_follows_fail_open() {
        let c = config(|c| {
            c.chat_input_enabled = Some(true);
            c.fail_open = true;
            c.providers = Some(serde_json::json!([{"provider": "custom", "enabled": true}]));
        });
        let v = run(&c, "chat_input", "hello", reqwest::Client::new(), false).await;
        assert_eq!(v.action, "allow");
        assert!(v.notes.iter().any(|n| n.kind == "build_warning"));
        assert!(v.notes.iter().any(|n| n.kind == "skipped"), "{:?}", v.notes);
    }
}

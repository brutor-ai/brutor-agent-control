// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Facts a host reports about a tool it ran are its word, not the
//! gateway's: they are extracted only from a host source an extension makes
//! (`TrustedSource::from_host`), from an extractor of a `host:` action an
//! extension registers, carry the provenance `host_reported`, and satisfy
//! only a run policy that lists that provenance. A rule that reads what the
//! gateway observed is never satisfied by what a host said.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use brutor_gateway_core::services::run_facts::{
    self, Extractor, FactsKey, FactsKeys, SourceKind, TrustedSource,
};
use brutor_gateway_core::services::run_history::{
    Decision, FactsState, Phase, Provenance, RunEvent, RunHistory, Scalar, State,
};
use brutor_gateway_core::services::run_policy::{
    self, Acting, CompiledPolicy, ExtractorCtx, HOST_FACT_SOURCE, HistoryState, StepCtx,
    StoredPolicy,
};

const SYS: &str = "sys-host";

fn keys() -> FactsKeys {
    FactsKeys::single(FactsKey::from_bytes("k-host", [7u8; 32]))
}

fn extractor_json() -> Value {
    json!({"action": "host:verify_identity", "phase": "response",
           "facts": [{"name": "verified", "path": "/verified", "type": "boolean"}]})
}

#[test]
fn a_host_extractor_needs_its_source_registered() {
    let refused = run_policy::validate_extractor(&extractor_json(), &ExtractorCtx::default())
        .expect_err("Community has no host fact source");
    // Not even an action of the Community's (the shared cases pin this).
    assert_eq!(refused.code, "fact_extractor_invalid");
    assert!(Extractor::from_json(&extractor_json()).is_none());
    let registered = [HOST_FACT_SOURCE];
    run_policy::validate_extractor(
        &extractor_json(),
        &ExtractorCtx {
            extractors: &[],
            registered_sources: &registered,
        },
    )
    .expect("an extension that receives host reports registers the source");
    assert!(Extractor::from_json_registered(&extractor_json(), &registered).is_some());
}

#[test]
fn a_host_source_is_trusted_only_as_declared_and_reads_the_reported_value() {
    assert!(TrustedSource::from_host(false).is_none());
    let source = TrustedSource::from_host(true).expect("declared a fact source");
    assert_eq!(source.kind(), SourceKind::Host);
    let ex = Extractor::from_json_registered(&extractor_json(), &[HOST_FACT_SOURCE]).unwrap();
    // The value as reported, and the JSON a host reported as text.
    for reported in [json!({"verified": true}), json!("{\"verified\": true}")] {
        let out = run_facts::extract(&source, &reported, &ex, &keys());
        assert_eq!(out.state, FactsState::Extracted, "{reported}");
        assert_eq!(out.facts.get("verified"), Some(&Scalar::Bool(true)));
    }
}

fn policy(provenance: Option<&[&str]>, registered: &[String]) -> Result<CompiledPolicy, ()> {
    let mut event = json!({"action": "host:verify_identity", "phase": "response",
                           "where": {"fact": "verified", "eq": true}});
    if let Some(p) = provenance {
        event["provenance"] = json!(p);
    }
    let rule = json!({
        "id": "transfer-after-verification",
        "kind": "requires",
        "applies_to": {"action": "mcp:bank/transfer"},
        "event": event,
        "within": "PT30M",
        "effect": "deny",
        "mode": "enforce",
        "message": "Verify the customer before a transfer.",
    });
    let ex = Extractor::from_json_registered(&extractor_json(), &[HOST_FACT_SOURCE]).unwrap();
    let stored = StoredPolicy::from_rule(&rule, 1, true);
    run_policy::compile(
        &stored,
        &[ex],
        registered,
        SYS,
        &keys(),
        &Default::default(),
    )
    .map_err(|_| ())
}

fn verified(provenance: Provenance) -> RunEvent {
    RunEvent {
        seq: 1,
        action: "host:verify_identity".into(),
        ai_system_id: SYS.into(),
        decision: Decision::Allowed,
        phase: Phase::Response,
        state: State::Final,
        provenance,
        requested_at_ms: 1_794_996_600_000,
        completed_at_ms: Some(1_794_996_600_500),
        inputs: BTreeMap::new(),
        facts: BTreeMap::from([("verified".to_owned(), Scalar::Bool(true))]),
        facts_state: FactsState::Extracted,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: "log-host".into(),
        activation_ids: Vec::new(),
    }
}

fn judge(p: &CompiledPolicy, history: Vec<RunEvent>) -> Acting {
    let k = keys();
    let ctx = StepCtx {
        action: "mcp:bank/transfer",
        ai_system_id: SYS,
        args: None,
        now_ms: 1_794_996_601_000,
        keys: &k,
        records: brutor_gateway_core::services::run_policy::RecordKeys {
            keys: &brutor_gateway_core::services::record_id::UnavailableRecordIdKeys,
            tenant_id: "default",
        },
        live: &[],
    };
    let h = RunHistory {
        hot: history,
        ..RunHistory::default()
    };
    run_policy::judge_step(&ctx, &h, &[p], HistoryState::Ok).acting
}

/// The adversarial case: a rule that reads what the gateway observed (the
/// default, or listed) is never satisfied by a host's report of the same
/// event, facts and all.
#[test]
fn a_gateway_observed_rule_is_never_satisfied_by_a_host_report() {
    let registered = vec!["host_reported".to_owned()];
    for rule in [
        policy(None, &registered).expect("compiles"),
        policy(Some(&["gateway_observed"]), &registered).expect("compiles"),
    ] {
        assert!(
            matches!(
                judge(&rule, vec![verified(Provenance::HostReported)]),
                Acting::Deny(_)
            ),
            "a host's report satisfied a rule that reads the gateway's observation"
        );
        assert!(
            matches!(
                judge(&rule, vec![verified(Provenance::GatewayObserved)]),
                Acting::Pass
            ),
            "the gateway's own observation satisfies it"
        );
    }
}

/// A rule that lists `host_reported` reads the host's report, and only an
/// installation that registers the provenance can hold a rule on a host's
/// actions at all.
#[test]
fn only_a_rule_that_lists_host_reported_reads_a_host_report() {
    for provenance in [
        None,
        Some(&["host_reported"][..]),
        Some(&["gateway_observed"][..]),
    ] {
        assert!(
            policy(provenance, &[]).is_err(),
            "a Community set has no host actions: the rule cannot be read (fail closed)"
        );
    }
    let registered = vec!["host_reported".to_owned()];
    let host_only = policy(Some(&["host_reported"]), &registered).expect("compiles");
    assert!(matches!(
        judge(&host_only, vec![verified(Provenance::HostReported)]),
        Acting::Pass
    ));
    assert!(
        matches!(
            judge(&host_only, vec![verified(Provenance::GatewayObserved)]),
            Acting::Deny(_)
        ),
        "a rule that lists only the host's word does not read the gateway's"
    );
    let either =
        policy(Some(&["gateway_observed", "host_reported"]), &registered).expect("compiles");
    for p in [Provenance::GatewayObserved, Provenance::HostReported] {
        assert!(
            matches!(judge(&either, vec![verified(p)]), Acting::Pass),
            "{p:?}"
        );
    }
}

/// The provenances a composition registers: none in the Community Edition;
/// the runtime hooks register `host_reported`, which brings the host fact
/// source to the stored extractors. A Community provenance or one no run
/// event records cannot be registered.
#[test]
fn a_composition_registers_the_provenances_it_records() {
    let community = run_policy::Provenances::community();
    assert!(community.as_slice().is_empty());
    assert!(run_policy::registered_sources(community.as_slice()).is_empty());
    let mut hooks = run_policy::Provenances::community();
    hooks.register(run_policy::HOST_REPORTED).unwrap();
    hooks.register(run_policy::HOST_REPORTED).unwrap();
    assert_eq!(hooks.as_slice(), ["host_reported"]);
    assert_eq!(
        run_policy::registered_sources(hooks.as_slice()),
        [HOST_FACT_SOURCE]
    );
    for refused in [
        "gateway_observed",
        "delegate_reported",
        "agent_reported",
        "",
    ] {
        assert!(hooks.register(refused).is_err(), "{refused}");
    }
    assert_eq!(hooks.as_slice(), ["host_reported"]);
}

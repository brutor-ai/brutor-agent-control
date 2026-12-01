// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Grant constraints against the shared cases.
//!
//! `tests/fixtures/grant_constraint_cases.json` is the one statement of what
//! an agent grant's `constraints` may hold and what each does. The Control
//! Plane refuses at save what its `validation_cases` refuse, with the same
//! problems (`control-plane/tests/test_grant_constraints.py` reads this
//! file); the gateway reads a stored constraint with the same rules
//! (`GrantConstraints::parse`) and enforces it as the `enforcement_cases`
//! say ([`agent_authz::judge`], the decision `decide_for_agent_with` makes
//! once it has loaded the grants).
//!
//! The class rule: for every action type and every key, a constraint the
//! Control Plane accepts is one the gateway enforces (a case allows and a
//! case denies), and a key it refuses for an action type is one the gateway
//! cannot read there (a grant that denies). A key accepted at save and
//! ignored at the call site is how `max_delegation_depth` went unenforced.

use brutor_gateway_core::services::agent_authz::{
    self, ConstraintProblem, Decision, Grant, GrantConstraints, MAX_DELEGATION_DEPTH_LIMIT,
    RATE_MAX_LIMIT, RATE_WINDOWS, Request, StoredGrant, TOOL_RISK_CLASSES, constraint_keys,
};
use brutor_gateway_core::services::cache::usage_state::UsageState;
use serde_json::Value;

const SCHEMA: &str = "brutor/grant-constraint-cases/1";

fn cases() -> Value {
    let v: Value = serde_json::from_str(include_str!("fixtures/grant_constraint_cases.json"))
        .expect("the shared cases parse");
    assert_eq!(v["schema"], SCHEMA);
    v
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("a list")
        .iter()
        .map(|s| s.as_str().expect("a string").to_string())
        .collect()
}

fn action_types(c: &Value) -> Vec<String> {
    strings(&c["action_types"])
}

/// The constraint as stored: JSON `null` is no constraint at all.
fn stored(v: &Value) -> Option<&Value> {
    (!v.is_null()).then_some(v)
}

/// The grant target that covers every target of `action_type`: an
/// `mcp_tool` grant names its server (`*/*`).
fn any_target(action_type: &str) -> String {
    if action_type == agent_authz::MCP_TOOL {
        "*/*".into()
    } else {
        "*".into()
    }
}

/// A target of `action_type` named `name`: an MCP tool's names its server.
fn target_of(action_type: &str, name: &str) -> String {
    if action_type == agent_authz::MCP_TOOL {
        agent_authz::mcp_target("srv", name)
    } else {
        name.into()
    }
}

#[test]
fn the_vocabulary_is_the_gateways() {
    let c = cases();
    for at in action_types(&c) {
        assert_eq!(
            strings(&c["keys"][&at]),
            constraint_keys(&at),
            "{at}: the keys a grant takes"
        );
    }
    assert_eq!(strings(&c["risk_classes"]), TOOL_RISK_CLASSES);
    assert_eq!(strings(&c["rate_windows"]), RATE_WINDOWS);
    assert_eq!(c["rate_window_default"], "hour");
    assert_eq!(c["max_delegation_depth"]["min"], 0);
    assert_eq!(c["max_delegation_depth"]["max"], MAX_DELEGATION_DEPTH_LIMIT);
    assert_eq!(
        MAX_DELEGATION_DEPTH_LIMIT,
        i64::from(brutor_gateway_core::services::call_chain::ABSOLUTE_MAX_DEPTH),
        "a grant cannot state a depth the chain itself refuses"
    );
    assert_eq!(c["rate_max"]["min"], 1);
    assert_eq!(c["rate_max"]["max"], RATE_MAX_LIMIT);
}

/// The gateway reads exactly what the Control Plane accepts, and names the
/// same problems for what it refuses.
#[test]
fn the_gateway_reads_what_the_control_plane_accepts() {
    let c = cases();
    let cases = c["validation_cases"].as_array().expect("validation cases");
    assert!(cases.len() > 40, "{} validation cases", cases.len());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let at = case["action_type"].as_str().unwrap();
        let got = GrantConstraints::parse(at, stored(&case["constraints"]));
        match &case["expect"] {
            Value::String(ok) if ok == "ok" => {
                if let Err(p) = got {
                    panic!("{name}: the gateway cannot read what is accepted: {p:?}");
                }
            }
            refusal => {
                assert_eq!(refusal["code"], "grant_constraints_invalid", "{name}");
                let want: Vec<ConstraintProblem> = refusal["problems"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| ConstraintProblem {
                        key: p["key"].as_str().unwrap().into(),
                        problem: p["problem"].as_str().unwrap().into(),
                    })
                    .collect();
                match got {
                    Ok(_) => panic!("{name}: the gateway reads what the Control Plane refuses"),
                    Err(p) => assert_eq!(p, want, "{name}"),
                }
            }
        }
    }
}

/// A case's risk: an MCP tool's stated classes (a definition was read); a
/// skill's or a card capability's declared classes (`null`: it declares
/// none, read as the gateway reads it); no risk classes at all for a model.
fn risk_of(action_type: &str, request: &Value) -> agent_authz::ToolRisk {
    match action_type {
        "mcp_tool" => agent_authz::ToolRisk::Classes(strings(&request["risk"])),
        "skill_exec" | "a2a_call" => {
            brutor_gateway_core::services::tool_risk::declared(Some(&request["risk"]))
        }
        _ => {
            assert!(
                strings(&request["risk"]).is_empty(),
                "a model has no risk classes"
            );
            agent_authz::ToolRisk::NotATool
        }
    }
}

fn now_unix(s: &str) -> i64 {
    brutor_time::UtcDateTime::parse_rfc3339(s)
        .expect("an RFC 3339 time")
        .unix_seconds()
}

/// Every enforcement case, through the decision the gateway makes for an
/// agent that is default-deny and holds one `allow` grant on `*`.
#[test]
fn every_enforcement_case() {
    let c = cases();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cases = c["enforcement_cases"]
        .as_array()
        .expect("enforcement cases");
    for (n, case) in cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let at = case["action_type"].as_str().unwrap();
        let r = &case["request"];
        let grant = Grant::from_stored(StoredGrant {
            id: format!("g-fixture-{n}"),
            revision: Some(1),
            action_type: at.into(),
            target: any_target(at),
            effect: "allow".into(),
            enabled: true,
            expires_at: None,
            constraints: stored(&case["constraints"]).cloned(),
        });
        let risk = risk_of(at, r);
        let target = target_of(at, "the-target");
        let req = Request {
            action_type: at,
            target: &target,
            now_unix: now_unix(r["now"].as_str().unwrap()),
            default_deny: true,
            rg_decision: None,
            depth: r["depth"].as_u64().unwrap() as u32,
            tool_risk: &risk,
        };
        // A counter store of its own per case (in memory: atomicity across
        // replicas is the real-Redis integration test's).
        let us = UsageState::new(None);
        let grants = [grant];
        let outcome = rt.block_on(async {
            for i in 0..r["prior_calls_in_window"].as_u64().unwrap() {
                let prior =
                    agent_authz::judge(&grants, req, agent_authz::Counters::Live(&us, None)).await;
                assert_eq!(prior.decision, Decision::Allow, "{name}: prior call {i}");
            }
            agent_authz::judge(&grants, req, agent_authz::Counters::Live(&us, None)).await
        });
        let want = match case["expect"].as_str().unwrap() {
            "allow" => Decision::Allow,
            "deny" => Decision::Deny,
            other => panic!("{name}: expect {other}"),
        };
        assert_eq!(outcome.decision, want, "{name}: {}", outcome.reason);
        if let Some(prefix) = case["reason_prefix"].as_str() {
            assert!(
                outcome.reason.starts_with(prefix),
                "{name}: reason {:?} does not start with {prefix:?}",
                outcome.reason
            );
        }
    }
}

/// Every enforcement case, decided live and then replayed from what the live
/// decision recorded: the replay reaches the live decision, with the same
/// reason, for every constraint kind on every action type. A replay that
/// lost a fact the live call judged (the tool's risk classes, the time, the
/// rate's count) reaches another decision here.
#[test]
fn every_enforcement_case_replays_to_the_live_decision() {
    let c = cases();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut kinds = std::collections::BTreeSet::new();
    for (n, case) in c["enforcement_cases"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = case["name"].as_str().unwrap();
        let at = case["action_type"].as_str().unwrap();
        let r = &case["request"];
        let grants = [Grant::from_stored(StoredGrant {
            id: format!("g-replay-{n}"),
            revision: Some(1),
            action_type: at.into(),
            target: any_target(at),
            effect: "allow".into(),
            enabled: true,
            expires_at: None,
            constraints: stored(&case["constraints"]).cloned(),
        })];
        let risk = risk_of(at, r);
        let now = now_unix(r["now"].as_str().unwrap());
        let target = target_of(at, "the-target");
        let req = Request {
            action_type: at,
            target: &target,
            now_unix: now,
            default_deny: true,
            rg_decision: None,
            depth: r["depth"].as_u64().unwrap() as u32,
            tool_risk: &risk,
        };
        let us = UsageState::new(None);
        let live = rt.block_on(async {
            for _ in 0..r["prior_calls_in_window"].as_u64().unwrap() {
                agent_authz::judge(&grants, req, agent_authz::Counters::Live(&us, None)).await;
            }
            agent_authz::judge(&grants, req, agent_authz::Counters::Live(&us, None)).await
        });
        // What the live call records, round-tripped through the audit row's
        // JSON as the replay reads it.
        let record = agent_authz::DecisionRecord {
            action_type: at.into(),
            target: target.clone(),
            decided_at: brutor_time::UtcDateTime::from_unix(now, 0).unwrap(),
            depth: req.depth,
            tool_risk: risk.clone(),
            grant_required: true,
            rg_decision: None,
            rate: live.rate.clone(),
            identity_refused: None,
        };
        let record: agent_authz::DecisionRecord =
            serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
        let replayed = rt.block_on(agent_authz::judge(
            &grants,
            Request {
                now_unix: record.decided_at.unix_seconds(),
                depth: record.depth,
                tool_risk: &record.tool_risk,
                ..req
            },
            agent_authz::Counters::Recorded(&record),
        ));
        assert_eq!(
            (replayed.decision, &replayed.reason),
            (live.decision, &live.reason),
            "{name}: the replay reaches the live decision"
        );
        if let Some(obj) = case["constraints"].as_object() {
            kinds.extend(obj.keys().cloned());
        }
    }
    // Every constraint kind a grant takes was replayed.
    let all: std::collections::BTreeSet<String> = action_types(&c)
        .iter()
        .flat_map(|at| strings(&c["keys"][at]))
        .collect();
    assert!(
        all.is_subset(&kinds),
        "kinds replayed: {kinds:?}, kinds: {all:?}"
    );
}

/// A replay that cannot re-decide a rate refuses: the recorded count was on
/// another grant or over another window, or none was recorded.
#[test]
fn a_rate_the_record_cannot_answer_refuses() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let grants = [Grant::from_stored(StoredGrant {
        id: "g-rate".into(),
        revision: Some(1),
        action_type: "mcp_tool".into(),
        target: "*/*".into(),
        effect: "allow".into(),
        enabled: true,
        expires_at: None,
        constraints: Some(serde_json::json!({"rate": {"max": 5, "window": "day"}})),
    })];
    let req = Request {
        action_type: "mcp_tool",
        target: "srv/t",
        now_unix: 1_790_000_000,
        default_deny: true,
        rg_decision: None,
        depth: 0,
        tool_risk: &agent_authz::ToolRisk::Classes(Vec::new()),
    };
    let rate = |grant_id: &str, window: &str, count: Option<i64>| agent_authz::RateRecord {
        grant_id: grant_id.into(),
        window: window.into(),
        count,
    };
    for (label, recorded, want) in [
        (
            "room left",
            Some(rate("g-rate", "day", Some(4))),
            Decision::Allow,
        ),
        (
            "at the rate",
            Some(rate("g-rate", "day", Some(5))),
            Decision::Deny,
        ),
        (
            "another grant",
            Some(rate("g-old", "day", Some(0))),
            Decision::Deny,
        ),
        (
            "another window",
            Some(rate("g-rate", "hour", Some(0))),
            Decision::Deny,
        ),
        ("nothing recorded", None, Decision::Deny),
    ] {
        let record = agent_authz::DecisionRecord {
            action_type: "mcp_tool".into(),
            target: "srv/t".into(),
            decided_at: brutor_time::UtcDateTime::from_unix(req.now_unix, 0).unwrap(),
            depth: 0,
            tool_risk: agent_authz::ToolRisk::Classes(Vec::new()),
            grant_required: true,
            rg_decision: None,
            rate: recorded,
            identity_refused: None,
        };
        let o = rt.block_on(agent_authz::judge(
            &grants,
            req,
            agent_authz::Counters::Recorded(&record),
        ));
        assert_eq!(o.decision, want, "{label}: {}", o.reason);
    }
}

/// A risk constraint is decided on what is known of the tool: its classes
/// refuse it when they meet the deny list, and a risk that is not known
/// refuses it whatever the list (`tool_risk_unknown`), on the live call and
/// on its replay alike. Exhaustive over every deny list and every class set.
#[test]
fn an_unknown_tool_risk_never_passes_a_risk_constraint() {
    use agent_authz::{RiskUnknown, ToolRisk};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let subsets = |items: &[&str]| -> Vec<Vec<String>> {
        (0..(1u32 << items.len()))
            .map(|m| {
                items
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| m & (1 << i) != 0)
                    .map(|(_, s)| s.to_string())
                    .collect()
            })
            .collect()
    };
    let classes = subsets(&TOOL_RISK_CLASSES);
    let mut risks: Vec<ToolRisk> = classes.iter().cloned().map(ToolRisk::Classes).collect();
    for why in [
        RiskUnknown::NotDiscovered,
        RiskUnknown::Unreadable,
        RiskUnknown::LookupFailed,
        RiskUnknown::NotDeclared,
    ] {
        risks.push(ToolRisk::Unknown(why));
    }
    for deny in classes.iter().filter(|d| !d.is_empty()) {
        let grants = [Grant::from_stored(StoredGrant {
            id: "g-risk".into(),
            revision: Some(1),
            action_type: "mcp_tool".into(),
            target: "*/*".into(),
            effect: "allow".into(),
            enabled: true,
            expires_at: None,
            constraints: Some(serde_json::json!({"deny_tool_risk": deny})),
        })];
        for risk in &risks {
            let req = Request {
                action_type: "mcp_tool",
                target: "srv/the-tool",
                now_unix: 1_790_000_000,
                default_deny: true,
                rg_decision: None,
                depth: 0,
                tool_risk: risk,
            };
            let want_refused = match risk {
                ToolRisk::Classes(c) => c.iter().any(|x| deny.contains(x)),
                ToolRisk::Unknown(_) => true,
                ToolRisk::NotATool => false,
            };
            let record = agent_authz::DecisionRecord {
                action_type: "mcp_tool".into(),
                target: "srv/the-tool".into(),
                decided_at: brutor_time::UtcDateTime::from_unix(req.now_unix, 0).unwrap(),
                depth: 0,
                tool_risk: risk.clone(),
                grant_required: true,
                rg_decision: None,
                rate: None,
                identity_refused: None,
            };
            let record: agent_authz::DecisionRecord =
                serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
            let live = rt.block_on(agent_authz::judge(
                &grants,
                req,
                agent_authz::Counters::Preview,
            ));
            let replayed = rt.block_on(agent_authz::judge(
                &grants,
                Request {
                    tool_risk: &record.tool_risk,
                    ..req
                },
                agent_authz::Counters::Recorded(&record),
            ));
            for (label, o) in [("live", &live), ("replay", &replayed)] {
                assert_eq!(
                    o.decision == Decision::Deny,
                    want_refused,
                    "{label}: deny {deny:?}, risk {risk:?}: {}",
                    o.reason
                );
                if matches!(risk, ToolRisk::Unknown(_)) {
                    assert!(
                        o.reason.contains("tool_risk_unknown"),
                        "{label}: {}",
                        o.reason
                    );
                }
            }
        }
    }
}

/// Only constraint key of a case's constraints, if it has exactly one.
fn only_key(constraints: &Value) -> Option<String> {
    let obj = constraints.as_object()?;
    (obj.len() == 1).then(|| obj.keys().next().unwrap().clone())
}

/// The class rule: every key × action type is either accepted and enforced
/// (allowed by one case, denied by another), or refused at save and
/// unreadable at the call site (a grant that denies).
#[test]
fn every_key_is_enforced_where_it_is_accepted() {
    let c = cases();
    let all_keys: std::collections::BTreeSet<String> = action_types(&c)
        .iter()
        .flat_map(|at| strings(&c["keys"][at]))
        .collect();
    let enforcement = c["enforcement_cases"].as_array().unwrap();
    let validation = c["validation_cases"].as_array().unwrap();
    let mut missing = Vec::new();
    for at in action_types(&c) {
        let accepted = strings(&c["keys"][&at]);
        for key in &all_keys {
            let cases_for = |expect: &str, prefix: Option<&str>| {
                enforcement.iter().any(|e| {
                    e["action_type"] == at.as_str()
                        && only_key(&e["constraints"]).as_deref() == Some(key)
                        && e["expect"] == expect
                        && prefix.is_none_or(|p| {
                            e["reason_prefix"]
                                .as_str()
                                .is_some_and(|r| r.starts_with(p))
                        })
                })
            };
            if accepted.contains(key) {
                if !cases_for("allow", None) {
                    missing.push(format!("{at} × {key}: no case the constraint allows"));
                }
                if !cases_for("deny", None) {
                    missing.push(format!("{at} × {key}: no case the constraint refuses"));
                }
                let save_ok = validation.iter().any(|v| {
                    v["action_type"] == at.as_str()
                        && v["constraints"].get(key.as_str()).is_some()
                        && v["expect"] == "ok"
                });
                if !save_ok {
                    missing.push(format!("{at} × {key}: no case the Control Plane accepts"));
                }
            } else {
                if !cases_for("deny", Some(agent_authz::UNREADABLE_REASON)) {
                    missing.push(format!(
                        "{at} × {key}: refused at save, but no case shows the gateway refusing \
                         it as unreadable"
                    ));
                }
                let save_refused = validation.iter().any(|v| {
                    v["action_type"] == at.as_str()
                        && only_key(&v["constraints"]).as_deref() == Some(key)
                        && v["expect"]["problems"]
                            .as_array()
                            .is_some_and(|p| p.iter().any(|p| p["key"] == key.as_str()))
                });
                if !save_refused {
                    missing.push(format!("{at} × {key}: no case the Control Plane refuses"));
                }
            }
        }
        // A constraint that is not a constraint of any type is unreadable on
        // every type.
        {
            let key = "max_depth";
            let refused = enforcement.iter().any(|e| {
                e["action_type"] == at.as_str()
                    && only_key(&e["constraints"]).as_deref() == Some(key)
                    && e["reason_prefix"]
                        .as_str()
                        .is_some_and(|r| r.starts_with(agent_authz::UNREADABLE_REASON))
            });
            if !refused {
                missing.push(format!("{at} × {key}: no case refusing it as unreadable"));
            }
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}

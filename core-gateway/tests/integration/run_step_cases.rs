// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The run step held to the shared cases (`step_cases` of
//! `tests/fixtures/run_identity_cases.json`), against a real database and
//! Redis: each case's AI System, data scope, run admission, run caps,
//! abort, principal hold and counts are put in place, then
//! `run_controls::check` is asked, and its verdict, its status and code,
//! whether the run admission was asked and what became of the open-run
//! entry are compared with the case.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use sqlx::PgPool;

use brutor_gateway_core::middleware::run_end;
use brutor_gateway_core::services::autonomy::CallKind;
use brutor_gateway_core::services::cache::usage_state::{UsageState, now_ms_for_tests};
use brutor_gateway_core::services::limits;
use brutor_gateway_core::services::run_admission::{
    AdmissionQuestion, AdmissionRefusal, RunAdmission,
};
use brutor_gateway_core::services::run_budget::{self, BookingSurface};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::{self, RunRefusal, RunScope, Step, StepKind};
use brutor_gateway_core::services::run_identity::{Continuity, RunIdentityRefusal};
use brutor_gateway_core::services::{AppState, SharedState};

use super::run_actions::redis_conn;
use crate::common;

const FIXTURE: &str = include_str!("../fixtures/run_identity_cases.json");

/// The case's run admission: what it answers, and whether it was asked.
struct CaseAdmission {
    seam: Value,
    asked: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl RunAdmission for CaseAdmission {
    fn asks(&self) -> bool {
        self.seam != "none"
    }

    async fn admit(
        &self,
        _state: &AppState,
        _q: &AdmissionQuestion<'_>,
    ) -> Result<(), AdmissionRefusal> {
        self.asked.store(true, Ordering::SeqCst);
        match &self.seam {
            Value::String(s) if s == "admits" => Ok(()),
            Value::Object(o) => Err(AdmissionRefusal::Refused {
                code: Box::leak(o["code"].as_str().unwrap().to_owned().into_boxed_str()),
                sentence: o["sentence"].as_str().unwrap().to_owned(),
                docs_path: Box::leak(o["docs_path"].as_str().unwrap().to_owned().into_boxed_str()),
            }),
            _ => Err(AdmissionRefusal::Unavailable),
        }
    }
}

async fn state_for(pool: &PgPool, seam: &Value, asked: Arc<AtomicBool>) -> SharedState {
    let config = brutor_gateway_core::config::AppConfig::for_test(
        "postgresql://placeholder/replaced".to_string(),
    );
    let mut state = AppState::new(
        config,
        pool.clone(),
        Some(redis_conn().await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    );
    state.run_admission = Arc::new(CaseAdmission {
        seam: seam.clone(),
        asked,
    });
    Arc::new(state)
}

fn kind(v: &Value) -> StepKind {
    match v.as_str() {
        Some("model_call") => StepKind::ModelCall,
        Some("part_of_action") => StepKind::PartOfAction,
        _ => StepKind::Action,
    }
}

fn continuity(v: &Value) -> Continuity {
    match v.as_str() {
        Some("handle") => Continuity::Handle,
        Some("chain") => Continuity::Chain,
        Some("asserted") => Continuity::Asserted,
        _ => Continuity::Minted,
    }
}

/// Put the case in place; `Err` names what did not match.
async fn run_case(pool: &PgPool, case: &Value) -> Result<(), String> {
    let uid = ulid::Ulid::new().to_string().to_lowercase();
    let tenant = format!("t-step-{uid}");
    let local = |id: &str| format!("{id}-{uid}");
    let principal = case["principal_ref"].as_str().map(|p| format!("{p}-{uid}"));
    let root = format!("root-{uid}");
    common::seed_tenant(pool, &tenant).await;

    // The group: the case's AI System, or a plain group where none governs.
    let ai_system = case["ai_system_id"].as_str().map(local);
    let group = ai_system.clone().unwrap_or_else(|| local("rg-plain"));
    let mut envelope = json!({});
    if case["run_caps_exceeded"] == true {
        envelope["max_llm_calls_per_run"] = json!(1);
    }
    if let Some(n) = case["new_runs"].as_object() {
        envelope["max_new_runs_per_window"] = n["max"].clone();
    }
    if let Some(o) = case["open_runs"].as_object() {
        envelope["max_open_runs_per_principal"] = o["max"].clone();
    }
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system, group_type, lifecycle_stage, run_continuity, \
         operating_envelope) \
         VALUES ($1, $2, 0, true, 'Loan Pre-screening', true, false, \
                 CAST($3 AS grouptype), 'proposed', $4, $5)",
    )
    .bind(&group)
    .bind(&tenant)
    .bind(if ai_system.is_some() {
        "AI_SYSTEM"
    } else {
        "TEAM"
    })
    .bind(case["effective"].as_str().unwrap())
    .bind(&envelope)
    .execute(pool)
    .await
    .map_err(|e| format!("group: {e}"))?;
    if let (Some(system), Some(scope)) = (&ai_system, case["data_scope"].as_object()) {
        let rules: Vec<Value> = scope["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| json!({"tool": t, "argument": "id", "key": "customer"}))
            .collect();
        sqlx::query(
            "INSERT INTO ai_system_data_scopes (id, tenant_id, ai_system_id, mode, keys, rules) \
             VALUES ($1, $2, $3, $4, '[{\"key\": \"customer\"}]'::jsonb, $5)",
        )
        .bind(format!("ds-{uid}"))
        .bind(&tenant)
        .bind(system)
        .bind(scope["mode"].as_str().unwrap())
        .bind(Value::Array(rules))
        .execute(pool)
        .await
        .map_err(|e| format!("data scope: {e}"))?;
    }
    let mut redis = redis_conn().await;
    if case["run_caps_exceeded"] == true {
        let _: () = redis::cmd("SET")
            .arg(UsageState::run_counter_key(&tenant, &root, "calls"))
            .arg(5)
            .arg("EX")
            .arg(600)
            .query_async(&mut redis)
            .await
            .map_err(|e| e.to_string())?;
    }
    if case["aborted"] == true {
        sqlx::query(
            "INSERT INTO run_interventions (id, tenant_id, root_task_id, action, reason, status) \
             VALUES ($1, $2, $3, 'abort', 'stop', 'effective')",
        )
        .bind(format!("ri-abort-{uid}"))
        .bind(&tenant)
        .bind(&root)
        .execute(pool)
        .await
        .map_err(|e| format!("abort: {e}"))?;
    }
    if case["principal_held"] == true {
        sqlx::query(
            "INSERT INTO run_interventions (id, tenant_id, root_task_id, action, reason, status, \
             hold_principal, held_principal_ref) \
             VALUES ($1, $2, $3, 'abort', 'hold', 'effective', true, $4)",
        )
        .bind(format!("ri-hold-{uid}"))
        .bind(&tenant)
        .bind(format!("other-{uid}"))
        .bind(principal.as_deref())
        .execute(pool)
        .await
        .map_err(|e| format!("hold: {e}"))?;
    }
    if case["principal_held"] == "unreadable" {
        sqlx::query("ALTER TABLE run_interventions RENAME COLUMN held_principal_ref TO gone")
            .execute(pool)
            .await
            .map_err(|e| format!("break the hold: {e}"))?;
    }
    let now = now_ms_for_tests();
    if let (Some(p), Some(n)) = (&principal, case["new_runs"].as_object()) {
        let key = limits::new_runs_key(&tenant, p, 3600);
        for i in 0..n["count"].as_i64().unwrap() {
            let member = if i == 0 && n["present"] == true {
                root.clone()
            } else {
                format!("earlier-{i}")
            };
            let _: () = redis::cmd("SADD")
                .arg(&key)
                .arg(member)
                .query_async(&mut redis)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    if let (Some(p), Some(o)) = (&principal, case["open_runs"].as_object()) {
        let key = UsageState::open_runs_key(&tenant, p);
        for i in 0..o["count"].as_i64().unwrap() {
            let member = if i == 0 && o["present"] == true {
                root.clone()
            } else {
                format!("earlier-{i}")
            };
            let _: () = redis::cmd("ZADD")
                .arg(&key)
                .arg(now + 3_600_000)
                .arg(member)
                .query_async(&mut redis)
                .await
                .map_err(|e| e.to_string())?;
        }
    }

    let asked = Arc::new(AtomicBool::new(false));
    let state = state_for(pool, &case["seam"], asked.clone()).await;
    let scope = RunScope {
        run_id: root.clone(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: principal.clone(),
        starts_run: case["starts_run"] == true,
        continuity: continuity(&case["continuity"]),
        handle_ai_system_id: case["handle_sys"].as_str().map(local),
        caller: if principal.is_some() {
            CallerClass::Principal
        } else {
            CallerClass::PlatformService
        },
        opened_by: "first_call".into(),
        depth_binding: None,
    };
    let step_kind = kind(&case["kind"]);
    let action = run_budget::canonical_action(BookingSurface::Mcp, "srv", Some("t"));
    // The run step records, on the step's evidence row, whether the action
    // was a protected one: a replay reads that fact, never the live tables.
    let (verdict, evidence) = run_end::PRE_ACTION_STATE
        .scope(Default::default(), async {
            let verdict = crate::common::check_and_admit(
                &state,
                Step {
                    price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
                    tenant_id: &tenant,
                    group_id: Some(&group),
                    run: &scope,
                    kind: step_kind,
                    surface: (step_kind == StepKind::Action).then_some(BookingSurface::Mcp),
                    action: (step_kind == StepKind::Action).then_some(action.as_str()),
                    named_action: None,
                    data_scope_name: case["data_scope_name"].as_str(),
                    call_kind: if case["call_kind"] == "read_only" {
                        CallKind::ReadOnly
                    } else {
                        CallKind::SideEffecting
                    },
                },
            )
            .await;
            (verdict, run_end::pre_action_state())
        })
        .await;
    let protected_expected = step_kind != StepKind::ModelCall
        && ai_system.is_some()
        && case["data_scope"]["mode"] == "enforce"
        && case["data_scope"]["rules"].as_array().is_some_and(|r| {
            r.iter()
                .any(|t| t.as_str() == case["data_scope_name"].as_str())
        });
    let recorded = evidence
        .as_ref()
        .and_then(|d| d.get("protected_action"))
        .cloned();
    let want_recorded = (step_kind != StepKind::ModelCall).then(|| json!(protected_expected));
    if recorded != want_recorded {
        return Err(format!(
            "recorded protected_action {recorded:?}, want {want_recorded:?} ({evidence:?})"
        ));
    }
    // A model call's principal dimensions join its own admission: ask them
    // as the LLM preflight does.
    let verdict = match (verdict, step_kind) {
        (Ok(admitted), StepKind::ModelCall) => {
            let dims = run_controls::principal_dims(admitted.run_caps(), &tenant, &scope);
            match limits::admit(
                &state.usage_state,
                None,
                dims,
                brutor_gateway_core::services::cache::usage_state::Shape::count(),
            )
            .await
            .map_err(|e| e.to_string())?
            {
                Ok(_) => Ok(()),
                Err(refused) => Err(run_controls::refusal_of(&refused).ok_or("no refusal")?),
            }
        }
        (Ok(admitted), _) => {
            admitted.commit().await;
            Ok(())
        }
        (Err(r), _) => Err(*r),
    };

    let e = &case["expect"];
    let want = e["refusal"].as_str();
    let got = match &verdict {
        Ok(()) => None,
        Err(r) => Some(match r {
            RunRefusal::CapReached(_) => "cap_reached",
            RunRefusal::Aborted(_) => "aborted",
            RunRefusal::TooManyNewRuns(_) => "too_many_new_runs",
            RunRefusal::TooManyOpenRuns(_) => "too_many_open_runs",
            RunRefusal::PrincipalHeld => "principal_held",
            RunRefusal::ToolPriceRequired(_) => "tool_price_required",
            RunRefusal::ToolPriceAboveLimit(_) => "tool_price_above_limit",
            RunRefusal::SpendLimit(_) => "spend_limit",
            RunRefusal::SkillActivation(_) => "skill_activation",
            RunRefusal::PlanCalls(_) => "plan_calls",
            RunRefusal::Context(RunIdentityRefusal::AdmissionUnavailable) => {
                "admission_unavailable"
            }
            RunRefusal::Context(RunIdentityRefusal::NotAdmitted { .. }) => "not_admitted",
            RunRefusal::Context(RunIdentityRefusal::Context(c)) => match c.reason.as_str() {
                "protected_action" | "continuity_required" => "context_required",
                _ => "principal_mismatch",
            },
            RunRefusal::Context(_) => "other",
        }),
    };
    if got != want {
        return Err(format!("refusal: got {got:?} ({verdict:?}), want {want:?}"));
    }
    if let Err(r) = &verdict {
        if let Some(status) = e["status"].as_i64()
            && i64::from(r.status().as_u16()) != status
        {
            return Err(format!("status {} want {status}", r.status()));
        }
        if let Some(code) = e["code"].as_str()
            && r.context().map(|c| c.code()) != Some(code)
        {
            return Err(format!(
                "code {:?} want {code}",
                r.context().map(|c| c.code())
            ));
        }
        if let Some(reason) = e["reason"].as_str() {
            let got = match r.context() {
                Some(RunIdentityRefusal::Context(c)) => Some(c.reason.as_str()),
                Some(RunIdentityRefusal::NotAdmitted { .. }) => Some("not_admitted"),
                _ => None,
            };
            if got != Some(reason) {
                return Err(format!("reason {got:?} want {reason}"));
            }
        }
        if let Some(subtype) = e["subtype"].as_str()
            && r.subtype() != subtype
        {
            return Err(format!("subtype {} want {subtype}", r.subtype()));
        }
        if let Some(error_type) = e["error_type"].as_str()
            && r.error_type() != Some(error_type)
        {
            return Err(format!("error_type {:?} want {error_type}", r.error_type()));
        }
        if let Some(term) = e["term"].as_str()
            && !r.message().contains(term)
        {
            return Err(format!("the message names no {term}: {}", r.message()));
        }
    }
    let seam_asked = asked.load(Ordering::SeqCst);
    if Some(seam_asked) != e["seam_asked"].as_bool() {
        return Err(format!("seam asked {seam_asked}, want {}", e["seam_asked"]));
    }
    if let Some(p) = &principal {
        let expiry = state
            .usage_state
            .open_run_expiry(&tenant, p, &root, now_ms_for_tests())
            .await
            .map_err(|e| e.to_string())?;
        let was_present = case["open_runs"]["present"] == true;
        match e["open_runs"].as_str() {
            Some("charge") => {
                if was_present || expiry.is_none() {
                    return Err(format!(
                        "charge: present before {was_present}, now {expiry:?}"
                    ));
                }
            }
            Some("refresh") => {
                let left = expiry.map(|x| x - now_ms_for_tests()).unwrap_or(0);
                if !was_present || left < 86_000_000 {
                    return Err(format!("refresh: the entry lives {left} ms"));
                }
            }
            _ if verdict.is_ok() && !case["open_runs"].is_null() => {
                // Nothing touched: still as it was put in place.
                let left = expiry.map(|x| x - now_ms_for_tests());
                let untouched = if was_present {
                    left.is_some_and(|l| l <= 3_600_000)
                } else {
                    left.is_none()
                };
                if !untouched {
                    return Err(format!("the open entry was touched: {left:?}"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_run_step_holds_to_the_shared_cases(pool: PgPool) {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture");
    let mut cases: Vec<Value> = fixture["step_cases"].as_array().unwrap().clone();
    // The case that breaks the hold record runs last.
    cases.sort_by_key(|c| c["principal_held"] == "unreadable");
    let mut failures = Vec::new();
    for case in &cases {
        if let Err(e) = run_case(&pool, case).await {
            failures.push(format!("{}: {e}", case["name"].as_str().unwrap_or("?")));
        }
    }
    assert!(
        failures.is_empty(),
        "failing cases:\n{}",
        failures.join("\n")
    );
    assert_eq!(cases.len(), 28);
}

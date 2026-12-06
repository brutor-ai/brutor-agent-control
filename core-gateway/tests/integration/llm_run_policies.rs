// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run policies on the model surfaces, through the action gate, against
//! real Postgres and the real Redis the run history lives in.
//!
//! A model call is a step of its run (`llm:<model>`): its AI System's run
//! policies judge it in the gate before its admission, a refusal answers
//! `RUN_POLICY_DENIED` in the surface's own envelope, and an allowed call is
//! recorded and completed with its answer before the reply. The tool calls
//! a model's response asks for (`model:<function>`) are judged on the
//! response: a `deny` refuses the whole response, nothing is stripped. A
//! rule on model calls makes them protected actions, so under the
//! production default a chat client needs a run handle for that model.

use axum::http::{HeaderValue, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::identity_policy::IdentityPolicy;
use brutor_gateway_core::services::run_history::{
    Decision, HistoryStore, Phase, ReadOutcome, ReadPlan, RunRef, State,
};
use brutor_gateway_core::services::run_policy;

use crate::common;

pub(crate) const RG: &str = "rg-llm-rp";
const MODEL: &str = "test-gpt";
pub(crate) const LLM_ACTION: &str = "llm:test-gpt";
const TOOL: &str = "get_customer";
const VERIFY: &str = "mcp:crm/verify_customer";
pub(crate) const CHAT: &str = "/v1/proxy/llm/chat/completions";

/// A tenant of its own (the run history and the policy sets are shared
/// across this suite's databases), an AI System at `stage`, one OpenAI-shaped
/// model at the mock, and an API key of a member.
pub(crate) async fn topology(pool: &PgPool, mock_uri: &str, stage: &str) -> (String, String) {
    let tenant = format!("t-llm-rp-{}", uuid::Uuid::new_v4().simple());
    common::seed_tenant(pool, &tenant).await;
    common::seed_resource_group(pool, RG, &tenant).await;
    // A key is enough for this system's identity policy (recorded, not
    // enforced): these cases are about run context, not credential level.
    // A stored policy that is not a valid one is read as the strictest
    // (enforce, every network class refused), so the policy is checked
    // against the writer's rules here: a new member fails at this line.
    let policy = json!({
        "mode": "audit", "min_assurance": "key", "allow_user_keys": true,
        "allowed_issuers": null, "max_token_lifetime_s": 600, "max_key_ttl_days": null,
        "network_findings_include_workload": false, "key_refused_network_classes": []
    });
    IdentityPolicy::validate(&policy).expect("the AI System's identity policy is a valid one");
    common::make_ai_system_in_stage(pool, RG, Some("agent"), stage).await;
    sqlx::query("UPDATE resource_groups SET identity_policy = $2 WHERE id = $1")
        .bind(RG)
        .bind(&policy)
        .execute(pool)
        .await
        .expect("make the group an AI System");
    common::seed_end_user(pool, 9871, &tenant).await;
    common::add_direct_membership(pool, 9871, RG, &tenant).await;
    common::seed_llm_provider(pool, "prov-rp", &tenant, "openai").await;
    common::seed_llm_model_with_api_url(pool, "m-rp", &tenant, "prov-rp", MODEL, mock_uri).await;
    common::bind_llm_model_to_rg(pool, "m-rp", RG).await;
    let key = common::seed_api_key(pool, &tenant, RG, Some(9871), "rp-key").await;
    (tenant, key)
}

pub(crate) async fn insert_policy(pool: &PgPool, tenant: &str, rule: &Value) {
    crate::common::seed_names_a_policy_names(pool, tenant, rule).await;
    let stored = run_policy::StoredPolicy::from_rule(rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode, version, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, true)",
    )
    .bind(tenant)
    .bind(RG)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(pool)
    .await
    .expect("insert the run policy");
}

/// A step of `applies_to` only after a verification in this run.
pub(crate) fn requires_verification(id: &str, applies_to: &str, effect: &str, mode: &str) -> Value {
    json!({
        "id": id, "kind": "requires",
        "applies_to": {"action": applies_to},
        "event": {"action": VERIFY, "phase": "response"},
        "effect": effect, "mode": mode,
        "message": "Verify the customer in this run first."
    })
}

/// One request on run `root`; the answer's status, the requirement and
/// warning headers, and the body.
async fn send(
    state: &brutor_gateway_core::services::SharedState,
    tenant: &str,
    key: &str,
    root: &str,
    body: Value,
) -> (StatusCode, Option<String>, Option<String>, String) {
    let mut req = common::build_post_request(CHAT, body, Some(key), Some(tenant));
    req.headers_mut()
        .insert("x-brutor-run-id", HeaderValue::from_str(root).unwrap());
    let resp = common::build_llm_app(state.clone())
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let requirement = header("brutor-run-requirement");
    let warning = header(run_policy::HEADER_WARNING);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        requirement,
        warning,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn chat() -> Value {
    json!({"model_id": "m-rp", "messages": [{"role": "user", "content": "look up C0001"}],
           "tools": [{"type": "function", "function": {"name": TOOL, "parameters": {"type": "object"}}}]})
}

pub(crate) fn text_answer() -> Value {
    json!({
        "id": "chatcmpl-rp", "object": "chat.completion", "created": 1, "model": MODEL,
        "choices": [{"index": 0, "finish_reason": "stop",
            "message": {"role": "assistant", "content": "hello"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    })
}

fn tool_call_answer() -> Value {
    json!({
        "id": "chatcmpl-rp", "object": "chat.completion", "created": 1, "model": MODEL,
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null,
            "tool_calls": [{"id": "call_1", "type": "function", "function": {
                "name": TOOL, "arguments": "{\"customer_id\":\"C0001\"}"
            }}]
        }}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    })
}

pub(crate) async fn mount(mock: &MockServer, answer: Value) {
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .mount(mock)
        .await;
}

/// The root of the newest LLM row of the tenant (the run its call was a
/// step of), polled.
pub(crate) async fn row_root(pool: &PgPool, tenant: &str) -> String {
    for _ in 0..100 {
        let r: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT root_task_id FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'llm' \
              ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some((Some(root),)) = r {
            return root;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no LLM row for {tenant}")
}

/// The run's hot events of `actions`, in seq order.
pub(crate) async fn events(
    tenant: &str,
    root: &str,
    actions: &[&str],
) -> Vec<brutor_gateway_core::services::run_history::RunEvent> {
    let client = redis::Client::open(common::test_redis_url().as_str()).unwrap();
    let store = HistoryStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            redis::aio::ConnectionManager::new(client).await.unwrap(),
        ),
    );
    let plan = ReadPlan {
        actions: actions.iter().map(|a| (*a).to_owned()).collect(),
        clauses: Vec::new(),
    };
    match store
        .read(
            &RunRef::new(tenant, root),
            &run_policy::epoch_key(tenant, RG),
            &plan,
        )
        .await
        .expect("read the run's history")
    {
        ReadOutcome::Ready(h) | ReadOutcome::Absent(h) => h.hot,
        other => panic!("the run's history is not readable: {other:?}"),
    }
}

/// `(id, subtype, error_type, sealed decisions)` of a row.
type Row = (String, Option<String>, Option<String>, Option<Value>);

/// The newest LLM row of the tenant with `status`, polled (written in the
/// background).
async fn row(pool: &PgPool, tenant: &str, status: i32) -> Row {
    for _ in 0..100 {
        let r: Option<Row> = sqlx::query_as(
            "SELECT id, proxy_subtype, error_type, run_policy_decisions FROM proxy_logs \
              WHERE tenant_id = $1 AND proxy_type = 'llm' AND http_status_code = $2 \
              ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(tenant)
        .bind(status)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(r) = r {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no {status} LLM row for {tenant}")
}

pub(crate) fn root() -> String {
    format!("run-llm-rp-{}", uuid::Uuid::new_v4().simple())
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_rule_refuses_the_model_call_before_the_provider_is_called(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(text_answer()))
        .expect(0)
        .mount(&mock)
        .await;
    let (tenant, key) = topology(&pool, &mock.uri(), "development").await;
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("verify-before-model", LLM_ACTION, "deny", "enforce"),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let root = root();
    let (status, requirement, _, body) = send(&state, &tenant, &key, &root, chat()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(requirement.as_deref(), Some("verify-before-model"));
    let body: Value = serde_json::from_str(&body).expect("a JSON refusal");
    assert_eq!(body["error"]["code"], "RUN_POLICY_DENIED", "{body}");
    assert_eq!(body["error"]["type"], "permission_error", "{body}");
    assert_eq!(
        body["error"]["run_requirement"]["policy_id"],
        "verify-before-model"
    );
    assert_eq!(body["error"]["run_requirement"]["missing"], VERIFY);
    assert_eq!(body["error"]["run_requirement"]["reason"], "no_event");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("RUN_POLICY_DENIED: Verify the customer in this run first."),
        "{body}"
    );
    // The refused step is in the run's history before its answer (O4),
    // and its row names the same id and carries the policy's decision.
    let (id, subtype, error_type, decisions) = row(&pool, &tenant, 403).await;
    assert_eq!(subtype.as_deref(), Some("access_denied"));
    assert_eq!(error_type.as_deref(), Some(run_policy::ROW_ERROR_POLICY));
    let decisions = decisions.expect("the refused step's decisions are sealed on its row");
    assert_eq!(decisions[0]["policy_id"], "verify-before-model");
    assert_eq!(decisions[0]["verdict"], "deny");
    let run = row_root(&pool, &tenant).await;
    let hot = events(&tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Refused);
    assert_eq!(hot[0].state, State::Final);
    assert_eq!(hot[0].proxy_log_id, id, "the event names the refusal row");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_allowed_model_call_is_recorded_completed_and_warned(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(&mock, text_answer()).await;
    let (tenant, key) = topology(&pool, &mock.uri(), "development").await;
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("verify-warn", LLM_ACTION, "warn", "enforce"),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let root = root();
    let (status, _, warning, body) = send(&state, &tenant, &key, &root, chat()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(warning.as_deref(), Some("verify-warn"));
    // Completed with its answer before the reply was returned (O3).
    let run = row_root(&pool, &tenant).await;
    let hot = events(&tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Allowed);
    assert_eq!(hot[0].state, State::Final, "{hot:?}");
    assert_eq!(hot[0].phase, Phase::Response);
    // The call's own row is the one the event names, with its decisions.
    let (id, _, _, decisions) = row(&pool, &tenant, 200).await;
    assert_eq!(hot[0].proxy_log_id, id, "the event names the call's row");
    let decisions = decisions.expect("the call's decisions are sealed on its row");
    assert_eq!(decisions[0]["policy_id"], "verify-warn");
    assert_eq!(decisions[0]["verdict"], "warn");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failed_model_call_completes_its_event_as_an_error(pool: PgPool) {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"error": {"message": "bad"}})),
        )
        .mount(&mock)
        .await;
    let (tenant, key) = topology(&pool, &mock.uri(), "development").await;
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("verify-audit", LLM_ACTION, "deny", "audit"),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let root = root();
    let (status, _, warning, body) = send(&state, &tenant, &key, &root, chat()).await;
    assert!(!status.is_success(), "{status}: {body}");
    assert_eq!(warning, None, "an audit policy never acts");
    let run = row_root(&pool, &tenant).await;
    let hot = events(&tenant, &run, &[LLM_ACTION]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(hot[0].decision, Decision::Allowed);
    assert_eq!(
        (hot[0].state, hot[0].phase),
        (State::Final, Phase::Error),
        "{hot:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_tool_call_a_run_policy_denies_refuses_the_whole_response(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(&mock, tool_call_answer()).await;
    let (tenant, key) = topology(&pool, &mock.uri(), "development").await;
    let model_action = format!("model:{TOOL}");
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("verify-before-lookup", &model_action, "deny", "enforce"),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let root = root();
    let (status, requirement, _, body) = send(&state, &tenant, &key, &root, chat()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(requirement.as_deref(), Some("verify-before-lookup"));
    assert!(
        !body.contains("C0001"),
        "the refused tool call never reaches the agent: {body}"
    );
    let body: Value = serde_json::from_str(&body).expect("a JSON refusal");
    assert_eq!(body["error"]["code"], "RUN_POLICY_DENIED", "{body}");
    assert_eq!(
        body["error"]["run_requirement"]["policy_id"],
        "verify-before-lookup"
    );
    // The model's call is in the run's history, final and refused; the
    // model call itself completed as an error (its answer was refused).
    let run = row_root(&pool, &tenant).await;
    let hot = events(&tenant, &run, &[LLM_ACTION, &model_action]).await;
    let tool: Vec<_> = hot.iter().filter(|e| e.action == model_action).collect();
    assert_eq!(tool.len(), 1, "{hot:?}");
    assert_eq!(tool[0].decision, Decision::Refused);
    assert_eq!(tool[0].state, State::Final);
    let call: Vec<_> = hot.iter().filter(|e| e.action == LLM_ACTION).collect();
    assert_eq!(call.len(), 1, "{hot:?}");
    assert_eq!((call[0].state, call[0].phase), (State::Final, Phase::Error));
    assert_eq!(
        tool[0].proxy_log_id, call[0].proxy_log_id,
        "a model's tool call names its model call's row"
    );
    let (id, subtype, error_type, decisions) = row(&pool, &tenant, 403).await;
    assert_eq!(id, call[0].proxy_log_id);
    assert_eq!(subtype.as_deref(), Some("access_denied"));
    assert_eq!(error_type.as_deref(), Some(run_policy::ROW_ERROR_POLICY));
    let decisions = decisions.expect("the decisions are sealed on the row");
    assert!(
        decisions
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["policy_id"] == "verify-before-lookup" && d["verdict"] == "deny"),
        "{decisions}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_tool_call_rule_that_warns_passes_the_response_with_the_header(pool: PgPool) {
    let mock = MockServer::start().await;
    mount(&mock, tool_call_answer()).await;
    let (tenant, key) = topology(&pool, &mock.uri(), "development").await;
    let model_action = format!("model:{TOOL}");
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("lookup-warn", &model_action, "warn", "enforce"),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    let root = root();
    let (status, _, warning, body) = send(&state, &tenant, &key, &root, chat()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("C0001"), "nothing is stripped: {body}");
    assert_eq!(warning.as_deref(), Some("lookup-warn"));
    let run = row_root(&pool, &tenant).await;
    let hot = events(&tenant, &run, &[&model_action]).await;
    assert_eq!(hot.len(), 1, "{hot:?}");
    assert_eq!(
        (hot[0].decision, hot[0].state, hot[0].phase),
        (Decision::Allowed, State::Final, Phase::Request),
        "a model's call is final at its decision"
    );
}

/// Whether the run controls refuse a model call of `RG` (an active AI
/// System) that presents no handle, for its run context.
async fn model_call_needs_a_handle(
    state: &brutor_gateway_core::services::SharedState,
    tenant: &str,
) -> Option<String> {
    use brutor_gateway_core::services::run_controls::{self, RunRefusal, RunScope, Step, StepKind};
    let scope = RunScope {
        run_id: root(),
        parent_task_id: None,
        root_kind: None,
        depth: 0,
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        principal_ref: Some("user:9871".into()),
        starts_run: true,
        continuity: brutor_gateway_core::services::run_identity::Continuity::Minted,
        handle_ai_system_id: None,
        caller: brutor_gateway_core::services::run_continuity::CallerClass::Principal,
        opened_by: "first_call".into(),
        depth_binding: None,
    };
    let checked = run_controls::check(
        state,
        Step {
            price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
            tenant_id: tenant,
            group_id: Some(RG),
            run: &scope,
            kind: StepKind::ModelCall,
            surface: None,
            action: Some(LLM_ACTION),
            named_action: Some(LLM_ACTION),
            data_scope_name: None,
            call_kind: brutor_gateway_core::services::autonomy::classify("llm_call", &[]),
        },
    )
    .await;
    match checked {
        Ok(_) => None,
        Err(RunRefusal::Context(r)) => Some(r.refusal().code.to_owned() + ":" + &format!("{r:?}")),
        Err(other) => panic!("not a run-context refusal: {other:?}"),
    }
}

/// A rule on model calls makes them protected: under the production default
/// of an active AI System, a call that presents no handle is refused for its
/// run context; a `model:` rule protects nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_rule_makes_the_model_calls_protected(pool: PgPool) {
    let mock = MockServer::start().await;
    let (tenant, _) = topology(&pool, &mock.uri(), "active").await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    assert_eq!(
        model_call_needs_a_handle(&state, &tenant).await,
        None,
        "no rule: a model call is no protected action"
    );
    insert_policy(
        &pool,
        &tenant,
        &requires_verification("verify-before-model", LLM_ACTION, "deny", "enforce"),
    )
    .await;
    run_policy::sets().invalidate(&tenant, Some(RG)).await;
    let refused = model_call_needs_a_handle(&state, &tenant)
        .await
        .expect("an llm: rule protects the model call");
    assert!(refused.contains("ProtectedAction"), "{refused}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_model_tool_call_rule_protects_nothing(pool: PgPool) {
    let mock = MockServer::start().await;
    let (tenant, _) = topology(&pool, &mock.uri(), "active").await;
    insert_policy(
        &pool,
        &tenant,
        &requires_verification(
            "verify-before-lookup",
            &format!("model:{TOOL}"),
            "deny",
            "enforce",
        ),
    )
    .await;
    let state = common::build_test_state_with_redis(pool.clone()).await;
    assert_eq!(
        model_call_needs_a_handle(&state, &tenant).await,
        None,
        "a model call no `llm:` rule names needs no handle"
    );
}

/// The run's three run-policy counts, from its decision records: a step is
/// one event; a held step is one no policy also denied; audit hits are
/// verdicts.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_run_counts_its_run_policy_decisions(pool: PgPool) {
    let tenant = format!("t-llm-rp-{}", uuid::Uuid::new_v4().simple());
    common::seed_tenant(&pool, &tenant).await;
    common::seed_resource_group(&pool, RG, &tenant).await;
    let root = root();
    for (seq, policy, mode, verdict) in [
        (1, "pol-a", "enforce", "deny"),
        (1, "pol-b", "enforce", "deny"),
        (2, "pol-a", "enforce", "approval_required"),
        (3, "pol-a", "enforce", "approval_required"),
        (3, "pol-b", "enforce", "deny"),
        (4, "pol-c", "audit", "deny"),
        (4, "pol-d", "audit", "warn"),
        (5, "pol-c", "audit", "pass"),
        (5, "pol-a", "enforce", "pass"),
    ] {
        sqlx::query(
            "INSERT INTO run_policy_decisions (tenant_id, root_task_id, seq, proxy_log_id, \
             ai_system_id, policy_id, policy_version, kind, verdict, mode, reason, \
             relied_on_seqs, decided_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 1, 'requires', $7, $8, $9, '{}', NOW())",
        )
        .bind(&tenant)
        .bind(&root)
        .bind(seq)
        .bind(format!("log-{seq}"))
        .bind(RG)
        .bind(policy)
        .bind(verdict)
        .bind(mode)
        .bind((verdict != "pass").then_some("no_event"))
        .execute(&pool)
        .await
        .expect("insert a decision");
    }
    let counts =
        brutor_gateway_core::services::run_ledger::run_policy_counts(&pool, &tenant, &root)
            .await
            .expect("count");
    assert_eq!(counts, (2, 1, 2), "(denials, holds, audit hits)");
    let none =
        brutor_gateway_core::services::run_ledger::run_policy_counts(&pool, &tenant, "no-such-run")
            .await
            .expect("count");
    assert_eq!(none, (0, 0, 0));
}

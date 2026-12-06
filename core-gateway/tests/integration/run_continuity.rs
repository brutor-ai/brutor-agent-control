// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Run identity against a real database: opening a run (`POST /v1/runs`)
//! with its sealed row, the run routes named by a handle, and a keyring
//! rotation reaching a running gateway's handles without a restart.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::middleware;
use brutor_gateway_core::routes;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::encryption::keyring::{
    self, Backends, Keyring, LocalBackend, MemorySink, rotation,
};
use brutor_gateway_core::services::run_identity::{self, HandleCheck};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::common;

const T: &str = "tenant-runs";
const SYS: &str = "sys-runs";

fn runs_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/runs", routes::runs::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    sqlx::query(
        "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
         name, is_active, is_system) \
         VALUES ($1, $2, 0, true, 'Runs System', true, false)",
    )
    .bind(SYS)
    .bind(T)
    .execute(pool)
    .await
    .expect("seed system");
    common::make_ai_system(pool, SYS, Some("agent")).await;
}

/// The running gateway's keyring, with an active version that issues
/// handles ([`common::install_issuing_keyring`]).
async fn install_generated_keyring(state: &SharedState) -> String {
    common::install_issuing_keyring(state).await
}

fn post(path: &str, body: Option<Value>, key: &str) -> Request<Body> {
    match body {
        Some(body) => common::build_post_request(path, body, Some(key), Some(T)),
        None => {
            let mut req = common::build_post_request(path, json!({}), Some(key), Some(T));
            *req.body_mut() = Body::empty();
            req
        }
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

type OpeningRow = (
    String,
    Option<String>,
    i32,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    String,
);

/// The opening rows of the tenant, once the background writer wrote
/// `expected` of them.
async fn opening_rows(pool: &PgPool, expected: usize) -> Vec<OpeningRow> {
    for _ in 0..100 {
        let rows: Vec<OpeningRow> = sqlx::query_as(
            "SELECT proxy_type, proxy_subtype, http_status_code, success, error_type, \
                    root_task_id, current_task_id, trace_continuity, delegation_depth, source \
               FROM proxy_logs WHERE tenant_id = $1 AND proxy_type = 'run' ORDER BY timestamp",
        )
        .bind(T)
        .fetch_all(pool)
        .await
        .unwrap();
        if rows.len() >= expected {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the opening rows were not written");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn opening_a_run_issues_a_ten_minute_handle_and_writes_the_sealed_row(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-open").await;
    let state = common::build_test_state(pool.clone());
    let kid = install_generated_keyring(&state).await;

    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", None, &key))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let header = resp.headers()["x-brutor-run-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body = body_json(resp).await;
    assert_eq!(body["run"], header.as_str());
    assert_eq!(body["opened_by"], "api");
    assert_eq!(body["ai_system_id"], SYS);
    assert!(header.starts_with(&format!("brr_v1.{kid}.")), "{header}");

    // The handle is the key's principal's, valid ten minutes.
    let key_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE name = 'k-open'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let principal = format!("api_key:{key_id}");
    let now = run_identity::now_secs();
    let HandleCheck::Valid(v) = run_identity::verify(&state, T, &header, Some(&principal), now)
    else {
        panic!("the issued handle verifies");
    };
    assert_eq!(v.root.to_string(), body["root_task_id"].as_str().unwrap());
    assert_eq!(v.exp - v.iat, run_identity::RUN_OPEN_UNUSED_TTL_SECS);
    assert_eq!(v.by, "api");
    assert_eq!(v.sys.as_deref(), Some(SYS));
    assert_eq!(
        run_identity::verify(&state, T, &header, Some("api_key:another"), now),
        HandleCheck::PrincipalMismatch { kid: kid.clone() }
    );
    assert!(matches!(
        run_identity::verify(&state, "another-tenant", &header, Some(&principal), now),
        HandleCheck::SigFailed { step: 3 }
    ));

    let rows = opening_rows(&pool, 1).await;
    assert_eq!(rows.len(), 1);
    let root = body["root_task_id"].as_str().unwrap().to_owned();
    assert_eq!(
        rows[0],
        (
            "run".into(),
            Some("run_open".into()),
            201,
            true,
            None,
            Some(root.clone()),
            Some(root),
            Some("minted".into()),
            Some(0),
            "gateway".into(),
        )
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_caller_with_no_principal_is_refused_with_a_refused_row(pool: PgPool) {
    seed(&pool).await;
    let platform = common::seed_key(&pool, T, None, true, "platform").await;
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;

    // Refused for its principal first, whatever its body says.
    for body in [None, Some(json!({"name": "x"}))] {
        let resp = runs_app(&state)
            .oneshot(post("/v1/runs", body, &platform))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("x-brutor-run-id").is_none());
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "RUN_PRINCIPAL_REQUIRED");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("RUN_PRINCIPAL_REQUIRED: ")
        );
    }
    let rows = opening_rows(&pool, 2).await;
    for row in rows {
        assert_eq!(row.0, "run");
        assert_eq!(row.1.as_deref(), Some("access_denied"));
        assert_eq!((row.2, row.3), (403, false));
        assert_eq!(row.4.as_deref(), Some("run_continuity"));
        assert_eq!(row.7.as_deref(), Some("minted"));
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_body_member_is_refused_and_writes_no_row(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-body").await;
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;
    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", Some(json!({"name": "x"})), &key))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "invalid_request");
    // An empty object is no member.
    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", Some(json!({})), &key))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let rows = opening_rows(&pool, 1).await;
    assert_eq!(rows.len(), 1, "only the admitted opening wrote a row");
    assert_eq!(rows[0].1.as_deref(), Some("run_open"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_run_routes_take_the_callers_handle_and_refuse_anothers(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-own").await;
    let other = common::seed_api_key(&pool, T, SYS, None, "k-other").await;
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;
    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", None, &key))
        .await
        .unwrap();
    let handle = body_json(resp).await["run"].as_str().unwrap().to_owned();

    // Its own handle names its run: open, so no rollup yet.
    let resp = runs_app(&state)
        .oneshot(common::build_get_request(
            &format!("/v1/runs/{handle}"),
            Some(&key),
            Some(T),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(
        body_json(resp).await["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Run not finalized")
    );

    // A stolen handle: refused, never read as a raw root.
    for path in [
        format!("/v1/runs/{handle}"),
        format!("/v1/runs/{handle}/end"),
    ] {
        let req = if path.ends_with("/end") {
            post(&path, Some(json!({})), &other)
        } else {
            common::build_get_request(&path, Some(&other), Some(T))
        };
        let resp = runs_app(&state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(resp.headers()["brutor-run-context"], "mismatch");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "RUN_PRINCIPAL_MISMATCH");
        assert_eq!(body["error"]["run_context"]["reason"], "principal_mismatch");
    }

    // Garbage in the handle's shape is no run.
    let resp = runs_app(&state)
        .oneshot(common::build_get_request(
            "/v1/runs/brr_garbage",
            Some(&key),
            Some(T),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// A rotation installed in the running keyring applies at once: the old
/// version's handles still verify (decrypt-only), new handles are issued
/// under the new version. No restart.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rotation_reaches_the_running_gateways_handles(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-rot").await;
    let state = common::build_test_state(pool.clone());
    let local = LocalBackend::new(state.config.encryption_key.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let now = keyring::now();
    // Made a second before `now`: the rotation at `now` stages after it.
    let mut doc = rotation::init(&local, local.key_ref(), now - 1, &sink)
        .await
        .unwrap();
    let old = doc.versions[0].kid.clone();
    let backends = Backends::new().with(Arc::new(
        LocalBackend::new(state.config.encryption_key.as_bytes()).unwrap(),
    ));
    state.encryption.keyring().replace_initial(
        Keyring::load(&doc, &backends, "test", &sink).await.unwrap(),
        now,
    );

    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", None, &key))
        .await
        .unwrap();
    let before = body_json(resp).await["run"].as_str().unwrap().to_owned();
    assert!(before.starts_with(&format!("brr_v1.{old}.")));

    rotation::stage(&mut doc, &local, local.key_ref(), now, 0, &sink)
        .await
        .unwrap();
    let new = rotation::activate(&mut doc, now, &sink).unwrap().unwrap();
    state
        .encryption
        .keyring()
        .install(
            Keyring::load(&doc, &backends, "test", &sink).await.unwrap(),
            now,
        )
        .unwrap();

    let resp = runs_app(&state)
        .oneshot(common::build_get_request(
            &format!("/v1/runs/{before}"),
            Some(&key),
            Some(T),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "the old version's handle still names its run (open, no rollup)"
    );
    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", None, &key))
        .await
        .unwrap();
    let after = body_json(resp).await["run"].as_str().unwrap().to_owned();
    assert!(after.starts_with(&format!("brr_v1.{new}.")), "{after}");
}

/// An installation still on its bootstrap version issues handles under it:
/// the bootstrap key id (`boot-` and 11 hex digits) fits a handle, and the
/// handle names it (never another version's).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_bootstrap_keyring_issues_handles_under_its_bootstrap_version(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-boot").await;
    let state = common::build_test_state(pool.clone());
    let kid = state
        .encryption
        .keyring()
        .current()
        .encrypting_kid(brutor_gateway_core::services::encryption::keyring::now())
        .to_owned();
    assert!(kid.starts_with("boot-"), "{kid}");
    let resp = runs_app(&state)
        .oneshot(post("/v1/runs", None, &key))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let header = resp
        .headers()
        .get("x-brutor-run-id")
        .expect("the run header")
        .to_str()
        .unwrap()
        .to_owned();
    let run = body_json(resp).await["run"].as_str().unwrap().to_owned();
    assert_eq!(header, run);
    assert!(run.starts_with(&format!("brr_v1.{kid}.")), "{run}");
}

/// A run admission that refuses, or cannot decide, and records what it was
/// asked.
struct Seam {
    unavailable: bool,
    asked: std::sync::Mutex<Vec<(String, bool, String)>>,
}

#[async_trait::async_trait]
impl brutor_gateway_core::services::run_admission::RunAdmission for Seam {
    async fn admit(
        &self,
        _state: &brutor_gateway_core::services::AppState,
        q: &brutor_gateway_core::services::run_admission::AdmissionQuestion<'_>,
    ) -> Result<(), brutor_gateway_core::services::run_admission::AdmissionRefusal> {
        use brutor_gateway_core::services::run_admission::AdmissionRefusal;
        self.asked.lock().unwrap().push((
            q.opened_by.to_owned(),
            q.opening,
            q.ai_system_id.unwrap_or_default().to_owned(),
        ));
        if self.unavailable {
            return Err(AdmissionRefusal::Unavailable);
        }
        Err(AdmissionRefusal::Refused {
            code: "RUNTIME_HOOKS_REQUIRED",
            sentence: "AI System 'Runs System' admits runs opened by its runtime hooks only".into(),
            docs_path: "/governance/runtime-hooks/#runtime_hooks_required",
        })
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_run_admission_is_asked_at_an_opening_and_its_refusal_is_recorded(pool: PgPool) {
    seed(&pool).await;
    let key = common::seed_api_key(&pool, T, SYS, None, "k-seam").await;
    for unavailable in [false, true] {
        let seam = Arc::new(Seam {
            unavailable,
            asked: Default::default(),
        });
        let mut state = common::new_state(pool.clone());
        state.run_admission = seam.clone();
        let state: SharedState = Arc::new(state);
        install_generated_keyring(&state).await;
        let resp = runs_app(&state)
            .oneshot(post("/v1/runs", None, &key))
            .await
            .unwrap();
        assert_eq!(
            seam.asked.lock().unwrap().as_slice(),
            &[("api".to_owned(), true, SYS.to_owned())]
        );
        assert!(resp.headers().get("x-brutor-run-id").is_none());
        if unavailable {
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                body_json(resp).await["error"]["code"],
                "RUN_ADMISSION_UNAVAILABLE"
            );
        } else {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(resp.headers()["brutor-run-context"], "not-admitted");
            let body = body_json(resp).await;
            assert_eq!(body["error"]["code"], "RUNTIME_HOOKS_REQUIRED");
            let context = &body["error"]["run_context"];
            assert_eq!(context["reason"], "not_admitted");
            assert_eq!(context["ai_system_id"], SYS);
            assert_eq!(context["ai_system_name"], "Runs System");
            assert_eq!(
                context["docs_url"],
                "https://docs.brutor.ai/governance/runtime-hooks/#runtime_hooks_required"
            );
        }
    }
    let rows = opening_rows(&pool, 2).await;
    assert_eq!(rows.len(), 2);
    for (row, status) in rows.iter().zip([403, 503]) {
        assert_eq!(row.1.as_deref(), Some("access_denied"));
        assert_eq!(row.2, status);
        assert_eq!(row.4.as_deref(), Some("run_admission"));
    }
}

// ---------------------------------------------------------------------------
// Every surface: a stolen handle, a refreshed credential
// ---------------------------------------------------------------------------

/// The governed surfaces, each in its own response family.
#[derive(Clone, Copy, Debug)]
enum Surface {
    Chat,
    Embeddings,
    Messages,
    Gemini,
    Mcp,
    Vmcp,
    Skill,
    A2aOutbound,
    A2aInbound,
    A2aV1,
}

const SURFACES: [Surface; 10] = [
    Surface::Chat,
    Surface::Embeddings,
    Surface::Messages,
    Surface::Gemini,
    Surface::Mcp,
    Surface::Vmcp,
    Surface::Skill,
    Surface::A2aOutbound,
    Surface::A2aInbound,
    Surface::A2aV1,
];

/// Every surface mounted where production mounts it, under the request
/// layers production installs.
fn surfaces_app(state: &SharedState) -> axum::Router {
    axum::Router::new()
        .nest("/v1/runs", routes::runs::router())
        .nest("/v1/proxy/llm", routes::llm::router())
        .nest("/v1", routes::anthropic::router())
        .merge(routes::gemini::router())
        .nest("/v1/proxy/mcp", routes::mcp::router())
        .nest("/v1/proxy/vmcp", routes::vmcp::router())
        .nest("/v1/proxy/skills", routes::skills::router())
        .nest("/v1/proxy/a2a", routes::a2a::router())
        .nest("/a2a", routes::a2a_v1::router())
        .layer(middleware::tenant::TenantLayer::new(state.clone()))
        .layer(middleware::run_end::RunEndLayer::new(
            state.mcp_sessions.clone(),
        ))
        .with_state(state.clone())
}

/// A call to `surface` by `key` presenting `run` (`X-Brutor-Run-Id`). The
/// targets need not exist: the run is resolved before anything is served.
fn surface_call(surface: Surface, key: &str, run: Option<&str>) -> Request<Body> {
    let (path, body) = match surface {
        Surface::Chat => (
            "/v1/proxy/llm/chat/completions".to_string(),
            json!({"model": "no-such-model", "messages": [{"role": "user", "content": "hi"}]}),
        ),
        Surface::Embeddings => (
            "/v1/proxy/llm/embeddings".to_string(),
            json!({"model": "no-such-model", "input": "hi"}),
        ),
        Surface::Messages => (
            "/v1/messages".to_string(),
            json!({"model": "no-such-model", "max_tokens": 8,
                   "messages": [{"role": "user", "content": "hi"}]}),
        ),
        Surface::Gemini => (
            "/v1beta/models/no-such-model:generateContent".to_string(),
            json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
        ),
        Surface::Mcp => (
            "/v1/proxy/mcp/ms-none".to_string(),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        ),
        Surface::Vmcp => (
            "/v1/proxy/vmcp/vs-none".to_string(),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        ),
        Surface::Skill => (
            "/v1/proxy/skills/execute".to_string(),
            json!({"skill_name": "no-such-skill"}),
        ),
        Surface::A2aOutbound => (
            "/v1/proxy/a2a/outbound".to_string(),
            json!({"target_card_id": "card-none", "capability": "x.y", "message": {}}),
        ),
        Surface::A2aInbound => (
            "/v1/proxy/a2a/inbound".to_string(),
            json!({"target_card_id": "card-none", "capability": "x.y", "message": {}}),
        ),
        Surface::A2aV1 => (
            format!("/a2a/{T}/no-such-card/message:send"),
            json!({"message": {"messageId": "m-1", "role": "ROLE_USER",
                               "parts": [{"text": "hi"}]}}),
        ),
    };
    let mut req = common::build_post_request(&path, body, Some(key), Some(T));
    if let Some(run) = run {
        req.headers_mut()
            .insert("x-brutor-run-id", run.parse().unwrap());
    }
    req
}

/// The refusal's code and its `run_context` member, where the family puts
/// them: OpenAI-shaped and canonical `error.{code, run_context}`,
/// Anthropic `error.run_context` (its `type` is the class), `google.rpc`
/// `error.details[]` (`@type` RunContext), legacy A2A `{error, code}`.
fn refusal_of(surface: Surface, body: &Value) -> (Option<String>, Value) {
    let err = &body["error"];
    match surface {
        Surface::Gemini | Surface::A2aV1 => {
            let detail = err["details"]
                .as_array()
                .and_then(|d| {
                    d.iter()
                        .find(|d| d["@type"] == run_identity::RUN_CONTEXT_DETAIL_TYPE)
                })
                .cloned()
                .unwrap_or(Value::Null);
            let code = err["message"]
                .as_str()
                .and_then(|m| m.split(':').next())
                .map(str::to_owned);
            (code, detail)
        }
        Surface::Messages => (
            err["message"]
                .as_str()
                .and_then(|m| m.split(':').next())
                .map(str::to_owned),
            err["run_context"].clone(),
        ),
        _ if err.is_string() => (
            body["code"].as_str().map(str::to_owned),
            body["run_context"].clone(),
        ),
        _ => (
            err["code"].as_str().map(str::to_owned),
            err["run_context"].clone(),
        ),
    }
}

/// An agent identity and `n` API keys of it (each a credential the agent
/// refreshes to): one principal, `agent:<id>`.
async fn agent_with_keys(pool: &PgPool, agent: &str, n: usize) -> Vec<String> {
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
         VALUES ($1, $2, $1, 'manual', true, 'active', false)",
    )
    .bind(agent)
    .bind(T)
    .execute(pool)
    .await
    .expect("seed agent");
    let mut keys = Vec::new();
    for i in 0..n {
        let name = format!("{agent}-key-{i}");
        let key = common::seed_api_key(pool, T, SYS, None, &name).await;
        sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE tenant_id = $2 AND name = $3")
            .bind(agent)
            .bind(T)
            .bind(&name)
            .execute(pool)
            .await
            .expect("bind key to agent");
        keys.push(key);
    }
    keys
}

/// A refused row: status, success, `error_type`, subtype, root.
type RefusedRow = (i32, bool, Option<String>, Option<String>, Option<String>);

/// A handle issued to one caller, presented by another on every surface,
/// is refused `403 RUN_PRINCIPAL_MISMATCH` in that surface's own envelope,
/// with the `Brutor-Run-Context: mismatch` header and a refused row; the
/// other caller never gets onto the run.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_stolen_handle_is_refused_on_every_surface_in_its_envelope(pool: PgPool) {
    seed(&pool).await;
    let owner = common::seed_api_key(&pool, T, SYS, None, "k-owner").await;
    let thief = common::seed_api_key(&pool, T, SYS, None, "k-thief").await;
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;
    let resp = surfaces_app(&state)
        .oneshot(post("/v1/runs", None, &owner))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let handle = body_json(resp).await["run"].as_str().unwrap().to_owned();
    let owner_root = match run_identity::verify(
        &state,
        T,
        &handle,
        Some(&common::bearer_principal(&state, T, &owner).await),
        run_identity::now_secs(),
    ) {
        HandleCheck::Valid(valid) => valid.root.to_string(),
        other => panic!("the owner's handle: {other:?}"),
    };

    for surface in SURFACES {
        let resp = surfaces_app(&state)
            .oneshot(surface_call(surface, &thief, Some(&handle)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{surface:?}");
        assert_eq!(
            resp.headers()["brutor-run-context"],
            "mismatch",
            "{surface:?}"
        );
        assert!(
            resp.headers().get("x-brutor-run-id").is_none(),
            "{surface:?}: a refused run context hands out no run"
        );
        let body = body_json(resp).await;
        let (code, context) = refusal_of(surface, &body);
        assert_eq!(
            code.as_deref(),
            Some("RUN_PRINCIPAL_MISMATCH"),
            "{surface:?}: {body}"
        );
        assert_eq!(
            context["reason"], "principal_mismatch",
            "{surface:?}: {body}"
        );
        assert_eq!(context["presented"], "handle", "{surface:?}: {body}");
    }

    // One refused row per call, none of them on the owner's run.
    let rows: Vec<RefusedRow> = {
        let mut rows = Vec::new();
        for _ in 0..100 {
            rows = sqlx::query_as(
                "SELECT http_status_code, success, error_type, proxy_subtype, root_task_id \
                   FROM proxy_logs WHERE tenant_id = $1 AND error_type = 'run_continuity'",
            )
            .bind(T)
            .fetch_all(&pool)
            .await
            .unwrap();
            if rows.len() >= SURFACES.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rows
    };
    assert_eq!(rows.len(), SURFACES.len(), "{rows:?}");
    for (status, success, _, subtype, root) in rows {
        assert_eq!(status, 403);
        assert!(!success);
        assert_eq!(subtype.as_deref(), Some("access_denied"));
        assert_ne!(root.as_deref(), Some(owner_root.as_str()));
    }
}

/// The root of the run a response hands back, read with the caller's own
/// principal.
fn root_of_response(
    state: &SharedState,
    resp: &axum::response::Response,
    principal: &str,
) -> String {
    let handle = resp
        .headers()
        .get("x-brutor-run-id")
        .unwrap_or_else(|| panic!("no run on a {} response", resp.status()))
        .to_str()
        .unwrap()
        .to_owned();
    match run_identity::verify(state, T, &handle, Some(principal), run_identity::now_secs()) {
        HandleCheck::Valid(valid) => valid.root.to_string(),
        other => panic!("the response's handle: {other:?}"),
    }
}

/// A refreshed credential keeps the run: an agent that asserts its run with
/// one key and continues it with another (the next token of the same
/// identity) stays on one root, whether it echoes its handle or asserts
/// the same id again; another agent asserting the same id is on another
/// run. On the LLM, MCP, skill and A2A surfaces.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_token_refresh_mid_run_keeps_the_run(pool: PgPool) {
    seed(&pool).await;
    let keys = agent_with_keys(&pool, "agent-refresh", 2).await;
    let other = agent_with_keys(&pool, "agent-other", 1).await;
    // Models are switched off for the tenant: an LLM call is refused after
    // its run is resolved, and its refused row names the run.
    sqlx::query("UPDATE tenants SET features = '{\"models\": false}'::json WHERE id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;
    let principal = "agent:agent-refresh";
    let expected = common::asserted_run_root(&state, T, principal, "task-77");

    for surface in [
        Surface::Mcp,
        Surface::Skill,
        Surface::A2aOutbound,
        Surface::A2aV1,
    ] {
        // The first key asserts the run.
        let resp = surfaces_app(&state)
            .oneshot(surface_call(surface, &keys[0], Some("task-77")))
            .await
            .unwrap();
        let first = root_of_response(&state, &resp, principal);
        assert_eq!(first, expected, "{surface:?}");
        let handle = resp.headers()["x-brutor-run-id"]
            .to_str()
            .unwrap()
            .to_owned();

        // The refreshed key echoes the handle: the same run.
        let resp = surfaces_app(&state)
            .oneshot(surface_call(surface, &keys[1], Some(&handle)))
            .await
            .unwrap();
        assert_eq!(
            root_of_response(&state, &resp, principal),
            expected,
            "{surface:?}"
        );

        // Or asserts the same id again: the same run.
        let resp = surfaces_app(&state)
            .oneshot(surface_call(surface, &keys[1], Some("task-77")))
            .await
            .unwrap();
        assert_eq!(
            root_of_response(&state, &resp, principal),
            expected,
            "{surface:?}"
        );

        // Another agent, the same id: another run.
        let resp = surfaces_app(&state)
            .oneshot(surface_call(surface, &other[0], Some("task-77")))
            .await
            .unwrap();
        assert_ne!(
            root_of_response(&state, &resp, "agent:agent-other"),
            expected,
            "{surface:?}"
        );
    }

    // The LLM surface: the refused call's row (models are off) lands on the
    // asserted run for both keys.
    for key in &keys {
        let resp = surfaces_app(&state)
            .oneshot(surface_call(Surface::Chat, key, Some("task-77")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
    let mut roots: Vec<Option<String>> = Vec::new();
    for _ in 0..100 {
        roots = sqlx::query_scalar(
            "SELECT root_task_id FROM proxy_logs \
              WHERE tenant_id = $1 AND proxy_type = 'llm' AND actor_agent_id = 'agent-refresh'",
        )
        .bind(T)
        .fetch_all(&pool)
        .await
        .unwrap();
        if roots.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        roots.len() >= 2,
        "the LLM refusals wrote their rows: {roots:?}"
    );
    assert!(
        roots
            .iter()
            .all(|r| r.as_deref() == Some(expected.as_str())),
        "{roots:?}"
    );
}

/// A request refused at authentication has no principal, so no run is
/// resolved: the row it writes carries a new root of its own.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_authentication_keeps_a_minted_root(pool: PgPool) {
    seed(&pool).await;
    let state = common::build_test_state(pool.clone());
    install_generated_keyring(&state).await;
    let resp = surfaces_app(&state)
        .oneshot(surface_call(
            Surface::Mcp,
            "sk_brutor_api_test_not-a-key",
            Some("task-401"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        resp.headers().get("x-brutor-run-id").is_none(),
        "a caller that did not authenticate is handed no run"
    );
    let mut rows: Vec<(Option<String>, Option<String>)> = Vec::new();
    for _ in 0..40 {
        rows = sqlx::query_as(
            "SELECT root_task_id, trace_continuity FROM proxy_logs \
              WHERE tenant_id = $1 AND http_status_code = 401",
        )
        .bind(T)
        .fetch_all(&pool)
        .await
        .unwrap();
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for (root, continuity) in rows {
        assert_ne!(root, Some(String::new()));
        assert_ne!(continuity.as_deref(), Some("client_asserted"));
        assert_ne!(continuity.as_deref(), Some("handle"));
    }
}

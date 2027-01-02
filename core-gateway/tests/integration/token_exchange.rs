// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The token exchange: the route as mounted (tenant required, the form's
// refusals in the RFC 6749 envelope, never cached), and the subjects it
// refuses whatever they say: an API key, a Brutor token, a JWT that does
// not verify.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::middleware::tenant::TenantContext;
use brutor_gateway_core::routes::auth_token;
use brutor_gateway_core::routes::request::Caller;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::token_service::aws_sts::Sts;

use super::common;

pub(crate) const FORM: &str = "application/x-www-form-urlencoded";

/// A form body from `(name, value)` pairs.
pub(crate) fn form(params: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(params).expect("a form")
}

/// The exchange form for `subject_token` of `subject_token_type`.
pub(crate) fn exchange_form(subject_token: &str, subject_token_type: &str) -> String {
    form(&[
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", subject_token),
        ("subject_token_type", subject_token_type),
    ])
}

/// An answer: status, the JSON body and the caching headers.
pub(crate) struct Answer {
    pub status: StatusCode,
    pub body: serde_json::Value,
    pub cache_control: Option<String>,
    pub pragma: Option<String>,
}

pub(crate) async fn answer(response: axum::response::Response) -> Answer {
    let status = response.status();
    let (cache_control, pragma) = {
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        (header("cache-control"), header("pragma"))
    };
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    Answer {
        status,
        body,
        cache_control,
        pragma,
    }
}

/// The exchange for `tenant`, as the route serves it, with `sts` asked for
/// AWS subjects. `headers` are added to the request.
pub(crate) async fn exchange(
    state: &SharedState,
    sts: &dyn Sts,
    tenant: &str,
    headers: &[(&str, &str)],
    body: String,
) -> Answer {
    let mut request = Request::post(auth_token::PATH).header("content-type", FORM);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let request = request.body(Body::from(body)).unwrap();
    let tenant = TenantContext {
        tenant_id: tenant.to_owned(),
        suspended: false,
    };
    let caller = Caller::detached(
        None,
        axum::http::Method::POST,
        auth_token::PATH,
        state.pop.clone(),
    );
    answer(auth_token::serve(state, sts, Some(tenant), caller, request).await).await
}

/// The refusal an answer carries, held to the envelope.
pub(crate) fn refused(answer: &Answer) -> (StatusCode, &str, &str) {
    let code = answer.body["brutor_code"].as_str().expect("a brutor_code");
    let description = answer.body["error_description"]
        .as_str()
        .expect("an error_description");
    assert!(
        description.starts_with(&format!("{code}: ")),
        "{description}"
    );
    assert_eq!(answer.cache_control.as_deref(), Some("no-store"));
    assert_eq!(answer.pragma.as_deref(), Some("no-cache"));
    (
        answer.status,
        answer.body["error"].as_str().expect("an error"),
        code,
    )
}

/// An agent identity of `idp` for `subject`, standing, member of `groups`.
pub(crate) async fn seed_agent(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    idp: &str,
    subject: &str,
    groups: &[&str],
) {
    sqlx::query(
        "INSERT INTO agent_identities (id, tenant_id, name, idp_server_id, idp_subject) \
         VALUES ($1, $2, $1, $3, $4)",
    )
    .bind(id)
    .bind(tenant)
    .bind(idp)
    .bind(subject)
    .execute(pool)
    .await
    .expect("seed an agent identity");
    for group in groups {
        sqlx::query(
            "INSERT INTO resource_group_agent_members (id, tenant_id, agent_id, group_id) \
             VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM resource_group_agent_members), $1, $2, $3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(group)
        .execute(pool)
        .await
        .expect("seed a membership");
    }
}

/// A `token_exchange` audit row, as the tests read it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ExchangeRow {
    pub tenant_id: String,
    pub proxy_type: String,
    pub proxy_subtype: Option<String>,
    pub agent_authz_decision: Option<String>,
    pub http_status_code: Option<i32>,
    pub error_message: Option<String>,
    pub is_auth_event: bool,
    pub client_ip: Option<String>,
    pub actor_agent_id: Option<String>,
    pub resource_group_id: Option<String>,
    pub credential_kind: Option<String>,
    pub credential_assurance: Option<String>,
    pub credential_ref: Option<String>,
    pub custom_metadata: Option<serde_json::Value>,
    pub row_hash: Option<String>,
}

/// The `token_exchange` rows of `tenant`, oldest first, once `n` are there
/// (or after three seconds, whatever is there).
pub(crate) async fn exchange_rows(pool: &PgPool, tenant: &str, n: usize) -> Vec<ExchangeRow> {
    let mut rows = Vec::new();
    for _ in 0..60 {
        rows = sqlx::query_as::<_, ExchangeRow>(
            "SELECT tenant_id, proxy_type::text AS proxy_type, proxy_subtype, \
                    agent_authz_decision, http_status_code, error_message, is_auth_event, \
                    client_ip, actor_agent_id, resource_group_id, credential_kind, \
                    credential_assurance, credential_ref, custom_metadata, row_hash \
               FROM proxy_logs \
              WHERE tenant_id = $1 AND proxy_subtype = 'token_exchange' \
              ORDER BY timestamp, id",
        )
        .bind(tenant)
        .fetch_all(pool)
        .await
        .expect("read proxy_logs");
        if rows.len() >= n {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    rows
}

/// Every row of `tenant` that is not a `token_exchange` row.
pub(crate) async fn other_rows(pool: &PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 \
            AND proxy_subtype IS DISTINCT FROM 'token_exchange'",
    )
    .bind(tenant)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A stand-in STS that must not be asked.
pub(crate) struct NoSts;

#[async_trait::async_trait]
impl Sts for NoSts {
    async fn get_caller_identity(
        &self,
        _: &brutor_gateway_core::services::token_service::aws_sts::SignedRequest,
    ) -> Result<
        brutor_gateway_core::services::token_service::aws_sts::CallerIdentity,
        brutor_gateway_core::services::token_service::exchange::Refusal,
    > {
        panic!("STS was asked")
    }
}

pub(crate) const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_route_is_mounted_and_needs_a_tenant(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    let app = common::community_app(pool.clone());
    // No tenant: the tenant layer refuses before the exchange.
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/token")
                .header("content-type", FORM)
                .body(Body::from(exchange_form("a.b.c", JWT)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // With the tenant: the exchange's own refusal.
    let response = app
        .oneshot(
            Request::post("/v1/auth/token")
                .header("content-type", "application/json")
                .header("x-tenant-id", "t1")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let answer = answer(response).await;
    assert_eq!(
        refused(&answer),
        (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "request_invalid"
        )
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_suspended_tenant_is_refused(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    sqlx::query("UPDATE tenants SET suspended = true WHERE id = 't1'")
        .execute(&pool)
        .await
        .unwrap();
    let response = common::community_app(pool.clone())
        .oneshot(
            Request::post("/v1/auth/token")
                .header("content-type", FORM)
                .header("x-tenant-id", "t1")
                .body(Body::from(exchange_form("a.b.c", JWT)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_body_over_the_bound_and_an_authorization_header_are_refused(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let big = exchange_form(&"a".repeat(40 * 1024), JWT);
    let answer = exchange(&state, &NoSts, "t1", &[], big).await;
    assert_eq!(refused(&answer).2, "request_invalid");
    let answer = exchange(
        &state,
        &NoSts,
        "t1",
        &[("authorization", "Basic Y2xpZW50OnNlY3JldA==")],
        exchange_form("a.b.c", JWT),
    )
    .await;
    assert_eq!(refused(&answer).2, "request_invalid");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_api_key_or_a_brutor_token_is_never_a_subject(pool: PgPool) {
    use base64::Engine as _;
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let brutor_token = format!(
        "{}.{}.c2ln",
        b64(r#"{"alg":"ES256","typ":"brutor-at+jwt","kid":"k"}"#),
        b64(r#"{"sub":"agent-1"}"#)
    );
    for subject in ["sk_brutor_api_0123456789abcdef", brutor_token.as_str()] {
        let answer = exchange(&state, &NoSts, "t1", &[], exchange_form(subject, JWT)).await;
        assert_eq!(
            refused(&answer),
            (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "subject_token_invalid"
            ),
            "{subject}"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_jwt_that_does_not_verify_is_refused_without_detail(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let unverifiable = super::workload_identity::mint_token(
        "https://idp.nowhere.example",
        "spiffe://example.org/agent",
        "k1",
        usize::try_from(common::db_now().unix_seconds() + 600).unwrap(),
    );
    let answer = exchange(&state, &NoSts, "t1", &[], exchange_form(&unverifiable, JWT)).await;
    assert_eq!(
        refused(&answer),
        (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "subject_token_invalid"
        )
    );
    assert_eq!(
        answer.body["error_description"],
        "subject_token_invalid: the subject token was not accepted"
    );
    // The refusal is a row of its own, sealed into the audit chain.
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.tenant_id, "t1");
    assert_eq!(row.proxy_type, "oauth");
    assert_eq!(row.proxy_subtype.as_deref(), Some("token_exchange"));
    assert!(
        row.error_message
            .as_deref()
            .is_some_and(|m| m.starts_with("subject_token_invalid: ")),
        "{row:?}"
    );
    assert_eq!(row.agent_authz_decision.as_deref(), Some("deny"));
    assert_eq!(row.http_status_code, Some(400));
    assert!(row.is_auth_event);
    assert!(row.row_hash.is_some(), "chained");
    assert_eq!(row.actor_agent_id, None, "no subject was verified");
    let meta = row.custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["outcome"], "refused");
    assert_eq!(meta["brutor_code"], "subject_token_invalid");
    assert_eq!(meta["subject_token_type"], "jwt");
    // Nothing of the subject token enters the row.
    let text = serde_json::to_string(&meta).unwrap();
    assert!(
        !text.contains(&unverifiable) && !text.contains("spiffe://"),
        "{text}"
    );
    assert_eq!(other_rows(&pool, "t1").await, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refused_exchange_names_the_callers_address(pool: PgPool) {
    use brutor_gateway_core::services::token_service::exchange::{self, Caller};
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let form = exchange::parse_form(Some(FORM), false, exchange_form("a.b.c", JWT).as_bytes())
        .expect("a form");
    let caller = Caller {
        tenant_id: "t1",
        requested_group: None,
        client_ip: Some("203.0.113.9".into()),
    };
    let refused = exchange::exchange(&state, &NoSts, &caller, &form, None).await;
    assert_eq!(
        refused.err().map(|r| r.code()),
        Some("subject_token_invalid")
    );
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].client_ip.as_deref(), Some("203.0.113.9"));
}

/// A request that is not a token exchange form is a refused exchange too.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_that_is_not_an_exchange_form_is_recorded(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let answer = exchange(
        &state,
        &NoSts,
        "t1",
        &[],
        form(&[("grant_type", "password")]),
    )
    .await;
    assert_eq!(refused(&answer).2, "request_invalid");
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows.len(), 1);
    let meta = rows[0].custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["outcome"], "refused");
    assert_eq!(meta["brutor_code"], "request_invalid");
}

/// A caller replaying refusals cannot grow the audit chain without bound:
/// past the per-address bound a window's refusals are counted, and the next
/// row written for that address says how many went unrecorded.
#[sqlx::test(migrations = "./tests/migrations")]
async fn refused_rows_are_bounded_per_caller(pool: PgPool) {
    use brutor_gateway_core::services::token_service::exchange::{
        self, Caller, REFUSAL_ROWS_PER_WINDOW,
    };
    common::seed_tenant(&pool, "t-flood").await;
    let state = common::build_community_test_state(pool.clone());
    let form = exchange::parse_form(Some(FORM), false, exchange_form("a.b.c", JWT).as_bytes())
        .expect("a form");
    let caller = Caller {
        tenant_id: "t-flood",
        requested_group: None,
        client_ip: Some("198.51.100.77".into()),
    };
    let tries = REFUSAL_ROWS_PER_WINDOW + 25;
    for _ in 0..tries {
        assert!(
            exchange::exchange(&state, &NoSts, &caller, &form, None)
                .await
                .is_err()
        );
    }
    // Another caller is not held to the first one's bound.
    let other = Caller {
        client_ip: Some("198.51.100.78".into()),
        ..caller.clone()
    };
    assert!(
        exchange::exchange(&state, &NoSts, &other, &form, None)
            .await
            .is_err()
    );
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let rows = exchange_rows(&pool, "t-flood", REFUSAL_ROWS_PER_WINDOW + 1).await;
    let flooding = rows
        .iter()
        .filter(|r| r.client_ip.as_deref() == Some("198.51.100.77"))
        .count();
    assert_eq!(flooding, REFUSAL_ROWS_PER_WINDOW);
    assert_eq!(rows.len(), REFUSAL_ROWS_PER_WINDOW + 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_workload_jwt_is_exchanged_for_a_token_that_never_outlives_it(pool: PgPool) {
    use super::workload_identity::{mint_token, mock_jwks, seed_idp};
    brutor_gateway_core::services::token_service::signing_keys::clear_cache();
    common::seed_tenant(&pool, "t1").await;
    common::seed_resource_group(&pool, "rg-1", "t1").await;
    let jwks = mock_jwks("k1").await;
    let issuer = "https://idp.workload.example";
    seed_idp(
        &pool,
        "idp-wl",
        "t1",
        issuer,
        &format!("{}/jwks", jwks.uri()),
    )
    .await;
    sqlx::query("UPDATE idp_servers SET workload_kind = 'generic_oidc' WHERE id = 'idp-wl'")
        .execute(&pool)
        .await
        .unwrap();
    let subject = "spiffe://example.org/agent";
    seed_agent(&pool, "t1", "agent-wl", "idp-wl", subject, &["rg-1"]).await;
    let state = common::build_community_test_state(pool.clone());
    super::brutor_token_use::seed_token_key(&pool, &state, "t1", 0, "active", None).await;

    let exp = common::db_now().unix_seconds() + 600;
    let jwt = mint_token(issuer, subject, "k1", usize::try_from(exp).unwrap());
    let answer = exchange(&state, &NoSts, "t1", &[], exchange_form(&jwt, JWT)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // Bounded by the subject's own expiry, never past it.
    let expires_in = answer.body["expires_in"].as_i64().expect("expires_in");
    assert!((590..=600).contains(&expires_in), "{expires_in}");
    let token = answer.body["access_token"].as_str().expect("a token");
    let verified = brutor_gateway_core::services::token_service::verify_brutor_token(
        &pool,
        "t1",
        &state.config.public_url,
        token,
    )
    .await
    .expect("readable")
    .expect("verifies");
    assert_eq!(verified.agent_id, "agent-wl");
    assert_eq!(verified.parent_ref, format!("token:idp-wl:{subject}"));
    assert!(verified.expires_at <= exp);

    // The issuance is a sealed row of its own: who, from which issuer, at
    // which assurance, for how long.
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.agent_authz_decision.as_deref(), Some("allow"));
    assert_eq!(row.http_status_code, Some(200));
    assert_eq!(row.actor_agent_id.as_deref(), Some("agent-wl"));
    assert_eq!(row.resource_group_id.as_deref(), Some("rg-1"));
    assert_eq!(row.credential_kind.as_deref(), Some("workload_token"));
    assert_eq!(row.credential_assurance.as_deref(), Some("workload"));
    assert_eq!(
        row.credential_ref.as_deref(),
        Some(format!("token:idp-wl:{subject}").as_str())
    );
    assert!(row.row_hash.is_some(), "chained");
    let meta = row.custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["outcome"], "issued");
    assert_eq!(meta["subject"], subject);
    assert_eq!(meta["idp_server_id"], "idp-wl");
    assert_eq!(meta["issuer"], issuer);
    assert_eq!(meta["assurance"], "workload");
    assert_eq!(meta["subject_token_type"], "jwt");
    assert_eq!(meta["jti"], verified.jti);
    assert_eq!(meta["lifetime_s"], expires_in);
    assert_eq!(meta["expires_at"], verified.expires_at);
    let text = serde_json::to_string(&meta).unwrap();
    assert!(
        !text.contains(token) && !text.contains(&jwt),
        "no token enters the row"
    );
}

/// A forwarded header from a peer that is not a trusted proxy (a proxy
/// missing from `BRUTOR_TRUSTED_PROXIES`): served with the peer as the
/// caller and raised in the tenant's Assurance Inbox; refused with 400 when
/// strict.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_forwarded_header_from_an_unlisted_peer_is_raised_and_refused_when_strict(pool: PgPool) {
    use axum::extract::ConnectInfo;
    use brutor_gateway_core::services::trusted_proxies::TrustedProxies;
    common::seed_tenant(&pool, "t1").await;
    for strict in [false, true] {
        let mut state = common::new_state(pool.clone());
        state.config.trusted_proxies = TrustedProxies::parse("10.0.0.0/8")
            .expect("a list")
            .with_strict(strict);
        let app = common::compose(state, Vec::new()).app;
        let mut request = Request::post("/v1/auth/token")
            .header("content-type", FORM)
            .header("x-tenant-id", "t1")
            .header("x-forwarded-for", "198.51.100.7")
            .body(Body::from(exchange_form("a.b.c", JWT)))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(std::net::SocketAddr::from((
                [192, 0, 2, 10],
                4000,
            ))));
        let answer = answer(app.oneshot(request).await.unwrap()).await;
        if strict {
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
            assert_eq!(answer.body["code"], "forwarded_header_from_untrusted_peer");
        } else {
            assert_eq!(refused(&answer).2, "subject_token_invalid");
            // The caller is the peer: the header was not believed.
            let rows = exchange_rows(&pool, "t1", 1).await;
            assert_eq!(rows[0].client_ip.as_deref(), Some("192.0.2.10"));
        }
    }
    // One Identity item for the tenant, whatever the number of requests.
    let mut items: Vec<(String, String, serde_json::Value)> = Vec::new();
    for _ in 0..60 {
        items = sqlx::query_as(
            "SELECT category, severity, evidence FROM assurance_inbox_items \
              WHERE tenant_id = 't1' AND fingerprint = 'forwarded_header_from_untrusted_peer'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        if !items.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(
        (items[0].0.as_str(), items[0].1.as_str()),
        ("identity", "warning")
    );
    assert_eq!(items[0].2["peer"], "192.0.2.10");
    assert_eq!(items[0].2["header"], "x-forwarded-for");
}

/// From a listed proxy, the forwarded address is the caller's and nothing
/// is raised.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_listed_proxy_is_believed_and_not_raised(pool: PgPool) {
    use axum::extract::ConnectInfo;
    use brutor_gateway_core::services::trusted_proxies::TrustedProxies;
    common::seed_tenant(&pool, "t1").await;
    let mut state = common::new_state(pool.clone());
    state.config.trusted_proxies = TrustedProxies::parse("10.0.0.0/8")
        .expect("a list")
        .with_strict(true);
    let app = common::compose(state, Vec::new()).app;
    let mut request = Request::post("/v1/auth/token")
        .header("content-type", FORM)
        .header("x-tenant-id", "t1")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Body::from(exchange_form("a.b.c", JWT)))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from((
            [10, 0, 0, 2],
            4000,
        ))));
    let answer = answer(app.oneshot(request).await.unwrap()).await;
    assert_eq!(refused(&answer).2, "subject_token_invalid");
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows[0].client_ip.as_deref(), Some("198.51.100.7"));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let items: i64 =
        sqlx::query_scalar("SELECT count(*) FROM assurance_inbox_items WHERE tenant_id = 't1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(items, 0);
}

/// An exchange whose body never comes, dropped (the client disconnected):
/// its row is written as an interrupted exchange, typed `token_exchange`
/// from the moment the request was served, not only when it completes.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_dropped_before_its_form_arrives_is_an_interrupted_exchange(pool: PgPool) {
    common::seed_tenant(&pool, "t1").await;
    let state = common::build_community_test_state(pool.clone());
    let dropped = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        hanging_exchange(&state, "t1", Some("198.51.100.9")),
    )
    .await;
    assert!(
        dropped.is_err(),
        "the exchange finished before it was dropped"
    );
    let rows = exchange_rows(&pool, "t1", 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.proxy_type, "oauth");
    assert_eq!(row.proxy_subtype.as_deref(), Some("token_exchange"));
    assert_eq!(row.client_ip.as_deref(), Some("198.51.100.9"));
    assert_eq!(row.actor_agent_id, None, "no subject was verified");
    let meta = row.custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["interrupted"], true);
    assert!(row.row_hash.is_some(), "chained");
    // A completed exchange writes no interrupted row.
    let answer = exchange(&state, &NoSts, "t1", &[], form(&[("grant_type", "x")])).await;
    assert_eq!(refused(&answer).2, "request_invalid");
    let rows = exchange_rows(&pool, "t1", 2).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[1].custom_metadata.as_ref().unwrap()["outcome"],
        "refused"
    );
    assert!(
        rows[1]
            .custom_metadata
            .as_ref()
            .unwrap()
            .get("interrupted")
            .is_none()
    );
}

/// Dropped exchanges at any rate grow the audit chain by a bounded number of
/// rows per caller; another address of the tenant has its own bound.
#[sqlx::test(migrations = "./tests/migrations")]
async fn interrupted_exchange_rows_are_bounded_per_caller(pool: PgPool) {
    use brutor_gateway_core::services::proxy_logger::INTERRUPTED_EXCHANGE_ROWS_PER_CALLER as BOUND;
    common::seed_tenant(&pool, "t-drop").await;
    let state = common::build_community_test_state(pool.clone());
    for _ in 0..BOUND + 10 {
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            hanging_exchange(&state, "t-drop", Some("198.51.100.77")),
        )
        .await;
    }
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        hanging_exchange(&state, "t-drop", Some("198.51.100.78")),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let rows = exchange_rows(&pool, "t-drop", BOUND + 1).await;
    let flooding = rows
        .iter()
        .filter(|r| r.client_ip.as_deref() == Some("198.51.100.77"))
        .count();
    assert_eq!(flooding, BOUND);
    assert_eq!(rows.len(), BOUND + 1);
}

/// An exchange request whose body never arrives, from `ip`.
async fn hanging_exchange(state: &SharedState, tenant: &str, ip: Option<&str>) {
    let request = Request::post(auth_token::PATH)
        .header("content-type", FORM)
        .body(Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap();
    let tenant = TenantContext {
        tenant_id: tenant.to_owned(),
        suspended: false,
    };
    let caller = Caller::detached(
        ip.map(str::to_owned),
        axum::http::Method::POST,
        auth_token::PATH,
        state.pop.clone(),
    );
    let _ = auth_token::serve(state, &NoSts, Some(tenant), caller, request).await;
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The token exchange with a signed AWS STS request as the subject, against a
// stand-in STS: the issued token and what it carries, the refusals before STS
// is asked (unknown server id, stale request), STS's refusal and its absence,
// the caller ARN, the agent (standing, required claims, acting group), the
// lifetime bound by the group's policy, the signing key, and the bound on
// STS calls in flight.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use sqlx::PgPool;
use wiremock::matchers::{body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::token_service::aws_sts::{HttpSts, StsLimits};
use brutor_gateway_core::services::token_service::{signing_keys, verify_brutor_token};

use super::brutor_token_use::{kid, seed_token_key};
use super::common;
use super::token_exchange::{
    NoSts, exchange, exchange_form, exchange_rows, other_rows, refused, seed_agent,
};

const AWS: &str = "urn:brutor:aws-sts-signed-request";
const TENANT: &str = "t1";
const SERVER_ID: &str = "brutor:t1:3fa9c2d1";
const ROLE: &str = "arn:aws:iam::123456789012:role/loan-screener";
const ASSUMED: &str = "arn:aws:sts::123456789012:assumed-role/loan-screener/i-0abc";
const BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";

/// A signed request (the signature is STS's to check) for `server_id`, dated
/// `skew_s` from now, as the subject token.
pub(crate) fn signed_request(server_id: &str, skew_s: i64) -> String {
    let date = (common::db_now() + brutor_time::SignedDuration::from_secs(skew_s))
        .format("%Y%m%dT%H%M%SZ")
        .to_string();
    let request = serde_json::json!({
        "method": "POST",
        "url": "https://sts.eu-west-1.amazonaws.com/",
        "headers": {
            "Authorization": "AWS4-HMAC-SHA256 Credential=AKIDFAKEFORTESTS/20261118/eu-west-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-brutor-server-id, Signature=00",
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": "sts.eu-west-1.amazonaws.com",
            "X-Amz-Date": date,
            "X-Amz-Security-Token": "fake-session-token-for-tests-only",
            "X-Brutor-Server-Id": server_id,
        },
        "body": BODY,
    });
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&request).expect("JSON"))
}

fn caller_identity(arn: &str) -> serde_json::Value {
    serde_json::json!({"GetCallerIdentityResponse": {
        "GetCallerIdentityResult": {"Account": "123456789012", "Arn": arn, "UserId": "AROAFAKE:i-0abc"},
        "ResponseMetadata": {"RequestId": "00000000-0000-0000-0000-000000000000"}
    }})
}

/// A stand-in STS answering `status` with `body` to a signed
/// GetCallerIdentity sent as STS expects it.
async fn sts(status: u16, body: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(header("accept", "application/json"))
        .and(header("x-brutor-server-id", SERVER_ID))
        .and(header(
            "x-amz-security-token",
            "fake-session-token-for-tests-only",
        ))
        .and(body_string(BODY))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&server)
        .await;
    server
}

fn at(server: &MockServer) -> HttpSts {
    HttpSts::at(format!("{}/", server.uri()))
}

async fn seed_aws_idp(pool: &PgPool, id: &str, server_id: &str, enabled: bool) {
    sqlx::query(
        "INSERT INTO idp_servers \
         (id, tenant_id, name, issuer, type, supports_pkce, supports_refresh_tokens, \
          supports_client_credentials, token_endpoint_auth_methods, scopes_supported, \
          response_types_supported, grant_types_supported, discovery_cache_ttl, \
          enabled, verified, protocol, workload_kind, aws_server_id) \
         VALUES ($1, $2, $1, 'urn:brutor:aws-iam:' || $3, 'manual', false, false, false, \
                 '[]'::json, '[]'::json, '[]'::json, '[]'::json, 3600, $4, false, \
                 'aws_iam', 'aws_iam', $3)",
    )
    .bind(id)
    .bind(TENANT)
    .bind(server_id)
    .bind(enabled)
    .execute(pool)
    .await
    .expect("seed an aws_iam identity provider");
}

/// A tenant with an `aws_iam` IdP, a group, the agent for [`ROLE`] in it,
/// and an active signing key.
async fn setup(pool: &PgPool) -> SharedState {
    signing_keys::clear_cache();
    common::seed_tenant(pool, TENANT).await;
    common::seed_resource_group(pool, "rg-loans", TENANT).await;
    seed_aws_idp(pool, "idp-aws", SERVER_ID, true).await;
    seed_agent(pool, TENANT, "agent-aws", "idp-aws", ROLE, &["rg-loans"]).await;
    let state = common::build_community_test_state(pool.clone());
    seed_token_key(pool, &state, TENANT, 0, "active", None).await;
    state
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_signed_request_of_an_assumed_role_is_exchanged_for_a_brutor_token(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(200, caller_identity(ASSUMED)).await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.cache_control.as_deref(), Some("no-store"));
    assert_eq!(answer.pragma.as_deref(), Some("no-cache"));
    assert_eq!(
        answer.body["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(answer.body["token_type"], "Bearer");
    // An AWS request has no expiry of its own: the 900 s ceiling.
    assert_eq!(answer.body["expires_in"], 900);
    assert!(answer.body.get("refresh_token").is_none() && answer.body.get("scope").is_none());
    let token = answer.body["access_token"].as_str().expect("a token");

    let header = jsonwebtoken::decode_header(token).expect("a JWT");
    assert_eq!(header.typ.as_deref(), Some("brutor-at+jwt"));
    assert_eq!(header.kid.as_deref(), Some(kid(0)));
    let verified = verify_brutor_token(&pool, TENANT, &state.config.public_url, token)
        .await
        .expect("readable")
        .expect("the issued token verifies");
    assert_eq!(verified.agent_id, "agent-aws");
    assert_eq!(verified.acting_group_id, "rg-loans");
    assert_eq!(verified.idp_server_id, "idp-aws");
    assert_eq!(verified.parent_ref, format!("token:idp-aws:{ROLE}"));
    assert_eq!(verified.jti.len(), 22);
    // The issuance is a sealed row of its own; nothing is logged as a
    // governed call.
    let rows = exchange_rows(&pool, TENANT, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.agent_authz_decision.as_deref(), Some("allow"));
    assert_eq!(row.actor_agent_id.as_deref(), Some("agent-aws"));
    assert_eq!(
        row.credential_ref.as_deref(),
        Some(format!("token:idp-aws:{ROLE}").as_str())
    );
    let meta = row.custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["outcome"], "issued");
    assert_eq!(meta["subject"], ROLE);
    assert_eq!(meta["subject_token_type"], "aws_sts_signed_request");
    assert_eq!(meta["issuer"], "https://sts.eu-west-1.amazonaws.com/");
    assert_eq!(meta["aws_partition"], "aws");
    assert_eq!(meta["lifetime_s"], 900);
    assert_eq!(other_rows(&pool, TENANT).await, 0);
}

/// STS's refusal is a refused exchange, sealed like the others.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refusal_by_sts_is_a_sealed_row(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(
        403,
        serde_json::json!({"Error": {"Code": "SignatureDoesNotMatch"}}),
    )
    .await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "aws_sts_refused");
    let rows = exchange_rows(&pool, TENANT, 1).await;
    assert_eq!(rows.len(), 1);
    let meta = rows[0].custom_metadata.as_ref().expect("metadata");
    assert_eq!(meta["brutor_code"], "aws_sts_refused");
    assert_eq!(meta["subject_token_type"], "aws_sts_signed_request");
    assert_eq!(rows[0].agent_authz_decision.as_deref(), Some("deny"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_lifetime_is_bounded_by_the_acting_groups_policy(pool: PgPool) {
    let state = setup(&pool).await;
    sqlx::query(
        "UPDATE resource_groups SET identity_policy = \
         '{\"mode\":\"audit\",\"min_assurance\":\"key\",\"allow_user_keys\":true,\"allowed_issuers\":null,\"max_token_lifetime_s\":600,\"max_key_ttl_days\":null,\"network_findings_include_workload\":false,\"key_refused_network_classes\":[]}'::jsonb \
         WHERE id = 'rg-loans'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let sts = sts(200, caller_identity(ASSUMED)).await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["expires_in"], 600);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unknown_or_disabled_server_id_and_a_stale_request_never_reach_sts(pool: PgPool) {
    let state = setup(&pool).await;
    seed_aws_idp(&pool, "idp-off", "brutor:t1:0ff0ff00", false).await;
    for (subject, code) in [
        (
            signed_request("brutor:t1:00000000", 0),
            "aws_server_id_unknown",
        ),
        (
            signed_request("brutor:t1:0ff0ff00", 0),
            "aws_server_id_unknown",
        ),
        // Well past the 300 s bound: X-Amz-Date has whole seconds and the
        // gateway reads its own clock later than this test did, so one
        // second past (301) reads as exactly 300 when a second boundary
        // falls in between. The exact bound is pinned in the unit tests
        // of `aws_sts::SignedRequest::check_fresh`.
        (signed_request(SERVER_ID, 330), "aws_request_stale"),
        (signed_request(SERVER_ID, -330), "aws_request_stale"),
    ] {
        let answer = exchange(&state, &NoSts, TENANT, &[], exchange_form(&subject, AWS)).await;
        assert_eq!(
            refused(&answer),
            (StatusCode::BAD_REQUEST, "invalid_request", code)
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenants_server_id_is_unknown(pool: PgPool) {
    let state = setup(&pool).await;
    common::seed_tenant(&pool, "t2").await;
    let answer = exchange(
        &state,
        &NoSts,
        "t2",
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "aws_server_id_unknown");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_refusal_by_sts_is_named_and_its_text_is_not_relayed(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(
        403,
        serde_json::json!({"Error": {"Code": "SignatureDoesNotMatch", "Message": "secret detail"}}),
    )
    .await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(
        refused(&answer),
        (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "aws_sts_refused"
        )
    );
    assert!(!answer.body.to_string().contains("secret detail"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn sts_unreachable_or_unreadable_is_unavailable(pool: PgPool) {
    let state = setup(&pool).await;
    // Nothing listens there.
    let answer = exchange(
        &state,
        &HttpSts::at("http://127.0.0.1:9/"),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(
        refused(&answer),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "token_service_unavailable"
        )
    );
    // An answer that is not a GetCallerIdentity result.
    let sts = sts(200, serde_json::json!({"unexpected": true})).await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "token_service_unavailable");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn only_an_assumed_role_of_the_commercial_partition_authenticates(pool: PgPool) {
    let state = setup(&pool).await;
    for (arn, code) in [
        (
            "arn:aws:iam::123456789012:user/alice",
            "aws_principal_not_role",
        ),
        ("arn:aws:iam::123456789012:root", "aws_principal_not_role"),
        (
            "arn:aws-cn:sts::123456789012:assumed-role/r/s",
            "aws_partition_not_supported",
        ),
        (
            "arn:aws:sts::123456789012:assumed-role/r",
            "aws_arn_invalid",
        ),
    ] {
        let sts = sts(200, caller_identity(arn)).await;
        let answer = exchange(
            &state,
            &at(&sts),
            TENANT,
            &[],
            exchange_form(&signed_request(SERVER_ID, 0), AWS),
        )
        .await;
        assert_eq!(refused(&answer).2, code, "{arn}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_role_no_agent_names_or_whose_agent_has_fallen_is_refused(pool: PgPool) {
    let state = setup(&pool).await;
    // Another role: no agent identity names it.
    let sts_other = sts(
        200,
        caller_identity("arn:aws:sts::123456789012:assumed-role/other-role/s"),
    )
    .await;
    let answer = exchange(
        &state,
        &at(&sts_other),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "subject_token_invalid");
    // The agent is disabled.
    sqlx::query("UPDATE agent_identities SET enabled = false")
        .execute(&pool)
        .await
        .unwrap();
    let sts = sts(200, caller_identity(ASSUMED)).await;
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "subject_token_invalid");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_agents_required_claims_must_match_exactly(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(200, caller_identity(ASSUMED)).await;
    let exchange_with = |pins: serde_json::Value| {
        let pool = pool.clone();
        let state = state.clone();
        let sts = at(&sts);
        async move {
            sqlx::query("UPDATE agent_identities SET required_claims = $1")
                .bind(pins)
                .execute(&pool)
                .await
                .unwrap();
            exchange(
                &state,
                &sts,
                TENANT,
                &[],
                exchange_form(&signed_request(SERVER_ID, 0), AWS),
            )
            .await
        }
    };
    let met =
        exchange_with(serde_json::json!({"account": "123456789012", "session_name": "i-0abc"}))
            .await;
    assert_eq!(met.status, StatusCode::OK, "{}", met.body);
    for pins in [
        serde_json::json!({"session_name": "i-other"}),
        serde_json::json!({"account": 123456789012u64}),
        serde_json::json!({"missing": "x"}),
    ] {
        let answer = exchange_with(pins.clone()).await;
        assert_eq!(refused(&answer).2, "subject_token_invalid", "{pins}");
    }
    // The refusals are recorded as a pinned-claims mismatch, as on the JWT
    // path: one record for the agent, with the reason's own code.
    use brutor_gateway_core::services::refused_agent_credential as refused_records;
    assert_eq!(
        refused_records::flush_due(&state, std::time::Instant::now(), Duration::ZERO).await,
        1
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let reason: String = loop {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT error_message FROM proxy_logs \
              WHERE tenant_id = $1 AND actor_agent_id = 'agent-aws' \
                AND proxy_subtype = 'agent_authz_block'",
        )
        .bind(TENANT)
        .fetch_optional(&pool)
        .await
        .unwrap()
        .flatten();
        if let Some(reason) = row {
            break reason;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no record of the refusal"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(reason.starts_with("required_claims_mismatch"), "{reason}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_acting_group_follows_the_rules_of_a_governed_call(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(200, caller_identity(ASSUMED)).await;
    let ask = |headers: Vec<(&'static str, &'static str)>| {
        let state = state.clone();
        let sts = at(&sts);
        async move {
            exchange(
                &state,
                &sts,
                TENANT,
                &headers,
                exchange_form(&signed_request(SERVER_ID, 0), AWS),
            )
            .await
        }
    };
    // Naming its own group is fine; naming another is refused.
    assert_eq!(
        ask(vec![("x-resource-group", "rg-loans")]).await.status,
        StatusCode::OK
    );
    common::seed_resource_group(&pool, "rg-other", TENANT).await;
    let answer = ask(vec![("x-resource-group", "rg-other")]).await;
    assert_eq!(
        refused(&answer),
        (
            StatusCode::FORBIDDEN,
            "access_denied",
            "resource_group_not_member"
        )
    );
    // A member of two groups names one.
    sqlx::query(
        "INSERT INTO resource_group_agent_members (id, tenant_id, agent_id, group_id) \
         VALUES (1000, $1, 'agent-aws', 'rg-other')",
    )
    .bind(TENANT)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(refused(&ask(vec![]).await).2, "resource_group_required");
    let answer = ask(vec![("x-resource-group", "rg-other")]).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // A member of no active group is not bound.
    sqlx::query("UPDATE resource_groups SET is_active = false")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(refused(&ask(vec![]).await).2, "agent_not_bound");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_usable_signing_key_nothing_is_issued(pool: PgPool) {
    let state = setup(&pool).await;
    let sts = sts(200, caller_identity(ASSUMED)).await;
    sqlx::query("UPDATE brutor_token_keys SET private_key_encrypted = 'not-a-fernet-token'")
        .execute(&pool)
        .await
        .unwrap();
    signing_keys::clear_cache();
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).0, StatusCode::SERVICE_UNAVAILABLE);
    sqlx::query("DELETE FROM brutor_token_keys")
        .execute(&pool)
        .await
        .unwrap();
    let answer = exchange(
        &state,
        &at(&sts),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "token_service_unavailable");
}

/// A stand-in STS that answers after `delay`.
async fn slow_sts(delay: Duration) -> MockServer {
    let slow = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(caller_identity(ASSUMED))
                .set_delay(delay),
        )
        .mount(&slow)
        .await;
    slow
}

/// Wait (at most ten seconds) until `done`.
async fn until(done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `n` exchanges started at once against `sts`, as tasks.
fn start(
    state: &SharedState,
    sts: &Arc<HttpSts>,
    n: usize,
) -> Vec<tokio::task::JoinHandle<StatusCode>> {
    (0..n)
        .map(|_| {
            let state = state.clone();
            let sts = sts.clone();
            tokio::spawn(async move {
                exchange(
                    &state,
                    sts.as_ref(),
                    TENANT,
                    &[],
                    exchange_form(&signed_request(SERVER_ID, 0), AWS),
                )
                .await
                .status
            })
        })
        .collect()
}

/// Past the in-flight slots a call waits its turn in the queue and is
/// served: backpressure, not a refusal.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_call_past_the_slots_waits_in_the_queue_and_is_served(pool: PgPool) {
    let state = setup(&pool).await;
    let slow = slow_sts(Duration::from_millis(800)).await;
    let limits = StsLimits {
        max_in_flight: 4,
        max_queued: 8,
        queue_timeout: Duration::from_secs(10),
    };
    let sts = Arc::new(HttpSts::at_with(format!("{}/", slow.uri()), limits));
    // Twelve at once: four in flight, eight queued, every one served.
    let calls = start(&state, &sts, 12);
    for call in calls {
        assert_eq!(call.await.unwrap(), StatusCode::OK);
    }
}

/// A call that finds the queue full is refused at once; one whose wait runs
/// out is refused when it does. Both as `token_service_unavailable`, and
/// the slots and the queue are free again afterwards.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_full_queue_or_a_wait_that_runs_out_is_refused(pool: PgPool) {
    let state = setup(&pool).await;
    let slow = slow_sts(Duration::from_secs(3)).await;
    let limits = StsLimits {
        max_in_flight: 2,
        max_queued: 1,
        queue_timeout: Duration::from_millis(500),
    };
    let busy = Arc::new(HttpSts::at_with(format!("{}/", slow.uri()), limits));
    let in_flight = start(&state, &busy, 2);
    until(|| busy.queue().in_flight() == 2).await;
    // The queue's one place: taken, and its wait runs out.
    let queued = start(&state, &busy, 1);
    until(|| busy.queue().queued() == 1).await;
    // The queue is full: refused at once.
    let started = std::time::Instant::now();
    let answer = exchange(
        &state,
        busy.as_ref(),
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(refused(&answer).2, "token_service_unavailable");
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_millis(300), "not queued");
    for call in queued {
        assert_eq!(
            call.await.unwrap(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the wait ran out"
        );
    }
    for call in in_flight {
        assert_eq!(call.await.unwrap(), StatusCode::OK);
    }
    // Free again.
    let fast = sts(200, caller_identity(ASSUMED)).await;
    let free = HttpSts::at_with(format!("{}/", fast.uri()), limits);
    let answer = exchange(
        &state,
        &free,
        TENANT,
        &[],
        exchange_form(&signed_request(SERVER_ID, 0), AWS),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The default limits: sixteen in flight, a queue behind them.
#[test]
fn the_default_limits_are_sixteen_in_flight_and_a_queue() {
    let limits = StsLimits::default();
    assert_eq!(limits.max_in_flight, 16);
    assert!(limits.max_queued > 0);
}

/// Ask the internal "verify a token" route, with the platform service key,
/// to verify `token` against the `aws_iam` provider, STS being `sts`.
async fn verify_aws(
    state: &SharedState,
    sts: &MockServer,
    key: &str,
    token: &str,
) -> (StatusCode, serde_json::Value) {
    use axum::body::Body;
    use brutor_gateway_core::routes::identity_internal;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let app = axum::Router::new()
        .merge(identity_internal::router_with_sts(Arc::new(at(sts))))
        .layer(brutor_gateway_core::middleware::tenant::TenantLayer::new(
            state.clone(),
        ))
        .with_state(state.clone());
    let mut request = axum::http::Request::post(identity_internal::VERIFY_TOKEN_PATH)
        .header("X-Tenant-ID", TENANT)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"idp_server_id": "idp-aws", "token": token, "resource_group_id": null})
                .to_string(),
        ))
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:55555".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// The status of each listed check, by name.
fn check_statuses(report: &serde_json::Value) -> Vec<(String, String)> {
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|c| {
            (
                c["check"].as_str().unwrap().to_owned(),
                c["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn status_of<'a>(statuses: &'a [(String, String)], check: &str) -> &'a str {
    statuses
        .iter()
        .find(|(name, _)| name == check)
        .map(|(_, status)| status.as_str())
        .unwrap_or("absent")
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn verify_a_token_reaches_sts_for_an_aws_iam_provider(pool: PgPool) {
    use brutor_gateway_core::services::refused_agent_credential as refused_records;
    let state = setup(&pool).await;
    common::seed_unbound_system_group(&pool, "rg-aws-unbound", TENANT).await;
    let key = common::seed_key(&pool, TENANT, None, true, "platform").await;
    let good = sts(200, caller_identity(ASSUMED)).await;

    // A signed request STS answers for the agent's role: verified, check by
    // check, usable only at the token exchange; the JWT checks are skipped.
    let (status, report) = verify_aws(&state, &good, &key, &signed_request(SERVER_ID, 0)).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["verified"], true, "{report}");
    assert_eq!(report["usable_on"], "token_exchange_only");
    let statuses = check_statuses(&report);
    for check in [
        "idp",
        "aws_request",
        "aws_sts",
        "aws_principal",
        "agent",
        "acting_group",
    ] {
        assert_eq!(status_of(&statuses, check), "pass", "{check}: {report}");
    }
    for check in ["format", "issuer", "signature", "expiry", "subject"] {
        assert_eq!(status_of(&statuses, check), "skipped", "{check}: {report}");
    }
    assert_eq!(status_of(&statuses, "spiffe_id"), "absent");
    assert_eq!(report["agent"]["id"], "agent-aws");
    assert_eq!(report["acting_group"]["id"], "rg-loans");
    assert_eq!(report["level"], "workload");

    // Pinned claims the caller does not carry: the check names the misfit.
    sqlx::query("UPDATE agent_identities SET required_claims = $1")
        .bind(serde_json::json!({"session_name": "i-other"}))
        .execute(&pool)
        .await
        .unwrap();
    let (_, report) = verify_aws(&state, &good, &key, &signed_request(SERVER_ID, 0)).await;
    assert_eq!(report["verified"], false);
    let statuses = check_statuses(&report);
    assert_eq!(status_of(&statuses, "required_claims"), "fail", "{report}");
    assert!(report.to_string().contains("i-other"), "{report}");
    assert_eq!(status_of(&statuses, "acting_group"), "skipped");

    // STS refuses: named, its text not relayed.
    let refusing = sts(
        403,
        serde_json::json!({"Error": {"Message": "sts-says-no"}}),
    )
    .await;
    let (_, report) = verify_aws(&state, &refusing, &key, &signed_request(SERVER_ID, 0)).await;
    let statuses = check_statuses(&report);
    assert_eq!(status_of(&statuses, "aws_request"), "pass");
    assert_eq!(status_of(&statuses, "aws_sts"), "fail", "{report}");
    assert!(!report.to_string().contains("sts-says-no"), "{report}");

    // A request signed for another issuer's server id, or a stale one, never
    // reaches STS.
    for (token, why) in [
        (signed_request("brutor:t1:other", 0), "another server id"),
        (signed_request(SERVER_ID, -3600), "stale"),
    ] {
        let (_, report) = verify_aws(&state, &refusing, &key, &token).await;
        let statuses = check_statuses(&report);
        assert_eq!(
            status_of(&statuses, "aws_request"),
            "fail",
            "{why}: {report}"
        );
        assert_eq!(
            status_of(&statuses, "aws_sts"),
            "skipped",
            "{why}: {report}"
        );
    }

    // Nothing is recorded or written by any of it.
    assert_eq!(
        refused_records::flush_due(&state, std::time::Instant::now(), Duration::ZERO).await,
        0
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_logs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

/// Was: an exchange dropped while STS verified its subject (the client
/// disconnected) wrote no row with the exchange's subtype. Now the request is
/// a token exchange from the moment it is served, and dropped mid-exchange it
/// writes its row as interrupted, subtype `token_exchange`: a credential
/// exchange the identity views leave out of an AI System's calls.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exchange_dropped_while_sts_verifies_is_recorded_as_an_interrupted_exchange(
    pool: PgPool,
) {
    let state = setup(&pool).await;
    let slow = slow_sts(Duration::from_secs(30)).await;
    let sts = at(&slow);
    let dropped = tokio::time::timeout(
        Duration::from_millis(1500),
        exchange(
            &state,
            &sts,
            TENANT,
            &[],
            exchange_form(&signed_request(SERVER_ID, 0), AWS),
        ),
    )
    .await;
    assert!(
        dropped.is_err(),
        "the exchange finished before it was dropped"
    );
    assert!(
        !slow.received_requests().await.unwrap().is_empty(),
        "dropped while STS held the request"
    );
    let rows = exchange_rows(&pool, TENANT, 1).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.proxy_type, "oauth");
    assert_eq!(row.proxy_subtype.as_deref(), Some("token_exchange"));
    assert_eq!(row.http_status_code, Some(0));
    assert!(row.is_auth_event);
    assert_eq!(
        row.custom_metadata
            .as_ref()
            .map(|m| m["interrupted"].clone()),
        Some(serde_json::json!(true)),
        "{row:?}"
    );
    let error_type: Option<String> =
        sqlx::query_scalar("SELECT error_type FROM proxy_logs WHERE tenant_id = $1")
            .bind(TENANT)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(error_type.as_deref(), Some("interrupted"));
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A tenant whose own evidence key cannot sign is refused, and only that
//! tenant: its governed calls answer 503 `evidence_key_unavailable` with
//! `Retry-After` before anything goes upstream, `/health` carries the
//! critical, the tenant has a critical Inbox item, and a background retry
//! brings the tenant back by itself once the key signs again (both
//! criticals resolved). A tenant beside it, with a key that signs, is
//! served throughout.
//!
//! Was: a tenant whose key did not sign at start was served unsealed, with
//! only a `/health` critical; a key that stopped signing later went on
//! being used, its calls served and their rows left without a record.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use ulid::Ulid;
use wiremock::matchers::{method, path as wm_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use brutor_cose::LocalKey;
use brutor_gateway_core::services::encryption::keyring::backend::KeyBackend;
use brutor_gateway_core::services::evidence::{key, store};

use crate::common;
use crate::evidence_tenant_key_backends::{Kms, on, row, scoped, seal_one, sealed, tenant};

const CODE: &str = "evidence_key_unavailable";

fn openai_fixture() -> Value {
    json!({
        "id": "chatcmpl-ek",
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": "test-gpt",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    })
}

/// One tenant's chat route: its upstream, the model id and a key.
struct Route {
    tenant: String,
    upstream: MockServer,
    model: String,
    key: String,
}

impl Route {
    async fn seen(&self) -> usize {
        self.upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .len()
    }
}

/// A chat model at a mock upstream for `tenant` (already seeded), and a key
/// that may use it. Ids are the tenant's own: two tenants share one database.
async fn route(pool: &PgPool, tenant: &str) -> Route {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wm_path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_fixture()))
        .mount(&upstream)
        .await;
    let (g, p, m) = (
        format!("g-{tenant}"),
        format!("p-{tenant}"),
        format!("m-{tenant}"),
    );
    common::seed_resource_group(pool, &g, tenant).await;
    common::seed_llm_provider(pool, &p, tenant, "openai").await;
    common::seed_llm_model_with_api_url(pool, &m, tenant, &p, "test-gpt", &upstream.uri()).await;
    common::bind_llm_model_to_rg(pool, &m, &g).await;
    let key = common::seed_api_key(pool, tenant, &g, None, &format!("k-{tenant}")).await;
    Route {
        tenant: tenant.to_owned(),
        upstream,
        model: m,
        key,
    }
}

/// A tenant with no key of its own (its records are signed by the
/// deployment key).
async fn plain_tenant(pool: &PgPool) -> String {
    let t = format!("tenant-plain-{}", Ulid::new()).to_lowercase();
    common::seed_tenant(pool, &t).await;
    t
}

/// What one governed call of `r` is answered: status, `Retry-After`, body.
async fn call(app: &axum::Router, r: &Route) -> (StatusCode, Option<u64>, Value) {
    let req = common::build_post_request(
        "/v1/proxy/llm/chat/completions",
        json!({"model_id": r.model, "messages": [{"role": "user", "content": format!("hi {}", Ulid::new())}]}),
        Some(&r.key),
        Some(&r.tenant),
    );
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let retry = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body)}));
    (status, retry, v)
}

/// The refusal of a tenant whose key does not sign, and the upstream did
/// not see the call.
async fn assert_refused(app: &axum::Router, r: &Route) {
    let before = r.seen().await;
    let (status, retry, body) = call(app, r).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], CODE, "{body}");
    let retry = retry.expect("a refusal says when to come back (Retry-After)");
    assert!((1..=60).contains(&retry), "Retry-After {retry}");
    assert_eq!(r.seen().await, before, "nothing went upstream");
}

async fn assert_served(app: &axum::Router, r: &Route) {
    let before = r.seen().await;
    let (status, _, body) = call(app, r).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(r.seen().await, before + 1);
}

/// The `/health` criticals' codes (the detail, which answers the platform).
async fn criticals(gw: &brutor_gateway_core::builder::Gateway) -> Vec<String> {
    let (_, v) = common::health_detail(&gw.state, &gw.app, "/health").await;
    v["criticals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_str().unwrap().to_owned())
        .collect()
}

/// The tenant's evidence-key Inbox items: (status, severity).
async fn inbox(pool: &PgPool, tenant: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT status, severity FROM system_alerts \
         WHERE tenant_id = $1 AND error_code = $2 ORDER BY first_seen_at",
    )
    .bind(tenant)
    .bind(CODE)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Wait (polling) until `ok` holds; fail after `secs`.
async fn until(what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if ok().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what}: not within {secs}s");
}

/// A sealed tenant key whose stored seed no longer opens (a damaged row, or
/// another `ENCRYPTION_KEY`): at start the tenant is refused, the other is
/// served; restored, the tenant comes back by itself.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tenant_whose_key_is_unusable_at_start_is_refused_and_the_other_is_served(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let broken = tenant(&pool).await;
        let healthy = tenant(&pool).await;
        let rb = key::rotate_with(&pool, &broken, &Default::default(), &sealed(None))
            .await
            .unwrap();
        key::rotate_with(&pool, &healthy, &Default::default(), &sealed(None))
            .await
            .unwrap();
        let plain = plain_tenant(&pool).await;
        let (a, b, c) = (
            route(&pool, &broken).await,
            route(&pool, &healthy).await,
            route(&pool, &plain).await,
        );

        // The broken tenant's seed is damaged; then a start.
        let (seed,): (String,) =
            sqlx::query_as("SELECT encrypted_seed FROM evidence_signing_keys WHERE kid = $1")
                .bind(&rb.kid)
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query("UPDATE evidence_signing_keys SET encrypted_seed = 'damaged' WHERE kid = $1")
            .bind(&rb.kid)
            .execute(&pool)
            .await
            .unwrap();
        key::forget_connected().await;
        key::invalidate_tenant(&pool, &broken).await;
        key::invalidate_tenant(&pool, &healthy).await;
        key::probe_tenant_keys(&pool, None).await.unwrap();
        let gw = common::edition_gateway(pool.clone());

        assert_refused(&gw.app, &a).await;
        assert_served(&gw.app, &b).await;
        assert_served(&gw.app, &c).await;
        assert!(
            criticals(&gw)
                .await
                .contains(&"evidence_tenant_key_unusable".to_owned())
        );
        assert_eq!(
            inbox(&pool, &broken).await,
            vec![("active".to_owned(), "critical".to_owned())]
        );
        assert!(inbox(&pool, &healthy).await.is_empty());
        assert!(inbox(&pool, &plain).await.is_empty());
        // Refused again, the same Inbox item (not one per call).
        assert_refused(&gw.app, &a).await;
        assert_eq!(inbox(&pool, &broken).await.len(), 1);

        // The seed is restored: the background retry brings the tenant back.
        sqlx::query("UPDATE evidence_signing_keys SET encrypted_seed = $2 WHERE kid = $1")
            .bind(&rb.kid)
            .bind(&seed)
            .execute(&pool)
            .await
            .unwrap();
        until("the tenant is served again", 20, async || {
            call(&gw.app, &a).await.0 == StatusCode::OK
        })
        .await;
        assert_eq!(
            inbox(&pool, &broken).await,
            vec![("resolved".to_owned(), "critical".to_owned())]
        );
        assert!(
            !criticals(&gw)
                .await
                .contains(&"evidence_tenant_key_unusable".to_owned())
        );
        assert_served(&gw.app, &b).await;
    })
    .await;
}

/// A backend key that stops signing while the gateway runs (disabled on the
/// backend behind its back): the first seal that fails refuses the tenant
/// from then on; the other tenant's backend key is untouched. Switched on
/// again, the tenant comes back by itself.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_backend_key_that_stops_signing_refuses_its_tenant_until_it_signs_again(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let broken = tenant(&pool).await;
        let healthy = tenant(&pool).await;
        let rb = key::rotate_with(&pool, &broken, &Default::default(), &on(&kms))
            .await
            .unwrap();
        key::rotate_with(&pool, &healthy, &Default::default(), &on(&kms))
            .await
            .unwrap();
        let (a, b) = (route(&pool, &broken).await, route(&pool, &healthy).await);
        let gw = common::edition_gateway(pool.clone());
        assert_served(&gw.app, &a).await;
        assert_served(&gw.app, &b).await;

        let (_, _, key_ref, _, _) = row(&pool, &rb.kid).await;
        kms.set_enabled(key_ref.as_deref().unwrap(), false);
        // The next seal of the tenant fails at the backend.
        let m = key::rotation_record(
            &broken,
            "x",
            LocalKey::ed25519(&[5u8; 32]).public_key(),
            crate::common::db_now(),
        )
        .unwrap();
        assert!(store::seal(&pool, &broken, &[m]).await.is_err());

        assert_refused(&gw.app, &a).await;
        assert_served(&gw.app, &b).await;
        seal_one(&pool, &healthy).await;
        assert!(
            criticals(&gw)
                .await
                .contains(&"evidence_tenant_key_unusable".to_owned())
        );
        assert_eq!(
            inbox(&pool, &broken).await,
            vec![("active".to_owned(), "critical".to_owned())]
        );
        assert!(inbox(&pool, &healthy).await.is_empty());

        kms.set_enabled(key_ref.as_deref().unwrap(), true);
        until("the tenant is served again", 20, async || {
            call(&gw.app, &a).await.0 == StatusCode::OK
        })
        .await;
        assert_eq!(
            inbox(&pool, &broken).await,
            vec![("resolved".to_owned(), "critical".to_owned())]
        );
        let (kid, ..) = seal_one(&pool, &broken).await;
        assert_eq!(kid, rb.kid, "sealed under the tenant's own key again");
    })
    .await;
}

/// Rotation is the way out of a key that will never sign again: the tenant
/// is served at once under its new key, and the Inbox item is resolved.
#[sqlx::test(migrations = "./tests/migrations")]
async fn rotating_away_from_an_unusable_key_serves_the_tenant_again(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let broken = tenant(&pool).await;
        let rb = key::rotate_with(&pool, &broken, &Default::default(), &sealed(None))
            .await
            .unwrap();
        let a = route(&pool, &broken).await;
        sqlx::query("UPDATE evidence_signing_keys SET encrypted_seed = 'damaged' WHERE kid = $1")
            .bind(&rb.kid)
            .execute(&pool)
            .await
            .unwrap();
        key::invalidate_tenant(&pool, &broken).await;
        key::probe_tenant_keys(&pool, None).await.unwrap();
        let gw = common::edition_gateway(pool.clone());
        assert_refused(&gw.app, &a).await;

        let r2 = key::rotate_with(&pool, &broken, &Default::default(), &sealed(None))
            .await
            .unwrap();
        assert_ne!(r2.kid, rb.kid);
        assert_served(&gw.app, &a).await;
        assert_eq!(
            inbox(&pool, &broken).await,
            vec![("resolved".to_owned(), "critical".to_owned())]
        );
    })
    .await;
}

/// An Inbox item left by a process that stopped while the key did not sign
/// is resolved by the next start when the key signs.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_start_resolves_the_item_of_a_key_that_signs_again(pool: PgPool) {
    let kms = Kms::arc();
    scoped(&kms, async {
        let t = tenant(&pool).await;
        let r = key::rotate_with(&pool, &t, &Default::default(), &on(&kms))
            .await
            .unwrap();
        let (_, _, key_ref, _, _) = row(&pool, &r.kid).await;
        let backend = Some(kms.clone() as Arc<dyn KeyBackend>);
        // A start while the key is off: refused, an item.
        kms.set_enabled(key_ref.as_deref().unwrap(), false);
        key::forget_connected().await;
        key::invalidate_tenant(&pool, &t).await;
        key::probe_tenant_keys(&pool, backend.clone())
            .await
            .unwrap();
        assert_eq!(inbox(&pool, &t).await.len(), 1);
        // The key is on again before the next start (as when that process
        // stopped before its retry ran): the start resolves the item.
        kms.set_enabled(key_ref.as_deref().unwrap(), true);
        key::forget_connected().await;
        key::probe_tenant_keys(&pool, backend).await.unwrap();
        assert_eq!(
            inbox(&pool, &t).await,
            vec![("resolved".to_owned(), "critical".to_owned())]
        );
        let a = route(&pool, &t).await;
        let gw = common::edition_gateway(pool.clone());
        assert_served(&gw.app, &a).await;
    })
    .await;
}

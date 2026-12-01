// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// Gate exceptions and the tenant setting lower a production floor to bound_key.

//! A production AI System's floor (`workload`) is lowered to `bound_key`, with
//! a 90-day key ceiling, by an active gate exception on the system or by the
//! tenant's "network-bound keys accepted in production" setting, never when
//! the chain is high risk. Under a lowered floor a bound key whose networks
//! are wider than the tenant's minimum prefix lengths (28 and 64 unless the
//! setting says narrower) is judged at `key`, and so is a key that lives
//! longer than the ceiling. An exception counts until its expiry on the
//! process clock, without waiting for a change notification; a revoked one
//! does not count.

use brutor_gateway_core::models::auth::{AuthContext, CredentialAssurance};
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::auth::{AuthError, authenticate_request};
use brutor_gateway_core::services::cache::ResourceCache;
use brutor_gateway_core::services::identity_policy::{Outcome, judge_call};
use sqlx::PgPool;

use super::bound_keys::seed_bound_key;
use crate::common;

const T: &str = "tenant-gate-exception";
const SYS: &str = "rg-gx-active";

async fn world(pool: &PgPool) -> SharedState {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, SYS, T).await;
    sqlx::query(
        "UPDATE resource_groups SET group_type = 'AI_SYSTEM', lifecycle_stage = 'active' \
         WHERE id = $1",
    )
    .bind(SYS)
    .execute(pool)
    .await
    .expect("an active AI System");
    common::build_test_state(pool.clone())
}

async fn grant(pool: &PgPool, id: &str, expires_in: &str, revoked: bool) {
    sqlx::query(
        "INSERT INTO ai_system_gate_exceptions \
         (id, tenant_id, ai_system_id, requirement, granted_level, justification, granted_by, \
          granted_at, expires_at, revoked_at) \
         VALUES ($1, $2, $3, 'workload_identity_enforced', 'bound_key', \
                 'the workload issuer is being rolled out this quarter', 'admin', \
                 now() - interval '1 day', now() + $4::interval, \
                 CASE WHEN $5 THEN now() ELSE NULL END)",
    )
    .bind(id)
    .bind(T)
    .bind(SYS)
    .bind(expires_in)
    .bind(revoked)
    .execute(pool)
    .await
    .expect("grant");
}

async fn set_setting(pool: &PgPool, setting: Option<serde_json::Value>) {
    sqlx::query("UPDATE tenants SET network_bound_keys_in_production = $2 WHERE id = $1")
        .bind(T)
        .bind(setting.map(sqlx::types::Json))
        .execute(pool)
        .await
        .expect("setting");
}

async fn judged(
    state: &SharedState,
    cidrs: &[&str],
    days: i64,
) -> (AuthContext, Result<Outcome, AuthError>) {
    let (raw, _) = seed_bound_key(
        &state.db,
        T,
        SYS,
        Some(serde_json::json!(cidrs)),
        Some(days),
    )
    .await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {raw}").parse().unwrap());
    let ip = cidrs[0].split('/').next().unwrap().to_string();
    let mut auth = authenticate_request(
        &headers,
        T,
        &state.db,
        &state.credential_verifiers,
        &crate::common::caller(Some(ip)),
        true,
    )
    .await
    .expect("inside its networks");
    let verdict = judge_call(state, &mut auth).await.map(|v| v.outcome);
    (auth, verdict)
}

fn refused(verdict: &Result<Outcome, AuthError>) -> bool {
    matches!(verdict, Err(AuthError::CredentialAssuranceInsufficient(_)))
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_an_exception_a_bound_key_is_refused_in_production(pool: PgPool) {
    let state = world(&pool).await;
    let (auth, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert_eq!(
        auth.credential_assurance,
        Some(CredentialAssurance::BoundKey)
    );
    assert!(refused(&verdict), "{verdict:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exception_lowers_the_floor_for_a_narrow_bound_key(pool: PgPool) {
    let state = world(&pool).await;
    grant(&pool, "gx-1", "30 days", false).await;
    let (auth, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert_eq!(verdict.unwrap(), Outcome::Met);
    assert_eq!(
        auth.credential_assurance,
        Some(CredentialAssurance::BoundKey)
    );

    // Wider than /28 under a lowered floor: judged at `key`, refused.
    let (auth, verdict) = judged(&state, &["10.1.2.0/24"], 30).await;
    assert_eq!(auth.credential_assurance, Some(CredentialAssurance::Key));
    assert!(refused(&verdict));

    // Longer than the lowered floor's 90-day ceiling: `key`, refused.
    let (auth, verdict) = judged(&state, &["10.1.2.16/28"], 120).await;
    assert_eq!(auth.credential_assurance, Some(CredentialAssurance::Key));
    assert!(refused(&verdict));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_or_expired_exception_lowers_nothing(pool: PgPool) {
    let state = world(&pool).await;
    grant(&pool, "gx-revoked", "30 days", true).await;
    grant(&pool, "gx-expired", "-1 second", false).await;
    let (_, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert!(refused(&verdict), "{verdict:?}");
}

/// The cached group holds the exception's expiry: from that instant the
/// exception is absent, on the process clock, with no notification.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_exception_ends_at_its_expiry_without_a_notification(pool: PgPool) {
    let state = world(&pool).await;
    grant(&pool, "gx-short", "3 seconds", false).await;
    let (_, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert_eq!(verdict.unwrap(), Outcome::Met, "in force");
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    let (_, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert!(
        refused(&verdict),
        "expired, the cached group says so: {verdict:?}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_high_risk_system_is_never_lowered(pool: PgPool) {
    let state = world(&pool).await;
    for tier in ["high", "unacceptable"] {
        common::set_rg_eu_ai_act_tier(&pool, SYS, tier).await;
        state.group_cache.invalidate_all().await;
        grant(&pool, &format!("gx-{tier}"), "30 days", false).await;
        set_setting(&pool, Some(serde_json::json!({}))).await;
        state.tenant_cache.invalidate_tenant(T);
        let (_, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
        assert!(refused(&verdict), "{tier}: {verdict:?}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_tenant_setting_lowers_the_floor_with_its_own_lengths(pool: PgPool) {
    let state = world(&pool).await;
    set_setting(&pool, Some(serde_json::json!({}))).await;
    let (_, verdict) = judged(&state, &["10.1.2.16/28"], 30).await;
    assert_eq!(verdict.unwrap(), Outcome::Met, "the defaults: /28");

    set_setting(
        &pool,
        Some(serde_json::json!({
            "min_ipv4_prefix_length": 30, "min_ipv6_prefix_length": 64,
            "enabled_at": "2026-11-18T12:00:00Z", "enabled_by": "admin"
        })),
    )
    .await;
    // The tenant change notification reaches the tenant cache.
    state.tenant_cache.invalidate_tenant(T);
    let (auth, verdict) = judged(&state, &["10.1.2.16/29"], 30).await;
    assert_eq!(auth.credential_assurance, Some(CredentialAssurance::Key));
    assert!(refused(&verdict), "a /29 under a minimum of /30");
    let (_, verdict) = judged(&state, &["10.1.2.16/30"], 30).await;
    assert_eq!(verdict.unwrap(), Outcome::Met);
    let (_, verdict) = judged(&state, &["2001:db8:1:2::/64"], 30).await;
    assert_eq!(verdict.unwrap(), Outcome::Met);
    let (_, verdict) = judged(&state, &["2001:db8:1:200::/56"], 30).await;
    assert!(refused(&verdict), "a /56");

    // A stored value that is not the setting is read as off.
    set_setting(
        &pool,
        Some(serde_json::json!({"min_ipv4_prefix_length": 8})),
    )
    .await;
    state.tenant_cache.invalidate_tenant(T);
    let (_, verdict) = judged(&state, &["10.1.2.16/30"], 30).await;
    assert!(refused(&verdict), "an invalid setting lowers nothing");
}

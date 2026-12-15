// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Models are denied by default, as MCP servers are.
//!
//! A group reaches only the models bound to it, or inherited from an
//! ancestor along the inheritance chain. Before this, a person none of whose
//! groups held a model directly (weighed across every membership: no
//! `X-Resource-Group`, no primary group) could call every model of the tenant,
//! billed to their first group; a child group that inherits its models and
//! holds none of its own counted as "holding no model", so its members too
//! reached every model. The call path and the model list read the one rule
//! (`usage::resolve_model_access_with_preferred`, `usage::reachable_models`).

use std::collections::HashSet;

use sqlx::PgPool;

use brutor_gateway_core::models::auth::{AuthContext, AuthType, CredentialKind};
use brutor_gateway_core::services::usage;

use crate::common;

const T: &str = "tenant-mdm";
const PARENT: &str = "rg-mdm-parent";
/// Inherits from [`PARENT`]; holds no model of its own.
const CHILD: &str = "rg-mdm-child";
/// Child of [`PARENT`] that does not inherit; holds no model.
const LONER: &str = "rg-mdm-loner";
/// Holds no model, no parent.
const EMPTY: &str = "rg-mdm-empty";
const PARENT_MODEL: &str = "m-mdm-parent";
const ELSEWHERE: &str = "m-mdm-elsewhere";
const OTHER: &str = "rg-mdm-other";

fn person(user: i32) -> AuthContext {
    AuthContext {
        credential_kind: CredentialKind::HumanSession,
        credential_assurance: None,
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: None,
        auth_type: AuthType::GatewayJwt,
        tenant_id: T.to_string(),
        gateway_user_id: Some(user.to_string()),
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: None,
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    for group in [PARENT, CHILD, LONER, EMPTY, OTHER] {
        common::seed_resource_group(pool, group, T).await;
    }
    common::set_group_parent(pool, CHILD, PARENT, "/p/c", 1).await;
    common::set_group_parent(pool, LONER, PARENT, "/p/l", 1).await;
    sqlx::query("UPDATE resource_groups SET inherit_from_parent = false WHERE id = $1")
        .bind(LONER)
        .execute(pool)
        .await
        .expect("the loner does not inherit");
    common::seed_llm_provider(pool, "prov-mdm", T, "openai").await;
    for model in [PARENT_MODEL, ELSEWHERE] {
        common::seed_llm_model(pool, model, T, "prov-mdm", model).await;
    }
    common::bind_llm_model_to_rg(pool, PARENT_MODEL, PARENT).await;
    common::bind_llm_model_to_rg(pool, ELSEWHERE, OTHER).await;
    for (user, group) in [(8801, EMPTY), (8802, CHILD), (8803, LONER)] {
        common::seed_end_user(pool, user, T).await;
        common::add_direct_membership(pool, user, group, T).await;
    }
}

/// What `user` reaches with no preferred group: (list, per-model call).
async fn reach(pool: &PgPool, user: i32) -> (HashSet<String>, HashSet<String>) {
    let auth = person(user);
    let reachable = usage::reachable_models(pool, &auth, T, None)
        .await
        .expect("list");
    let mut listed = HashSet::new();
    let mut called = HashSet::new();
    for model in [PARENT_MODEL, ELSEWHERE] {
        if reachable.contains(model) {
            listed.insert(model.to_string());
        }
        if usage::resolve_model_access_with_preferred(pool, &auth, T, model, None)
            .await
            .expect("call")
            .is_some()
        {
            called.insert(model.to_string());
        }
    }
    (listed, called)
}

fn set(models: &[&str]) -> HashSet<String> {
    models.iter().map(|m| m.to_string()).collect()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_whose_groups_hold_no_model_reaches_none(pool: PgPool) {
    seed(&pool).await;
    assert_eq!(reach(&pool, 8801).await, (set(&[]), set(&[])));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_inheriting_child_reaches_its_ancestors_models_and_no_other(pool: PgPool) {
    seed(&pool).await;
    assert_eq!(
        reach(&pool, 8802).await,
        (set(&[PARENT_MODEL]), set(&[PARENT_MODEL]))
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_child_that_does_not_inherit_reaches_none(pool: PgPool) {
    seed(&pool).await;
    assert_eq!(reach(&pool, 8803).await, (set(&[]), set(&[])));
}

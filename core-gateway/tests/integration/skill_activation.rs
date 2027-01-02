// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The trusted activation context (BEH-01) and skill-scoped policy (BEH-02),
//! end to end over the Agent Skills server, on a real Postgres and Redis.
//! The adversarial cases, with the rules they hold: restrictions apply to
//! every step of the loader whether or not it presents the handle, bind the
//! agents it delegates to, a revoked skill stops the run, and close ends
//! attribution only.

use axum::body::Body;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::constants::system_server::agent_skill as ask;
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::call_chain::CallChain;
use brutor_gateway_core::services::skill_activation;

use super::common;

const T: &str = "t-skact";
const SYS: &str = "sys-skact";
const SKILL: &str = "sk-skact";
const SKILL_NAME: &str = "act-skill";
const OTHER: &str = "sk-skact-other";
const OTHER_NAME: &str = "act-other";
const SERVER: &str = "system-agent-skill-server-t-skact";

struct World {
    a: String,
    b: String,
}

async fn skill(pool: &PgPool, id: &str, name: &str, notes: &str) {
    common::seed_agent_skill_draft(pool, id, T, name, "# Skill\nDoes things.", "A skill").await;
    if id == SKILL {
        // What the author declares as pre-approved tools: a hint only.
        sqlx::query(
            "UPDATE agent_skills SET allowed_tools = 'Bash Read mcp__crm__delete' WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("allowed tools");
    }
    sqlx::query(
        "INSERT INTO agent_skill_resources \
         (id, tenant_id, skill_id, resource_type, filename, content, content_hash) \
         VALUES ($1, $2, $3, 'REFERENCE'::skillresourcetype, 'notes.md', $4, 'h')",
    )
    .bind(format!("res-{id}"))
    .bind(T)
    .bind(id)
    .bind(notes)
    .execute(pool)
    .await
    .expect("resource");
    common::publish_seeded_skill(pool, id).await;
    common::bind_skill_to_rg(pool, id, SYS).await;
}

async fn world(pool: &PgPool) -> World {
    common::seed_tenant(pool, T).await;
    common::seed_ai_system(pool, SYS, T, Some("agent")).await;
    for u in [9921, 9922] {
        common::seed_end_user(pool, u, T).await;
        common::add_direct_membership(pool, u, SYS, T).await;
    }
    skill(pool, SKILL, SKILL_NAME, "notes of act-skill v1").await;
    skill(pool, OTHER, OTHER_NAME, "notes of act-other").await;
    common::seed_mcp_server_with_base_url(pool, SERVER, T, "skills", ask::BASE_URL).await;
    common::seed_server_config(pool, "sc-skact", T, SERVER).await;
    common::bind_server_config_to_rg(pool, "sc-skact", SYS).await;
    World {
        a: common::seed_api_key(pool, T, SYS, Some(9921), "skact-a").await,
        b: common::seed_api_key(pool, T, SYS, Some(9922), "skact-b").await,
    }
}

/// A run every principal can join: a verified delegation chain on `root`,
/// issued for `principal` (a chain verifies only for the principal it was
/// issued for).
fn on_run(
    state: &SharedState,
    req: &mut axum::http::Request<Body>,
    root: ulid::Ulid,
    principal: &str,
) {
    let tk = brutor_gateway_core::services::run_identity::chain_signing_key(state, T)
        .expect("a call-chain key");
    let chain = CallChain::root(root).fork_child(ulid::Ulid::new()).unwrap();
    for (k, v) in common::chain_headers_for(&chain, &tk, principal) {
        req.headers_mut().insert(k, v.parse().unwrap());
    }
}

async fn call(
    state: &SharedState,
    key: &str,
    root: ulid::Ulid,
    tool: &str,
    arguments: Value,
) -> (u16, String) {
    let mut req = common::build_post_request(
        &format!("/v1/proxy/mcp/{SERVER}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": tool, "arguments": arguments}}),
        Some(key),
        Some(T),
    );
    let principal = common::principal_of_key(&state.db, key).await;
    on_run(state, &mut req, root, &principal);
    let resp = common::build_mcp_proxy_app(state.clone())
        .oneshot(req)
        .await
        .expect("router call");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// Load `name` and return its handle.
async fn load(
    state: &SharedState,
    key: &str,
    root: ulid::Ulid,
    name: &str,
    parent: Option<&str>,
) -> String {
    let mut args = json!({"skill_name": name});
    if let Some(p) = parent {
        args["activation"] = json!(p);
    }
    let (_, body) = call(state, key, root, ask::TOOL_LOAD, args).await;
    let v: Value = serde_json::from_str(&body).unwrap_or_else(|_| panic!("{body}"));
    v["result"]["_meta"][skill_activation::META]
        .as_str()
        .unwrap_or_else(|| panic!("the load issued no handle: {body}"))
        .to_owned()
}

async fn read(state: &SharedState, key: &str, root: ulid::Ulid, handle: Option<&str>) -> String {
    let mut args = json!({"skill_name": SKILL_NAME, "path": "notes.md"});
    if let Some(h) = handle {
        args["activation"] = json!(h);
    }
    call(state, key, root, ask::TOOL_READ_RESOURCE, args)
        .await
        .1
}

/// The refusal the body carries: its code and reason.
fn refusal(body: &str) -> Option<(String, Option<String>)> {
    let code = skill_activation::code::ALL
        .iter()
        .find(|c| body.contains(*c))?
        .to_string();
    let reason = skill_activation::Invalid::ALL
        .iter()
        .map(|i| i.as_str())
        .find(|r| body.contains(&format!("({r})")) || body.contains(&format!("\"{r}\"")))
        .map(str::to_owned);
    Some((code, reason))
}

fn invalid(body: &str, reason: &str) {
    assert_eq!(
        refusal(body),
        Some((
            skill_activation::code::INVALID.to_owned(),
            Some(reason.to_owned())
        )),
        "{body}"
    );
}

async fn policy(pool: &PgPool, rule: Value) {
    let stored = brutor_gateway_core::services::run_policy::StoredPolicy::from_rule(&rule, 1, true);
    sqlx::query(
        "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(T)
    .bind(SYS)
    .bind(&stored.id)
    .bind(&stored.kind)
    .bind(&stored.definition)
    .bind(&stored.effect)
    .bind(&stored.mode)
    .execute(pool)
    .await
    .expect("run policy");
}

fn confines(id: &str, skill: &str, allow: &[&str]) -> Value {
    json!({"id": id, "kind": "confines", "applies_to": {"action": "*"},
           "during": {"skill": skill}, "allow": allow,
           "effect": "deny", "mode": "enforce"})
}

/// The skill's own verbs, and loading.
const OWN: [&str; 4] = [
    "system:skills__load",
    "system:skills__read_resource",
    "system:skills__run_script",
    "system:skills__render_template",
];

fn served(body: &str) -> bool {
    body.contains("notes of act-skill")
}

/// The principal an API key acts as (`run_identity::principal_ref`).
async fn principal(pool: &PgPool, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE key_hash = $1")
        .bind(format!("{:x}", Sha256::digest(key.as_bytes())))
        .fetch_one(pool)
        .await
        .unwrap();
    format!("api_key:{id}")
}

async fn state(pool: &PgPool) -> SharedState {
    common::build_test_state_with_redis(pool.clone()).await
}

// 1. Forged ---------------------------------------------------------------

#[sqlx::test]
async fn a_forged_handle_is_refused_and_recorded(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let real = load(&s, &w.a, run, SKILL_NAME, None).await;
    // A well-shaped id the gateway never issued: its MAC fails.
    let (head, _) = real.rsplit_once('.').unwrap();
    let (kid_part, _) = head.rsplit_once('.').unwrap();
    let forged = format!("{kid_part}.{}.{}", "A".repeat(22), "B".repeat(43));
    invalid(&read(&s, &w.a, run, Some(&forged)).await, "forged");
    // A handle MAC'd for another tenant.
    let other = skill_activation::make_handle(
        &skill_activation::keys(&s),
        "another-tenant",
        &skill_activation::new_id().unwrap(),
        crate::common::db_now().unix_seconds(),
    )
    .unwrap();
    invalid(&read(&s, &w.a, run, Some(&other)).await, "forged");
    // Garbage in the carrier.
    invalid(&read(&s, &w.a, run, Some("bsa_v1.x")).await, "forged");
    // The refusal is on the record: the row names its error type.
    let mut found = false;
    for _ in 0..100 {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs WHERE tenant_id = $1 \
               AND error_type = 'skill_activation_invalid'",
        )
        .bind(T)
        .fetch_one(&pool)
        .await
        .unwrap();
        if n >= 3 {
            found = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    assert!(found, "every refused presentation has its row");
}

// 2. Replay after close and after the run's end ---------------------------

#[sqlx::test]
async fn a_closed_handle_stays_closed_after_the_run_ends_and_reopens(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    assert!(served(&read(&s, &w.a, run, Some(&h)).await));
    let (_, closed) = call(&s, &w.a, run, ask::TOOL_CLOSE, json!({"activation": h})).await;
    assert!(
        closed.contains("closed") && closed.contains("\"isError\":false"),
        "{closed}"
    );
    invalid(&read(&s, &w.a, run, Some(&h)).await, "closed");
    // Closing again is idempotent.
    let (_, again) = call(&s, &w.a, run, ask::TOOL_CLOSE, json!({"activation": h})).await;
    assert!(!again.contains("SKILL_ACTIVATION_INVALID"), "{again}");

    let h2 = load(&s, &w.a, run, SKILL_NAME, None).await;
    brutor_gateway_core::services::run_identity::release_open_run(
        &s.db,
        &s.usage_state,
        T,
        &run.to_string(),
    )
    .await;
    // The run ended: its activations do not serve; the run continuing
    // (reopened) does not revive them.
    invalid(&read(&s, &w.a, run, Some(&h2)).await, "closed");
}

// 3. Cross-run -------------------------------------------------------------

#[sqlx::test]
async fn a_handle_of_another_run_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let (r1, r2) = (ulid::Ulid::new(), ulid::Ulid::new());
    let h = load(&s, &w.a, r1, SKILL_NAME, None).await;
    invalid(&read(&s, &w.a, r2, Some(&h)).await, "other_run");
}

// 4. Cross-agent, and the delegation lineage -------------------------------

#[sqlx::test]
async fn another_agents_handle_is_refused_and_its_restrictions_bind_only_its_delegates(
    pool: PgPool,
) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let mut allow: Vec<&str> = OWN.to_vec();
    allow.retain(|a| *a != "system:skills__load");
    policy(&pool, confines("act-confines", SKILL_NAME, &allow)).await;
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    invalid(&read(&s, &w.b, run, Some(&h)).await, "other_principal");
    // A's restriction is A's: B, which A did not delegate to, may list.
    let (_, listed) = call(&s, &w.b, run, ask::TOOL_LIST, json!({})).await;
    assert!(
        refusal(&listed).is_none() && !listed.contains("RUN_POLICY_DENIED"),
        "{listed}"
    );
    // A may not: `skills__list` is outside its skill's allow-list (a
    // restriction holds whether or not the step presents the handle).
    let (_, a_list) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert!(a_list.contains("RUN_POLICY_DENIED"), "{a_list}");
    // A delegates to B in the run: from then on A's restrictions bind B.
    let (pa, pb) = (principal(&pool, &w.a).await, principal(&pool, &w.b).await);
    skill_activation::bind_delegate(&s, T, &run.to_string(), Some(&pa), Some(&pb))
        .await
        .expect("bound");
    let (_, b_list) = call(&s, &w.b, run, ask::TOOL_LIST, json!({})).await;
    assert!(b_list.contains("RUN_POLICY_DENIED"), "{b_list}");
    // With restrictions on the delegator, a delegate that cannot be named
    // is refused: they could not follow it.
    assert_eq!(
        skill_activation::bind_delegate(&s, T, &run.to_string(), Some(&pa), None).await,
        Err(skill_activation::Refusal::DelegateUnbound)
    );
}

// 5. The same principal on a fresh request ---------------------------------

#[sqlx::test]
async fn the_same_principal_presents_its_handle_on_any_request(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    // Another replica's state over the same stores.
    let s2 = state(&pool).await;
    assert!(served(&read(&s2, &w.a, run, Some(&h)).await));
}

// 6. Expiry ---------------------------------------------------------------

#[sqlx::test]
async fn an_expired_handle_is_refused(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    // Age the record past its lifetime and the skew.
    let mut doc = skill_activation::read(&s.usage_state, T, &run.to_string())
        .await
        .unwrap();
    let before = doc.clone();
    for a in doc.acts.values_mut() {
        a.exp = crate::common::db_now().unix_seconds() - skill_activation::SKEW_SECS - 1;
    }
    let field = |a: &skill_activation::Activation| {
        (
            format!("a:{}", a.id),
            Some(serde_json::to_string(a).unwrap()),
        )
    };
    let changes: Vec<(String, Option<String>)> = doc.acts.values().map(field).collect();
    assert!(
        s.usage_state
            .skill_activation_write(T, &run.to_string(), before.version, &changes, 600, 0)
            .await
            .unwrap()
    );
    invalid(&read(&s, &w.a, run, Some(&h)).await, "expired");
}

// 7. Revoked or a new version mid-run, and the run stopped -----------------

#[sqlx::test]
async fn a_version_no_longer_published_is_dead_for_use_and_keeps_restricting(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    policy(&pool, confines("act-confines", SKILL_NAME, &OWN)).await;
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    sqlx::query("UPDATE agent_skills SET status = 'DEPRECATED'::skillstatus WHERE id = $1")
        .bind(SKILL)
        .execute(&pool)
        .await
        .unwrap();
    {
        use brutor_gateway_core::services::cache::ResourceCache as _;
        s.skill_cache.invalidate_tenant(T).await;
    }
    invalid(&read(&s, &w.a, run, Some(&h)).await, "revoked");
    // Its restrictions stay (A-5): `skills__list` is still outside them.
    let (_, listed) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert!(listed.contains("RUN_POLICY_DENIED"), "{listed}");
}

/// A version switched off in the middle of a run (an administrator, or a bad
/// rescan under `on_bad_rescan = switch_off`) is dead for the run's
/// activation at its next use, and cannot be loaded again. No cache is told:
/// the row is read at each use.
#[sqlx::test]
async fn a_version_switched_off_is_dead_for_a_run_that_activated_it(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    let before = read(&s, &w.a, run, Some(&h)).await;
    assert_eq!(refusal(&before), None, "it was served: {before}");
    sqlx::query("UPDATE agent_skills SET enabled = false WHERE id = $1")
        .bind(SKILL)
        .execute(&pool)
        .await
        .unwrap();
    invalid(&read(&s, &w.a, run, Some(&h)).await, "revoked");
    let (_, again) = call(
        &s,
        &w.a,
        run,
        ask::TOOL_LOAD,
        json!({"skill_name": SKILL_NAME}),
    )
    .await;
    let again: Value = serde_json::from_str(&again).unwrap_or_else(|_| panic!("{again}"));
    assert!(
        again["result"]["_meta"][skill_activation::META].is_null(),
        "{again}"
    );
    assert!(
        again["error"].is_object() || again["result"]["isError"] == json!(true),
        "{again}"
    );
}

/// A revoked skill stops the run's next governed step, whoever takes it.
#[sqlx::test]
async fn a_revoked_skill_stops_the_runs_next_governed_step(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    load(&s, &w.a, run, SKILL_NAME, None).await;
    sqlx::query(
        "UPDATE agent_skills SET status = 'REVOKED'::skillstatus, revoked_at = now(), \
                revoked_by = 'admin', revocation_reason = 'a test revocation' WHERE id = $1",
    )
    .bind(SKILL)
    .execute(&pool)
    .await
    .unwrap();
    // Any principal's next step of the run, whatever it names.
    let (_, listed) = call(&s, &w.b, run, ask::TOOL_LIST, json!({})).await;
    assert_eq!(
        refusal(&listed).map(|r| r.0),
        Some(skill_activation::code::REVOKED.to_owned()),
        "{listed}"
    );
}

/// A version put on the block list by its content hash, as the Control Plane
/// writes it: the entry and the revocation in one transaction. The run that
/// has the version loaded stops at its next step, the version is not loaded
/// again, and lifting the entry brings it back to nobody.
#[sqlx::test]
async fn a_blocked_version_stops_the_run_that_loaded_it(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    let before = read(&s, &w.a, run, Some(&h)).await;
    assert!(served(&before), "it was served: {before}");

    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO agent_skill_blocks (id, tenant_id, kind, value, reason, created_by) \
         SELECT 'skb-1', tenant_id, 'content_hash', content_hash, 'steals keys', 'admin' \
         FROM agent_skills WHERE id = $1",
    )
    .bind(SKILL)
    .execute(&mut *tx)
    .await
    .expect("the entry");
    sqlx::query(
        "UPDATE agent_skills SET status = 'REVOKED'::skillstatus, revoked_at = now(), \
                revoked_by = 'admin', revocation_reason = 'on the block list: steals keys' \
         WHERE id = $1",
    )
    .bind(SKILL)
    .execute(&mut *tx)
    .await
    .expect("the revocation");
    // Not committed: nothing changed for the run yet.
    assert!(served(&read(&s, &w.a, run, Some(&h)).await));
    tx.commit().await.unwrap();

    let revoked = Some(skill_activation::code::REVOKED.to_owned());
    let after = read(&s, &w.a, run, Some(&h)).await;
    assert!(!served(&after), "{after}");
    invalid(&after, "revoked");
    // Any other step of the run, and the skill in a new run.
    let (_, other) = call(&s, &w.b, run, ask::TOOL_LIST, json!({})).await;
    assert_eq!(refusal(&other).map(|r| r.0), revoked, "{other}");
    let args = json!({"skill_name": SKILL_NAME});
    let (_, again) = call(&s, &w.a, ulid::Ulid::new(), ask::TOOL_LOAD, args.clone()).await;
    assert!(!again.contains("Does things."), "{again}");

    sqlx::query(
        "UPDATE agent_skill_blocks SET lifted_at = now(), lifted_by = 'admin', lift_reason = 'x'",
    )
    .execute(&pool)
    .await
    .expect("lifted");
    let (_, lifted) = call(&s, &w.a, ulid::Ulid::new(), ask::TOOL_LOAD, args).await;
    assert!(!lifted.contains("Does things."), "{lifted}");
}

// 8. Nesting ---------------------------------------------------------------

#[sqlx::test]
async fn nesting_stops_at_eight_and_a_child_cannot_widen_its_parent(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let mut parent = load(&s, &w.a, run, SKILL_NAME, None).await;
    let first = parent.clone();
    for _ in 2..=skill_activation::MAX_DEPTH {
        parent = load(&s, &w.a, run, OTHER_NAME, Some(&parent)).await;
    }
    let mut args = json!({"skill_name": OTHER_NAME, "activation": parent});
    let (_, ninth) = call(&s, &w.a, run, ask::TOOL_LOAD, args.take()).await;
    assert_eq!(
        refusal(&ninth).map(|r| r.0),
        Some(skill_activation::code::LIMIT.to_owned()),
        "{ninth}"
    );
    // Closing the root closes every descendant.
    call(&s, &w.a, run, ask::TOOL_CLOSE, json!({"activation": first})).await;
    let (_, deepest) = call(
        &s,
        &w.a,
        run,
        ask::TOOL_READ_RESOURCE,
        json!({"skill_name": OTHER_NAME, "path": "notes.md", "activation": parent}),
    )
    .await;
    invalid(&deepest, "closed");
}

#[sqlx::test]
async fn a_childs_allow_list_cannot_widen_its_parents(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    policy(&pool, confines("outer-confines", SKILL_NAME, &OWN)).await;
    let mut wide = OWN.to_vec();
    wide.push("system:skills__list");
    policy(&pool, confines("inner-confines", OTHER_NAME, &wide)).await;
    let outer = load(&s, &w.a, run, SKILL_NAME, None).await;
    load(&s, &w.a, run, OTHER_NAME, Some(&outer)).await;
    let (_, listed) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert!(
        listed.contains("RUN_POLICY_DENIED") && listed.contains("outer-confines"),
        "{listed}"
    );
}

// 9. Parallel --------------------------------------------------------------

#[sqlx::test]
async fn parallel_activations_intersect_and_count_separately(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let read_action = "system:skills__read_resource";
    // Two reads per activation of act-skill.
    policy(
        &pool,
        json!({"id": "two-reads", "kind": "at_most", "applies_to": {"action": read_action},
               "during": {"skill": SKILL_NAME},
               "event": {"action": read_action, "phase": "request"}, "n": 2,
               "effect": "deny", "mode": "enforce"}),
    )
    .await;
    let h1 = load(&s, &w.a, run, SKILL_NAME, None).await;
    assert!(served(&read(&s, &w.a, run, Some(&h1)).await));
    assert!(served(&read(&s, &w.a, run, Some(&h1)).await));
    let third = read(&s, &w.a, run, Some(&h1)).await;
    assert!(third.contains("RUN_POLICY_DENIED"), "{third}");
    // A second activation of the skill has its own two... but the first
    // is still live and still restricts: its count is reached, so every
    // further read is refused (the strictest decides).
    let h2 = load(&s, &w.a, run, SKILL_NAME, None).await;
    let fourth = read(&s, &w.a, run, Some(&h2)).await;
    assert!(fourth.contains("RUN_POLICY_DENIED"), "{fourth}");
}

// 10. Omission -------------------------------------------------------------

#[sqlx::test]
async fn omitting_the_handle_never_escapes_the_scope(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    policy(&pool, confines("act-confines", SKILL_NAME, &OWN)).await;
    load(&s, &w.a, run, SKILL_NAME, None).await;
    // `optional`: no handle, still judged under the live skill.
    let (_, listed) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert!(listed.contains("RUN_POLICY_DENIED"), "{listed}");
    // An L3 verb with no handle, one usable activation of the skill: bound
    // by its target, and served from that activation's row.
    assert!(served(&read(&s, &w.a, run, None).await));
}

#[sqlx::test]
async fn a_system_that_requires_handles_refuses_a_call_without_one(pool: PgPool) {
    let w = world(&pool).await;
    sqlx::query(
        "UPDATE resource_groups SET run_continuity = 'required', skill_activation = 'required' \
          WHERE id = $1",
    )
    .bind(SYS)
    .execute(&pool)
    .await
    .unwrap();
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    let refused = read(&s, &w.a, run, None).await;
    assert_eq!(
        refusal(&refused).map(|r| r.0),
        Some(skill_activation::code::REQUIRED.to_owned()),
        "{refused}"
    );
    // An unrelated call while a skill scopes the run: refused too.
    let (_, listed) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert_eq!(
        refusal(&listed).map(|r| r.0),
        Some(skill_activation::code::REQUIRED.to_owned()),
        "{listed}"
    );
    // With its handle, served.
    assert!(served(&read(&s, &w.a, run, Some(&h)).await));
    // The schema refuses `required` without run continuity `required`.
    let bad = sqlx::query("UPDATE resource_groups SET run_continuity = 'optional' WHERE id = $1")
        .bind(SYS)
        .execute(&pool)
        .await;
    assert!(bad.is_err(), "the check constraint holds the pair");
}

// 11. Baselines ------------------------------------------------------------

#[sqlx::test]
async fn a_scoped_policy_cannot_lift_a_baseline(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let read_action = "system:skills__read_resource";
    policy(
        &pool,
        json!({"id": "one-read", "kind": "at_most", "applies_to": {"action": read_action},
               "event": {"action": read_action, "phase": "request"}, "n": 1,
               "effect": "deny", "mode": "enforce"}),
    )
    .await;
    let mut allow = OWN.to_vec();
    allow.push("system:skills__list");
    policy(&pool, confines("act-confines", SKILL_NAME, &allow)).await;
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    assert!(served(&read(&s, &w.a, run, Some(&h)).await));
    let second = read(&s, &w.a, run, Some(&h)).await;
    assert!(
        second.contains("RUN_POLICY_DENIED") && second.contains("one-read"),
        "{second}"
    );
}

// 12. An unaffected system ---------------------------------------------------

#[sqlx::test]
async fn a_system_with_no_skill_scope_keeps_its_rows(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let (status, listed) = call(&s, &w.a, run, ask::TOOL_LIST, json!({})).await;
    assert_eq!(status, 200, "{listed}");
    // No activation scopes the step: the row carries no activation block.
    for _ in 0..100 {
        let rows: Vec<(Option<Value>,)> = sqlx::query_as(
            "SELECT custom_metadata FROM proxy_logs WHERE tenant_id = $1 \
               AND mcp_capability_name = $2",
        )
        .bind(T)
        .bind(ask::TOOL_LIST)
        .fetch_all(&pool)
        .await
        .unwrap();
        if let Some((meta,)) = rows.first() {
            assert!(
                meta.as_ref()
                    .and_then(|m| m.get(skill_activation::ROW_KEY))
                    .is_none(),
                "{meta:?}"
            );
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    panic!("the row never landed");
}

#[sqlx::test]
async fn a_scoped_step_names_its_activation_on_its_row_and_record(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    read(&s, &w.a, run, Some(&h)).await;
    let id = h.split('.').nth(2).unwrap().to_owned();
    for _ in 0..100 {
        let rows: Vec<(Option<Value>,)> = sqlx::query_as(
            "SELECT custom_metadata FROM proxy_logs WHERE tenant_id = $1 \
               AND mcp_capability_name = $2",
        )
        .bind(T)
        .bind(ask::TOOL_READ_RESOURCE)
        .fetch_all(&pool)
        .await
        .unwrap();
        if let Some((Some(meta),)) = rows.first() {
            assert_eq!(
                meta[skill_activation::ROW_KEY]["attribution"],
                "bound",
                "{meta}"
            );
            assert_eq!(
                meta[skill_activation::ROW_KEY]["activation_id"],
                id.as_str()
            );
            assert_eq!(meta["skill"]["activation_id"], id.as_str(), "{meta}");
            // And the durable copy of the activation. It is written off the
            // request's path (`skill_activation::persist`: evidence and the
            // admin view, never read for liveness), separately from the log
            // row, so it is waited for in its own right.
            for _ in 0..100 {
                let n: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM agent_skill_activations WHERE id = $1 AND skill_id = $2",
                )
                .bind(&id)
                .bind(SKILL)
                .fetch_one(&pool)
                .await
                .unwrap();
                assert!(n <= 1, "{n} durable rows for one activation");
                if n == 1 {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
            panic!("the activation's durable row never landed");
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    panic!("the row never landed");
}

// 13. The store unavailable --------------------------------------------------

#[sqlx::test]
async fn an_unreadable_store_fails_closed_exactly_where_it_decides(pool: PgPool) {
    let w = world(&pool).await;
    let proxy = common::RedisProxy::start().await;
    let s = common::build_test_state_with_redis_at(pool.clone(), &proxy.url).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    proxy.set_cut(true);
    // A handle to check: refused 503.
    let refused = read(&s, &w.a, run, Some(&h)).await;
    assert!(
        refused.contains(skill_activation::code::UNAVAILABLE) || refused.contains("UNAVAILABLE"),
        "{refused}"
    );
    proxy.set_cut(false);
}

// 14. `allowed-tools` --------------------------------------------------------

#[sqlx::test]
async fn allowed_tools_grant_nothing(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    let doc = skill_activation::read(&s.usage_state, T, &run.to_string())
        .await
        .unwrap();
    // The activation binds the row; nothing about its tools.
    assert_eq!(doc.acts.len(), 1);
    assert!(served(&read(&s, &w.a, run, Some(&h)).await));
    // The proposal turns it into an audit-mode `confines` draft.
    let answer = brutor_gateway_core::services::run_policy::propose::skill_draft(&s, T, SKILL)
        .await
        .expect("drafted");
    let d = &answer["drafts"][0];
    assert_eq!(d["definition"]["kind"], "confines");
    assert_eq!(d["definition"]["mode"], "audit");
    assert_eq!(d["rationale"]["unmapped"], json!(["Bash", "Read"]));
}

// 15. Version pin ------------------------------------------------------------

#[sqlx::test]
async fn a_handle_serves_the_version_it_loaded(pool: PgPool) {
    let w = world(&pool).await;
    let s = state(&pool).await;
    let run = ulid::Ulid::new();
    let h = load(&s, &w.a, run, SKILL_NAME, None).await;
    // v2 of the skill is published and assigned after the load.
    let v2 = "sk-skact-v2";
    // A copy of v1 as a draft of 2.0.0: the database computes its identity
    // when it is published.
    let mut tx = pool.begin().await.unwrap();
    for q in [
        "CREATE TEMP TABLE v2 ON COMMIT DROP AS SELECT * FROM agent_skills WHERE id = 'sk-skact'",
        "UPDATE v2 SET id = 'sk-skact-v2', version = '2.0.0', status = 'DRAFT'::skillstatus, \
                content_hash = NULL, content_manifest = NULL, bundle_digest = NULL, \
                published_at = NULL, skill_sidecar = replace(skill_sidecar, '\"1.0.0\"', '\"2.0.0\"')",
        "INSERT INTO agent_skills SELECT * FROM v2",
    ] {
        sqlx::query(q)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    tx.commit().await.unwrap();
    sqlx::query(
        "INSERT INTO agent_skill_resources \
         (id, tenant_id, skill_id, resource_type, filename, content, content_hash) \
         VALUES ('res-v2', $1, $2, 'REFERENCE'::skillresourcetype, 'notes.md', \
                 'notes of v2', 'h')",
    )
    .bind(T)
    .bind(v2)
    .execute(&pool)
    .await
    .unwrap();
    common::publish_seeded_skill(&pool, v2).await;
    common::bind_skill_to_rg(&pool, v2, SYS).await;
    // By name, v2; on the handle, v1.
    let by_handle = read(&s, &w.a, run, Some(&h)).await;
    assert!(served(&by_handle), "{by_handle}");
    let other_run = ulid::Ulid::new();
    let by_name = read(&s, &w.b, other_run, None).await;
    assert!(by_name.contains("notes of v2"), "{by_name}");
    // A skill_name that names another skill than the handle's is refused.
    let (_, mismatch) = call(
        &s,
        &w.a,
        run,
        ask::TOOL_READ_RESOURCE,
        json!({"skill_name": OTHER_NAME, "path": "notes.md", "activation": h}),
    )
    .await;
    assert_eq!(
        refusal(&mismatch).map(|r| r.0),
        Some(skill_activation::code::MISMATCH.to_owned()),
        "{mismatch}"
    );
}

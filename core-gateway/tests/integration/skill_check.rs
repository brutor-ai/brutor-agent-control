// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `POST /v1/proxy/skills/check`: what a copy of a skill on a computer is,
//! by the digest of its files, end to end with an API key against real
//! Postgres. Each state; what a caller may not learn (another group's skill,
//! another tenant's, a restricted key's); a block told to everybody; the
//! limits; and that nothing is written.

use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::mcp_skills_server::{RG, T, rpc_text, topology, version};
use crate::common;

const OTHER: &str = "t-skill-check-other";
const PATH: &str = "/v1/proxy/skills/check";
const NOWHERE: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

async fn post(pool: &PgPool, tenant: &str, key: Option<&str>, body: Value) -> (StatusCode, Value) {
    let app = common::build_multimodal_app(common::build_test_state(pool.clone()));
    let resp = app
        .oneshot(common::build_post_request(PATH, body, key, Some(tenant)))
        .await
        .expect("router call");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The answer for one copy.
async fn one(pool: &PgPool, tenant: &str, key: &str, copy: Value) -> Value {
    let (status, body) = post(pool, tenant, Some(key), json!({"skills": [copy]})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["skills"].as_array().unwrap().len(), 1, "{body}");
    body["skills"][0].clone()
}

async fn digest(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT bundle_digest FROM agent_skills WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("the version's digest")
}

async fn sql(pool: &PgPool, text: &'static str) {
    sqlx::query(text).execute(pool).await.expect(text);
}

async fn block(pool: &PgPool, tenant: &str, kind: &str, value: &str, digest: Option<&str>) {
    sqlx::query(
        "INSERT INTO agent_skill_blocks (id, tenant_id, kind, value, bundle_digest, reason, created_by) \
         VALUES ($1, $2, $3, $4, $5, 'steals keys', 'security')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(tenant)
    .bind(kind)
    .bind(value)
    .bind(digest)
    .execute(pool)
    .await
    .expect("a block");
}

fn copy(digest: &str) -> Value {
    json!({"name": "pdf-tools", "digest": digest})
}

/// All a caller learns of what it may not see.
fn nothing_known() -> Value {
    json!({"state": "unknown", "version": null, "current_version": null, "reason": null,
           "files": null, "original_of": null, "settings_changed": false})
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_current_version_an_older_one_and_a_changed_copy(pool: PgPool) {
    let key = topology(&pool).await;
    let v1 = digest(&pool, "sk-pdf").await;
    let a = one(&pool, T, &key, copy(&v1)).await;
    assert_eq!(a["state"], "approved", "{a}");
    assert_eq!(a["version"], "1.0.0");
    assert_eq!(a["files"], Value::Null, "no file list where none is needed");

    // Files of no version: changed, with the current version's files.
    let a = one(&pool, T, &key, copy(NOWHERE)).await;
    assert_eq!(
        (&a["state"], &a["current_version"]),
        (&json!("changed"), &json!("1.0.0"))
    );
    let paths: Vec<&str> = a["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "SKILL.md",
            "assets/logo.png",
            "references/guide.md",
            "scripts/fill.py"
        ]
    );

    // A second version with other files becomes the current one.
    sql(&pool, "INSERT INTO agent_skills \
        (id, tenant_id, name, description, skill_md_content, skill_md, skill_sidecar, skill_md_hash, version, \
         status, disclosure_mode, enabled, distribution_enabled, execution_count, created_at, updated_at) \
        SELECT 'sk-pdf-2', tenant_id, name, description, skill_md_content || 'More.', skill_md || 'More.', \
               skill_sidecar, 'x', '2.0.0', 'DRAFT', disclosure_mode, true, true, 0, now(), now() \
        FROM agent_skills WHERE id = 'sk-pdf'").await;
    common::publish_seeded_skill(&pool, "sk-pdf-2").await;
    common::bind_skill_to_rg(&pool, "sk-pdf-2", RG).await;
    // Not cleared for a computer yet: it is current, and not approved.
    let v2 = digest(&pool, "sk-pdf-2").await;
    assert_ne!(v1, v2);
    let a = one(&pool, T, &key, copy(&v2)).await;
    assert_eq!(a["state"], "not_cleared", "{a}");
    // Nor are its files told.
    let a = one(&pool, T, &key, copy(NOWHERE)).await;
    assert_eq!(
        (&a["state"], &a["files"]),
        (&json!("changed"), &Value::Null)
    );
    common::clear_skill_for_distribution(&pool, "sk-pdf-2").await;
    let (_, both) = post(
        &pool,
        T,
        Some(&key),
        json!({"skills": [copy(&v1), copy(&v2)]}),
    )
    .await;
    let s = &both["skills"];
    assert_eq!(s[0]["state"], "older", "{both}");
    assert_eq!(s[0]["version"], "1.0.0");
    assert_eq!(s[0]["current_version"], "2.0.0");
    assert_eq!(s[1]["state"], "approved", "{both}");
    // The name is the content's: a copy that states none, or another, is found.
    for c in [
        json!({"digest": v1}),
        json!({"digest": v1, "name": "something-else"}),
    ] {
        assert_eq!(one(&pool, T, &key, c).await["state"], "older");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn withdrawn_switched_off_and_not_for_a_computer(pool: PgPool) {
    let key = topology(&pool).await;
    let v1 = digest(&pool, "sk-pdf").await;
    sql(
        &pool,
        "UPDATE agent_skills SET distribution_enabled = false WHERE id = 'sk-pdf'",
    )
    .await;
    assert_eq!(one(&pool, T, &key, copy(&v1)).await["state"], "not_cleared");
    sql(
        &pool,
        "UPDATE agent_skills SET distribution_enabled = true, enabled = false WHERE id = 'sk-pdf'",
    )
    .await;
    assert_eq!(one(&pool, T, &key, copy(&v1)).await["state"], "not_cleared");
    sql(
        &pool,
        "UPDATE agent_skills SET enabled = true, status = 'REVOKED', revoked_at = now(), \
         revoked_by = 'x', revocation_reason = 'CVE-2026-0001' WHERE id = 'sk-pdf'",
    )
    .await;
    let a = one(&pool, T, &key, copy(&v1)).await;
    assert_eq!(
        (&a["state"], &a["reason"]),
        (&json!("revoked"), &json!("CVE-2026-0001")),
        "{a}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_settings_file_is_the_versions_own_or_the_copy_is_changed(pool: PgPool) {
    use sha2::{Digest, Sha256};
    let key = topology(&pool).await;
    let v1 = digest(&pool, "sk-pdf").await;
    let sidecar: String =
        sqlx::query_scalar("SELECT skill_sidecar FROM agent_skills WHERE id = 'sk-pdf'")
            .fetch_one(&pool)
            .await
            .unwrap();
    // As an export writes it: the stored text, and the digest's line.
    let written = format!("{sidecar}bundle_digest: \"{v1}\"\n");
    let own = format!("sha256:{:x}", Sha256::digest(written.as_bytes()));
    let with =
        |settings: &str| json!({"name": "pdf-tools", "digest": v1, "settings_digest": settings});
    assert_eq!(one(&pool, T, &key, with(&own)).await["state"], "approved");
    let a = one(&pool, T, &key, with(NOWHERE)).await;
    assert_eq!(
        (&a["state"], &a["settings_changed"]),
        (&json!("changed"), &json!(true))
    );
}

/// The digest of the files `sk-pdf` was imported from, as they came.
const ORIGINAL: &str = "sha256:1988d5ac00000000000000000000000000000000000000000000000000000000";

/// `sk-pdf` was imported from files with [`ORIGINAL`].
async fn imported_from_the_original(pool: &PgPool) {
    sql(
        pool,
        "UPDATE agent_skills SET original_digest = \
         'sha256:1988d5ac00000000000000000000000000000000000000000000000000000000', \
         original_bundle_digest = bundle_digest WHERE id = 'sk-pdf'",
    )
    .await;
}

/// The files a repository holds are not the approved ones: the import wrote
/// the frontmatter anew, and only the result was scanned. They are recognised.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_original_of_an_approved_version_is_changed_and_named(pool: PgPool) {
    let key = topology(&pool).await;
    assert_eq!(
        one(&pool, T, &key, copy(ORIGINAL)).await["original_of"],
        Value::Null
    );
    imported_from_the_original(&pool).await;
    // By its files alone: the copy need not state the name.
    for c in [copy(ORIGINAL), json!({"digest": ORIGINAL})] {
        let a = one(&pool, T, &key, c).await;
        assert_eq!(a["state"], "changed", "{a}");
        assert_eq!(a["original_of"], "1.0.0");
        assert_eq!(
            (&a["version"], &a["current_version"]),
            (&Value::Null, &json!("1.0.0"))
        );
        assert_eq!(a["files"].as_array().map(Vec::len), Some(4));
    }
    let own = digest(&pool, "sk-pdf").await;
    let a = one(&pool, T, &key, copy(&own)).await;
    assert_eq!(
        (&a["state"], &a["original_of"]),
        (&json!("approved"), &Value::Null)
    );
    // A group that does not have the skill learns nothing, nor another tenant.
    common::seed_resource_group(&pool, "rg-check-none", T).await;
    let none = common::seed_api_key(&pool, T, "rg-check-none", None, "k-none").await;
    assert_eq!(one(&pool, T, &none, copy(ORIGINAL)).await, nothing_known());
    common::seed_tenant(&pool, OTHER).await;
    common::seed_resource_group(&pool, "rg-check-other", OTHER).await;
    let theirs = common::seed_api_key(&pool, OTHER, "rg-check-other", None, "k-other").await;
    assert_eq!(
        one(&pool, OTHER, &theirs, copy(ORIGINAL)).await,
        nothing_known()
    );
    // Withdrawn: so is what it was made from.
    sql(
        &pool,
        "UPDATE agent_skills SET status = 'REVOKED', revoked_at = now(), revoked_by = 'x', \
         revocation_reason = 'CVE-2026-0001' WHERE id = 'sk-pdf'",
    )
    .await;
    let a = one(&pool, T, &key, copy(ORIGINAL)).await;
    assert_eq!(
        (&a["state"], &a["reason"], &a["original_of"]),
        (&json!("revoked"), &json!("CVE-2026-0001"), &json!("1.0.0"))
    );
}

/// A version whose files were edited after the import: what it came from is not
/// it any more, not even when its own files are asked for in the same request,
/// and an entry for it says nothing about them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_edited_versions_original_is_not_its_own(pool: PgPool) {
    let key = topology(&pool).await;
    // As a draft that was edited before it was published.
    sql(
        &pool,
        "ALTER TABLE agent_skills DISABLE TRIGGER trg_agent_skills_original_lock",
    )
    .await;
    sql(
        &pool,
        "UPDATE agent_skills SET original_digest = \
         'sha256:1988d5ac00000000000000000000000000000000000000000000000000000000', \
         original_bundle_digest = \
         'sha256:2222222200000000000000000000000000000000000000000000000000000000' \
         WHERE id = 'sk-pdf'",
    )
    .await;
    let own = digest(&pool, "sk-pdf").await;
    let both = json!({"skills": [copy(&own), copy(ORIGINAL)]});
    let (_, body) = post(&pool, T, Some(&key), both).await;
    let (first, second) = (&body["skills"][0], &body["skills"][1]);
    assert_eq!(first["state"], "approved", "{body}");
    assert_eq!(
        (&second["state"], &second["original_of"]),
        (&json!("changed"), &Value::Null),
        "{body}"
    );
    block(&pool, T, "content_hash", &"d".repeat(64), Some(&own)).await;
    assert_eq!(one(&pool, T, &key, copy(&own)).await["state"], "blocked");
    assert_ne!(
        one(&pool, T, &key, copy(ORIGINAL)).await["state"],
        "blocked"
    );
}

/// The case the check is for: the skill as its repository has it, blocked by
/// the content hash of the version it was imported as.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_original_of_a_blocked_version_is_blocked(pool: PgPool) {
    let key = topology(&pool).await;
    let hash: String =
        sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = 'sk-pdf'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let own = digest(&pool, "sk-pdf").await;
    common::seed_resource_group(&pool, "rg-check-none", T).await;
    let none = common::seed_api_key(&pool, T, "rg-check-none", None, "k-none").await;

    // The entry knows only the version; the version knows its original.
    block(&pool, T, "content_hash", &hash, Some(&own)).await;
    assert_ne!(
        one(&pool, T, &key, copy(ORIGINAL)).await["state"],
        "blocked"
    );
    imported_from_the_original(&pool).await;
    let a = one(&pool, T, &key, copy(ORIGINAL)).await;
    assert_eq!(
        (&a["state"], &a["reason"], &a["original_of"]),
        (&json!("blocked"), &json!("steals keys"), &json!("1.0.0")),
        "{a}"
    );
    // Told to a key whose group does not have it, without more.
    let a = one(&pool, T, &none, copy(ORIGINAL)).await;
    assert_eq!(a["state"], "blocked", "{a}");
    assert_eq!(
        (&a["reason"], &a["original_of"]),
        (&Value::Null, &Value::Null)
    );

    // The entry alone knows it: its version is gone.
    sql(
        &pool,
        "UPDATE agent_skill_blocks SET lifted_at = now(), lifted_by = 'x', lift_reason = 'x'",
    )
    .await;
    assert_eq!(
        one(&pool, T, &key, copy(ORIGINAL)).await["state"],
        "changed"
    );
    let elsewhere = "sha256:abcdef0000000000000000000000000000000000000000000000000000000000";
    sqlx::query(
        "INSERT INTO agent_skill_blocks (id, tenant_id, kind, value, bundle_digest, original_digest, \
         reason, created_by) VALUES ('b-gone', $1, 'content_hash', $2, $3, $4, 'steals keys', 'x')",
    )
    .bind(T)
    .bind("c".repeat(64))
    .bind(NOWHERE)
    .bind(elsewhere)
    .execute(&pool)
    .await
    .expect("an entry");
    assert_eq!(
        one(&pool, T, &key, copy(elsewhere)).await["state"],
        "blocked"
    );
}

/// A key of an AI System which reaches `pdf-tools` 1.0.0, and whose contract refuses undeclared versions and declares it with `hash` (`None`:
/// with its own).
async fn a_contract(pool: &PgPool, hash: Option<String>) -> String {
    let key = topology(pool).await;
    let own: String =
        sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = 'sk-pdf'")
            .fetch_one(pool)
            .await
            .expect("the content hash");
    common::make_ai_system(pool, RG, Some("agent")).await;
    sqlx::query(
        "INSERT INTO ai_system_contracts \
         (id, tenant_id, ai_system_id, version, contract_hash, resolved_closure, status) \
         VALUES ('ctr-check', $1, $2, 1, $3, $4, 'active')",
    )
    .bind(T)
    .bind(RG)
    .bind("ab".repeat(32))
    .bind(json!({"schema_version": 5,
                 "ai_system": {"id": RG, "name": RG, "enforce_declared_skills": true},
                 "composition": {"skills": [{"id": "sk-pdf", "name": "pdf-tools",
                     "version": "1.0.0", "content_hash": hash.unwrap_or(own)}]}}))
    .execute(pool)
    .await
    .expect("contract");
    key
}

/// The state of that version under that contract.
async fn under_a_contract(pool: &PgPool, hash: Option<String>) -> Value {
    let key = a_contract(pool, hash).await;
    let v1 = digest(pool, "sk-pdf").await;
    one(pool, T, &key, copy(&v1)).await["state"].clone()
}

/// Whichever read of the caller's group fails, the request is refused. Read as
/// "no group", the lookup before the contract skipped it: the check said
/// "approved", and the Agent Skills server listed and served the version.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_group_that_cannot_be_read_never_skips_the_contract(pool: PgPool) {
    let key = a_contract(&pool, Some("0".repeat(64))).await;
    let v1 = digest(&pool, "sk-pdf").await;
    let mut lookup_failed = false;
    for works in 0..12 {
        common::break_the_reads_of_a_keys_group(&pool, works).await;
        let (status, body) = post(&pool, T, Some(&key), json!({"skills": [copy(&v1)]})).await;
        lookup_failed |= body
            .to_string()
            .contains("The approved skills could not be read");
        assert!(
            status == StatusCode::SERVICE_UNAVAILABLE
                || body["skills"][0]["state"] == "not_cleared",
            "{works} reads work: {status} {body}"
        );
    }
    assert!(lookup_failed, "the check's own lookup never failed");

    for (method, params) in [
        ("skills/list", json!({})),
        (
            "resources/read",
            json!({"uri": "skill://pdf-tools/1.0.0/pdf-tools/SKILL.md"}),
        ),
    ] {
        let mut lookup_failed = false;
        for works in 0..12 {
            common::break_the_reads_of_a_keys_group(&pool, works).await;
            let answer = rpc_text(&pool, &key, method, params.clone()).await;
            lookup_failed |= answer.contains("The skills store could not be read; retry");
            // What the version's entry and its SKILL.md both say.
            assert!(
                !answer.contains("Fill"),
                "{method}, {works} reads work: {answer}"
            );
        }
        assert!(lookup_failed, "{method}: the lookup itself never failed");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_version_the_systems_contract_declares_is_approved(pool: PgPool) {
    assert_eq!(under_a_contract(&pool, None).await, "approved");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_version_the_systems_contract_refuses_is_not_approved(pool: PgPool) {
    let other = Some("0".repeat(64));
    assert_eq!(under_a_contract(&pool, other).await, "not_cleared");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_caller_learns_nothing_of_what_it_may_not_see(pool: PgPool) {
    let key = topology(&pool).await;
    // Another group's skill, by its files and by its name.
    version(
        &pool,
        T,
        "sk-secret",
        "merger-plan",
        "1.0.0",
        "rg-skills-mcp-other",
        true,
    )
    .await;
    common::clear_skill_for_distribution(&pool, "sk-secret").await;
    let secret = digest(&pool, "sk-secret").await;
    for c in [
        json!({"name": "merger-plan", "digest": secret}),
        json!({"name": "merger-plan", "digest": NOWHERE}),
        json!({"digest": secret}),
        json!({"name": "no-such-skill", "digest": NOWHERE}),
    ] {
        assert_eq!(one(&pool, T, &key, c.clone()).await, nothing_known(), "{c}");
    }
    // Another tenant with the same files: neither tenant sees the other's.
    common::seed_tenant(&pool, OTHER).await;
    common::seed_resource_group(&pool, "rg-check-other", OTHER).await;
    let theirs = common::seed_api_key(&pool, OTHER, "rg-check-other", None, "k-other").await;
    let v1 = digest(&pool, "sk-pdf").await;
    assert_eq!(one(&pool, OTHER, &theirs, copy(&v1)).await, nothing_known());
    version(
        &pool,
        OTHER,
        "sk-theirs",
        "their-skill",
        "1.0.0",
        "rg-check-other",
        true,
    )
    .await;
    common::clear_skill_for_distribution(&pool, "sk-theirs").await;
    let their_digest = digest(&pool, "sk-theirs").await;
    let c = json!({"name": "their-skill", "digest": their_digest});
    assert_eq!(one(&pool, T, &key, c.clone()).await, nothing_known());
    assert_eq!(one(&pool, OTHER, &theirs, c).await["state"], "approved");
    // A key restricted to other skills.
    sql(
        &pool,
        "UPDATE api_keys SET allowed_skill_ids = '[\"sk-else\"]' WHERE name = 'k-skills-mcp'",
    )
    .await;
    for d in [v1.as_str(), NOWHERE] {
        assert_eq!(one(&pool, T, &key, copy(d)).await, nothing_known());
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_block_is_told_to_every_key_and_its_reason_only_to_a_group_that_has_the_skill(
    pool: PgPool,
) {
    let key = topology(&pool).await;
    let v1 = digest(&pool, "sk-pdf").await;
    // Two skills of another group, each imported from a repository (which is
    // fixed with the version's content).
    let mut from = Vec::new();
    for (id, name, repository) in [
        ("sk-bad", "merger-plan", "example.test/bad/repo"),
        ("sk-near", "board-plan", "example.test/badger/repo"),
    ] {
        common::seed_agent_skill_draft(&pool, id, T, name, "# Plan", "A plan").await;
        sqlx::query(
            "UPDATE agent_skills SET source_digest = 'git:' || repeat('a', 40) || ':skills/x', source_repository = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(repository)
        .execute(&pool)
        .await
        .expect("the repository of a draft");
        common::publish_seeded_skill(&pool, id).await;
        common::bind_skill_to_rg(&pool, id, "rg-skills-mcp-other").await;
        from.push(digest(&pool, id).await);
    }
    common::seed_tenant(&pool, OTHER).await;
    common::seed_resource_group(&pool, "rg-check-other", OTHER).await;
    let theirs = common::seed_api_key(&pool, OTHER, "rg-check-other", None, "k-other").await;

    // By the files' digest alone: no version here has them.
    block(&pool, T, "content_hash", &"a".repeat(64), Some(NOWHERE)).await;
    let a = one(&pool, T, &key, json!({"name": "wild", "digest": NOWHERE})).await;
    assert_eq!(
        (&a["state"], &a["reason"]),
        (&json!("blocked"), &Value::Null),
        "{a}"
    );
    // Its name is one the group has: the reason too.
    let a = one(&pool, T, &key, copy(NOWHERE)).await;
    assert_eq!(a["reason"], "steals keys", "{a}");
    // Another tenant's block is not this one's.
    let a = one(&pool, OTHER, &theirs, copy(NOWHERE)).await;
    assert_eq!(a, nothing_known());

    // By a version's content hash: the approved version itself.
    let hash: String =
        sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = 'sk-pdf'")
            .fetch_one(&pool)
            .await
            .unwrap();
    block(&pool, T, "content_hash", &hash, None).await;
    let a = one(&pool, T, &key, copy(&v1)).await;
    assert_eq!(
        (&a["state"], &a["reason"]),
        (&json!("blocked"), &json!("steals keys"))
    );

    // By the repository a version of another group came from: told, no reason,
    // no version.
    block(&pool, T, "repository", "example.test/bad", None).await;
    let a = one(&pool, T, &key, json!({"digest": from[0]})).await;
    assert_eq!(a["state"], "blocked");
    assert_eq!(
        (&a["reason"], &a["version"], &a["current_version"]),
        (&Value::Null, &Value::Null, &Value::Null),
        "{a}"
    );
    // A neighbour's name that only starts the same is not in it.
    assert_eq!(
        one(&pool, T, &key, json!({"digest": from[1]})).await,
        nothing_known()
    );
    // Lifted: no longer.
    sql(
        &pool,
        "UPDATE agent_skill_blocks SET lifted_at = now(), lifted_by = 'x', lift_reason = 'wrong'",
    )
    .await;
    assert_eq!(one(&pool, T, &key, copy(&v1)).await["state"], "approved");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn what_is_refused_and_that_nothing_is_written(pool: PgPool) {
    let key = topology(&pool).await;
    let ask = |body: Value| {
        let (pool, key) = (pool.clone(), key.clone());
        async move { post(&pool, T, Some(&key), body).await }
    };
    let (status, body) = ask(json!({"skills": []})).await;
    assert_eq!((status, body), (StatusCode::OK, json!({"skills": []})));
    let many = |n: usize| json!({"skills": vec![copy(NOWHERE); n]});
    assert_eq!(ask(many(100)).await.0, StatusCode::OK);
    assert_eq!(ask(many(101)).await.0, StatusCode::BAD_REQUEST);
    for bad in [
        json!({"digest": "sha256:short"}),
        json!({"digest": NOWHERE.to_uppercase()}),
        json!({"digest": NOWHERE, "name": "../../etc/passwd"}),
        json!({"digest": NOWHERE, "settings_digest": "x"}),
    ] {
        let (status, body) = ask(json!({"skills": [bad]})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(!body.to_string().contains("passwd"), "{body}");
    }
    // A path or a file's content has no place in the request.
    let (status, _) = ask(json!({"skills": [{"digest": NOWHERE, "path": "/home/x"}]})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = ask(json!({"skills": [], "tenant_id": OTHER})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        post(&pool, T, None, json!({"skills": []})).await.0,
        StatusCode::UNAUTHORIZED
    );
    let written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_skill_executions WHERE tenant_id = $1")
            .bind(T)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(written, 0);
}

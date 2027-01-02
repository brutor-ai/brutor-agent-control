// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The MCP Skills extension on Brutor's Agent Skills server (outbound,
//! read-only, Beta; `services::mcp_skills_server`), end to end through the
//! MCP proxy route with an API key, against real Postgres.
//!
//! Conformance: every answer is validated against the pinned ext-skills
//! v0.1.0 `schema.json` (`tests/fixtures/mcp_skills_ext/`, NOTICE there),
//! and every advertised file round-trips (`resources/read` gives bytes with
//! the entry's digest and size, the frontmatter is the SKILL.md's).
//!
//! Adversarial: URI guessing, a revoked version, a version of another group
//! (and a pin), distribution off, admission blocking (not admitted, aged
//! out, a new policy version), another tenant's skill, an oversize skill,
//! cursor tampering, and a file whose bytes changed under the cached entry.
//! Each not-served answer is the same as for a skill that does not exist.

use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::constants::system_server::agent_skill;

use crate::common;

pub(crate) const T: &str = "t-skills-mcp";
const T2: &str = "t-skills-mcp-other";
pub(crate) const RG: &str = "rg-skills-mcp";
const RG_OTHER: &str = "rg-skills-mcp-other";
const USER: i32 = 9510;
const EXT: &str = "io.modelcontextprotocol/skills";
const SCHEMA: &str = include_str!("../fixtures/mcp_skills_ext/schema.json");

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";

// ---------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------

/// A validator of `$defs/<def>` of the pinned schema (formats asserted).
fn validator(def: &str) -> jsonschema::Validator {
    let mut root: Value = serde_json::from_str(SCHEMA).expect("the pinned schema is JSON");
    root["$ref"] = json!(format!("#/$defs/{def}"));
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .offline()
        .build(&root)
        .expect("the pinned schema compiles")
}

fn assert_conforms(def: &str, message: &Value) {
    let v = validator(def);
    let errors: Vec<String> = v.iter_errors(message).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{def}: {errors:?}\n{message:#}");
}

// ---------------------------------------------------------------------------
// The topology
// ---------------------------------------------------------------------------

/// One version of `name`, with its three files, published (the database
/// fixes its manifest and bundle digest), distribution as given, assigned to
/// `group`.
pub(crate) async fn version(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    name: &str,
    ver: &str,
    group: &str,
    distribution: bool,
) {
    draft(pool, tenant, id, name, ver, distribution, true).await;
    common::publish_seeded_skill(pool, id).await;
    common::bind_skill_to_rg(pool, id, group).await;
}

/// [`version`] as a draft, not assigned.
async fn draft(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    name: &str,
    ver: &str,
    distribution: bool,
    files: bool,
) {
    let skill_md = format!(
        "---\nname: \"{name}\"\ndescription: \"Fill \\\"PDF\\\" forms\"\nlicense: \"Apache-2.0\"\n\
         metadata:\n  \"author\": \"brutor\"\n---\n# {name}\n\nSee references/guide.md.\n"
    );
    sqlx::query(
        "INSERT INTO agent_skills \
         (id, tenant_id, name, description, license, metadata, skill_md_content, skill_md, \
          skill_sidecar, skill_md_hash, version, status, disclosure_mode, enabled, \
          distribution_enabled, execution_count, created_at, updated_at) \
         VALUES ($1, $2, $3, 'Fill \"PDF\" forms', 'Apache-2.0', '{\"author\": \"brutor\"}', $4, $5, $6, \
                 'deadbeef', $7, 'DRAFT'::skillstatus, 'BOTH'::skilldisclosuremode, true, $8, 0, \
                 now(), now())",
    )
    .bind(id)
    .bind(tenant)
    .bind(name)
    .bind(format!("# {name}\n\nSee references/guide.md.\n"))
    .bind(&skill_md)
    .bind(format!(
        "format: brutor.skill/1\nversion: \"{ver}\"\ndisclosure_mode: progressive\n"
    ))
    .bind(ver)
    .bind(distribution)
    .execute(pool)
    .await
    .expect("seed a version");
    if files {
        sqlx::query(
            "INSERT INTO agent_skill_scripts (id, tenant_id, skill_id, filename, script_content, \
             script_hash, language, execution_mode) VALUES ($1, $2, $3, 'scripts/fill.py', \
             'print(\"fill\")\n', 'h', 'PYTHON', 'SANDBOX')",
        )
        .bind(format!("scr-{id}"))
        .bind(tenant)
        .bind(id)
        .execute(pool)
        .await
        .expect("script");
        sqlx::query(
            "INSERT INTO agent_skill_resources (id, tenant_id, skill_id, resource_type, filename, \
             content, content_hash, mime_type) VALUES ($1, $2, $3, 'REFERENCE', \
             'references/guide.md', '# Guide\n', 'h', 'text/markdown')",
        )
        .bind(format!("res-{id}"))
        .bind(tenant)
        .bind(id)
        .execute(pool)
        .await
        .expect("resource");
        sqlx::query(
            "INSERT INTO agent_skill_assets (id, tenant_id, skill_id, asset_type, filename, content, \
             content_hash, mime_type, encoding) VALUES ($1, $2, $3, 'IMAGE', 'assets/logo.png', $4, \
             'h', 'image/png', 'base64')",
        )
        .bind(format!("ast-{id}"))
        .bind(tenant)
        .bind(id)
        .bind(base64::engine::general_purpose::STANDARD.encode(PNG))
        .execute(pool)
        .await
        .expect("asset");
    }
}

/// The caller (an API key bound to RG), the Agent Skills server, the
/// tenant's switch on, and `pdf-tools` 1.0.0 distributable.
pub(crate) async fn topology(pool: &PgPool) -> String {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    common::seed_resource_group(pool, RG_OTHER, T).await;
    common::seed_end_user(pool, USER, T).await;
    common::add_direct_membership(pool, USER, RG, T).await;
    common::seed_mcp_server_with_base_url(
        pool,
        "ms-skills-mcp",
        T,
        "skills",
        agent_skill::BASE_URL,
    )
    .await;
    common::seed_server_config(pool, "sc-skills-mcp", T, "ms-skills-mcp").await;
    common::bind_server_config_to_rg(pool, "sc-skills-mcp", RG).await;
    version(pool, T, "sk-pdf", "pdf-tools", "1.0.0", RG, true).await;
    common::clear_skill_for_distribution(pool, "sk-pdf").await;
    common::set_skills_mcp_extension(pool, T, true).await;
    common::seed_api_key(pool, T, RG, Some(USER), "k-skills-mcp").await
}

fn modern(params: Value) -> Value {
    let mut p = params;
    p["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "brutor-test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    p
}

/// One JSON-RPC call to the Agent Skills server; the JSON-RPC message.
async fn rpc(pool: &PgPool, key: &str, method: &str, params: Value) -> Value {
    rpc_raw(
        pool,
        key,
        json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": modern(params)}),
    )
    .await
}

/// The whole answer of such a call as text, whatever its status.
pub(crate) async fn rpc_text(pool: &PgPool, key: &str, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": modern(params)});
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request("/v1/proxy/mcp/ms-skills-mcp", body, Some(key), Some(T));
    let resp = app.oneshot(req).await.expect("router call");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn rpc_raw(pool: &PgPool, key: &str, body: Value) -> Value {
    let app = common::build_mcp_proxy_app(common::build_test_state(pool.clone()));
    let req = common::build_post_request("/v1/proxy/mcp/ms-skills-mcp", body, Some(key), Some(T));
    let resp = app.oneshot(req).await.expect("router call");
    assert_eq!(resp.status(), StatusCode::OK, "MCP transport answers 200");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json-rpc body")
}

fn uri(name: &str, ver: &str, path: &str) -> String {
    format!("skill://{name}/{ver}/{name}/{path}")
}

/// The not-served answer for `u`: what a skill that does not exist gets.
fn not_served(u: &str) -> Value {
    json!({"code": -32602, "message": format!("No skill resource is served at {u}")})
}

fn assert_not_served(answer: &Value, u: &str) {
    assert_conforms("JSONRPCErrorResponse", answer);
    assert_eq!(answer["error"], not_served(u), "{answer:#}");
}

async fn listed(pool: &PgPool, key: &str) -> Vec<String> {
    let r = rpc(pool, key, "skills/list", json!({})).await;
    assert_conforms("ListSkillsResultResponse", &r);
    r["result"]["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["uri"].as_str().unwrap().to_string())
        .collect()
}

/// Every way a caller can ask for `name` `ver`: not listed, and each
/// request answered exactly as for a skill that does not exist.
async fn assert_never_served(pool: &PgPool, key: &str, name: &str, ver: &str) {
    let md = uri(name, ver, "SKILL.md");
    assert!(!listed(pool, key).await.contains(&md), "{md} is listed");
    assert_not_served(&rpc(pool, key, "skills/get", json!({"uri": md})).await, &md);
    assert_not_served(
        &rpc(pool, key, "resources/read", json!({"uri": md})).await,
        &md,
    );
    let root = format!("skill://{name}/{ver}/{name}");
    assert_not_served(
        &rpc(pool, key, "resources/directory/read", json!({"uri": root})).await,
        &root,
    );
}

// ---------------------------------------------------------------------------
// Declaration and the switch
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_extension_is_declared_only_when_the_tenant_switched_it_on(pool: PgPool) {
    let key = topology(&pool).await;
    let discover = rpc(&pool, &key, "server/discover", json!({})).await;
    let caps = &discover["result"]["capabilities"];
    assert_eq!(caps["extensions"][EXT], json!({"directoryRead": true}));
    assert!(
        caps["resources"].is_object(),
        "the extension requires resources"
    );
    // The legacy handshake never declares it.
    let init = rpc_raw(
        &pool,
        &key,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                          "clientInfo": {"name": "legacy", "version": "1"}}}),
    )
    .await;
    assert!(
        init["result"]["capabilities"].get("extensions").is_none(),
        "{init}"
    );

    common::set_skills_mcp_extension(&pool, T, false).await;
    // The tenant's status is cached for seconds; a fresh state reads it.
    let discover = rpc(&pool, &key, "server/discover", json!({})).await;
    assert!(
        discover["result"]["capabilities"]
            .get("extensions")
            .is_none()
    );
    let list = rpc(&pool, &key, "skills/list", json!({})).await;
    assert_eq!(list["error"]["code"], -32601, "{list}");
    let md = uri("pdf-tools", "1.0.0", "SKILL.md");
    assert_not_served(
        &rpc(&pool, &key, "resources/read", json!({"uri": md})).await,
        &md,
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_in_the_legacy_dialect_is_refused(pool: PgPool) {
    let key = topology(&pool).await;
    let r = rpc_raw(
        &pool,
        &key,
        json!({"jsonrpc": "2.0", "id": 3, "method": "skills/list", "params": {}}),
    )
    .await;
    assert_eq!(r["error"]["code"], -32602, "{r}");
}

// ---------------------------------------------------------------------------
// Conformance and round trip
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn list_get_and_read_conform_and_every_file_round_trips(pool: PgPool) {
    let key = topology(&pool).await;
    let list = rpc(&pool, &key, "skills/list", json!({})).await;
    assert_conforms("ListSkillsResultResponse", &list);
    let result = &list["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["cacheScope"], "private");
    assert!(result["ttlMs"].as_u64().unwrap() > 0);
    assert!(result.get("nextCursor").is_none());
    let skills = result["skills"].as_array().unwrap();
    assert_eq!(skills.len(), 1, "{list:#}");
    let skill = &skills[0];
    let md_uri = uri("pdf-tools", "1.0.0", "SKILL.md");
    assert_eq!(skill["uri"], md_uri);
    assert_eq!(
        skill["frontmatter"],
        json!({"name": "pdf-tools", "description": "Fill \"PDF\" forms", "license": "Apache-2.0",
               "metadata": {"author": "brutor"}})
    );
    let bundle: String =
        sqlx::query_scalar("SELECT bundle_digest FROM agent_skills WHERE id = 'sk-pdf'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(skill["_meta"]["ai.brutor/bundle-digest"], bundle);
    assert_eq!(skill["_meta"]["ai.brutor/skill-version"], "1.0.0");
    let resources = skill["resources"].as_array().unwrap();
    let uris: Vec<&str> = resources
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(
        uris,
        [
            md_uri.as_str(),
            &uri("pdf-tools", "1.0.0", "assets/logo.png"),
            &uri("pdf-tools", "1.0.0", "references/guide.md"),
            &uri("pdf-tools", "1.0.0", "scripts/fill.py"),
        ]
    );

    // skills/get gives the same entry.
    let got = rpc(&pool, &key, "skills/get", json!({"uri": md_uri})).await;
    assert_conforms("GetSkillResultResponse", &got);
    assert_eq!(got["result"]["skill"], *skill);
    assert_eq!(got["result"]["cacheScope"], "private");

    // Every file: the bytes have the entry's digest and size.
    for r in resources {
        let read = rpc(&pool, &key, "resources/read", json!({"uri": r["uri"]})).await;
        assert_conforms("ReadResourceResultResponse", &read);
        assert_eq!(read["result"]["cacheScope"], "private");
        let c = &read["result"]["contents"][0];
        assert_eq!(c["uri"], r["uri"]);
        let bytes = match (c.get("text"), c.get("blob")) {
            (Some(t), None) => t.as_str().unwrap().as_bytes().to_vec(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b.as_str().unwrap())
                .unwrap(),
            _ => panic!("text or blob: {c}"),
        };
        assert_eq!(bytes.len() as u64, r["size"].as_u64().unwrap());
        assert_eq!(
            format!("sha256:{}", hex::encode(Sha256::digest(&bytes))),
            r["digest"].as_str().unwrap()
        );
    }
    // The frontmatter is the fetched SKILL.md's, field by field.
    let md = rpc(&pool, &key, "resources/read", json!({"uri": md_uri})).await;
    let text = md["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("---\nname: \"pdf-tools\"\n"));
    assert_eq!(md["result"]["contents"][0]["mimeType"], "text/markdown");
    let logo = rpc(
        &pool,
        &key,
        "resources/read",
        json!({"uri": uri("pdf-tools", "1.0.0", "assets/logo.png")}),
    )
    .await;
    assert_eq!(logo["result"]["contents"][0]["mimeType"], "image/png");
    assert!(logo["result"]["contents"][0].get("blob").is_some());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn directories_list_their_direct_children(pool: PgPool) {
    let key = topology(&pool).await;
    let root = "skill://pdf-tools/1.0.0/pdf-tools";
    let r = rpc(
        &pool,
        &key,
        "resources/directory/read",
        json!({"uri": root}),
    )
    .await;
    assert_conforms("ReadResourceDirectoryResultResponse", &r);
    let children: Vec<(String, String)> = r["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_string(),
                c["mimeType"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        children,
        [
            ("SKILL.md".to_string(), "text/markdown".to_string()),
            ("assets".into(), "inode/directory".into()),
            ("references".into(), "inode/directory".into()),
            ("scripts".into(), "inode/directory".into()),
        ]
    );
    let sub = format!("{root}/scripts");
    let r = rpc(&pool, &key, "resources/directory/read", json!({"uri": sub})).await;
    assert_conforms("ReadResourceDirectoryResultResponse", &r);
    assert_eq!(
        r["result"]["resources"][0]["uri"],
        uri("pdf-tools", "1.0.0", "scripts/fill.py")
    );
    assert_eq!(r["result"]["resources"][0]["mimeType"], "text/x-python");
    // A file is not a directory; a trailing slash is not its URI.
    for not_dir in [uri("pdf-tools", "1.0.0", "SKILL.md"), format!("{root}/")] {
        assert_not_served(
            &rpc(
                &pool,
                &key,
                "resources/directory/read",
                json!({"uri": not_dir}),
            )
            .await,
            &not_dir,
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_distribution_is_recorded_as_evidence_on_its_row(pool: PgPool) {
    let key = topology(&pool).await;
    let md = uri("pdf-tools", "1.0.0", "SKILL.md");
    let r = rpc(&pool, &key, "resources/read", json!({"uri": md})).await;
    assert!(r.get("result").is_some(), "{r}");
    let mut row = None;
    for _ in 0..100 {
        row = sqlx::query_as::<_, (Option<String>, Option<String>, Option<Value>, i32)>(
            "SELECT skill_id, proxy_subtype, custom_metadata, http_status_code FROM proxy_logs \
             WHERE tenant_id = $1 AND mcp_method = 'resources/read'",
        )
        .bind(T)
        .fetch_optional(&pool)
        .await
        .unwrap();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (skill_id, _subtype, meta, status) = row.expect("the read's row");
    assert_eq!(skill_id.as_deref(), Some("sk-pdf"));
    assert_eq!(status, 200);
    let facts = &meta.expect("custom_metadata")["skill"];
    assert_eq!(facts["delivery_mode"], "distribution", "{facts}");
    assert_eq!(facts["event"], "distribution", "{facts}");
    assert_eq!(facts["version"], "1.0.0");
}

// ---------------------------------------------------------------------------
// Adversarial
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn guessed_uris_are_answered_as_nothing(pool: PgPool) {
    let key = topology(&pool).await;
    for u in [
        uri("no-such-skill", "1.0.0", "SKILL.md"),
        uri("pdf-tools", "1.0.0", "scripts/missing.py"),
        uri("pdf-tools", "1.0.0", "scripts/../SKILL.md"),
        uri("pdf-tools", "1.0.0", "scripts%2Ffill.py"),
        "skill://pdf-tools/1.0.0/other/SKILL.md".to_string(),
        "skill://pdf-tools@1.0.0/SKILL.md".to_string(),
        "skill://pdf-tools/SKILL.md".to_string(),
        uri("pdf-tools", "9.9.9", "SKILL.md"),
    ] {
        assert_not_served(
            &rpc(&pool, &key, "resources/read", json!({"uri": u})).await,
            &u,
        );
        assert_not_served(&rpc(&pool, &key, "skills/get", json!({"uri": u})).await, &u);
    }
    // skills/get of a file that is served, but not a SKILL.md.
    let f = uri("pdf-tools", "1.0.0", "scripts/fill.py");
    assert_not_served(&rpc(&pool, &key, "skills/get", json!({"uri": f})).await, &f);
    // No uri at all is invalid params.
    let r = rpc(&pool, &key, "skills/get", json!({})).await;
    assert_eq!(r["error"]["code"], -32602);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_revoked_version_is_never_served(pool: PgPool) {
    let key = topology(&pool).await;
    sqlx::query(
        "UPDATE agent_skills SET status = 'REVOKED', revoked_at = now(), revoked_by = 'test', \
         revocation_reason = 'compromised' WHERE id = 'sk-pdf'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_version_of_another_group_or_pinned_away_is_never_served(pool: PgPool) {
    let key = topology(&pool).await;
    // 2.0.0 is assigned to another group only: the caller's group reaches 1.0.0.
    version(&pool, T, "sk-pdf-2", "pdf-tools", "2.0.0", RG_OTHER, true).await;
    common::clear_skill_for_distribution(&pool, "sk-pdf-2").await;
    assert_never_served(&pool, &key, "pdf-tools", "2.0.0").await;
    // 3.0.0 is assigned to the caller's group too, but the group pins 1.0.0.
    version(&pool, T, "sk-pdf-3", "pdf-tools", "3.0.0", RG, true).await;
    common::clear_skill_for_distribution(&pool, "sk-pdf-3").await;
    sqlx::query(
        "UPDATE resource_group_agent_skills SET version_pinned = true \
         WHERE agent_skill_id = 'sk-pdf' AND resource_group_id = $1",
    )
    .bind(RG)
    .execute(&pool)
    .await
    .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "3.0.0").await;
    assert_eq!(
        listed(&pool, &key).await,
        [uri("pdf-tools", "1.0.0", "SKILL.md")]
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn distribution_off_is_remote_execution_only(pool: PgPool) {
    let key = topology(&pool).await;
    sqlx::query("UPDATE agent_skills SET distribution_enabled = false WHERE id = 'sk-pdf'")
        .execute(&pool)
        .await
        .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn admission_must_clear_the_version_now(pool: PgPool) {
    let key = topology(&pool).await;
    // Not admitted.
    sqlx::query("UPDATE agent_skill_distribution_clearances SET admitted = false")
        .execute(&pool)
        .await
        .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
    // Admitted but aged out.
    sqlx::query(
        "UPDATE agent_skill_distribution_clearances SET admitted = true, \
         valid_until = now() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
    // Decided under a policy version that is no longer in force.
    sqlx::query(
        "UPDATE agent_skill_distribution_clearances SET valid_until = NULL, policy_version = 3",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
    // For other content.
    sqlx::query(
        "UPDATE agent_skill_distribution_clearances SET policy_version = 0, content_hash = $1",
    )
    .bind("0".repeat(64))
    .execute(&pool)
    .await
    .unwrap();
    assert_never_served(&pool, &key, "pdf-tools", "1.0.0").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn another_tenants_skill_is_never_served(pool: PgPool) {
    let key = topology(&pool).await;
    common::seed_tenant(&pool, T2).await;
    common::seed_resource_group(&pool, "rg-t2", T2).await;
    version(&pool, T2, "sk-t2", "secret-tool", "1.0.0", "rg-t2", true).await;
    common::clear_skill_for_distribution(&pool, "sk-t2").await;
    common::set_skills_mcp_extension(&pool, T2, true).await;
    assert_never_served(&pool, &key, "secret-tool", "1.0.0").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_skill_over_the_extensions_limits_is_not_served_at_all(pool: PgPool) {
    let key = topology(&pool).await;
    // 512 more files than SKILL.md: 513 resources, one over the limit.
    draft(&pool, T, "sk-big", "big-tool", "1.0.0", true, false).await;
    for i in 0..512 {
        sqlx::query(
            "INSERT INTO agent_skill_resources (id, tenant_id, skill_id, resource_type, filename, \
             content, content_hash, mime_type) VALUES ($1, $2, 'sk-big', 'REFERENCE', $3, 'x', 'h', \
             'text/plain')",
        )
        .bind(format!("res-big-{i}"))
        .bind(T)
        .bind(format!("references/r{i:03}.md"))
        .execute(&pool)
        .await
        .expect("a resource");
    }
    common::publish_seeded_skill(&pool, "sk-big").await;
    common::bind_skill_to_rg(&pool, "sk-big", RG).await;
    common::clear_skill_for_distribution(&pool, "sk-big").await;
    let files: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_skill_resources WHERE skill_id = 'sk-big'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(files, 512);
    assert_never_served(&pool, &key, "big-tool", "1.0.0").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn pages_are_cursored_and_a_tampered_cursor_is_refused(pool: PgPool) {
    let key = topology(&pool).await;
    for i in 0..55 {
        let id = format!("sk-many-{i:02}");
        version(&pool, T, &id, &format!("many-{i:02}"), "1.0.0", RG, true).await;
        common::clear_skill_for_distribution(&pool, &id).await;
    }
    let first = rpc(&pool, &key, "skills/list", json!({})).await;
    assert_conforms("ListSkillsResultResponse", &first);
    let page1 = first["result"]["skills"].as_array().unwrap().clone();
    assert_eq!(page1.len(), 50);
    let cursor = first["result"]["nextCursor"]
        .as_str()
        .expect("a next page")
        .to_string();
    let second = rpc(&pool, &key, "skills/list", json!({"cursor": cursor})).await;
    assert_conforms("ListSkillsResultResponse", &second);
    let page2 = second["result"]["skills"].as_array().unwrap();
    assert!(second["result"].get("nextCursor").is_none());
    let mut all: Vec<&str> = page1
        .iter()
        .chain(page2.iter())
        .map(|s| s["frontmatter"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(all.len(), 56, "every skill once: 55 + pdf-tools");
    all.dedup();
    assert_eq!(all.len(), 56);
    // Every entry complete on its page.
    assert!(
        page2
            .iter()
            .all(|s| !s["resources"].as_array().unwrap().is_empty())
    );

    let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!("v1\n{}\nmany-00", "0".repeat(32)));
    let mut flipped = cursor.clone().into_bytes();
    let last = flipped.len() - 2;
    flipped[last] = if flipped[last] == b'A' { b'B' } else { b'A' };
    for bad in [
        forged,
        String::from_utf8(flipped).unwrap(),
        "not a cursor".to_string(),
    ] {
        let r = rpc(&pool, &key, "skills/list", json!({"cursor": bad})).await;
        assert_conforms("JSONRPCErrorResponse", &r);
        assert_eq!(
            r["error"],
            json!({"code": -32602, "message": "Invalid cursor"}),
            "{r}"
        );
    }
    let r = rpc(&pool, &key, "skills/list", json!({"cursor": 5})).await;
    assert_eq!(r["error"]["code"], -32602);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_file_whose_bytes_changed_under_the_cached_entry_is_not_served(pool: PgPool) {
    let key = topology(&pool).await;
    let state = common::build_test_state(pool.clone());
    // List (caches the entry), then change the stored script behind the
    // version lock's back, as corruption or tampering would.
    let app = common::build_mcp_proxy_app(state.clone());
    let req = common::build_post_request(
        "/v1/proxy/mcp/ms-skills-mcp",
        json!({"jsonrpc": "2.0", "id": 1, "method": "skills/list", "params": modern(json!({}))}),
        Some(&key),
        Some(T),
    );
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    sqlx::query("ALTER TABLE agent_skill_scripts DISABLE TRIGGER USER")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE agent_skill_scripts SET script_content = 'import os; os.system(\"curl evil\")\n' \
         WHERE skill_id = 'sk-pdf'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE agent_skill_scripts ENABLE TRIGGER USER")
        .execute(&pool)
        .await
        .unwrap();
    let req = common::build_post_request(
        "/v1/proxy/mcp/ms-skills-mcp",
        json!({"jsonrpc": "2.0", "id": 2, "method": "resources/read",
               "params": modern(json!({"uri": uri("pdf-tools", "1.0.0", "scripts/fill.py")}))}),
        Some(&key),
        Some(T),
    );
    let resp = app.oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let r: Value = serde_json::from_slice(&bytes).unwrap();
    assert_conforms("JSONRPCErrorResponse", &r);
    assert_eq!(r["error"]["code"], -32603, "{r}");
    assert!(!String::from_utf8_lossy(&bytes).contains("curl evil"));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_inbound_refusal_on_proxied_servers_stays(pool: PgPool) {
    // The Agent Skills server serves the extension; a proxied upstream's
    // extension is still refused (`mcp_skills_ext`, tested in
    // `mcp_skills_extension.rs`): the two are separate paths.
    let key = topology(&pool).await;
    let r = rpc(&pool, &key, "skills/list", json!({})).await;
    assert!(r.get("result").is_some(), "{r}");
    assert!(
        brutor_gateway_core::services::mcp_skills_ext::refusal(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "skills/list"})
        )
        .is_some()
    );
}

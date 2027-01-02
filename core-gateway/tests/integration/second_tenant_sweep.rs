// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every route of the gateway, asked by tenant A about the objects of
//! tenant B.
//!
//! The sibling of the control plane's sweep
//! (`control-plane/tests/test_route_tenant_isolation_sweep.py`), over the
//! same two tenants: `tests/fixtures/two_tenant_world.sql` holds one object
//! of every kind for each of them and is written by that sweep's one factory
//! (`control-plane/tests/two_tenant_world.py`, held to it by
//! `control-plane/tests/test_two_tenant_world.py`). Every object of B, of
//! whatever kind, has the id, the name and the natural key [`B`], so [`B`]
//! put anywhere in a request names a real object of B; every other text of
//! B's is a marked value (`zqb.....q`), so that one is found wherever it
//! appears in an answer.
//!
//! ## What is asked
//!
//! The routes are the ones the assembled router mounts
//! (`mounted_routes`), with the bodies of the credential matrix's table; a
//! mounted route without a row there fails. Each path parameter, each text of
//! the body, each query parameter of [`QUERIES`] and each header of
//! [`HEADERS`] is a slot. For every slot, and for all path parameters at
//! once, A asks with B's identifier and with one nobody has, the rest of the
//! request naming A's own objects:
//!
//! * the two answers are alike (status and body);
//! * no marked value of B is in B's answer, its headers included;
//! * nothing of B changed in the database ([`fingerprint`]): no row of
//!   tenant B was written, changed or deleted, its audit trail included.
//!
//! As every caller of [`CALLERS`]: an API key of A's group, a key bound to an
//! agent with a handle of A's own run beside it, an agent's own token, a
//! Brutor token, an administrator's session and, where the Portal is
//! composed, a person's.
//!
//! ## Where every tenant has an address
//!
//! With [`Way::AtAnAddress`] every request is sent to A's own address, which
//! says whose the request is. Nothing may be told of B there, the pictures and
//! documents of [`TELLS`] included, and the platform's key is nobody's.
//!
//! ## A case that proves nothing
//!
//! A slot of the path counts only when some caller is answered otherwise
//! about A's own object than about none: a request refused for another reason
//! would be refused as well by a route without a tenant filter. The path
//! parameters for which that does not hold are in [`NOT_LIVE`], with the
//! reason and the test that holds the route instead. An entry that is live, or
//! that no route has, fails.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use regex_lite::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;
use crate::credential_surface_matrix::{
    self as surfaces, ROUTES, Route, Send, TENANT, credential, request,
};
use crate::mounted_routes::mounted_routes;

/// What every object of A, of B and of nobody is called.
const A: &str = "aowners-id0";
const B: &str = "bvictim-id0";
const NOBODY: &str = "nobodys-id0";
/// The same where the key is a number.
const NUMBERS: [(&str, &str); 3] = [(A, "90001"), (B, "90002"), (NOBODY, "90009")];
const TENANT_B: &str = "t2";
const NO_TENANT: &str = "t9";

/// The slot of all path parameters at once.
const WHOLE: &str = "the whole path";

const WORLD: &str = include_str!("../fixtures/two_tenant_world.sql");

/// Path parameters that are a number.
const NUMERIC: &[&str] = &["user_id"];

/// Query parameters that name an object: route (`METHOD path`) and names.
const QUERIES: &[(&str, &[&str])] = &[
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks",
        &["contextId", "pageToken"],
    ),
    ("GET /v1/portal/alerts", &["group_id"]),
    ("GET /v1/portal/evidence/notice-config", &["ai_system_id"]),
    ("GET /v1/portal/oauth/connections", &["mcp_server_ids"]),
    (
        "GET /v1/runtime-hooks/acs-manifest",
        &["ai_system_id", "agent_id"],
    ),
];

/// Headers that name an object, on every route.
const HEADERS: &[&str] = &[
    "x-resource-group",
    "x-brutor-run-id",
    "x-approval-token",
    "mcp-session-id",
    "x-brutor-conversation-handle",
];

/// Bodies that name objects the credential matrix's do not: its bodies only
/// have to pass a route's extractors.
const BODIES: &[(&str, &str)] = &[
    ("POST /v1/runs", r#"{"ai_system_id":"aowners-id0"}"#),
    (
        "POST /v1/proxy/llm/chat/completions",
        r#"{"model":"aowners-id0","messages":[{"role":"user","content":"hi"}],"metadata":{"run_id":"aowners-id0"}}"#,
    ),
    (
        "POST /v1/proxy/llm/responses",
        r#"{"model":"aowners-id0","input":"hi","previous_response_id":"aowners-id0"}"#,
    ),
    (
        "POST /v1/proxy/skills/execute",
        r#"{"skill_id":"aowners-id0","inputs":{},"script":"aowners-id0"}"#,
    ),
    (
        "POST /v1/proxy/a2a/outbound",
        r#"{"agent_card_id":"aowners-id0","jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}],"messageId":"m","taskId":"aowners-id0","contextId":"aowners-id0"}}}"#,
    ),
    (
        "POST /v1/internal/approvals/decide",
        r#"{"approval_id":"aowners-id0","decision":"approve","tenant_id":"tenant-matrix"}"#,
    ),
    (
        "POST /v1/evidence/bundles",
        r#"{"selector":{"record_ids":["aowners-id0"]},"tenant_id":"tenant-matrix"}"#,
    ),
    (
        "POST /v1/portal/auth/register",
        r#"{"tenant_id":"tenant-matrix","email":"a@a.example"}"#,
    ),
];

/// What a slot that tells B's object from none may tell.
enum Tells {
    /// The answer is for anybody: a caller without a credential gets it too.
    Anyone,
    /// That the object is there, by which refusal is given (never by an
    /// answer, never with a value of B).
    Existence,
}

/// Slots whose two answers differ, and why that is known: (route, the
/// parameter that decides, what it tells, the reason). An entry that no
/// longer differs fails.
const TELLS: &[(&str, &str, Tells, &str)] = &[
    (
        "GET /v1/assets/mcp-servers/{server_id}/icon",
        "server_id",
        Tells::Anyone,
        PICTURE,
    ),
    (
        "GET /v1/assets/llm-providers/{provider_id}/icon",
        "provider_id",
        Tells::Anyone,
        PICTURE,
    ),
    (
        "GET /.well-known/a2a-jwks/{tenant_id}",
        "tenant_id",
        Tells::Anyone,
        PUBLIC_KEYS,
    ),
    (
        "GET /.well-known/agent-card/{tenant_id}/{card_name}",
        WHOLE,
        Tells::Anyone,
        PUBLISHED,
    ),
    (
        "GET /v1/public/tenants/{tenant_id}/theme",
        "tenant_id",
        Tells::Anyone,
        "the sign-in page's look",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource",
        "mcp_server_id",
        Tells::Anyone,
        FACADE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration",
        "mcp_server_id",
        Tells::Anyone,
        FACADE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/authorize",
        "mcp_server_id",
        Tells::Anyone,
        FACADE,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token",
        "mcp_server_id",
        Tells::Existence,
        FACADE,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "mcp_server_id",
        Tells::Existence,
        FACADE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
        "mcp_server_id",
        Tells::Existence,
        FACADE,
    ),
    (
        "POST /a2a/{tenant_id}/{card_name}/message:send",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "POST /a2a/{tenant_id}/{card_name}/message:stream",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks/{task_ref}",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "POST /a2a/{tenant_id}/{card_name}/tasks/{task_ref}",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/extendedAgentCard",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "POST /a2a/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs/{config_id}",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
    (
        "DELETE /a2a/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs/{config_id}",
        "tenant_id",
        Tells::Existence,
        ADDRESS,
    ),
];
const PUBLISHED: &str = "an Agent Card is published for whoever finds the agent";
const PICTURE: &str = "a picture an <img> element fetches, by an id nobody can guess";
const PUBLIC_KEYS: &str = "public keys, for whoever verifies a signature of the tenant";
const FACADE: &str = "the OAuth facade of one MCP server, which a client finds before it has a \
     credential: the server in the path says whose it is";
const ADDRESS: &str = "an agent's address names its tenant, and an unknown tenant is 404 where a \
     known one asks for its credential";

/// Routes on which the platform's own key acts for the whole installation, or
/// for whichever tenant the path names: it is no caller of A there. Every
/// other caller is.
const THE_PLATFORMS: &[(&str, &str)] = &[
    ("GET /v1/audit/chains", CHAINS),
    ("GET /v1/audit/chains/{chain_id}/export", CHAINS),
    ("POST /v1/audit/chains/{chain_id}/verify", CHAINS),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
        FACADE,
    ),
    ("GET /v1/evidence/records/{record_id}/aac", RECORDS),
];
const RECORDS: &str = "a record by its id, whoever's it is: the platform's key alone is answered";
const CHAINS: &str = "a chain interleaves the calls of every tenant: the operator's";

/// A query string the route needs to answer about A's own object.
const NEEDED: &[(&str, &str)] = &[(
    // A photo's address holds the beginning of its hash: A's own here.
    "GET /v1/assets/users/end-user/{user_id}/photo",
    "h=a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
)];

/// Texts of a body whose two answers differ by the text itself: (route,
/// number, why).
const ITS_OWN_WORDS: &[(&str, &str, &str)] = &[
    (
        "POST /v1/assurance/checks/compile",
        "text 0 of the body",
        "an expression: its names are listed by their spelling",
    ),
    (
        "POST /v1/assurance/conditions/compile",
        "text 1 of the body",
        "an expression: its names are listed by their spelling",
    ),
    (
        "GET /a2a/{tenant_id}/{card_name}/tasks",
        "query pageToken",
        "a JSON text: where it stops being one depends on its letters",
    ),
];

/// Path parameters no caller gets another answer about for A's own object
/// than for none: (route, parameter, why).
const NOT_LIVE: &[(&str, &str, &str)] = &[
    ("GET /docs/{*rest}", "*rest", STATIC),
    (
        "GET /v1/assets/connector-icons/{filename}",
        "filename",
        STATIC,
    ),
    (
        "GET /.well-known/brutor-forwarded-certificate-canary/{c}",
        "c",
        "a random text the caller makes up",
    ),
    (
        "GET /v1/proxy/mcp/{server_id}/{*path}",
        "*path",
        UPSTREAM_PATH,
    ),
    (
        "POST /v1/proxy/mcp/{server_id}/{*path}",
        "*path",
        UPSTREAM_PATH,
    ),
    (
        "GET /v1/media/{*key}",
        "*key",
        "a signed link, whose signature is the credential (media_filesystem_replicas.rs)",
    ),
    (
        "GET /v1/public/mcp-app-views/{token}",
        "token",
        "a signed link, whose signature is the credential (portal_mcp_app_views.rs)",
    ),
    (
        "POST /v1/evidence/logs/{tenant_id}/tree-head",
        "tenant_id",
        THE_PLATFORM_NAMES_IT,
    ),
    (
        "POST /v1/evidence/keys/{tenant_id}/rotate",
        "tenant_id",
        THE_PLATFORM_NAMES_IT,
    ),
    (
        "GET /v1/evidence/records/{record_id}/aac",
        "record_id",
        RECORDS,
    ),
    ("GET /v1/audit/chains/{chain_id}/export", "chain_id", CHAINS),
    (
        "POST /v1/audit/chains/{chain_id}/verify",
        "chain_id",
        CHAINS,
    ),
    (
        "GET /v1/assurance/run-policies/backtest-jobs/{job_id}",
        "job_id",
        JOBS,
    ),
    (
        "GET /v1/assurance/run-policies/backtest-jobs/{job_id}/samples",
        "job_id",
        JOBS,
    ),
    (
        "DELETE /v1/assurance/run-policies/backtest-jobs/{job_id}",
        "job_id",
        JOBS,
    ),
    (
        "POST /v1/proxy/llm/admin/{model_id}/invalidate-cache",
        "model_id",
        "drops the entry of the caller's tenant and this id, and answers alike when there was none",
    ),
    (
        "DELETE /a2a/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs/{config_id}",
        "config_id",
        "answers alike when there was none; the rows of B are compared",
    ),
    (
        "DELETE /v1/proxy/files/{file_id}",
        "file_id",
        "answers alike when there was none; the rows of B are compared",
    ),
    (
        "DELETE /v1/portal/oauth/{mcp_server_id}",
        "mcp_server_id",
        "answers alike when there was none; the rows of B are compared",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/callback",
        "mcp_server_id",
        SIGNED_STATE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/callback",
        "idp_server_id",
        SIGNED_STATE,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/register",
        "mcp_server_id",
        "not read: the provider is looked up by the tenant of X-Tenant-ID",
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token",
        "idp_server_id",
        CODE,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "idp_server_id",
        CODE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
        "idp_server_id",
        "not read: the tokens listed are the person's on the server",
    ),
    (
        "GET /.well-known/oauth-protected-resource/v1/proxy/mcp/{server_id}",
        "server_id",
        "public metadata, which only a server with per-user sign-in has (oauth_routes.rs)",
    ),
    (
        "GET /v1/portal/skills/{skill_id}/export",
        "skill_id",
        "needs a published bundle that builds (portal_skills_export.rs)",
    ),
    (
        "POST /v1/portal/kb-identities/oauth/{connector_id}/start",
        "connector_id",
        "needs the connector's sealed client (portal_kb_identities.rs)",
    ),
];
const STATIC: &str = "a file of the product";
const UPSTREAM_PATH: &str = "a path of the server named before it, which is the one looked up";
const THE_PLATFORM_NAMES_IT: &str =
    "the platform's key alone is answered, and names the tenant here";
const JOBS: &str = "the platform's key alone is answered; a job is kept in Redis under its tenant";
const SIGNED_STATE: &str = "the state of a sign-in the gateway began decides (oauth_routes.rs)";
const CODE: &str = "needs a code or a token of the facade, which is bound to tenant, server and \
     provider (oauth_routes.rs)";

/// Besides [`NOT_LIVE`] and the routes under `/v1/internal/`, at a tenant's own
/// address only.
const NOT_LIVE_AT_AN_ADDRESS: &[(&str, &str, &str)] = &[
    (
        "POST /v1/proxy/llm/admin/{model_id}/probe-catalog",
        "model_id",
        THE_PLATFORMS_ALONE,
    ),
    (
        "POST /v1/proxy/llm/admin/{model_id}/reset-resilience",
        "model_id",
        THE_PLATFORMS_ALONE,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/authorize",
        "mcp_server_id",
        THE_HOST_SAYS,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token",
        "mcp_server_id",
        THE_HOST_SAYS,
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "mcp_server_id",
        THE_HOST_SAYS,
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
        "mcp_server_id",
        THE_HOST_SAYS,
    ),
];
const THE_PLATFORMS_ALONE: &str = "the platform's key alone is answered, and there it is nobody's";
const THE_HOST_SAYS: &str = "the server in the path is not asked whose it is; that a client's code, \
     token and state of another customer are nothing there: cloud_addresses.rs";

/// Path parameters whose object a person of the Portal alone is answered
/// about: live where the Portal is composed.
const A_PERSONS: &[(&str, &str)] = &[
    ("GET /v1/approvals/{id}", "id"),
    ("POST /v1/approvals/{id}/approve", "id"),
    ("POST /v1/approvals/{id}/reject", "id"),
    ("POST /v1/runs/{run_id}/feedback", "run_id"),
];

/// The callers: a name, and whether it is one of the credential matrix's.
pub(crate) const CALLERS: &[&str] = &[
    "key of A's group",
    "agent's key with A's run",
    "workload",
    "brutor_token",
    "admin_tenant",
    // The control plane's key, acting for A: the internal routes take it alone.
    "platform_key",
    "portal",
];

pub(crate) struct Callers {
    world: surfaces::World,
    key: String,
    agent_key: String,
    run: String,
    /// Where the MCP servers and the models of both tenants are.
    upstream: MockServer,
}

fn name_of(route: &Route) -> String {
    route.mounted_name()
}

/// A route that answers every method from one handler is mounted as `ANY`.
fn is_mounted(mounted: &BTreeSet<String>, route: &Route) -> bool {
    let name = name_of(route);
    let path = name.split_once(' ').map_or("", |(_, path)| path);
    mounted.contains(&name) || mounted.contains(&format!("ANY {path}"))
}

/// Both tenants and their objects, and A's credentials.
async fn seed(pool: &PgPool, make_app: &dyn Fn() -> Router, sent: Sent) -> Callers {
    let world = surfaces::seed_world(pool).await;
    common::seed_tenant(pool, TENANT_B).await;
    // A is the credential matrix's tenant, whose credentials of every kind
    // exist. No address of the world leaves this machine.
    let address = Regex::new(r"https://(zq[0-9a-z]+)\.example").expect("a pattern");
    let sql = address
        .replace_all(WORLD, "https://127.0.0.1:1/$1")
        .replace("'t1'", &format!("'{TENANT}'"))
        .replace("brutor_kb_t1_g", &format!("brutor_kb_{TENANT}_g"));
    // A tenant has one active token key, and the matrix has made A's.
    let sql: String = sql
        .lines()
        .filter(|line| {
            !(line.starts_with("INSERT INTO \"brutor_token_keys\"") && line.contains(TENANT))
        })
        .map(|line| format!("{line}\n"))
        .collect();
    // Where tenants have shares and an outbound list of their own: enough of
    // both, or a refusal for one of them would hide the answer looked at.
    let sql = sql
        + "UPDATE tenants SET outbound_hosts = '[{\"host\": \"127.0.0.0/8\"}]', \
           plan_limits = '{\"max_open_calls\": 1000, \"max_skill_runs_at_once\": 100, \
                           \"max_skill_runs_per_day\": 1000, \"max_backtests_at_once\": 10, \
                           \"max_governed_calls_per_month\": \"unlimited\", \
                           \"max_test_calls_per_month\": \"unlimited\", \
                           \"max_requests_per_second\": 100000}';\n";
    let mut tx = pool.begin().await.expect("begin");
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut *tx)
        .await
        .expect("the two tenants' objects");
    // What both tenants' objects need for A's own to be answered, in the
    // same words for both: a system in production takes no API key; an
    // approval, an execution and a file belong to the key that asked for
    // them (the key of their own tenant's world); a card is served in its
    // published form.
    let card = r#"{"name":"card","description":"d","version":"1.0.0","capabilities":{},"skills":[],
        "supportedInterfaces":[{"url":"https://127.0.0.1:1/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
        "defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"]}"#;
    let upstream = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 1, "result": {"tools": []}
        })))
        .mount(&upstream)
        .await;
    for statement in [
        "UPDATE resource_groups SET lifecycle_stage = 'approved' WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE api_keys SET scope = 'global', user_id = NULL, agent_id = NULL, enabled = true, \
            revoked = false, expires_at = NULL WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE tool_approval_requests SET requester_type = 'api_key' WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE agent_skills SET status = 'PUBLISHED', content_manifest = m.text, \
            content_hash = encode(sha256(convert_to(m.text, 'UTF8')), 'hex'), \
            bundle_digest = 'sha256:' || repeat('c', 64) \
            FROM (SELECT E'a skill\\nbundle sha256:' || repeat('c', 64) || E'\\n' AS text) m \
            WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE agent_skill_executions SET user_id = NULL WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE a2a_push_notification_configs SET config_json = json_build_object('id', id, 'taskId', task_id, \
            'url', 'https://127.0.0.1:1/' || id) WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE a2a_tasks SET state = 'TASK_STATE_WORKING', task_json = json_build_object('id', id, \
            'contextId', context_id, 'status', json_build_object('state', 'TASK_STATE_WORKING')) \
            WHERE id = ANY($1) AND $2 <> ''",
        "UPDATE mcp_servers SET base_url = $2 || '/mcp/' || id WHERE id = ANY($1)",
        "UPDATE llm_model SET api_url = $2 || '/llm/' || id WHERE id = ANY($1)",
        "UPDATE llm_providers SET default_api_url = $2 || '/llm/' || id WHERE id = ANY($1)",
    ] {
        sqlx::query(statement)
            .bind(vec![A, B])
            .bind(upstream.uri())
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    sqlx::query("UPDATE agent_cards SET card_json = $2::jsonb WHERE id = ANY($1)")
        .bind(vec![A, B])
        .bind(card)
        .execute(&mut *tx)
        .await
        .expect("the cards");
    // Each person took part in the run of their tenant.
    sqlx::query("UPDATE proxy_logs SET gateway_user_id = $2 WHERE id = $1")
        .bind(A)
        .bind(NUMBERS[0].1)
        .execute(&mut *tx)
        .await
        .expect("A's person in A's run");
    sqlx::query("UPDATE proxy_logs SET gateway_user_id = $2 WHERE id = $1")
        .bind(B)
        .bind(NUMBERS[1].1)
        .execute(&mut *tx)
        .await
        .expect("B's person in B's run");
    // The key of A's world, with a text the sweep knows.
    let key = "sk_brutor_api_test_the_key_of_the_first_tenants_world".to_string();
    sqlx::query("UPDATE api_keys SET key_hash = $2 WHERE id = $1")
        .bind(A)
        .bind(format!("{:x}", Sha256::digest(key.as_bytes())))
        .execute(&mut *tx)
        .await
        .expect("A's key");
    tx.commit().await.expect("commit");

    let agent_key = common::seed_shared_group_api_key(pool, TENANT, A, "sweep-agent").await;
    sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE name = 'sweep-agent'")
        .bind(surfaces::WL_AGENT)
        .execute(pool)
        .await
        .expect("the agent's key");
    // The matrix's other callers are members of A's group too.
    sqlx::query(
        "INSERT INTO resource_group_agent_members (group_id, agent_id, tenant_id) \
         VALUES ($1, $2, $3)",
    )
    .bind(A)
    .bind(surfaces::WL_AGENT)
    .bind(TENANT)
    .execute(pool)
    .await
    .expect("the agent's membership");

    let started = Request::builder()
        .method("POST")
        .uri("/v1/runs")
        .header("x-api-key", &agent_key)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("request");
    let answer = answer_of(&make_app(), sent(started)).await;
    let run = serde_json::from_str::<Value>(&answer.body)
        .ok()
        .and_then(|v| v["run"].as_str().map(str::to_string))
        .unwrap_or_else(|| panic!("A's run did not start: {} {}", answer.status, answer.body));
    Callers {
        world,
        key,
        agent_key,
        run,
        upstream,
    }
}

/// One request of A: what each slot holds.
#[derive(Clone, Default)]
struct Asked<'a> {
    path: BTreeMap<&'a str, &'a str>,
    query: Option<(&'a str, &'a str)>,
    header: Option<(&'a str, &'a str)>,
    /// Which text of the body (its number), and what it holds.
    body: Option<(usize, &'a str)>,
}

struct Answer {
    status: u16,
    body: String,
    headers: String,
}

fn parameters(route: &Route) -> Vec<&'static str> {
    format!("{}{}", route.mount, route.path)
        .split('/')
        .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
        .map(|name| {
            route
                .path
                .match_indices(name)
                .next()
                .map(|(at, _)| &route.path[at..at + name.len()])
                .expect("a parameter of the route's own path")
        })
        .collect()
}

/// `who` as this parameter of this route spells it.
fn spelled(route: &Route, parameter: &str, who: &str) -> String {
    let number = NUMBERS.iter().find(|(name, _)| *name == who);
    match parameter {
        "tenant_id" => match who {
            B => TENANT_B.into(),
            NOBODY => NO_TENANT.into(),
            _ => TENANT.into(),
        },
        "model_action" => format!("{who}:generateContent"),
        "task_ref" if route.method == "POST" => format!("{who}:cancel"),
        name if NUMERIC.contains(&name) => number.expect("a number").1.into(),
        _ => who.into(),
    }
}

/// Every text of a JSON value, in order; the `at`-th is replaced by `with`.
fn texts(value: &mut Value, seen: &mut usize, at: Option<(usize, &str)>) {
    match value {
        Value::String(text) => {
            if let Some((n, with)) = at
                && n == *seen
            {
                *text = with.to_string();
            }
            *seen += 1;
        }
        Value::Array(items) => items.iter_mut().for_each(|v| texts(v, seen, at)),
        Value::Object(map) => map.values_mut().for_each(|v| texts(v, seen, at)),
        _ => {}
    }
}

fn body_of(route: &Route) -> Option<Value> {
    let text = match BODIES.iter().find(|(name, _)| *name == name_of(route)) {
        Some((_, body)) => body,
        None => match route.send {
            Send::Json(body) => body,
            _ => return None,
        },
    };
    Some(serde_json::from_str(text).expect("a JSON body"))
}

fn built(route: &Route, asked: &Asked<'_>, caller: &str, callers: &Callers) -> Request<Body> {
    // The matrix's request, for its credential and what its extractors need.
    let carry = match caller {
        "key of A's group" => surfaces::Carry::XApiKey(callers.key.clone()),
        "agent's key with A's run" => surfaces::Carry::XApiKey(callers.agent_key.clone()),
        // The person of A's world, whose links, notifications and mappings the
        // world holds.
        "portal" => surfaces::Carry::Authorization(surfaces::sign(&surfaces::portal_claims(
            NUMBERS[0].1.parse().expect("a number"),
            TENANT,
        ))),
        kind => credential(kind, &callers.world),
    };
    let mut request = request(route, carry);
    let template = match route.path {
        "/" => route.mount.to_string(),
        path => format!("{}{path}", route.mount),
    };
    let mut uri = template
        .split('/')
        .map(|segment| match segment.strip_prefix('{') {
            Some(name) if name.starts_with('*') => "mcp".to_string(),
            Some(name) => {
                let name = name.trim_end_matches('}');
                spelled(route, name, asked.path.get(name).copied().unwrap_or(A))
            }
            None => segment.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/");
    if let Some((name, value)) = asked.query {
        uri = format!("{uri}?{name}={value}");
    } else if let Some((_, query)) = NEEDED.iter().find(|(of, _)| *of == name_of(route)) {
        uri = format!("{uri}?{query}");
    } else if !route.query.is_empty() {
        uri = format!("{uri}?{}", route.query);
    }
    *request.uri_mut() = uri.parse().expect("a uri");
    if let Some(mut body) = body_of(route) {
        texts(&mut body, &mut 0, asked.body);
        *request.body_mut() = Body::from(body.to_string());
        request
            .headers_mut()
            .insert("content-type", "application/json".parse().expect("a value"));
    }
    // Every request comes from an address of its own, or the limits on tries
    // from one address would answer for the route.
    static ADDRESS: AtomicU32 = AtomicU32::new(0);
    let n = ADDRESS.fetch_add(1, Ordering::Relaxed);
    let peer = SocketAddr::from(([127, 1, (n >> 8) as u8, n as u8], 55555));
    request.extensions_mut().insert(ConnectInfo(peer));
    if caller == "agent's key with A's run" {
        let run = callers.run.parse().expect("a header value");
        request.headers_mut().insert("x-brutor-run-id", run);
    }
    if let Some((name, value)) = asked.header {
        let name = axum::http::HeaderName::from_bytes(name.as_bytes()).expect("a header name");
        request
            .headers_mut()
            .insert(name, value.parse().expect("a header value"));
    }
    request
}

async fn answer_of(app: &Router, request: Request<Body>) -> Answer {
    let what = format!("{} {}", request.method(), request.uri());
    let within = std::time::Duration::from_secs(20);
    let response = tokio::time::timeout(within, app.clone().oneshot(request))
        .await
        .unwrap_or_else(|_| panic!("{what} did not answer"))
        .expect("router");
    let (parts, body) = response.into_parts();
    let read = axum::body::to_bytes(body, 4 * 1024 * 1024);
    let bytes = tokio::time::timeout(within, read)
        .await
        .unwrap_or_else(|_| panic!("{what} did not end"))
        .unwrap_or_default();
    Answer {
        status: parts.status.as_u16(),
        body: String::from_utf8_lossy(&bytes).into_owned(),
        headers: format!("{:?}", parts.headers),
    }
}

/// An answer without what differs between two that are alike.
fn alike(answer: &Answer) -> (u16, String) {
    static VOLATILE: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
            (
                r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?",
                "<time>",
            ),
            (
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                "<uuid>",
            ),
            (r"(?i)\b[0-9A-HJKMNP-TV-Z]{26}\b", "<ulid>"),
            (r"\b[0-9a-f]{12,64}\b", "<hex>"),
            (r"\b1[0-9]{9}\b", "<seconds>"),
            // Too many tries at a second factor, counted for the person in the
            // whole process: refused alike, with the seconds left.
            (r"Try again in \d+ s", "<seconds>"),
            (r#""retry_after_seconds":\d+"#, "<seconds>"),
            // A second factor being set up: its secret, and the picture of it.
            (r"secret=[A-Z2-7]{16,}", "<secret>"),
            (r#""(secret|qr_code)":"[^"]*""#, "<secret>"),
        ]
        .into_iter()
        .map(|(pattern, word)| (Regex::new(pattern).expect("a pattern"), word))
        .collect()
    });
    let mut text = answer.body.clone();
    for (pattern, word) in VOLATILE.iter() {
        text = pattern.replace_all(&text, *word).into_owned();
    }
    for (who, number) in NUMBERS {
        text = text.replace(who, "<id>").replace(number, "<number>");
    }
    for tenant in [TENANT, TENANT_B, NO_TENANT] {
        text = text
            .replace(&format!("\"{tenant}\""), "\"<tenant>\"")
            .replace(&format!("'{tenant}'"), "'<tenant>'")
            .replace(&format!("/{tenant}"), "/<tenant>");
    }
    (answer.status, text)
}

/// The marked values of B in an answer.
fn leaks(answer: &Answer) -> BTreeSet<String> {
    static MARK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("zqb[0-9a-z]{4,5}").expect("a pattern"));
    let text = format!("{}{}", answer.body, answer.headers).to_lowercase();
    MARK.find_iter(&text)
        .map(|m| m.as_str().to_string())
        .filter(|mark| WORLD.contains(mark.as_str()))
        .collect()
}

/// Every table, with a digest of the rows that are B's.
async fn fingerprint(pool: &PgPool) -> BTreeMap<String, String> {
    let tables = sqlx::query(
        "SELECT t.table_name::text AS name, EXISTS (SELECT 1 FROM information_schema.columns c \
            WHERE c.table_schema = 'public' AND c.table_name = t.table_name \
              AND c.column_name = 'tenant_id') AS owned \
           FROM information_schema.tables t \
          WHERE t.table_schema = 'public' AND t.table_type = 'BASE TABLE' \
            AND t.table_name NOT LIKE '\\_sqlx%'",
    )
    .fetch_all(pool)
    .await
    .expect("the tables");
    let each: Vec<String> = tables
        .iter()
        .map(|row| {
            let (name, owned): (String, bool) = (row.get("name"), row.get("owned"));
            let whose = if owned {
                format!("x.tenant_id = '{TENANT_B}'")
            } else if name == "tenants" {
                format!("x.id = '{TENANT_B}'")
            } else {
                format!("x::text LIKE '%{B}%'")
            };
            format!(
                "SELECT '{name}' AS name, count(*)::text || ':' || \
                 coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '') AS rows \
                 FROM \"{name}\" x WHERE {whose}"
            )
        })
        .collect();
    sqlx::query(sqlx::AssertSqlSafe(each.join(" UNION ALL ")))
        .fetch_all(pool)
        .await
        .expect("B's rows")
        .iter()
        .map(|row| (row.get("name"), row.get("rows")))
        .collect()
}

/// Every way a request to `route` can name an object, with `who` in it.
fn cases<'a>(route: &Route, who: &'a str) -> Vec<(String, Asked<'a>)> {
    let named = parameters(route);
    let mut out: Vec<(String, Asked<'a>)> = named
        .iter()
        .map(|name| {
            let path = BTreeMap::from([(*name, who)]);
            (
                format!("path {name}"),
                Asked {
                    path,
                    ..Asked::default()
                },
            )
        })
        .collect();
    if named.len() > 1 {
        let path = named.iter().map(|name| (*name, who)).collect();
        out.push((
            WHOLE.into(),
            Asked {
                path,
                ..Asked::default()
            },
        ));
    }
    let name = name_of(route);
    for (_, queries) in QUERIES.iter().filter(|(of, _)| *of == name) {
        out.extend(queries.iter().map(|q| {
            (
                format!("query {q}"),
                Asked {
                    query: Some((q, who)),
                    ..Asked::default()
                },
            )
        }));
    }
    out.extend(HEADERS.iter().map(|h| {
        (
            format!("header {h}"),
            Asked {
                header: Some((h, who)),
                ..Asked::default()
            },
        )
    }));
    if let Some(mut body) = body_of(route) {
        let mut count = 0;
        texts(&mut body, &mut count, None);
        out.extend((0..count).map(|n| {
            (
                format!("text {n} of the body"),
                Asked {
                    body: Some((n, who)),
                    ..Asked::default()
                },
            )
        }));
    }
    out
}

fn breaker_open(one: &Answer, other: &Answer) -> bool {
    [one, other]
        .iter()
        .any(|answer| answer.status == 503 && answer.body.contains("circuit breaker open"))
}

/// The entry of [`TELLS`] a slot falls under: the whole path does with the
/// parameter that decides.
fn told(
    route: &str,
    slot: &str,
) -> Option<&'static (&'static str, &'static str, Tells, &'static str)> {
    TELLS
        .iter()
        .find(|(of, name, _, _)| *of == route && (slot == WHOLE || slot == format!("path {name}")))
}

fn in_its_own_words(route: &str, slot: &str) -> bool {
    ITS_OWN_WORDS
        .iter()
        .any(|(of, text, _)| *of == route && *text == slot)
}

/// Makes the sweep's request one that is sent to an address.
type Sent = fn(Request<Body>) -> Request<Body>;

/// How A reaches the gateway.
#[derive(Clone, Copy)]
pub(crate) enum Way {
    /// The installation's one address; whether the Portal is composed.
    OneAddress { portal: bool },
    /// A's own, with the Portal. No tenant of a Community gateway has one: only
    /// the Enterprise sweep makes it.
    #[allow(dead_code)]
    AtAnAddress {
        sent: Sent,
        /// The same routes without the addresses in front of them, which hide
        /// what is mounted.
        routes: fn(PgPool) -> Router,
    },
}

/// Sweep one shard of the routes `make_app` mounts. The faults found.
pub(crate) async fn sweep(
    pool: &PgPool,
    make_app: &dyn Fn() -> Router,
    way: Way,
    shard: usize,
) -> Vec<String> {
    let (portal, sent, own_address): (bool, Sent, bool) = match way {
        Way::OneAddress { portal } => (portal, |request| request, false),
        Way::AtAnAddress { sent, .. } => (true, sent, true),
    };
    let told = |route: &str, slot: &str| if own_address { None } else { told(route, slot) };
    let built = |route: &Route, asked: &Asked<'_>, caller: &str, callers: &Callers| {
        sent(built(route, asked, caller, callers))
    };
    let callers = seed(pool, make_app, sent).await;
    let app = match way {
        Way::OneAddress { .. } => make_app(),
        Way::AtAnAddress { routes, .. } => routes(pool.clone()),
    };
    let mounted: BTreeSet<String> = mounted_routes(&app).into_iter().collect();
    let mut faults = Vec::new();
    let mut before = fingerprint(pool).await;
    let (mut asked, mut swept) = (0usize, 0usize);
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, r)| i % surfaces::SHARDS == shard && is_mounted(&mounted, r))
    {
        let route_name = name_of(route);
        swept += 1;
        // One application for a route, so that nothing a route keeps in memory
        // carries to the next.
        let mut app = make_app();
        let mut live: BTreeSet<&str> = BTreeSet::new();
        let mut differs: BTreeSet<String> = BTreeSet::new();
        let the_platforms = route_name.contains(" /v1/internal/");
        let theirs_alone = THE_PLATFORMS.iter().any(|(of, _)| *of == route_name);
        for caller in CALLERS
            .iter()
            .filter(|c| (portal || **c != "portal") && !(theirs_alone && **c == "platform_key"))
        {
            let own = answer_of(&app, built(route, &Asked::default(), caller, &callers)).await;
            let leaked = leaks(&own);
            if !leaked.is_empty() || own.body.contains(B) {
                faults.push(format!(
                    "{route_name} as {caller}, about A's own: shows B's {leaked:?}"
                ));
            }
            let about_none = cases(route, NOBODY);
            for ((slot, none), (_, other)) in about_none.iter().zip(cases(route, B).iter()) {
                // The platform's key acts for whichever tenant it names.
                if *caller == "platform_key" && (slot == "path tenant_id" || slot == WHOLE) {
                    continue;
                }
                let mut nobody = answer_of(&app, built(route, none, caller, &callers)).await;
                let mut theirs = answer_of(&app, built(route, other, caller, &callers)).await;
                asked += 2;
                if nobody.status == 429 || theirs.status == 429 || breaker_open(&nobody, &theirs) {
                    // The caller asked too often, or its own server failed too
                    // often: both again, of an application that counted neither.
                    app = make_app();
                    nobody = answer_of(&app, built(route, none, caller, &callers)).await;
                    app = make_app();
                    theirs = answer_of(&app, built(route, other, caller, &callers)).await;
                }
                let leaked = leaks(&theirs);
                if !leaked.is_empty() && told(&route_name, slot).is_none() {
                    faults.push(format!(
                        "{route_name} [{slot}] as {caller}: shows B's {leaked:?}"
                    ));
                }
                let same = alike(&nobody) == alike(&theirs);
                if let Some((_, _, tells, _)) = told(&route_name, slot) {
                    if !same {
                        differs.insert(slot.clone());
                    }
                    let known = match tells {
                        Tells::Anyone => {
                            let anybody =
                                answer_of(&app, built(route, other, "none", &callers)).await;
                            alike(&anybody) == alike(&theirs)
                        }
                        Tells::Existence => theirs.status >= 400 && leaks(&theirs).is_empty(),
                    };
                    if !known {
                        faults.push(format!(
                            "{route_name} [{slot}] as {caller}: tells more than it may: {:?}",
                            cut(&theirs)
                        ));
                    }
                } else if !same && !in_its_own_words(&route_name, slot) {
                    faults.push(format!(
                        "{route_name} [{slot}] as {caller}: an id nobody has is answered {:?}, B's {:?}",
                        cut(&nobody), cut(&theirs)
                    ));
                }
                if let Some(name) = slot.strip_prefix("path ")
                    && alike(&own) != alike(&nobody)
                {
                    live.insert(
                        parameters(route)
                            .into_iter()
                            .find(|p| *p == name)
                            .expect("a parameter"),
                    );
                }
            }
        }
        let tells = TELLS.iter().filter(|t| t.0 == route_name && !own_address);
        for (_, name, _, _) in tells {
            let slot = if *name == WHOLE {
                WHOLE.to_string()
            } else {
                format!("path {name}")
            };
            if !differs.contains(&slot) {
                faults.push(format!(
                    "{route_name} [path {name}] tells nothing any more: take it out of TELLS"
                ));
            }
        }
        for name in parameters(route) {
            let written = NOT_LIVE
                .iter()
                .any(|(r, p, _)| *r == route_name && *p == name)
                || (!portal
                    && A_PERSONS
                        .iter()
                        .any(|(r, p)| *r == route_name && *p == name));
            // The host and the Portal's page make some live that are not without them.
            if own_address && written && live.contains(name) {
                continue;
            }
            // At an address the platform's own routes answer nobody.
            let written = written
                || (own_address
                    && (the_platforms
                        || NOT_LIVE_AT_AN_ADDRESS
                            .iter()
                            .any(|(r, p, _)| *r == route_name && *p == name)));
            if live.contains(name) == written {
                faults.push(format!(
                    "{route_name} [path {name}]: {}",
                    if written { "is live: take it out of NOT_LIVE" } else {
                        "no caller is answered otherwise about A's own object than about none: the case proves nothing"
                    }
                ));
            }
        }
        let after = fingerprint(pool).await;
        for (table, rows) in &after {
            if before.get(table) != Some(rows) {
                faults.push(format!("{route_name}: B's rows of {table} changed"));
            }
        }
        before = after;
    }
    assert!(swept > 0 && asked > 0, "nothing was swept");
    // What the gateway writes after it has answered.
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    for (table, rows) in &fingerprint(pool).await {
        if before.get(table) != Some(rows) {
            faults.push(format!(
                "written after the answers: B's rows of {table} changed"
            ));
        }
    }
    for call in callers
        .upstream
        .received_requests()
        .await
        .unwrap_or_default()
    {
        if call.url.path().contains(B) {
            faults.push(format!(
                "a server of B was called: {} {}",
                call.method,
                call.url.path()
            ));
        }
    }
    eprintln!(
        "second tenant sweep, shard {shard}: {swept} routes, {asked} requests, {} faults",
        faults.len()
    );
    faults
}

fn cut(answer: &Answer) -> (u16, String) {
    (answer.status, answer.body.chars().take(200).collect())
}

/// Every mounted route has a row to be asked from, and every entry of the
/// lists above is about one.
pub(crate) fn unlisted(app: &Router) -> Vec<String> {
    let mounted: BTreeSet<String> = mounted_routes(app).into_iter().collect();
    let listed: BTreeSet<String> = ROUTES.iter().map(name_of).collect();
    let asked = |row: &str| {
        let (method, path) = row.split_once(' ').expect("METHOD /path");
        let mut rows = ROUTES.iter().map(name_of).filter_map(|r| {
            r.split_once(' ')
                .map(|(m, p)| (m.to_string(), p.to_string()))
        });
        rows.any(|(m, p)| p == path && (m == method || method == "ANY"))
    };
    let mut out: Vec<String> = mounted
        .iter()
        .filter(|row| row.contains('{') && !asked(row))
        .map(|row| format!("{row} is mounted and not swept"))
        .collect();
    let names = QUERIES
        .iter()
        .map(|q| q.0)
        .chain(BODIES.iter().map(|b| b.0));
    out.extend(
        names
            .chain(NOT_LIVE.iter().map(|n| n.0))
            .chain(NOT_LIVE_AT_AN_ADDRESS.iter().map(|n| n.0))
            .chain(TELLS.iter().map(|t| t.0))
            .chain(ITS_OWN_WORDS.iter().map(|w| w.0))
            .chain(THE_PLATFORMS.iter().map(|p| p.0))
            .chain(NEEDED.iter().map(|n| n.0))
            .chain(A_PERSONS.iter().map(|p| p.0))
            .filter(|name| !listed.contains(*name))
            .map(|name| format!("{name}: no such route")),
    );
    out
}

macro_rules! shards {
    ($($name:ident = $shard:expr),+ $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            let of = pool.clone();
            let faults = sweep(&pool, &move || common::community_app(of.clone()), Way::OneAddress { portal: false }, $shard).await;
            assert!(faults.is_empty(), "{} faults:\n{}", faults.len(), faults.join("\n"));
        }
    )+};
}

shards!(
    another_tenants_object_is_answered_as_none_by_a_community_gateway_0 = 0,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_1 = 1,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_2 = 2,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_3 = 3,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_4 = 4,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_5 = 5,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_6 = 6,
    another_tenants_object_is_answered_as_none_by_a_community_gateway_7 = 7,
);

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_route_of_a_community_gateway_with_an_id_is_swept(pool: PgPool) {
    let missing = unlisted(&common::community_app(pool));
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

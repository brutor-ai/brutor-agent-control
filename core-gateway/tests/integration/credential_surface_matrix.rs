// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The credential × surface matrix.
//!
//! Every route of the assembled gateway (`common::full_app`: the application
//! the binary serves, assembled by the builder for the full composition) is asked with every kind of credential, and the status is
//! compared with `tests/fixtures/credential_surface_matrix/`. The fixture
//! was recorded on the code as it stood before the gateway-JWT branch of
//! `auth::authenticate_request` became a token-type registry
//! (`services::credential_verifier`), so it is the proof that an assembly
//! with the portal verifier registered answers as the gateway did before.
//! The cells that changed with the registry are intended tightenings (354
//! cells, six kinds of credential: [`REFUSED_SINCE_THE_REGISTRY`]). One
//! loosening was made on purpose afterwards and is the only one:
//! [`API_KEY_ACCEPTED_SINCE_P3_36`], 33 cells.
//! Both are in the recording itself: the fixture is what the recorder
//! writes, byte for byte, and nothing is applied to it in code.
//! Re-recorded on purpose once more when a workload agent in no group became
//! a refusal at authentication (`AGENT_NOT_BOUND`, 403): the 89 cells of the
//! `workload_no_group` credential that answered as a served or not-found
//! call now refuse (two routes that answer every authentication error with
//! 401 say 401). No other cell changed.
//! Re-recorded on purpose once more when the identity judge began reading
//! the policy store: five credentials were added, each judged in an AI
//! System ([`ACTIVE_SYSTEM`] in production, [`DEVELOPMENT_SYSTEM`] not):
//! a key on the production system (refused, 403), a workload token on it
//! (met), a person's own key on it (refused, 403), the platform service key
//! (exempt) and a key on the development system (met). Only their columns
//! were added; no other cell changed.
//! Re-recorded on purpose once more for workload issuer presets and bound
//! keys: three credentials were added: a network-bound key inside its range
//! on an `active` AI System whose floor a gate exception lowers
//! ([`LOWERED_SYSTEM`], met), a network-bound key used from outside its
//! range (refused at authentication, 403), and a token of an exchange-only
//! issuer (`entra`) presented directly (401). Every identity provider of the
//! matrix is now a workload issuer (`generic_oidc`), as a provider must be
//! to authenticate a workload. Only their columns were added; no other cell
//! changed.
//! Re-recorded on purpose once more for three changes, each checked cell by
//! cell against the recording of the change alone: a credential is bound to
//! its own tenant (an administrator's or a portal session of another tenant
//! is refused, 403, wherever it was answered otherwise: 31 cells each); the
//! `gateway` session token type is gone (`gateway`,
//! `gateway@session_store_down` and `gateway_other_tenant` answer as no
//! credential, 401: 239 cells); and the portal's knowledge-base connector
//! list authenticates its caller (its row).
//! Three rows were added (`GET /ready` and the portal's two self-registration
//! routes); no other cell changed.
//! Five rows were added when the table came to cover every router the
//! application mounts, not only the route modules: the tenants' token key
//! set (the token service's router) and the API document with its viewer (a
//! library's router). No other cell changed.
//! Recorded again when a subject that is no end user (`admin_tenant`,
//! `admin_system`, `platform_key`) stopped being answered 503 for the group
//! memberships it cannot hold: on the six MCP routes it is refused, 403,
//! and on `GET /v1/proxy/llm/models/{model_id}` the model is not found, 404,
//! as for any caller no group grants it (21 cells, checked cell by cell
//! against the comparison before the recording). No other cell changed.
//! Recorded again for the Portal's lists and default deny: an API key bound
//! to an active AI System asking the Portal's model list or one model is
//! refused as no Portal session (401, was 403: 4 cells); a Portal session
//! asking a model it may not call finds no such model (404, was 403: 2
//! cells); a group's usage alerts answer a Portal session 403 (was 200: 2
//! cells); the acknowledge route was deleted, and its row with it. No other
//! cell changed.
//! Recorded again when the table came to cover the routes mounted since it
//! was last completed, checked cell by cell against the recording before.
//! Columns: the nine credentials added since (the Portal's cookie session
//! in five forms, an administrator's cookie, and the OAuth facade's MCP
//! access and refresh tokens). Rows: 32 routes added to the table (the
//! assurance conditions and run-policy backtests, the audit export and
//! prune seal, the network classification and trust bundles, the guardrail
//! test, a run's events, the protected-resource metadata in both forms, the
//! runtime hooks, the prompt-cache pattern check, the Portal's session,
//! recovery codes, CSP reports and OAuth links) and 11 the table listed and
//! the recording lacked; the rows of two deleted routes left. Cells, each
//! by a change made on purpose: `/health`, `/healthz` and `/v1/version`
//! answer a credential (the health detail is the platform's, the version
//! needs a valid credential: 167 cells); the six MCP routes answer a call
//! with no credential 401, the tenant taken from the server id (6 cells);
//! the enrolment step takes its token from the body or the sign-in cookie,
//! so an empty body is 401, and a cookie from an unlisted origin 403 (62
//! cells; the row is no longer listed open); a skill named by a caller of
//! no group is refused 403 before it is looked up (4 cells). No other cell
//! changed.
//! Recorded again for one row, `GET /v1/proxy/mcp` (the MCP servers a
//! credential may use), appended last so every other row keeps its shard:
//! 73 cells, the answers of an authenticated list (200 to each credential
//! the MCP routes accept, 403 where its tenant or AI System refuses it, 401
//! otherwise; a store that cannot be read 500 or 503 as on the other routes).
//! No other cell changed (compared cell by cell with the recording before).
//!
//! ## How the surfaces are enumerated
//!
//! [`ROUTES`] is every `.route(...)` of every `src/routes/*.rs` router with
//! the prefix `src/app.rs` mounts it at. `the_matrix_lists_every_route`
//! parses the route modules and fails when a route is not in the table, so a
//! new surface cannot be added without a row.
//!
//! ## What a cell is
//!
//! The status of one request: the route's method and path (path parameters
//! filled with values that name nothing), a body the route's extractors
//! accept, `X-Tenant-ID` of the test tenant, and the credential. No model,
//! server, skill or agent is seeded, so an accepted credential ends in the
//! route's own "not found" or validation answer, never in an upstream call.
//! That is enough: the matrix asks who gets past authentication, and a
//! refused credential answers 401 (or 403, 500, 503) where an accepted one
//! answers something else.
//!
//! Re-record (only on purpose, and say why in the change), from the
//! Enterprise workspace, whose full composition writes the recording
//! (`enterprise/tests/integration/full_credential_surface_matrix.rs`):
//! `cd enterprise && CREDENTIAL_MATRIX_RECORD=1 cargo nextest run --features db-tests -E 'test(credential_surface_matrix_is_as_recorded)'`

use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use base64::Engine;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::workload_identity as wl;
use crate::common;

pub(crate) const TENANT: &str = "tenant-matrix";
pub(crate) const OTHER_TENANT: &str = "tenant-matrix-other";
pub(crate) const GROUP: &str = "rg-matrix";
/// An AI System in production (`active`): its identity floor refuses a key.
pub(crate) const ACTIVE_SYSTEM: &str = "rg-matrix-active";
/// An AI System in development (`approved`): a key meets its policy.
pub(crate) const DEVELOPMENT_SYSTEM: &str = "rg-matrix-development";
/// The end user the portal tokens name.
pub(crate) const USER: i32 = 1;
/// An end user whose sessions were ended after the token was issued.
pub(crate) const CUT_OFF_USER: i32 = 2;
/// An AI System in production whose floor an active gate exception lowers
/// to `bound_key`.
pub(crate) const LOWERED_SYSTEM: &str = "rg-matrix-lowered";
/// The end user whose own key is on [`ACTIVE_SYSTEM`] (a member of it). Not
/// [`USER`]: the portal sessions of the matrix name a user of no group.
pub(crate) const PERSONAL_KEY_USER: i32 = 4;
/// An MCP server that exists, for the OAuth routes (they take the tenant from
/// it). Nothing is proxied to it: no route of the matrix names it as `server_id`.
pub(crate) const OAUTH_SERVER: &str = "oauth-srv";
/// The recording: one file per shard of [`ROUTES`].
pub(crate) const FIXTURE_DIR: &str = "tests/fixtures/credential_surface_matrix";
/// The matrix is asked in this many tests, each with its own database, so
/// that no one test runs for minutes.
pub(crate) const SHARDS: usize = 8;

// ---------------------------------------------------------------------------
// The surfaces
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Send {
    /// No body.
    Nothing,
    /// A JSON body.
    Json(&'static str),
    /// A multipart form with one small file part.
    Multipart,
    /// An `application/x-www-form-urlencoded` body.
    Form(&'static str),
}

pub(crate) struct Route {
    /// The route module, for the completeness check.
    module: &'static str,
    /// Where `src/app.rs` mounts the module's router.
    pub(crate) mount: &'static str,
    /// The path as the module's router declares it.
    pub(crate) path: &'static str,
    pub(crate) method: &'static str,
    pub(crate) send: Send,
    /// The query string the route's extractors require (empty: none).
    pub(crate) query: &'static str,
}

pub(crate) const fn r(
    module: &'static str,
    mount: &'static str,
    path: &'static str,
    method: &'static str,
    send: Send,
) -> Route {
    Route {
        module,
        mount,
        path,
        method,
        send,
        query: "",
    }
}

impl Route {
    /// The row asked with `query`: for a route whose query extractor
    /// refuses a request without it before the route authenticates.
    pub(crate) const fn with_query(self, query: &'static str) -> Route {
        Route { query, ..self }
    }
}

pub(crate) const EMPTY: Send = Send::Json("{}");
pub(crate) const A2A_MESSAGE: Send =
    Send::Json(r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}"#);
pub(crate) const A2A_INVOKE: Send =
    Send::Json(r#"{"target_card_id":"c","capability":"x","message":{}}"#);
pub(crate) const NONE: Send = Send::Nothing;
/// A view of an MCP App: the resource it is of.
pub(crate) const JSON_URI: Send = Send::Json(r#"{"uri":"ui://none"}"#);

/// Every route of the gateway. `any(...)` routes are asked with GET and POST.
pub(crate) const ROUTES: &[Route] = &[
    // --- A2A ---------------------------------------------------------------
    r("a2a.rs", "/v1/proxy/a2a", "/outbound", "POST", A2A_INVOKE),
    r("a2a.rs", "/v1/proxy/a2a", "/inbound", "POST", A2A_INVOKE),
    r(
        "a2a.rs",
        "",
        "/.well-known/agent-card/{tenant_id}/{card_name}",
        "GET",
        NONE,
    ),
    r(
        "a2a.rs",
        "",
        "/.well-known/a2a-jwks/{tenant_id}",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/message:send",
        "POST",
        A2A_MESSAGE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/message:stream",
        "POST",
        A2A_MESSAGE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_ref}",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_ref}",
        "POST",
        EMPTY,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/extendedAgentCard",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs",
        "POST",
        Send::Json(r#"{"url":"https://example.invalid/hook"}"#),
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs/{config_id}",
        "GET",
        NONE,
    ),
    r(
        "a2a_v1.rs",
        "/a2a",
        "/{tenant_id}/{card_name}/tasks/{task_id}/pushNotificationConfigs/{config_id}",
        "DELETE",
        NONE,
    ),
    // --- LLM ---------------------------------------------------------------
    r(
        "anthropic.rs",
        "/v1",
        "/messages",
        "POST",
        Send::Json(r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#),
    ),
    r(
        "anthropic.rs",
        "/v1",
        "/messages/count_tokens",
        "POST",
        Send::Json(r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#),
    ),
    r(
        "gemini.rs",
        "",
        "/v1beta/models/{model_action}",
        "POST",
        Send::Json(r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#),
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/chat/completions",
        "POST",
        Send::Json(r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#),
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/responses",
        "POST",
        Send::Json(r#"{"model":"m","input":"hi"}"#),
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/completions",
        "POST",
        Send::Json(r#"{"model":"m","prompt":"hi"}"#),
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/embeddings",
        "POST",
        Send::Json(r#"{"model":"m","input":"hi"}"#),
    ),
    r("llm.rs", "/v1/proxy/llm", "/models", "GET", NONE),
    r("llm.rs", "/v1/proxy/llm", "/models/{model_id}", "GET", NONE),
    r("llm.rs", "/v1/proxy/llm", "/health", "GET", NONE),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/admin/{model_id}/reset-resilience",
        "POST",
        EMPTY,
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/admin/{model_id}/invalidate-cache",
        "POST",
        EMPTY,
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/admin/{model_id}/probe-catalog",
        "POST",
        EMPTY,
    ),
    r(
        "llm.rs",
        "/v1/proxy/llm",
        "/admin/{model_id}/record-probe-result",
        "POST",
        Send::Json(r#"{"success":true,"status_code":200,"latency_ms":1.0,"probe_type":"catalog"}"#),
    ),
    r(
        "images.rs",
        "/v1/proxy/llm/images/generations",
        "/",
        "POST",
        Send::Json(r#"{"model":"m","prompt":"a cat"}"#),
    ),
    r(
        "audio_speech.rs",
        "/v1/proxy/llm/audio/speech",
        "/",
        "POST",
        Send::Json(r#"{"model":"m","input":"hi","voice":"alloy"}"#),
    ),
    r(
        "audio_transcribe.rs",
        "/v1/proxy/llm/audio/transcriptions",
        "/",
        "POST",
        Send::Multipart,
    ),
    r(
        "video.rs",
        "/v1/proxy/llm/video/generations",
        "/",
        "POST",
        Send::Json(r#"{"model":"m","prompt":"a cat"}"#),
    ),
    r(
        "video.rs",
        "/v1/proxy/llm/video/jobs",
        "/{job_id}",
        "GET",
        NONE,
    ),
    r(
        "video.rs",
        "/v1/proxy/llm/video/jobs",
        "/{job_id}",
        "DELETE",
        NONE,
    ),
    r(
        "batch/routes.rs",
        "/v1/proxy/batch",
        "/jobs",
        "POST",
        Send::Json(
            r#"{"model":"m","requests":[{"custom_id":"a","body":{"messages":[{"role":"user","content":"hi"}]}}]}"#,
        ),
    ),
    r("batch/routes.rs", "/v1/proxy/batch", "/jobs", "GET", NONE),
    r(
        "batch/routes.rs",
        "/v1/proxy/batch",
        "/jobs/{batch_job_id}",
        "GET",
        NONE,
    ),
    r(
        "batch/routes.rs",
        "/v1/proxy/batch",
        "/jobs/{batch_job_id}/cancel",
        "POST",
        EMPTY,
    ),
    r(
        "batch/routes.rs",
        "/v1/proxy/batch",
        "/jobs/{batch_job_id}/results",
        "GET",
        NONE,
    ),
    // --- MCP ---------------------------------------------------------------
    r("mcp.rs", "/v1/proxy/mcp", "/health", "GET", NONE),
    r("mcp.rs", "/v1/proxy/mcp", "/{server_id}", "GET", NONE),
    r(
        "mcp.rs",
        "/v1/proxy/mcp",
        "/{server_id}",
        "POST",
        Send::Json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    ),
    r("mcp.rs", "/v1/proxy/mcp", "/{server_id}/", "GET", NONE),
    r(
        "mcp.rs",
        "/v1/proxy/mcp",
        "/{server_id}/",
        "POST",
        Send::Json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    ),
    r(
        "mcp.rs",
        "/v1/proxy/mcp",
        "/{server_id}/{*path}",
        "GET",
        NONE,
    ),
    r(
        "mcp.rs",
        "/v1/proxy/mcp",
        "/{server_id}/{*path}",
        "POST",
        Send::Json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    ),
    r("vmcp.rs", "/v1/proxy/vmcp", "/health", "GET", NONE),
    r(
        "vmcp.rs",
        "/v1/proxy/vmcp",
        "/{virtual_server_id}",
        "POST",
        Send::Json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    ),
    // --- OAuth -------------------------------------------------------------
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource",
        "GET",
        NONE,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration",
        "GET",
        NONE,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/token",
        "POST",
        EMPTY,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/revoke",
        "POST",
        EMPTY,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/tokens",
        "GET",
        NONE,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/register",
        "POST",
        EMPTY,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/authorize",
        "GET",
        NONE,
    ),
    r(
        "oauth.rs",
        "/v1/proxy/oauth",
        "/{mcp_server_id}/{idp_server_id}/callback",
        "GET",
        NONE,
    ),
    // --- Skills, files -----------------------------------------------------
    r(
        "skills.rs",
        "/v1/proxy/skills",
        "/execute",
        "POST",
        Send::Json(r#"{"skill_id":"s","inputs":{}}"#),
    ),
    r(
        "skills.rs",
        "/v1/proxy/skills",
        "/executions/{execution_id}",
        "GET",
        NONE,
    ),
    r(
        "skills.rs",
        "/v1/proxy/skills",
        "/executions/{execution_id}/cancel",
        "POST",
        EMPTY,
    ),
    r("skills.rs", "/v1/proxy/skills", "/catalog", "GET", NONE),
    r("files.rs", "/v1/proxy/files", "/", "POST", Send::Multipart),
    r("files.rs", "/v1/proxy/files", "/{file_id}", "GET", NONE),
    r("files.rs", "/v1/proxy/files", "/{file_id}", "DELETE", NONE),
    r("files.rs", "/v1/proxy/files", "/{file_id}/url", "GET", NONE),
    r(
        "files.rs",
        "/v1/proxy/files",
        "/{file_id}/content",
        "GET",
        NONE,
    ),
    // --- Audit, evidence, runs, ingest, assurance ---------------------------
    r("audit.rs", "/v1/audit", "/chains", "GET", NONE),
    r(
        "audit.rs",
        "/v1/audit",
        "/chains/{chain_id}/verify",
        "POST",
        EMPTY,
    ),
    r(
        "audit.rs",
        "/v1/audit",
        "/export-manifest/sign",
        "POST",
        EMPTY,
    ),
    r("evidence.rs", "/v1/evidence", "/seal", "POST", EMPTY),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/logs/{tenant_id}/tree-head",
        "POST",
        EMPTY,
    ),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/verify/record",
        "POST",
        Send::Json(r#"{"record":{}}"#),
    ),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/verify/statement",
        "POST",
        Send::Json(r#"{"statement_b64":"AA=="}"#),
    ),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/verify/tree-head",
        "POST",
        Send::Json(r#"{"statement_b64":"AA=="}"#),
    ),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/verify/receipt",
        "POST",
        Send::Json(r#"{"receipt_b64":"AA==","statement_b64":"AA=="}"#),
    ),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/verify/bundle",
        "POST",
        Send::Json(r#"{"bundle":{}}"#),
    ),
    r("evidence.rs", "/v1/evidence", "/bundles", "POST", EMPTY),
    r("evidence.rs", "/v1/evidence", "/backfill", "POST", EMPTY),
    r(
        "evidence.rs",
        "/v1/evidence",
        "/keys/{tenant_id}/rotate",
        "POST",
        EMPTY,
    ),
    r(
        "evidence.rs",
        "/.well-known",
        "/brutor-evidence-keys.json",
        "GET",
        NONE,
    ),
    r(
        "evidence_aac.rs",
        "/v1/evidence",
        "/records/{record_id}/aac",
        "GET",
        NONE,
    ),
    r("runs.rs", "/v1/runs", "/", "POST", EMPTY),
    r("runs.rs", "/v1/runs", "/{root_task_id}/end", "POST", EMPTY),
    r("runs.rs", "/v1/runs", "/{root_task_id}", "GET", NONE),
    r(
        "run_feedback.rs",
        "/v1/runs",
        "/{run_id}/feedback",
        "POST",
        Send::Json(r#"{"score":1}"#),
    ),
    r(
        "otel_ingest.rs",
        "/v1/ingest/otel",
        "/v1/traces",
        "POST",
        Send::Json(r#"{"resourceSpans":[]}"#),
    ),
    r(
        "assurance_checks.rs",
        "/v1/assurance",
        "/checks/compile",
        "POST",
        Send::Json(r#"{"expression":"run.turn_count > 0","output":"boolean"}"#),
    ),
    r(
        "assurance_checks.rs",
        "/v1/assurance",
        "/checks/backtest",
        "POST",
        Send::Json(r#"{"check_id":"c","version":1}"#),
    ),
    // --- The token exchange, and the internal token verification ---------
    // Both routers declare their paths whole and are merged.
    r(
        "auth_token.rs",
        "",
        "/v1/auth/token",
        "POST",
        Send::Form(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
             &subject_token=e30.e30.c2ln\
             &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
        ),
    ),
    r(
        "identity_internal.rs",
        "",
        "/v1/internal/identity/verify-token",
        "POST",
        Send::Json(
            r#"{"idp_server_id":"idp-none","token":"e30.e30.c2ln","resource_group_id":null}"#,
        ),
    ),
    r(
        "identity_internal.rs",
        "",
        "/v1/internal/identity/verify-certificate",
        "POST",
        Send::Json(
            r#"{"idp_server_id":"idp-none","certificate_pem":"x","resource_group_id":null}"#,
        ),
    ),
    r(
        "identity_internal.rs",
        "",
        "/v1/internal/identity/pop-capabilities",
        "GET",
        NONE,
    ),
    r(
        "identity_internal.rs",
        "",
        "/.well-known/brutor-session-keys.json",
        "GET",
        NONE,
    ),
    r(
        "forwarded_canary.rs",
        "",
        "/.well-known/brutor-forwarded-certificate-canary/{c}",
        "GET",
        NONE,
    ),
    r(
        "kb_retrieval_preview.rs",
        "/v1/internal/kb",
        "/retrieval-preview",
        "POST",
        Send::Json(r#"{"collection_ids":["kc-none"],"query":"q","end_user_id":null}"#),
    ),
    // --- Approvals ---------------------------------------------------------
    r("approvals.rs", "/v1/approvals", "/", "GET", NONE),
    r(
        "approvals.rs",
        "/v1/approvals",
        "/pending-count",
        "GET",
        NONE,
    ),
    r("approvals.rs", "/v1/approvals", "/{id}", "GET", NONE),
    r("approvals.rs", "/v1/approvals", "/{id}/poll", "GET", NONE),
    r(
        "approvals.rs",
        "/v1/approvals",
        "/{id}/approve",
        "POST",
        EMPTY,
    ),
    r(
        "approvals.rs",
        "/v1/approvals",
        "/{id}/reject",
        "POST",
        EMPTY,
    ),
    r(
        "approvals.rs",
        "/v1/internal/approvals",
        "/decide",
        "POST",
        EMPTY,
    ),
    // --- Portal ------------------------------------------------------------
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/registration",
        "GET",
        NONE,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/register",
        "POST",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/register/complete",
        "POST",
        EMPTY,
    ),
    r("portal_auth.rs", "/v1/portal/auth", "/login", "POST", EMPTY),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/login/2fa",
        "POST",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/login/2fa/enroll/setup",
        "POST",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/login/2fa/enroll/verify",
        "POST",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/validate",
        "POST",
        EMPTY,
    ),
    r("portal_auth.rs", "/v1/portal/auth", "/profile", "GET", NONE),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/profile",
        "PATCH",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/profile/photo",
        "POST",
        Send::Multipart,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/change-password",
        "POST",
        Send::Json(r#"{"current_password":"a","new_password":"b"}"#),
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/logout",
        "POST",
        EMPTY,
    ),
    r("portal_auth.rs", "/v1/portal/auth", "/groups", "GET", NONE),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/primary-group",
        "PATCH",
        Send::Json(r#"{"group_id":"none"}"#),
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/2fa/status",
        "GET",
        NONE,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/2fa/setup",
        "POST",
        EMPTY,
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/2fa/verify",
        "POST",
        Send::Json(r#"{"code":"000000"}"#),
    ),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/2fa/disable",
        "POST",
        Send::Json(r#"{"password":"a","code":"000000"}"#),
    ),
    r("portal_alerts.rs", "/v1/portal/alerts", "/", "GET", NONE),
    r(
        "portal_alerts.rs",
        "/v1/portal/alerts",
        "/group/{group_id}",
        "GET",
        NONE,
    ),
    r(
        "portal_evidence.rs",
        "/v1/portal/evidence",
        "/notice-config",
        "GET",
        NONE,
    ),
    r(
        "portal_evidence.rs",
        "/v1/portal/evidence",
        "/notice",
        "POST",
        Send::Json(
            r#"{"conversation_handle":"c","locale":"en","method":"banner","text_sha256":"00"}"#,
        ),
    ),
    r(
        "portal_kb.rs",
        "/v1/portal/knowledgebases",
        "/",
        "GET",
        NONE,
    ),
    r(
        "portal_kb.rs",
        "/v1/portal/knowledgebases",
        "/{collection_id}",
        "GET",
        NONE,
    ),
    r(
        "portal_kb_identities.rs",
        "/v1/portal/kb-identities",
        "/connectors",
        "GET",
        NONE,
    ),
    r(
        "portal_kb_identities.rs",
        "/v1/portal/kb-identities",
        "/",
        "GET",
        NONE,
    ),
    r(
        "portal_kb_identities.rs",
        "/v1/portal/kb-identities",
        "/oauth/{connector_id}/start",
        "POST",
        EMPTY,
    ),
    r(
        "portal_kb_identities.rs",
        "/v1/portal/kb-identities",
        "/oauth/complete",
        "POST",
        Send::Json(r#"{"state":"s","code":"c"}"#),
    ),
    r(
        "portal_kb_identities.rs",
        "/v1/portal/kb-identities",
        "/{mapping_id}",
        "DELETE",
        NONE,
    ),
    r(
        "portal_mcp_apps.rs",
        "/v1/portal/mcp-apps",
        "/{server_id}/views",
        "POST",
        JSON_URI,
    ),
    r("portal_mcps.rs", "/v1/portal/servers", "/", "GET", NONE),
    r(
        "portal_mcps.rs",
        "/v1/portal/servers",
        "/{config_id}",
        "GET",
        NONE,
    ),
    r(
        "portal_mcps.rs",
        "/v1/portal/servers",
        "/by-group/{group_id}",
        "GET",
        NONE,
    ),
    r("portal_models.rs", "/v1/portal/models", "/", "GET", NONE),
    r(
        "portal_models.rs",
        "/v1/portal/models",
        "/{model_id}",
        "GET",
        NONE,
    ),
    r(
        "portal_notifications.rs",
        "/v1/portal/notifications",
        "/",
        "GET",
        NONE,
    ),
    r(
        "portal_notifications.rs",
        "/v1/portal/notifications",
        "/unread-count",
        "GET",
        NONE,
    ),
    r(
        "portal_notifications.rs",
        "/v1/portal/notifications",
        "/mark-all-read",
        "POST",
        EMPTY,
    ),
    r(
        "portal_notifications.rs",
        "/v1/portal/notifications",
        "/{id}/read",
        "POST",
        EMPTY,
    ),
    r(
        "portal_settings.rs",
        "/v1/portal/settings",
        "/",
        "GET",
        NONE,
    ),
    r("portal_skills.rs", "/v1/portal/skills", "/", "GET", NONE),
    r(
        "portal_skills.rs",
        "/v1/portal/skills",
        "/{skill_id}/export",
        "GET",
        NONE,
    ),
    // --- Public, assets, gateway -------------------------------------------
    r(
        "public_tenant_theme.rs",
        "/v1/public/tenants",
        "/{tenant_id}/theme",
        "GET",
        NONE,
    ),
    r(
        "portal_mcp_app_views.rs",
        "/v1/public/mcp-app-views",
        "/{token}",
        "GET",
        NONE,
    ),
    r(
        "icons.rs",
        "/v1/assets",
        "/mcp-servers/{server_id}/icon",
        "GET",
        NONE,
    ),
    r(
        "icons.rs",
        "/v1/assets",
        "/llm-providers/{provider_id}/icon",
        "GET",
        NONE,
    ),
    r(
        "icons.rs",
        "/v1/assets",
        "/users/end-user/{user_id}/photo",
        "GET",
        NONE,
    ),
    r(
        "connector_icons.rs",
        "/v1/assets/connector-icons",
        "/{filename}",
        "GET",
        NONE,
    ),
    r("gateway.rs", "", "/v1/version", "GET", NONE),
    r("gateway.rs", "", "/health", "GET", NONE),
    r("gateway.rs", "", "/healthz", "GET", NONE),
    // Last, so that no other row moves to another shard. The link is the
    // credential: every kind of credential gets the 404 of a link that is
    // not valid (and the assembly here has no filesystem store).
    r("media.rs", "/v1/media", "/{*key}", "GET", NONE),
    // After the media row, so that no row moves to another shard. Readiness
    // takes no credential (503 here: no Redis policy was read).
    r("gateway.rs", "", "/ready", "GET", NONE),
    // Routers outside the route modules, at the end of the table (a row's
    // place decides its shard): the tenants' token key set, which the token
    // service declares, and the API document with its viewer, which a
    // library builds (`LIBRARY_ROUTERS`).
    r(
        "services/token_service/jwks.rs",
        "",
        "/.well-known/brutor-token-keys/{tenant_id}",
        "GET",
        NONE,
    ),
    r("openapi.rs", "", "/api-docs/openapi.json", "GET", NONE),
    r("openapi.rs", "", "/docs", "GET", NONE),
    r("openapi.rs", "", "/docs/", "GET", NONE),
    r("openapi.rs", "", "/docs/{*rest}", "GET", NONE),
    // The edition before a credential: added when the version came to need
    // a credential (the end of the table, so that no row moves to another
    // shard).
    r("gateway.rs", "", "/v1/auth/info", "GET", NONE),
    // The routes mounted since the table was last completed, at its end so
    // that no recorded row moves to another shard. Each is asked with a body
    // its extractors take, so the cell says what the route's own
    // authentication answers.
    r(
        "assurance_checks.rs",
        "/v1/assurance",
        "/conditions/compile",
        "POST",
        Send::Json(r#"{"profile":"none","expression":"true"}"#),
    ),
    r(
        "assurance_checks.rs",
        "/v1/assurance",
        "/conditions/schema",
        "GET",
        NONE,
    ),
    r(
        "run_policy_assurance.rs",
        "/v1/assurance",
        "/run-policies/backtest-jobs",
        "POST",
        EMPTY,
    ),
    r(
        "run_policy_assurance.rs",
        "/v1/assurance",
        "/run-policies/backtest-jobs/{job_id}",
        "GET",
        NONE,
    ),
    r(
        "run_policy_assurance.rs",
        "/v1/assurance",
        "/run-policies/backtest-jobs/{job_id}",
        "DELETE",
        NONE,
    ),
    r(
        "run_policy_assurance.rs",
        "/v1/assurance",
        "/run-policies/backtest-jobs/{job_id}/samples",
        "GET",
        NONE,
    ),
    r(
        "run_policy_assurance.rs",
        "/v1/assurance",
        "/run-policies/propose",
        "POST",
        EMPTY,
    ),
    r(
        "audit.rs",
        "/v1/audit",
        "/chains/{chain_id}/export",
        "GET",
        NONE,
    ),
    r("audit.rs", "/v1/audit", "/prunes/seal", "POST", EMPTY),
    r(
        "identity_internal.rs",
        "",
        "/v1/internal/identity/network-classification",
        "GET",
        NONE,
    ),
    r(
        "identity_internal.rs",
        "",
        "/v1/internal/identity/trust-bundles/{idp_server_id}",
        "GET",
        NONE,
    ),
    r(
        "guardrails_internal.rs",
        "",
        "/v1/internal/guardrails/test",
        "POST",
        Send::Json(r#"{"config_id":"gc-none","surface":"llm_input","content":"x"}"#),
    ),
    r("runs.rs", "/v1/runs", "/{root_task_id}/events", "GET", NONE),
    r(
        "vmcp.rs",
        "/v1/proxy/vmcp",
        "/{virtual_server_id}/.well-known/oauth-protected-resource",
        "GET",
        NONE,
    ),
    // The root-level form of the protected-resource metadata (RFC 9728
    // section 3.1), nested at `/.well-known/oauth-protected-resource`.
    r(
        "mcp.rs",
        "/.well-known/oauth-protected-resource",
        "/v1/proxy/mcp/{server_id}",
        "GET",
        NONE,
    ),
    r(
        "mcp.rs",
        "/.well-known/oauth-protected-resource",
        "/v1/proxy/vmcp/{virtual_server_id}",
        "GET",
        NONE,
    ),
    // Mounted by Enterprise extensions (`MOUNTED_BY_AN_EXTENSION`).
    r(
        "prompt_cache/pattern_validation.rs",
        "",
        "/v1/internal/prompt-cache/validate-patterns",
        "POST",
        Send::Json(r#"{"patterns":["x"]}"#),
    ),
    r(
        "runtime_hooks.rs",
        "/v1/runtime-hooks",
        "/evaluate",
        "POST",
        EMPTY,
    ),
    r(
        "runtime_hooks.rs",
        "/v1/runtime-hooks",
        "/report",
        "POST",
        EMPTY,
    ),
    r(
        "runtime_hooks.rs",
        "/v1/runtime-hooks",
        "/profile",
        "GET",
        NONE,
    ),
    r(
        "runtime_hooks.rs",
        "/v1/runtime-hooks",
        "/acs-manifest",
        "GET",
        NONE,
    ),
    r(
        "runtime_hooks.rs",
        "/v1/internal/runtime-hooks",
        "/status",
        "GET",
        NONE,
    ),
    r(
        "runtime_hooks_internal.rs",
        "/v1/internal/runtime-hooks/acs",
        "/validate",
        "POST",
        Send::Json(
            r#"{"tenant_id":"tenant-matrix","group_id":"rg-matrix","manifest_yaml":"x","has_model_access":false}"#,
        ),
    ),
    r(
        "runtime_hooks_internal.rs",
        "/v1/internal/runtime-hooks/acs",
        "/evaluate",
        "POST",
        Send::Json(
            r#"{"tenant_id":"tenant-matrix","group_id":"rg-matrix","attachment_id":"a","context":{}}"#,
        ),
    ),
    r(
        "tenant_data_internal.rs",
        "/v1/internal/tenant-data",
        "/files/count",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r(
        "tenant_data_internal.rs",
        "/v1/internal/tenant-data",
        "/files/delete",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r(
        "tenant_data_internal.rs",
        "/v1/internal/tenant-data",
        "/files/delete-keys",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix","keys":["x"]}"#),
    ),
    r(
        "tenant_data_internal.rs",
        "/v1/internal/tenant-data",
        "/provider-objects/delete",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/files/list",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/files/read",
        "POST",
        Send::Json(
            r#"{"tenant_id":"tenant-matrix","key":"tenant-matrix/image/2026/12/file_matrix01.png","length":1}"#,
        ),
    ),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/exports/piece",
        "PUT",
        Send::Json(r#"{}"#),
    )
    .with_query("tenant_id=tenant-matrix&key=tenant-matrix/export/2026/12/exp_matrix01.bin"),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/exports/read",
        "POST",
        Send::Json(
            r#"{"tenant_id":"tenant-matrix","key":"tenant-matrix/export/2026/12/exp_matrix01.bin"}"#,
        ),
    ),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/exports/count",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r(
        "tenant_export_internal.rs",
        "/v1/internal/tenant-data",
        "/exports/delete",
        "POST",
        Send::Json(r#"{"tenant_id":"tenant-matrix"}"#),
    ),
    r("portal_auth.rs", "/v1/portal/auth", "/session", "GET", NONE),
    r(
        "portal_auth.rs",
        "/v1/portal/auth",
        "/2fa/recovery-codes",
        "POST",
        Send::Json(r#"{"code":"000000"}"#),
    ),
    r(
        "portal_csp_reports.rs",
        "/v1/portal/csp-reports",
        "/",
        "POST",
        Send::Json(r#"{"csp-report":{}}"#),
    ),
    r(
        "portal_oauth.rs",
        "/v1/portal/oauth",
        "/connections",
        "GET",
        NONE,
    )
    .with_query("mcp_server_ids=none"),
    r("portal_oauth.rs", "/v1/portal/oauth", "/links", "GET", NONE),
    r(
        "portal_oauth.rs",
        "/v1/portal/oauth",
        "/links/{link_id}",
        "DELETE",
        NONE,
    ),
    r(
        "portal_oauth.rs",
        "/v1/portal/oauth",
        "/{mcp_server_id}/{idp_id}/connect",
        "POST",
        Send::Json(r#"{"code":"c","client_id":"c","redirect_uri":"https://app.example/cb"}"#),
    ),
    r(
        "portal_oauth.rs",
        "/v1/portal/oauth",
        "/{mcp_server_id}",
        "DELETE",
        NONE,
    ),
    // Rows added after the table was last completed go last, so the rows
    // before keep their shard (`SHARDS`) and the recording changes by the
    // new rows alone.
    // The MCP servers a credential may use (`brutor mcp available`).
    r("mcp.rs", "/v1/proxy/mcp", "/", "GET", NONE),
    // The copies of skills on a computer (`brutor skills check`).
    r(
        "skills.rs",
        "/v1/proxy/skills",
        "/check",
        "POST",
        Send::Json(r#"{"skills":[]}"#),
    ),
];

/// Route modules whose routes are not part of `app::router`: `/metrics` is
/// served on its own listener (`app::metrics_router`), behind no credential
/// of this matrix; a partner's findings only on the mTLS listener
/// (`app::mtls_router_with`, held there by
/// `tests/integration_route_listener_guard.rs`), where the client
/// certificate is the credential.
pub(crate) const NOT_IN_THE_APPLICATION: &[&str] = &["metrics.rs", "integrations.rs"];

impl Route {
    pub(crate) fn name(&self) -> String {
        format!("{} {}{}", self.method, self.mount, self.path)
    }

    /// The row as an assembly's route table prints it: a router's own "/"
    /// is the mount itself.
    pub(crate) fn mounted_name(&self) -> String {
        match self.path {
            "/" => format!("{} {}", self.method, self.mount),
            path => format!("{} {}{path}", self.method, self.mount),
        }
    }

    /// The request path: parameters filled with values that name nothing,
    /// and the row's query string.
    pub(crate) fn uri(&self) -> String {
        match self.query {
            "" => self.path_uri(),
            query => format!("{}?{query}", self.path_uri()),
        }
    }

    fn path_uri(&self) -> String {
        // A router's own "/" is the mount itself.
        let template = match self.path {
            "/" => self.mount.to_string(),
            path => format!("{}{path}", self.mount),
        };
        template
            .split('/')
            .map(|segment| match segment {
                "{tenant_id}" => TENANT,
                "{model_action}" => "m:generateContent",
                "{filename}" => "none.svg",
                "{*path}" => "mcp",
                // The OAuth routes resolve the tenant from the server.
                "{mcp_server_id}" => OAUTH_SERVER,
                // `POST /tasks/{id}` needs a verb.
                "{task_ref}" if self.method == "POST" => "1:cancel",
                s if s.starts_with('{') => "1",
                s => s,
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

// ---------------------------------------------------------------------------
// The credentials
// ---------------------------------------------------------------------------

/// How a credential is put on the request.
pub(crate) enum Carry {
    Nothing,
    XApiKey(String),
    Authorization(String),
    XGatewayAuthorization(String),
    /// A browser's session cookie, with the `Origin` and `X-CSRF-Token` the
    /// page sends beside it.
    Cookie {
        token: String,
        origin: &'static str,
        csrf: Option<String>,
    },
}

/// The cookie the Enterprise Portal keeps its session in. A Community
/// assembly reads no cookie: its cells answer as a request with none.
pub(crate) const PORTAL_SESSION_COOKIE: &str = "__Host-brutor_portal_session";

/// The origin the matrix's browser requests come from: listed in the test
/// configuration's `BRUTOR_CORS_ORIGINS`.
pub(crate) const BROWSER_ORIGIN: &str = "http://localhost:3001";

/// A page of another site.
const UNBROWSER_ORIGIN: &str = "https://evil.example";

/// The CSRF token of a portal session: `<kid>.<HMAC-SHA256 of the jti>`
/// under the keyring's `session-csrf` key (context `portal`), as the
/// Enterprise gateway makes it, from the test configuration's key.
pub(crate) fn portal_csrf_token(jti: &str) -> String {
    let config = brutor_gateway_core::config::AppConfig::for_test(String::new());
    brutor_gateway_core::services::session_cookie::csrf_token(
        &brutor_gateway_core::services::encryption::EncryptionService::new(&config.encryption_key),
        b"portal",
        jti,
    )
    .expect("a CSRF token")
}

/// `claims` in the session cookie, from `origin`, with the session's CSRF
/// token when `with_csrf`.
fn cookie_of(claims: Value, origin: &'static str, with_csrf: bool) -> Carry {
    let jti = claims["jti"]
        .as_str()
        .expect("a session with a jti")
        .to_string();
    Carry::Cookie {
        token: sign(&claims),
        origin,
        csrf: with_csrf.then(|| portal_csrf_token(&jti)),
    }
}

pub(crate) struct World {
    pub(crate) api_key: String,
    pub(crate) revoked_api_key: String,
    /// A key bound to an agent identity that is disabled, and one bound to
    /// an identity past its `expires_at`. Neither
    /// agent is default-deny.
    pub(crate) disabled_agent_api_key: String,
    pub(crate) expired_agent_api_key: String,
    pub(crate) revoked_agent_api_key: String,
    /// Keys judged by an AI System's identity policy: a shared key and a
    /// person's own key of [`ACTIVE_SYSTEM`], a shared key of
    /// [`DEVELOPMENT_SYSTEM`], and the platform service key.
    pub(crate) active_system_api_key: String,
    pub(crate) active_system_personal_key: String,
    pub(crate) development_system_api_key: String,
    pub(crate) platform_key: String,
    /// A network-bound key of [`LOWERED_SYSTEM`] whose range holds the
    /// matrix's peer address, and one of [`GROUP`] whose range does not.
    pub(crate) bound_key_inside: String,
    pub(crate) bound_key_outside: String,
    pub(crate) tenant_admin_jti: String,
    pub(crate) system_admin_jti: String,
    pub(crate) revoked_admin_jti: String,
    pub(crate) tenant_admin_id: String,
    pub(crate) system_admin_id: String,
    pub(crate) workload: WorkloadWorld,
}

/// The identity provider the workload-identity credentials are minted
/// against: its key set is served by this mock, which
/// lives as long as the world.
pub(crate) struct WorkloadWorld {
    _jwks: wiremock::MockServer,
}

/// The key id of the matrix's identity providers.
const WL_KID: &str = "kid-matrix";
/// The identity provider of [`TENANT`] and the one of [`OTHER_TENANT`].
const WL_ISSUER: &str = "https://idp.matrix.example/";
const WL_OTHER_ISSUER: &str = "https://idp.matrix-other.example/";
/// An enabled agent of [`TENANT`], a member of [`GROUP`].
pub(crate) const WL_AGENT: &str = "agent-matrix";
const WL_SUB: &str = "spiffe://matrix/agent";
/// A disabled agent of [`TENANT`], a member of [`GROUP`].
const WL_DISABLED_SUB: &str = "spiffe://matrix/disabled";
/// An enabled agent of [`TENANT`], a member of [`GROUP`], whose identity
/// expired an hour ago (`agent_identities.expires_at`).
const WL_EXPIRED_IDENTITY_SUB: &str = "spiffe://matrix/expired-identity";
/// An enabled agent of [`TENANT`] that is a member of no resource group.
const WL_NO_GROUP_SUB: &str = "spiffe://matrix/no-group";
/// An enabled agent of [`TENANT`], a member of [`ACTIVE_SYSTEM`] only.
const WL_ACTIVE_SYSTEM_SUB: &str = "spiffe://matrix/active-system";
/// An enabled agent of [`OTHER_TENANT`], a member of a group of that tenant.
const WL_OTHER_SUB: &str = "spiffe://matrix-other/agent";
/// An exchange-only (`entra`) identity provider of [`TENANT`] and an
/// enabled agent of it, a member of [`GROUP`].
const WL_ENTRA_ISSUER: &str = "https://login.microsoftonline.com/matrix/v2.0";
const WL_ENTRA_SUB: &str = "matrix-managed-identity";

impl WorkloadWorld {
    /// A token of `sub` signed by the identity provider at `issuer`.
    pub(crate) fn token(issuer: &str, sub: &str, expires_in: i64) -> String {
        wl::mint_token(issuer, sub, WL_KID, (now() + expires_in) as usize)
    }

    /// The valid token of [`WL_AGENT`].
    pub(crate) fn valid() -> String {
        Self::token(WL_ISSUER, WL_SUB, 3600)
    }

    /// The valid token with another payload under the same signature.
    fn tampered() -> String {
        let token = Self::valid();
        let mut parts = token.split('.');
        let (header, _payload, signature) = (
            parts.next().expect("header"),
            parts.next().expect("payload"),
            parts.next().expect("signature"),
        );
        let payload = b64(json!({
            "iss": WL_ISSUER, "sub": WL_SUB, "aud": wl::WL_AUDIENCE, "exp": now() + 86_400,
        })
        .to_string()
        .as_bytes());
        format!("{header}.{payload}.{signature}")
    }
}

/// The Brutor tokens of the matrix: signed by the tenant's own signing key
/// (S3's test key 0; the other tenant's is key 1) for [`WL_AGENT`] acting in
/// [`GROUP`], as the token exchange issues them.
pub(crate) struct BrutorTokens;

/// Who a matrix Brutor token is issued as: `(gateway public URL, tenant,
/// agent, group, idp, subject, test key)`.
type BrutorIssue = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    usize,
);

impl BrutorTokens {
    /// The public URL of every state the matrix builds
    /// (`AppConfig::for_test`).
    const PUBLIC_URL: &'static str = "http://localhost:8100";
    const OURS: BrutorIssue = (
        Self::PUBLIC_URL,
        TENANT,
        WL_AGENT,
        GROUP,
        "idp-matrix",
        WL_SUB,
        0,
    );
    const OTHER_TENANT: BrutorIssue = (
        Self::PUBLIC_URL,
        OTHER_TENANT,
        "agent-matrix-other",
        "rg-matrix-other",
        "idp-matrix-other",
        WL_OTHER_SUB,
        1,
    );
    const OTHER_GATEWAY: BrutorIssue = (
        "https://another-gateway.example",
        TENANT,
        WL_AGENT,
        GROUP,
        "idp-matrix",
        WL_SUB,
        0,
    );

    /// A token of `issue`, issued `age_s` ago for `lifetime_s`.
    fn token(issue: BrutorIssue, age_s: i64, lifetime_s: i64) -> String {
        use brutor_gateway_core::services::token_service::brutor_token;
        let (public_url, tenant_id, agent_id, group, idp, subject, key) = issue;
        let issued = now() - age_s;
        let grant = brutor_token::Grant {
            tenant_id,
            agent_id,
            acting_group_id: group,
            idp_server_id: idp,
            parent_subject: subject,
            parent_exp: Some(issued + lifetime_s),
            policy_max_token_lifetime_s: lifetime_s,
        };
        let (claims, _) =
            brutor_token::claims(public_url, &grant, issued, &brutor_token::new_jti())
                .expect("claims");
        let pem = super::brutor_token_use::TEST_EC_KEYS[key].0;
        let signer = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).expect("the test key");
        brutor_token::sign(super::brutor_token_use::kid(key), &signer, &claims).expect("signed")
    }

    /// Each tenant's active signing key.
    async fn seed(pool: &PgPool) {
        brutor_gateway_core::services::token_service::signing_keys::clear_cache();
        let state = common::new_state(pool.clone());
        for (tenant, key) in [(TENANT, 0), (OTHER_TENANT, 1)] {
            super::brutor_token_use::seed_token_key(pool, &state, tenant, key, "active", None)
                .await;
        }
    }
}

async fn seed_workload_world(pool: &PgPool) -> WorkloadWorld {
    let jwks = wl::mock_jwks(WL_KID).await;
    let jwks_uri = format!("{}/jwks", jwks.uri());
    wl::seed_idp(pool, "idp-matrix", TENANT, WL_ISSUER, &jwks_uri).await;
    wl::seed_idp(
        pool,
        "idp-matrix-other",
        OTHER_TENANT,
        WL_OTHER_ISSUER,
        &jwks_uri,
    )
    .await;
    wl::seed_idp(pool, "idp-matrix-entra", TENANT, WL_ENTRA_ISSUER, &jwks_uri).await;
    sqlx::query("UPDATE idp_servers SET workload_kind = 'entra' WHERE id = 'idp-matrix-entra'")
        .execute(pool)
        .await
        .expect("an exchange-only issuer");
    common::seed_resource_group(pool, "rg-matrix-other", OTHER_TENANT).await;
    for (agent, tenant, idp, sub, group) in [
        (
            "agent-matrix-entra",
            TENANT,
            "idp-matrix-entra",
            WL_ENTRA_SUB,
            Some(GROUP),
        ),
        (WL_AGENT, TENANT, "idp-matrix", WL_SUB, Some(GROUP)),
        (
            "agent-matrix-disabled",
            TENANT,
            "idp-matrix",
            WL_DISABLED_SUB,
            Some(GROUP),
        ),
        (
            "agent-matrix-expired-identity",
            TENANT,
            "idp-matrix",
            WL_EXPIRED_IDENTITY_SUB,
            Some(GROUP),
        ),
        (
            "agent-matrix-no-group",
            TENANT,
            "idp-matrix",
            WL_NO_GROUP_SUB,
            None,
        ),
        (
            "agent-matrix-active-system",
            TENANT,
            "idp-matrix",
            WL_ACTIVE_SYSTEM_SUB,
            Some(ACTIVE_SYSTEM),
        ),
        (
            "agent-matrix-other",
            OTHER_TENANT,
            "idp-matrix-other",
            WL_OTHER_SUB,
            Some("rg-matrix-other"),
        ),
    ] {
        wl::seed_agent_with_idp(pool, agent, tenant, idp, sub).await;
        if let Some(group) = group {
            sqlx::query(
                "INSERT INTO resource_group_agent_members (tenant_id, agent_id, group_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(tenant)
            .bind(agent)
            .bind(group)
            .execute(pool)
            .await
            .expect("agent membership");
        }
    }
    sqlx::query("UPDATE agent_identities SET enabled = false WHERE id = 'agent-matrix-disabled'")
        .execute(pool)
        .await
        .expect("disable agent");
    sqlx::query(
        "UPDATE agent_identities SET expires_at = now() - interval '1 hour' \
         WHERE id = 'agent-matrix-expired-identity'",
    )
    .execute(pool)
    .await
    .expect("expire agent identity");
    BrutorTokens::seed(pool).await;
    WorkloadWorld { _jwks: jwks }
}

pub(crate) fn now() -> i64 {
    common::db_now().unix_seconds()
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A session token of `claims` signed with a key of its issuer that no
/// gateway holds (`wrong`: which wrong key, for the record only).
pub(crate) fn sign_with(claims: &Value, _wrong: &str) -> String {
    use brutor_gateway_core::services::session_issuer_keys::{KeyStatus, SessionIssuer};
    use common::session_keys::{TestKey, generate, mint_with};
    static UNKNOWN: std::sync::OnceLock<(TestKey, TestKey)> = std::sync::OnceLock::new();
    let (admin, portal) = UNKNOWN.get_or_init(|| {
        (
            generate(SessionIssuer::ControlPlane, KeyStatus::Active, None),
            generate(SessionIssuer::Portal, KeyStatus::Active, None),
        )
    });
    let key = match claims.get("typ").and_then(Value::as_str) {
        Some("portal") => portal,
        _ => admin,
    };
    mint_with(key, claims.clone())
}

/// A session token of `claims` signed with the test issuer key of its type.
pub(crate) fn sign(claims: &Value) -> String {
    common::session_keys::mint(claims)
}

/// An unsigned token (`alg: none`) with the claims of a valid portal session.
pub(crate) fn alg_none(claims: &Value) -> String {
    format!(
        "{}.{}.",
        b64(br#"{"alg":"none","typ":"JWT"}"#),
        b64(claims.to_string().as_bytes())
    )
}

pub(crate) fn portal_claims(user: i32, tenant: &str) -> Value {
    json!({
        "typ": "portal", "jti": uuid::Uuid::new_v4().to_string(),
        "user_id": user.to_string(), "tenant_id": tenant, "username": format!("user-{user}"),
        "user_type": "end_user", "exp": now() + 3600, "iat": now(),
    })
}

pub(crate) fn tenant_admin_claims(world: &World, jti: &str) -> Value {
    json!({
        "typ": "admin", "jti": jti, "user_id": world.tenant_admin_id, "username": "admin",
        "admin_type": "tenant", "tenant_id": TENANT, "permissions": [],
        "exp": now() + 3600, "iat": now(),
    })
}

pub(crate) fn system_admin_claims(world: &World) -> Value {
    json!({
        "typ": "admin", "jti": world.system_admin_jti, "user_id": world.system_admin_id,
        "username": "sysadmin", "admin_type": "system", "permissions": [],
        "exp": now() + 3600, "iat": now(),
    })
}

pub(crate) fn gateway_claims(tenant: &str) -> Value {
    json!({
        "typ": "gateway", "user_id": "svc-1", "username": "service", "tenant_id": tenant,
        "exp": now() + 3600, "iat": now(),
    })
}

pub(crate) fn with(mut claims: Value, key: &str, value: Value) -> Value {
    claims[key] = value;
    claims
}

pub(crate) fn without(mut claims: Value, key: &str) -> Value {
    claims.as_object_mut().expect("object").remove(key);
    claims
}

/// The credential kinds, in fixture order. Tokens are minted for each route
/// anew (a route may end the session it is given: `/logout`).
pub(crate) const CREDENTIALS: &[&str] = &[
    "none",
    "api_key",
    "api_key_bearer",
    "api_key_revoked",
    "api_key_unknown",
    "portal",
    "portal_x_gateway",
    // A browser's portal session: the Enterprise gateway's HttpOnly cookie,
    // from the listed origin, without and with the session's CSRF token. A
    // read passes with the cookie alone, a write needs the token.
    "portal_cookie",
    "portal_cookie_csrf",
    "portal_expired",
    "portal_revoked",
    "portal_before_cutoff",
    "portal_wrong_key",
    "portal_other_tenant",
    "portal_no_jti",
    "admin_tenant",
    "admin_system",
    "admin_expired",
    "admin_revoked",
    "admin_no_session",
    "admin_wrong_key",
    "admin_other_tenant",
    "admin_no_admin_type",
    "admin_unknown_admin_type",
    "gateway",
    "gateway_expired",
    "gateway_wrong_key",
    "gateway_other_tenant",
    "pre_session_2fa_challenge",
    "pre_session_2fa_enrollment",
    "pre_session_admin_2fa_challenge",
    "unknown_typ",
    "no_typ",
    "no_typ_end_user",
    "no_typ_admin_tenant",
    "skill_runner_token",
    "registry_service_token",
    "alg_none",
    "garbage_bearer",
    // Workload identity: an agent's own token from
    // an identity provider of the tenant.
    "workload",
    "workload_no_group",
    "workload_expired",
    "workload_tampered",
    "workload_other_tenant",
    "workload_disabled_agent",
    // A valid token of an agent whose identity is past its `expires_at`.
    "workload_expired_identity",
    // An API key that stands, bound to an agent identity that does not: the
    // agent is disabled, or its identity is past `expires_at`,
    // or it is revoked. Such a key is no credential:
    // it answers on every route what a revoked key answers there.
    "api_key_disabled_agent",
    "api_key_expired_agent",
    "api_key_revoked_agent",
    // Judged by an AI System's identity policy: a key on a system in
    // production (refused), a workload token on it (met), a person's own key
    // on it (refused), the platform service key (exempt), a key on a system
    // in development (met).
    "api_key_active_system",
    "workload_active_system",
    "api_key_personal_active_system",
    "platform_key",
    "api_key_development_system",
    // Bound keys and issuer presets: a network-bound key inside its range on
    // a production system whose floor an exception lowers (met), one used
    // from outside its range (refused at authentication), and an
    // exchange-only issuer's token presented directly (401).
    "api_key_bound_inside_lowered_system",
    "api_key_bound_outside",
    "workload_exchange_only_issuer",
    // Brutor tokens (what the token exchange issues), verified against the
    // gateway's public URL for the request: one that stands answers as the
    // agent's own workload token does, on every surface. Expired, issued for
    // another tenant, or issued by another gateway (its issuer and audience
    // another public URL): no credential.
    "brutor_token",
    "brutor_token_expired",
    "brutor_token_other_tenant",
    "brutor_token_other_gateway",
    // The Portal's session in its browser cookie, the page's origin and CSRF
    // token beside it: answered where the session in a header is. Without
    // the CSRF token, or from another site, a write is refused (403); an
    // administrator's session in the cookie is no Portal session (401).
    "cookie_portal",
    "cookie_portal_no_csrf",
    "cookie_portal_unlisted_origin",
    "cookie_portal_expired",
    "cookie_admin",
    // The OAuth facade's tokens for the person's credential on
    // [`OAUTH_SERVER`]: an access token is a credential only on that
    // server's own MCP route (which no route of the matrix names), a refresh
    // token only at the facade's refresh grant. Refused on every surface.
    "mcp_access_token",
    "mcp_refresh_token",
];

pub(crate) fn credential(kind: &str, world: &World) -> Carry {
    use Carry::*;
    let wrong = "another-secret-that-is-long-enough-to-sign-with!!";
    match kind {
        "none" => Nothing,
        "api_key" => XApiKey(world.api_key.clone()),
        "api_key_bearer" => Authorization(world.api_key.clone()),
        "api_key_revoked" => XApiKey(world.revoked_api_key.clone()),
        "api_key_unknown" => XApiKey("sk_brutor_api_test_nobody_has_this_key".into()),
        "portal" => Authorization(sign(&portal_claims(USER, TENANT))),
        "portal_x_gateway" => XGatewayAuthorization(sign(&portal_claims(USER, TENANT))),
        "portal_cookie" => cookie_of(portal_claims(USER, TENANT), BROWSER_ORIGIN, false),
        "portal_cookie_csrf" => cookie_of(portal_claims(USER, TENANT), BROWSER_ORIGIN, true),
        "portal_expired" => Authorization(sign(&with(
            portal_claims(USER, TENANT),
            "exp",
            json!(now() - 3600),
        ))),
        "portal_revoked" => Authorization(sign(&with(
            portal_claims(USER, TENANT),
            "jti",
            json!("revoked-portal-jti"),
        ))),
        "portal_before_cutoff" => Authorization(sign(&with(
            portal_claims(CUT_OFF_USER, TENANT),
            "iat",
            json!(now() - 7200),
        ))),
        "portal_wrong_key" => Authorization(sign_with(&portal_claims(USER, TENANT), wrong)),
        "portal_other_tenant" => Authorization(sign(&portal_claims(USER, OTHER_TENANT))),
        "portal_no_jti" => Authorization(sign(&without(portal_claims(USER, TENANT), "jti"))),
        "admin_tenant" => Authorization(sign(&tenant_admin_claims(world, &world.tenant_admin_jti))),
        "admin_system" => Authorization(sign(&system_admin_claims(world))),
        "admin_expired" => Authorization(sign(&with(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            "exp",
            json!(now() - 3600),
        ))),
        "admin_revoked" => {
            Authorization(sign(&tenant_admin_claims(world, &world.revoked_admin_jti)))
        }
        "admin_no_session" => Authorization(sign(&tenant_admin_claims(world, "no-such-session"))),
        "admin_wrong_key" => Authorization(sign_with(
            &tenant_admin_claims(world, &world.tenant_admin_jti),
            wrong,
        )),
        "admin_other_tenant" => Authorization(sign(&with(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            "tenant_id",
            json!(OTHER_TENANT),
        ))),
        "admin_no_admin_type" => Authorization(sign(&without(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            "admin_type",
        ))),
        "admin_unknown_admin_type" => Authorization(sign(&with(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            "admin_type",
            json!("super"),
        ))),
        "gateway" => Authorization(sign(&gateway_claims(TENANT))),
        "gateway_expired" => Authorization(sign(&with(
            gateway_claims(TENANT),
            "exp",
            json!(now() - 3600),
        ))),
        "gateway_wrong_key" => Authorization(sign_with(&gateway_claims(TENANT), wrong)),
        "gateway_other_tenant" => Authorization(sign(&gateway_claims(OTHER_TENANT))),
        // What `/v1/portal/auth/login` hands out before the second factor.
        "pre_session_2fa_challenge" => Authorization(sign(&json!({
            "type": "portal_2fa_challenge", "user_id": USER, "tenant_id": TENANT,
            "iat": now(), "exp": now() + 300,
        }))),
        "pre_session_2fa_enrollment" => Authorization(sign(&json!({
            "type": "portal_2fa_enrollment", "user_id": USER, "tenant_id": TENANT,
            "iat": now(), "exp": now() + 600,
        }))),
        // The control plane's, for an administrator.
        "pre_session_admin_2fa_challenge" => Authorization(sign(&json!({
            "type": "2fa_challenge", "admin_id": world.tenant_admin_id, "tenant_id": TENANT,
            "admin_type": "tenant", "iat": now(), "exp": now() + 300,
        }))),
        "unknown_typ" => Authorization(sign(&with(
            portal_claims(USER, TENANT),
            "typ",
            json!("registry"),
        ))),
        // Session-shaped claims with no `typ` and nothing that marks them as
        // an end user's or an administrator's.
        "no_typ" => Authorization(sign(&without(gateway_claims(TENANT), "typ"))),
        // A portal session as it was minted before `typ` existed.
        "no_typ_end_user" => Authorization(sign(&without(portal_claims(USER, TENANT), "typ"))),
        // A tenant administrator's session as the control plane's password
        // sign-in once minted it: with no `typ`.
        "no_typ_admin_tenant" => Authorization(sign(&without(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            "typ",
        ))),
        // The claims `services::skill_runner_client` signs for the skill
        // runner. That token is signed with `BRUTOR_SKILL_RUNNER_JWT_SECRET`; this
        // one, with the gateway's secret, is what it is where an operator
        // set the two alike.
        "skill_runner_token" => Authorization(sign(&json!({
            "exec": "exec-1", "tnt": TENANT, "skl": "skill-1", "exp": now() + 300,
        }))),
        // What the control plane signs for the MCP registry with the
        // gateway's `JWT_SECRET` (`mcp_registry_instance._service_token`).
        // The registry's own token for the control plane has the same
        // shape (`sub`, `iss`, `aud`, `scope`; no `typ`).
        "registry_service_token" => Authorization(sign(&json!({
            "sub": "admin:someone", "iss": "brutor-control-plane",
            "iat": now(), "exp": now() + 60,
        }))),
        "alg_none" => Authorization(alg_none(&portal_claims(USER, TENANT))),
        "garbage_bearer" => Authorization("eyJhbGciOiJIUzI1NiJ9.garbage.garbage".into()),
        // An enabled agent of the tenant, a member of the fixture's group.
        "workload" => Authorization(WorkloadWorld::valid()),
        // An enabled agent of the tenant that is a member of no group: it
        // authenticates, and no group's models or servers are its.
        "workload_no_group" => {
            Authorization(WorkloadWorld::token(WL_ISSUER, WL_NO_GROUP_SUB, 3600))
        }
        "workload_expired" => Authorization(WorkloadWorld::token(WL_ISSUER, WL_SUB, -3600)),
        "workload_tampered" => Authorization(WorkloadWorld::tampered()),
        // A token that stands in the other tenant (its provider, its agent,
        // its group), presented for this one.
        "workload_other_tenant" => {
            Authorization(WorkloadWorld::token(WL_OTHER_ISSUER, WL_OTHER_SUB, 3600))
        }
        "workload_disabled_agent" => {
            Authorization(WorkloadWorld::token(WL_ISSUER, WL_DISABLED_SUB, 3600))
        }
        "workload_expired_identity" => Authorization(WorkloadWorld::token(
            WL_ISSUER,
            WL_EXPIRED_IDENTITY_SUB,
            3600,
        )),
        "api_key_disabled_agent" => XApiKey(world.disabled_agent_api_key.clone()),
        "api_key_expired_agent" => XApiKey(world.expired_agent_api_key.clone()),
        "api_key_revoked_agent" => XApiKey(world.revoked_agent_api_key.clone()),
        "api_key_active_system" => XApiKey(world.active_system_api_key.clone()),
        "workload_active_system" => {
            Authorization(WorkloadWorld::token(WL_ISSUER, WL_ACTIVE_SYSTEM_SUB, 3600))
        }
        "api_key_personal_active_system" => XApiKey(world.active_system_personal_key.clone()),
        "platform_key" => XApiKey(world.platform_key.clone()),
        "api_key_development_system" => XApiKey(world.development_system_api_key.clone()),
        "api_key_bound_inside_lowered_system" => XApiKey(world.bound_key_inside.clone()),
        "api_key_bound_outside" => XApiKey(world.bound_key_outside.clone()),
        "workload_exchange_only_issuer" => {
            Authorization(WorkloadWorld::token(WL_ENTRA_ISSUER, WL_ENTRA_SUB, 3600))
        }
        "brutor_token" => Authorization(BrutorTokens::token(BrutorTokens::OURS, 0, 900)),
        "brutor_token_expired" => {
            Authorization(BrutorTokens::token(BrutorTokens::OURS, 1_000, 900))
        }
        "brutor_token_other_tenant" => {
            Authorization(BrutorTokens::token(BrutorTokens::OTHER_TENANT, 0, 900))
        }
        "brutor_token_other_gateway" => {
            Authorization(BrutorTokens::token(BrutorTokens::OTHER_GATEWAY, 0, 900))
        }
        "cookie_portal" => cookie_of(portal_claims(USER, TENANT), BROWSER_ORIGIN, true),
        "cookie_portal_no_csrf" => cookie_of(portal_claims(USER, TENANT), BROWSER_ORIGIN, false),
        "cookie_portal_unlisted_origin" => {
            cookie_of(portal_claims(USER, TENANT), UNBROWSER_ORIGIN, true)
        }
        "cookie_portal_expired" => cookie_of(
            with(portal_claims(USER, TENANT), "exp", json!(now() - 3600)),
            BROWSER_ORIGIN,
            true,
        ),
        "cookie_admin" => cookie_of(
            tenant_admin_claims(world, &world.tenant_admin_jti),
            BROWSER_ORIGIN,
            true,
        ),
        "mcp_access_token" => Authorization(facade_tokens().access_token),
        "mcp_refresh_token" => {
            Authorization(facade_tokens().refresh_token.expect("a refresh token"))
        }
        other => panic!("no credential named {other}"),
    }
}

/// The OAuth facade's pair for a subject of [`OAUTH_SERVER`]'s facade, as
/// the gateway of the matrix issues it: signed by [`TENANT`]'s active token
/// key (test key 0, [`BrutorTokens::seed`]), for its public URL.
fn facade_tokens() -> brutor_gateway_core::services::mcp_access_token::Issued {
    use brutor_gateway_core::services::mcp_access_token as mat;
    let config = brutor_gateway_core::config::AppConfig::for_test(String::new());
    let pem = super::brutor_token_use::TEST_EC_KEYS[0].0;
    let signer = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_bytes()).expect("the test key");
    mat::sign_pair(
        super::brutor_token_use::kid(0),
        &signer,
        &config.public_url,
        &mat::Grant {
            tenant_id: TENANT,
            subject: "matrix-subject",
            mcp_server_id: OAUTH_SERVER,
            idp_id: "idp-matrix",
            audience: &mat::resource(&config.public_url, "mcp", OAUTH_SERVER),
            credential_generation: "00000000-0000-4000-8000-000000000000",
            client_id: None,
            username: None,
            email: None,
            name: None,
            refresh: Some(mat::RefreshGrant {
                family: "matrix-grant",
                jti: "matrix-refresh",
                expires_at: now() + 3600,
            }),
        },
        now(),
        3600,
    )
    .expect("the facade's tokens")
}

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

pub(crate) async fn seed_admin(pool: &PgPool, kind: &str, tenant: Option<&str>) -> String {
    let id = format!("{kind}-{}", uuid::Uuid::new_v4().simple());
    match tenant {
        None => {
            sqlx::query(
                "INSERT INTO system_admins (id, username, email, password_hash, is_active, \
                 failed_login_attempts, permissions, totp_enabled) \
                 VALUES ($1, $1, $1 || '@test.local', 'x', true, 0, '[]'::json, false)",
            )
            .bind(&id)
            .execute(pool)
            .await
            .expect("system admin");
        }
        Some(tenant) => {
            let role = format!("role-{id}");
            sqlx::query(
                "INSERT INTO tenant_roles (id, tenant_id, name, is_system) \
                 VALUES ($1, $2, $1, false)",
            )
            .bind(&role)
            .bind(tenant)
            .execute(pool)
            .await
            .expect("role");
            sqlx::query(
                "INSERT INTO tenant_admins (id, tenant_id, role_id, username, email, \
                 password_hash, is_active, failed_login_attempts, totp_enabled) \
                 VALUES ($1, $2, $3, $1, $1 || '@test.local', 'x', true, 0, false)",
            )
            .bind(&id)
            .bind(tenant)
            .bind(&role)
            .execute(pool)
            .await
            .expect("tenant admin");
        }
    }
    id
}

pub(crate) async fn seed_tenant_admin_session(pool: &PgPool, admin: &str, active: bool) -> String {
    let jti = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO tenant_admin_sessions (id, tenant_id, admin_id, token_hash, risk_score, \
         expires_at, is_active) VALUES ($1, $2, $3, 'h', 0.0, NOW() + interval '1 hour', $4)",
    )
    .bind(&jti)
    .bind(TENANT)
    .bind(admin)
    .bind(active)
    .execute(pool)
    .await
    .expect("tenant admin session");
    jti
}

pub(crate) async fn seed_world(pool: &PgPool) -> World {
    common::seed_tenant(pool, TENANT).await;
    common::seed_tenant(pool, OTHER_TENANT).await;
    common::seed_resource_group(pool, GROUP, TENANT).await;
    for (system, stage) in [
        (ACTIVE_SYSTEM, "active"),
        (DEVELOPMENT_SYSTEM, "approved"),
        (LOWERED_SYSTEM, "active"),
    ] {
        common::seed_resource_group(pool, system, TENANT).await;
        common::make_ai_system_in_stage(pool, system, None, stage).await;
    }
    common::seed_unbound_system_group(pool, "rg-matrix-unbound", TENANT).await;
    common::seed_end_user(pool, USER, TENANT).await;
    common::seed_end_user(pool, CUT_OFF_USER, TENANT).await;
    common::seed_mcp_server(pool, OAUTH_SERVER, TENANT, OAUTH_SERVER).await;
    // The model the `/v1/proxy/llm/admin/{model_id}/...` routes name (they
    // look the model up before anything else). Its provider has no catalogue
    // address, so the catalogue probe has nowhere to call. No request of the
    // matrix asks for it by name.
    common::seed_llm_provider(pool, "prov-matrix", TENANT, "matrix-provider").await;
    common::seed_llm_model(pool, "1", TENANT, "prov-matrix", "matrix-model").await;
    sqlx::query("UPDATE end_users SET sessions_valid_after = NOW() WHERE id = $1")
        .bind(CUT_OFF_USER)
        .execute(pool)
        .await
        .expect("cutoff");
    sqlx::query(
        "INSERT INTO end_user_revoked_tokens (jti, tenant_id, end_user_id, expires_at, reason) \
         VALUES ('revoked-portal-jti', $1, $2, NOW() + interval '1 day', 'logout')",
    )
    .bind(TENANT)
    .bind(USER)
    .execute(pool)
    .await
    .expect("revoked token");

    let api_key = common::seed_api_key(pool, TENANT, GROUP, None, "matrix").await;
    let revoked_api_key = common::seed_api_key(pool, TENANT, GROUP, None, "matrix-revoked").await;
    sqlx::query("UPDATE api_keys SET revoked = true WHERE name = 'matrix-revoked'")
        .execute(pool)
        .await
        .expect("revoke key");

    let mut agent_keys = Vec::new();
    for (agent, enabled, expires, revoked) in [
        ("agent-matrix-key-disabled", false, None, false),
        ("agent-matrix-key-expired", true, Some("-1 hour"), false),
        ("agent-matrix-key-revoked", true, None, true),
    ] {
        sqlx::query(
            "INSERT INTO agent_identities \
             (id, tenant_id, name, source, enabled, status, default_deny, expires_at, \
              revoked_at) \
             VALUES ($1, $2, $1, 'manual', $3, 'active', false, now() + $4::interval, \
                     CASE WHEN $5 THEN now() END)",
        )
        .bind(agent)
        .bind(TENANT)
        .bind(enabled)
        .bind(expires)
        .bind(revoked)
        .execute(pool)
        .await
        .expect("agent identity of a key");
        let name = format!("matrix-{agent}");
        let key = common::seed_api_key(pool, TENANT, GROUP, None, &name).await;
        sqlx::query("UPDATE api_keys SET agent_id = $1 WHERE name = $2")
            .bind(agent)
            .bind(&name)
            .execute(pool)
            .await
            .expect("bind the key to the agent");
        agent_keys.push(key);
    }
    let revoked_agent_api_key = agent_keys.pop().expect("three keys");
    let expired_agent_api_key = agent_keys.pop().expect("three keys");
    let disabled_agent_api_key = agent_keys.pop().expect("three keys");

    let tenant_admin_id = seed_admin(pool, "tenadm", Some(TENANT)).await;
    let system_admin_id = seed_admin(pool, "sysadm", None).await;
    let tenant_admin_jti = seed_tenant_admin_session(pool, &tenant_admin_id, true).await;
    let revoked_admin_jti = seed_tenant_admin_session(pool, &tenant_admin_id, false).await;
    let system_admin_jti = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO system_admin_sessions (id, admin_id, token_hash, risk_score, expires_at, \
         is_active) VALUES ($1, $2, 'h', 0.0, NOW() + interval '1 hour', true)",
    )
    .bind(&system_admin_jti)
    .bind(&system_admin_id)
    .execute(pool)
    .await
    .expect("system admin session");

    let active_system_api_key =
        common::seed_shared_group_api_key(pool, TENANT, ACTIVE_SYSTEM, "matrix-active").await;
    common::seed_end_user(pool, PERSONAL_KEY_USER, TENANT).await;
    common::add_direct_membership(pool, PERSONAL_KEY_USER, ACTIVE_SYSTEM, TENANT).await;
    let active_system_personal_key = common::seed_api_key(
        pool,
        TENANT,
        ACTIVE_SYSTEM,
        Some(PERSONAL_KEY_USER),
        "matrix-active-personal",
    )
    .await;
    let development_system_api_key =
        common::seed_shared_group_api_key(pool, TENANT, DEVELOPMENT_SYSTEM, "matrix-development")
            .await;
    let platform_key = common::seed_key(pool, TENANT, None, true, "matrix-platform").await;

    sqlx::query(
        "INSERT INTO ai_system_gate_exceptions \
         (id, tenant_id, ai_system_id, requirement, granted_level, justification, granted_by, \
          expires_at) \
         VALUES ('gx-matrix', $1, $2, 'workload_identity_enforced', 'bound_key', \
                 'the workload issuer is being rolled out this quarter', 'matrix', \
                 now() + interval '30 days')",
    )
    .bind(TENANT)
    .bind(LOWERED_SYSTEM)
    .execute(pool)
    .await
    .expect("gate exception");
    let bound_key_inside =
        common::seed_shared_group_api_key(pool, TENANT, LOWERED_SYSTEM, "matrix-bound-inside")
            .await;
    let bound_key_outside =
        common::seed_shared_group_api_key(pool, TENANT, GROUP, "matrix-bound-outside").await;
    for (name, cidrs) in [
        ("matrix-bound-inside", "[\"127.0.0.0/28\"]"),
        ("matrix-bound-outside", "[\"10.99.0.0/28\"]"),
    ] {
        sqlx::query(
            "UPDATE api_keys SET allowed_cidrs = $2::jsonb, \
                    expires_at = now() + interval '30 days' WHERE name = $1",
        )
        .bind(name)
        .bind(cidrs)
        .execute(pool)
        .await
        .expect("bind the key to its networks");
    }

    let workload = seed_workload_world(pool).await;

    World {
        active_system_api_key,
        active_system_personal_key,
        development_system_api_key,
        platform_key,
        bound_key_inside,
        bound_key_outside,
        api_key,
        revoked_api_key,
        disabled_agent_api_key,
        expired_agent_api_key,
        revoked_agent_api_key,
        tenant_admin_jti,
        system_admin_jti,
        revoked_admin_jti,
        tenant_admin_id,
        system_admin_id,
        workload,
    }
}

// ---------------------------------------------------------------------------
// Asking
// ---------------------------------------------------------------------------

pub(crate) fn request(route: &Route, carry: Carry) -> Request<Body> {
    let mut headers = vec![("x-tenant-id", TENANT.to_string())];
    match carry {
        Carry::Nothing => {}
        Carry::XApiKey(key) => headers.push(("x-api-key", key)),
        Carry::Authorization(token) => headers.push(("authorization", format!("Bearer {token}"))),
        Carry::XGatewayAuthorization(token) => {
            headers.push(("x-gateway-authorization", format!("Bearer {token}")))
        }
        Carry::Cookie {
            token,
            origin,
            csrf,
        } => {
            headers.push(("cookie", format!("{PORTAL_SESSION_COOKIE}={token}")));
            headers.push(("origin", origin.to_string()));
            if let Some(csrf) = csrf {
                headers.push(("x-csrf-token", csrf));
            }
        }
    }
    request_with(route, &headers)
}

/// The route's request (method, path, a body its extractors accept) with
/// these headers and no others. Shared with the tenant-resolution matrix
/// (`tenant_resolution_matrix.rs`), which varies how the tenant is named.
pub(crate) fn request_with(route: &Route, headers: &[(&'static str, String)]) -> Request<Body> {
    let mut builder = Request::builder().method(route.method).uri(route.uri());
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let mut request = match route.send {
        Send::Nothing => builder.body(Body::empty()),
        Send::Json(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body)),
        Send::Form(body) => builder
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body)),
        Send::Multipart => builder
            .header("content-type", "multipart/form-data; boundary=matrix")
            .body(Body::from(
                "--matrix\r\ncontent-disposition: form-data; name=\"file\"; \
                 filename=\"a.txt\"\r\ncontent-type: text/plain\r\n\r\nhello\r\n\
                 --matrix\r\ncontent-disposition: form-data; name=\"model\"\r\n\r\nm\r\n\
                 --matrix--\r\n",
            )),
    }
    .expect("request");
    let peer: SocketAddr = "127.0.0.1:55555".parse().expect("peer");
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

pub(crate) type Matrix = BTreeMap<String, BTreeMap<String, u16>>;

/// Ask every route with every credential of `kinds`. One application per
/// route, so that nothing a route keeps in memory (a login throttle, a
/// circuit) carries from one row to the next.
pub(crate) async fn ask(
    make_app: &dyn Fn() -> Router,
    world: &World,
    kinds: &[&str],
    shard: usize,
    into: &mut Matrix,
) {
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, _)| i % SHARDS == shard)
    {
        let app: Router = make_app();
        let row = into.entry(route.name()).or_default();
        for kind in kinds {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                app.clone().oneshot(request(route, credential(kind, world))),
            )
            .await
            .unwrap_or_else(|_| panic!("{} with {kind} did not answer", route.name()))
            .expect("router");
            let status = response.status().as_u16();
            // Why a route answered as it did: `CREDENTIAL_MATRIX_SHOW=<part of
            // the route's name>` prints each answer's body.
            if std::env::var("CREDENTIAL_MATRIX_SHOW").is_ok_and(|w| route.name().contains(&w)) {
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap_or_default();
                eprintln!(
                    "{} {kind}: {status} {}",
                    route.name(),
                    String::from_utf8_lossy(&body)
                );
            }
            row.insert((*kind).to_string(), status);
        }
    }
}

pub(crate) fn fixture_path(shard: usize) -> std::path::PathBuf {
    crate::common::community_root()
        .join(FIXTURE_DIR)
        .join(format!("part_{shard}.json"))
}

pub(crate) fn read_fixture_part(shard: usize) -> Matrix {
    let text = std::fs::read_to_string(fixture_path(shard))
        .expect("the recorded matrix (record it with CREDENTIAL_MATRIX_RECORD=1)");
    serde_json::from_str(&text).expect("fixture JSON")
}

/// The whole recording.
pub(crate) fn read_fixture() -> Matrix {
    (0..SHARDS).flat_map(read_fixture_part).collect()
}

pub(crate) fn differences(expected: &Matrix, actual: &Matrix) -> Vec<String> {
    let mut out = Vec::new();
    for (route, row) in expected {
        let Some(got) = actual.get(route) else {
            out.push(format!("{route}: not asked"));
            continue;
        };
        for (kind, status) in row {
            match got.get(kind) {
                Some(s) if s == status => {}
                Some(s) => out.push(format!("{route} with {kind}: recorded {status}, now {s}")),
                None => out.push(format!("{route} with {kind}: not asked")),
            }
        }
        for kind in got.keys() {
            if !row.contains_key(kind) {
                out.push(format!("{route} with {kind}: not in the recording"));
            }
        }
    }
    for route in actual.keys() {
        if !expected.contains_key(route) {
            out.push(format!("{route}: not in the recording"));
        }
    }
    out
}

/// Credentials the gateway accepted before the token-type registry and
/// refuses since. Each answers, on every route, what a bearer that is no
/// credential at all answers there (`holes_in` checks it in the recording).
pub(crate) const REFUSED_SINCE_THE_REGISTRY: &[(&str, &str)] = &[
    (
        "no_typ",
        "a token with no `typ` is of no registered type; every issuer mints one",
    ),
    (
        "no_typ_end_user",
        "a portal session minted before `typ` existed; none can be alive (sessions last \
         hours, `typ` has been minted for longer), and there is no backward compatibility to keep",
    ),
    (
        "no_typ_admin_tenant",
        "a tenant administrator's session with no `typ`, as the control plane once minted it; the \
         control plane refuses it too, and its holder signs in again",
    ),
    (
        "skill_runner_token",
        "the claims of the skill runner's execution token; where an operator gives the \
         runner the gateway's secret, that token was a gateway session with no user",
    ),
    (
        "registry_service_token",
        "the service token the control plane signs for the MCP registry with JWT_SECRET \
         (and the registry's for the control plane) was accepted as a gateway session with no \
         user and no tenant of its own, for whichever tenant `X-Tenant-ID` named",
    ),
    (
        "admin_no_admin_type",
        "`typ: admin` without `admin_type` passed with no session check, so it could not \
         be revoked; no issuer mints one",
    ),
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The step itself: a Community assembly has no verifier for portal sessions
// ---------------------------------------------------------------------------

/// What a Community assembly answers: the recording, except that a portal
/// session is no credential. Whatever its state (valid, expired, revoked,
/// for another tenant) and whichever header carries it, it answers what a
/// bearer that verifies as nothing answers on that route.
pub(crate) fn expected_of_a_community_assembly(mut expected: Matrix) -> Matrix {
    for (route, row) in expected.iter_mut() {
        let refused = row["garbage_bearer"];
        let unread = row["none"];
        for (kind, cell) in row.iter_mut() {
            // A Community assembly reads no session cookie.
            if kind.starts_with("cookie_") {
                *cell = unread;
            }
            if kind.starts_with("portal") {
                *cell = if header_not_read(route, kind) {
                    unread
                } else {
                    refused
                };
            }
            // A system administrator is the Enterprise
            // Edition's. A Community assembly has no verifier for that kind
            // of administrator, so the token answers what a bearer that is
            // no credential answers on that route. Tightened on purpose.
            if SYSTEM_ADMIN_KINDS.contains(&kind.as_str()) {
                *cell = refused;
            }
        }
        row.retain(|kind, _| !kind.contains('@'));
    }
    expected
}

/// The credentials of a system administrator in this matrix.
pub(crate) const SYSTEM_ADMIN_KINDS: &[&str] = &["admin_system"];

/// Routes on which a portal session is not a 401 on a Community assembly,
/// and why it is still not a credential there. `kind` is a credential of
/// the matrix, or `*` for every portal one.
pub(crate) const NOT_A_401_AND_NOT_A_CREDENTIAL: &[(&str, &str, &str)] = &[
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/token",
        "*",
        "the OAuth token endpoint: a gateway credential is optional by the protocol, and one \
         that does not verify is ignored (the grant itself is then refused, 400). A portal \
         session is ignored like any other bearer that verifies as nothing; the token that \
         results is not attributed to the end user",
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "portal_x_gateway",
        "the route reads an MCP token from `Authorization` or the body and never looks at \
         `X-Gateway-Authorization`: the request is one with no token (400)",
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "portal_cookie",
        "the route reads an MCP token from `Authorization` or the body and never reads a \
         cookie: the request is one with no token (400)",
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/revoke",
        "portal_cookie_csrf",
        "the route reads an MCP token from `Authorization` or the body and never reads a \
         cookie: the request is one with no token (400)",
    ),
    (
        "GET /health",
        "portal_cookie",
        "a probe: the route reads a credential from its headers only, never a cookie, so the \
         request carries none and is answered the status (200), as without the cookie",
    ),
    (
        "GET /health",
        "portal_cookie_csrf",
        "a probe: the route reads a credential from its headers only, never a cookie, so the \
         request carries none and is answered the status (200), as without the cookie",
    ),
    (
        "GET /healthz",
        "portal_cookie",
        "a probe: the route reads a credential from its headers only, never a cookie, so the \
         request carries none and is answered the status (200), as without the cookie",
    ),
    (
        "GET /healthz",
        "portal_cookie_csrf",
        "a probe: the route reads a credential from its headers only, never a cookie, so the \
         request carries none and is answered the status (200), as without the cookie",
    ),
];

pub(crate) fn listed_as_not_a_401(route: &str, kind: &str) -> bool {
    NOT_A_401_AND_NOT_A_CREDENTIAL
        .iter()
        .any(|(r, k, _)| *r == route && (*k == "*" || *k == kind))
}

pub(crate) fn header_not_read(route: &str, kind: &str) -> bool {
    NOT_A_401_AND_NOT_A_CREDENTIAL
        .iter()
        .any(|(r, k, _)| *r == route && *k == kind)
}

/// The mounts an extension makes (batch jobs, the
/// Portal; the knowledge base's connector icons), each with the Community
/// prefix it sits under. A Community
/// assembly serves no route under them: the mounted-route recordings differ
/// by exactly these (`batch_extension.rs`, `portal_extension.rs`).
pub(crate) const MOUNTED_BY_AN_EXTENSION: &[(&str, &str)] = &[
    ("/v1/proxy/batch", "/v1/proxy"),
    ("/v1/public/tenants", "/v1/public"),
    ("/v1/portal/auth", "/v1/portal"),
    ("/v1/portal/alerts", "/v1/portal"),
    ("/v1/portal/evidence", "/v1/portal"),
    ("/v1/portal/models", "/v1/portal"),
    ("/v1/portal/skills", "/v1/portal"),
    ("/v1/portal/knowledgebases", "/v1/portal"),
    ("/v1/portal/kb-identities", "/v1/portal"),
    ("/v1/portal/notifications", "/v1/portal"),
    ("/v1/portal/servers", "/v1/portal"),
    ("/v1/portal/mcp-apps", "/v1/portal"),
    ("/v1/public/mcp-app-views", "/v1/public"),
    ("/v1/portal/settings", "/v1/portal"),
    ("/v1/assets/connector-icons", "/v1/assets"),
    ("/v1/internal/kb", "/v1/internal"),
    ("/v1/portal/oauth", "/v1/portal"),
    ("/v1/portal/csp-reports", "/v1/portal"),
    ("/v1/runtime-hooks", "/v1"),
    ("/v1/internal/runtime-hooks", "/v1/internal"),
    ("/v1/internal/runtime-hooks/acs", "/v1/internal"),
    ("/v1/internal/tenant-data", "/v1/internal"),
    // Merged with its path whole (the row's mount is empty).
    ("/v1/internal/prompt-cache", "/v1/internal"),
];

/// The prefix an extension-mounted route sits under, when it is one: its
/// row's mount is an extension's, or, for a router merged with its paths
/// whole (an empty mount), its path is under one.
pub(crate) fn extension_mount_parent(route: &str) -> Option<&'static str> {
    ROUTES.iter().find(|r| r.name() == route).and_then(|r| {
        MOUNTED_BY_AN_EXTENSION
            .iter()
            .find(|(mount, _)| {
                *mount == r.mount
                    || (r.mount.is_empty() && r.path.starts_with(&format!("{mount}/")))
            })
            .map(|(_, parent)| *parent)
    })
}

pub(crate) fn mounted_by_an_extension(route: &str) -> bool {
    extension_mount_parent(route).is_some()
}

/// What a Community assembly answers, with each credential, on a path under
/// the same prefix (`/v1/proxy/`, `/v1/portal/`, `/v1/public/`) that no
/// assembly serves: the same method, body and headers as `route`'s request. This is what "the route is not there" looks like
/// for that credential, whatever the layers in front of the router make of
/// it; nothing about it is assumed here.
pub(crate) async fn answers_where_no_route_is(
    make_app: &dyn Fn() -> Router,
    world: &World,
    route: &Route,
) -> BTreeMap<String, u16> {
    let nowhere = Route {
        module: route.module,
        mount: extension_mount_parent(&route.name()).expect("a route an extension mounts"),
        path: "/zz-no-assembly-serves-this/jobs",
        method: route.method,
        send: route.send,
        query: route.query,
    };
    let app = make_app();
    let mut row = BTreeMap::new();
    for kind in CREDENTIALS {
        let response = app
            .clone()
            .oneshot(request(&nowhere, credential(kind, world)))
            .await
            .expect("router");
        row.insert((*kind).to_string(), response.status().as_u16());
    }
    row
}

/// The Community assembly this tree can build: every route of the one
/// application that no extension mounts (not batch jobs, not the
/// portal's own routes) over a state nothing was installed on.
pub(crate) async fn the_community_shard_refuses_portal_sessions(pool: PgPool, shard: usize) {
    let world = seed_world(&pool).await;
    let state_pool = pool.clone();
    let make_app = move || common::community_app(state_pool.clone());
    let mut matrix = Matrix::new();
    ask(&make_app, &world, CREDENTIALS, shard, &mut matrix).await;

    let mut expected = expected_of_a_community_assembly(read_fixture_part(shard));
    // A route an extension mounts is not there: with every credential it
    // answers what a path no assembly serves answers, and with a credential
    // the full assembly accepts that is the router's 404.
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, r)| i % SHARDS == shard && mounted_by_an_extension(&r.name()))
    {
        let nowhere = answers_where_no_route_is(&make_app, &world, route).await;
        assert_eq!(
            nowhere["api_key"], 404,
            "the control: a path no assembly serves is a 404 for a valid key"
        );
        assert_eq!(
            matrix[&route.name()],
            nowhere,
            "{}: a Community assembly serves this route",
            route.name()
        );
        expected.insert(route.name(), nowhere);
    }
    // The rule in its own words, before the cell-by-cell comparison: on a
    // route that asks for a credential at all, a portal session is a 401.
    let mut accepted = Vec::new();
    for (route, row) in &matrix {
        if OPEN_WITHOUT_A_CREDENTIAL.iter().any(|(r, _)| r == route) {
            continue;
        }
        if mounted_by_an_extension(route) {
            // No surface here to accept or refuse a credential: checked
            // above against a path no assembly serves.
            continue;
        }
        for (kind, status) in row {
            if kind.starts_with("portal") && (*status != 401) != listed_as_not_a_401(route, kind) {
                accepted.push(format!("{route} with {kind}: {status}"));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "a Community assembly must answer 401 to a portal session on every surface:\n{}",
        accepted.join("\n")
    );
    // A system administrator's token is never a
    // credential of a Community assembly. On every route it answers what a
    // bearer that verifies as nothing answers; where the full assembly
    // answered something else, the cell changed, and every such change is
    // a tightening (the full assembly accepted the token there).
    let recording = read_fixture_part(shard);
    for (route, row) in &matrix {
        if mounted_by_an_extension(route) {
            continue;
        }
        for kind in SYSTEM_ADMIN_KINDS {
            assert_eq!(
                row[*kind], row["garbage_bearer"],
                "{route}: a Community assembly tells a system administrator's token from a \
                 bearer that is no credential"
            );
            let before = recording[route][*kind];
            if before != row[*kind] {
                assert!(
                    matches!(row[*kind], 401 | 403),
                    "{route} with {kind}: {before} -> {}: not a refusal",
                    row[*kind]
                );
                if std::env::var("CREDENTIAL_MATRIX_PRINT_SYSTEM_ADMIN").is_ok() {
                    println!("system admin {route} | {kind} | {before} -> {}", row[*kind]);
                }
            }
        }
    }
    let diff = differences(&expected, &matrix);
    assert!(
        diff.is_empty(),
        "{} cells of a Community assembly differ from the recording:\n{}",
        diff.len(),
        diff.join("\n")
    );
}

macro_rules! community_shards {
    ($($name:ident = $shard:expr),+ $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            the_community_shard_refuses_portal_sessions(pool, $shard).await;
        }
    )+};
}

community_shards!(
    a_community_assembly_refuses_portal_sessions_everywhere_0 = 0,
    a_community_assembly_refuses_portal_sessions_everywhere_1 = 1,
    a_community_assembly_refuses_portal_sessions_everywhere_2 = 2,
    a_community_assembly_refuses_portal_sessions_everywhere_3 = 3,
    a_community_assembly_refuses_portal_sessions_everywhere_4 = 4,
    a_community_assembly_refuses_portal_sessions_everywhere_5 = 5,
    a_community_assembly_refuses_portal_sessions_everywhere_6 = 6,
    a_community_assembly_refuses_portal_sessions_everywhere_7 = 7,
);

/// The cells whose credential is a session of another tenant than the
/// request's `X-Tenant-ID` names, in a token the tenant layer verifies (the
/// full assembly registers both types).
pub(crate) const SESSIONS_OF_ANOTHER_TENANT: &[&str] =
    &["admin_other_tenant", "portal_other_tenant"];

/// The request reached the route's authentication: with no credential a
/// route either refuses (401/403) or is one of the surfaces listed in
/// `OPEN_WITHOUT_A_CREDENTIAL`. A row that answers 400/404/422 for *every*
/// credential would say nothing about authentication.
///
/// A session of another tenant than the request names is not a credential
/// the route is asked about: the tenant layer refuses it (403) on every
/// route, open ones included, before the route runs.
#[test]
fn every_recorded_row_tells_credentials_apart_or_is_listed_as_open() {
    let matrix = read_fixture();
    let mut silent = Vec::new();
    for (route, row) in &matrix {
        let none = row["none"];
        for cell in SESSIONS_OF_ANOTHER_TENANT {
            if row[*cell] != 403 {
                silent.push(format!(
                    "{route}: {cell}={}, a session of another tenant served",
                    row[*cell]
                ));
            }
        }
        let all_same = row
            .iter()
            .filter(|(cell, _)| !SESSIONS_OF_ANOTHER_TENANT.contains(&cell.as_str()))
            .all(|(_, s)| *s == none);
        let listed = OPEN_WITHOUT_A_CREDENTIAL.iter().any(|(r, _)| r == route);
        if all_same != listed {
            silent.push(format!(
                "{route}: none={none}, every cell the same: {all_same}, listed open: {listed}"
            ));
        }
    }
    assert!(silent.is_empty(), "{}", silent.join("\n"));
    assert_eq!(matrix.len(), ROUTES.len(), "one row per route");
}

/// Fail closed, in the recording's own cells: where a route asks for a
/// credential, a session whose store cannot be read is refused (503 from the
/// portal's verifier, 500 from the administrator's, 502 where the A2A
/// surface words it, 401 where a route answers every authentication failure
/// alike), and so is every credential that does not stand. A recording
/// that held a pass in one of these cells would be a recording of a hole.
#[test]
fn the_recording_refuses_what_cannot_be_verified_on_every_credentialed_route() {
    let recording = read_fixture();
    let holes = holes_in(&recording);
    assert!(holes.is_empty(), "{}", holes.join("\n"));

    // The check, against the recordings it must not accept.
    let route = "POST /v1/proxy/llm/chat/completions";
    for (kind, pass) in [
        ("portal@session_store_down", 200),
        ("admin_tenant@session_store_down", 404),
        ("portal_revoked", 404),
        ("unknown_typ", 200),
        ("no_typ", 404),
        ("gateway_other_tenant", 404),
    ] {
        let mut holed = recording.clone();
        holed
            .get_mut(route)
            .expect("the chat route")
            .insert(kind.to_string(), pass);
        assert_eq!(
            holes_in(&holed).len(),
            1,
            "{kind} answered {pass} was not seen"
        );
    }
}

/// An API key bound to an agent identity is the
/// agent's credential. When the identity does not stand (disabled, past its
/// `expires_at`, revoked) the key is no credential, on every route: it
/// answers exactly what a revoked key answers there. Before, it
/// authenticated and was refused only where a route reached the agent's
/// gate, so routes with no target (files, job status, model listing, token
/// counting, trace ingest) served it.
#[test]
fn a_key_of_an_agent_that_does_not_stand_answers_as_a_revoked_key_on_every_route() {
    let recording = read_fixture();
    let served = keys_of_fallen_agents_served(&recording);
    assert!(
        served.is_empty(),
        "{} cells:\n{}",
        served.len(),
        served.join("\n")
    );

    // The check, against a recording it must not accept.
    let mut holed = recording.clone();
    holed
        .get_mut("GET /v1/proxy/llm/models")
        .expect("the model listing")
        .insert("api_key_revoked_agent".to_string(), 200);
    assert_eq!(keys_of_fallen_agents_served(&holed).len(), 1);
}

/// A Brutor token is verified against the gateway's public URL for the
/// request, which the request scope carries. On every surface, one that
/// stands answers what the agent's own workload token answers there: had a
/// surface no public URL in scope, the token would be refused (401) where the
/// workload token is served. An expired one, another tenant's and another
/// gateway's answer what a bearer that verifies as nothing answers.
#[test]
fn a_brutor_token_answers_as_the_agents_workload_token_on_every_surface() {
    let recording = read_fixture();
    let apart = brutor_tokens_apart(&recording);
    assert!(apart.is_empty(), "{}", apart.join("\n"));

    // The check, against a recording it must not accept: a surface that
    // cannot verify the token (no public URL in its scope).
    for (kind, status) in [("brutor_token", 401), ("brutor_token_other_gateway", 200)] {
        let mut holed = recording.clone();
        holed
            .get_mut("POST /v1/proxy/llm/chat/completions")
            .expect("the chat route")
            .insert(kind.to_string(), status);
        assert_eq!(brutor_tokens_apart(&holed).len(), 1, "{kind} {status}");
    }
}

/// Routes where a Brutor token that stands answers differently from the
/// agent's workload token, and why.
const BRUTOR_TOKEN_DIFFERS: &[(&str, &str)] = &[(
    "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/tokens",
    "the stored tokens are listed per identity provider subject; a Brutor token names the \
     agent, not a subject (400: no user identity to list for)",
)];

pub(crate) fn brutor_tokens_apart(recording: &Matrix) -> Vec<String> {
    let mut apart = Vec::new();
    for (route, row) in recording {
        let (workload, nothing) = (row["workload"], row["garbage_bearer"]);
        let differs = BRUTOR_TOKEN_DIFFERS.iter().any(|(r, _)| r == route);
        match row.get("brutor_token") {
            Some(status) if (*status == workload) != differs => {}
            other => apart.push(format!(
                "{route} with brutor_token: {other:?}, the workload token answers {workload}"
            )),
        }
        for kind in [
            "brutor_token_expired",
            "brutor_token_other_tenant",
            "brutor_token_other_gateway",
        ] {
            match row.get(kind) {
                Some(status) if *status == nothing => {}
                other => apart.push(format!(
                    "{route} with {kind}: {other:?}, a bearer that is nothing answers {nothing}"
                )),
            }
        }
    }
    apart
}

pub(crate) fn keys_of_fallen_agents_served(recording: &Matrix) -> Vec<String> {
    let mut served = Vec::new();
    for (route, row) in recording {
        let revoked = row["api_key_revoked"];
        for kind in [
            "api_key_disabled_agent",
            "api_key_expired_agent",
            "api_key_revoked_agent",
        ] {
            match row.get(kind) {
                Some(status) if *status == revoked => {}
                other => served.push(format!(
                    "{route} with {kind}: {other:?}, a revoked key answers {revoked}"
                )),
            }
        }
    }
    served
}

pub(crate) fn holes_in(recording: &Matrix) -> Vec<String> {
    const UNREADABLE: [&str; 3] = [
        "portal@session_store_down",
        "admin_tenant@session_store_down",
        "admin_system@session_store_down",
    ];
    /// Not credentials, by signature, expiry, type or session.
    const NEVER: [&str; 22] = [
        "portal_expired",
        "portal_revoked",
        "portal_before_cutoff",
        "portal_wrong_key",
        "portal_no_jti",
        "admin_expired",
        "admin_revoked",
        "admin_no_session",
        "admin_wrong_key",
        "admin_unknown_admin_type",
        "gateway_expired",
        "gateway_wrong_key",
        "pre_session_2fa_challenge",
        "pre_session_2fa_enrollment",
        "pre_session_admin_2fa_challenge",
        "unknown_typ",
        "alg_none",
        "workload_expired",
        "workload_tampered",
        "workload_other_tenant",
        "workload_disabled_agent",
        "workload_expired_identity",
    ];
    let mut holes = Vec::new();
    for (route, row) in recording {
        if OPEN_WITHOUT_A_CREDENTIAL.iter().any(|(r, _)| r == route) {
            continue;
        }
        for kind in UNREADABLE {
            if ![401, 500, 502, 503].contains(&row[kind]) {
                holes.push(format!("{route} with {kind}: {}", row[kind]));
            }
        }
        // Each answers what a bearer that is no credential answers there.
        for kind in NEVER
            .iter()
            .chain(REFUSED_SINCE_THE_REGISTRY.iter().map(|(kind, _)| kind))
        {
            if row[*kind] != row["garbage_bearer"] {
                holes.push(format!(
                    "{route} with {kind}: {}, a bearer that is nothing: {}",
                    row[*kind], row["garbage_bearer"]
                ));
            }
        }
        // A token for another tenant is a 403, or whatever the route says
        // to every refused credential.
        for kind in [
            "portal_other_tenant",
            "admin_other_tenant",
            "gateway_other_tenant",
        ] {
            if row[kind] != 403 && row[kind] != row["garbage_bearer"] {
                holes.push(format!("{route} with {kind}: {}", row[kind]));
            }
        }
    }
    holes
}

/// The file, image, audio and video
/// routes accept an API key, governed as on the chat routes. Before it they
/// asked for a Portal session only, and an API key answered 401. The one
/// loosening of this matrix: on each of these routes the cells `api_key`,
/// `api_key_bearer` and `api_key@session_store_down` went from 401 to the
/// route's own answer for a caller it serves (no model, file or job is
/// seeded, so that is 404, or 400 for an upload with no `kind`, or the
/// idempotent 204 of a delete). Nothing else changed.
pub(crate) const API_KEY_ACCEPTED_SINCE_P3_36: &[&str] = &[
    "POST /v1/proxy/files/",
    "GET /v1/proxy/files/{file_id}",
    "GET /v1/proxy/files/{file_id}/url",
    "GET /v1/proxy/files/{file_id}/content",
    "DELETE /v1/proxy/files/{file_id}",
    "POST /v1/proxy/llm/images/generations/",
    "POST /v1/proxy/llm/audio/speech/",
    "POST /v1/proxy/llm/audio/transcriptions/",
    "POST /v1/proxy/llm/video/generations/",
    "GET /v1/proxy/llm/video/jobs/{job_id}",
    "DELETE /v1/proxy/llm/video/jobs/{job_id}",
];

/// In the recording's own cells: on the media routes a key that stands
/// is served, and a key that does not (revoked, unknown) answers what no
/// credential answers. And the file, media and video routes are exactly the
/// listed ones, so a new route under them cannot go unlisted.
#[test]
fn the_recording_accepts_an_api_key_on_the_media_routes_and_only_one_that_stands() {
    let recording = read_fixture();
    for route in API_KEY_ACCEPTED_SINCE_P3_36 {
        let row = recording
            .get(*route)
            .unwrap_or_else(|| panic!("{route} is not in the recording"));
        assert_eq!(row["none"], 401, "{route}: asks for a credential");
        for kind in ["api_key", "api_key_bearer", "api_key@session_store_down"] {
            assert!(
                !matches!(row[kind], 401 | 403 | 500 | 502 | 503),
                "{route} with {kind}: {} is a refusal",
                row[kind]
            );
        }
        for kind in ["api_key_revoked", "api_key_unknown"] {
            assert_eq!(row[kind], 401, "{route} with {kind}");
        }
    }
    let media: Vec<&String> = recording
        .keys()
        .filter(|r| {
            let path = r.split(' ').nth(1).unwrap_or_default();
            path.starts_with("/v1/proxy/files")
                || [
                    "/v1/proxy/llm/images/",
                    "/v1/proxy/llm/audio/",
                    "/v1/proxy/llm/video/",
                ]
                .iter()
                .any(|p| path.starts_with(p))
        })
        .collect();
    assert_eq!(
        media.len(),
        API_KEY_ACCEPTED_SINCE_P3_36.len(),
        "the file, image, audio and video routes of the recording: {media:?}"
    );
}

/// Routes that answer every credential of the matrix alike, and why.
pub(crate) const OPEN_WITHOUT_A_CREDENTIAL: &[(&str, &str)] = &[
    ("GET /ready", "readiness"),
    (
        "GET /v1/auth/info",
        "the edition, before a credential: the same for everyone",
    ),
    ("GET /v1/proxy/llm/health", "liveness"),
    ("GET /v1/proxy/mcp/health", "liveness"),
    ("GET /v1/proxy/vmcp/health", "liveness"),
    (
        "GET /.well-known/brutor-evidence-keys.json",
        "public evidence keys, pinned out of band",
    ),
    (
        "GET /.well-known/agent-card/{tenant_id}/{card_name}",
        "A2A discovery (404: no such card)",
    ),
    (
        "GET /.well-known/a2a-jwks/{tenant_id}",
        "A2A discovery (404: no keys)",
    ),
    (
        "GET /.well-known/brutor-token-keys/{tenant_id}",
        "the tenant's public token key set",
    ),
    (
        "GET /.well-known/brutor-session-keys.json",
        "the session issuers' public key set",
    ),
    (
        "GET /.well-known/brutor-forwarded-certificate-canary/{c}",
        "the forwarded-certificate self-test's canary (404: not a challenge)",
    ),
    ("GET /api-docs/openapi.json", "the API document"),
    ("GET /docs", "the API document's viewer (303 to /docs/)"),
    ("GET /docs/", "the API document's viewer"),
    (
        "GET /docs/{*rest}",
        "the viewer's files (404: no such file)",
    ),
    (
        "GET /v1/public/tenants/{tenant_id}/theme",
        "the sign-in page's theme",
    ),
    (
        "GET /v1/public/mcp-app-views/{token}",
        "an MCP App view: its signed link is the credential (404: no such view)",
    ),
    (
        "GET /v1/assets/mcp-servers/{server_id}/icon",
        "an image (404: none stored)",
    ),
    (
        "GET /v1/assets/llm-providers/{provider_id}/icon",
        "an image (404: none stored)",
    ),
    (
        "GET /v1/assets/users/end-user/{user_id}/photo",
        "an image (404: none stored)",
    ),
    (
        "GET /v1/assets/connector-icons/{filename}",
        "an image (404: no such file)",
    ),
    (
        "GET /v1/media/{*key}",
        "a signed media download link: the link is the credential (404: not a valid link)",
    ),
    (
        "POST /v1/auth/token",
        "the token exchange: the subject token in the body is the credential, and a request \
         that carries an Authorization header at all is refused (400 request_invalid)",
    ),
    (
        "GET /v1/portal/auth/registration",
        "the tenant's self-registration setting, read by the sign-in screen; takes no session",
    ),
    (
        "POST /v1/portal/auth/register",
        "sign-up, first step: mails a link and creates no account; takes no session (422: the body is refused)",
    ),
    (
        "POST /v1/portal/auth/register/complete",
        "sign-up, last step: the mailed link or the invitation in the body is the credential (422: the body is refused)",
    ),
    (
        "POST /v1/portal/auth/login",
        "sign-in; takes no session (422: the body is refused)",
    ),
    (
        "POST /v1/portal/auth/login/2fa",
        "sign-in, second factor; takes its own token in the body",
    ),
    (
        "POST /v1/portal/auth/login/2fa/enroll/verify",
        "sign-in, enrolment; takes its own token in the body",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/oauth-protected-resource",
        "OAuth discovery document (404: no identity provider is bound)",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/.well-known/openid-configuration",
        "OAuth discovery document (404: no identity provider is bound)",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/authorize",
        "the OAuth authorization redirect; the browser carries no gateway credential",
    ),
    (
        "GET /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/callback",
        "the identity provider's redirect back; carries a state, not a credential",
    ),
    (
        "POST /v1/proxy/oauth/{mcp_server_id}/{idp_server_id}/register",
        "OAuth dynamic client registration, open by the protocol",
    ),
    (
        "GET /.well-known/oauth-protected-resource/v1/proxy/mcp/{server_id}",
        "RFC 9728 protected-resource metadata, read before a credential (404: no such server)",
    ),
    (
        "GET /.well-known/oauth-protected-resource/v1/proxy/vmcp/{virtual_server_id}",
        "RFC 9728 protected-resource metadata, read before a credential (404: no such virtual server)",
    ),
    (
        "GET /v1/proxy/vmcp/{virtual_server_id}/.well-known/oauth-protected-resource",
        "RFC 9728 protected-resource metadata, read before a credential (404: no such virtual server)",
    ),
    (
        "POST /v1/portal/csp-reports/",
        "a browser's Content-Security-Policy violation report: a browser sends it without a credential",
    ),
    (
        "GET /v1/evidence/records/{record_id}/aac",
        "404 for everyone unless BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED=1 (then a service principal)",
    ),
];

/// The rows of `mounted` (the `METHOD /path` rows of an assembly's route
/// table, `mounted_routes::mounted_routes`) the table has no row for. `ANY`
/// is asked as GET and POST, as the table asks it.
pub(crate) fn mounted_without_a_row(mounted: &[String]) -> Vec<String> {
    let names: std::collections::BTreeSet<String> =
        ROUTES.iter().map(Route::mounted_name).collect();
    mounted
        .iter()
        .filter(|row| {
            let (method, path) = row.split_once(' ').expect("a row is METHOD /path");
            let asked: &[&str] = if method == "ANY" {
                &["GET", "POST"]
            } else {
                &[method]
            };
            !asked.iter().all(|m| names.contains(&format!("{m} {path}")))
        })
        .cloned()
        .collect()
}

/// Every route the Community assembly mounts has a row, whichever router
/// declares it: a route module, a service's own router or a library's. The
/// source scan below finds what the files declare; this finds what is
/// served.
#[tokio::test]
async fn every_route_the_community_assembly_mounts_has_a_row() {
    use super::mounted_routes::{mounted_routes, unconnected_pool};
    let mounted = mounted_routes(&common::community_app(unconnected_pool()));
    assert!(
        mounted.len() >= 90,
        "the reader found {} routes",
        mounted.len()
    );
    let missing = mounted_without_a_row(&mounted);
    assert!(
        missing.is_empty(),
        "routes the Community assembly mounts with no row in the credential matrix:\n{}",
        missing.join("\n")
    );
}

#[test]
fn the_matrix_lists_every_route() {
    let modules = route_modules();
    let mut missing = Vec::new();
    let mut declared = 0;
    for (name, file) in &modules {
        if NOT_IN_THE_APPLICATION.contains(&name.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(file).expect("read");
        for (path, methods) in declared_routes(without_tests(&text)) {
            for method in methods {
                declared += 1;
                let asked: &[&str] = if method == "ANY" {
                    &["GET", "POST"]
                } else {
                    &[method]
                };
                for m in asked {
                    if !ROUTES
                        .iter()
                        .any(|r| r.module == name && r.path == path && r.method == *m)
                    {
                        missing.push(format!("{name}: {m} {path}"));
                    }
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "routes with no row in the credential matrix:\n{}",
        missing.join("\n")
    );
    // The routes the extensions mount are declared in the Enterprise
    // workspace: counted, and compared below, where this run has it.
    let enterprise = crate::common::enterprise_root().is_some();
    let least = if enterprise { 130 } else { 90 };
    assert!(declared >= least, "the scan found only {declared} routes");
    // and nothing in the table that the source does not declare
    for route in ROUTES {
        if !enterprise && mounted_by_an_extension(&route.name()) {
            continue;
        }
        if let Some((_, library)) = LIBRARY_ROUTERS.iter().find(|(m, _)| *m == route.module) {
            // A library's router: the file builds it, and names the row's
            // path (its first segments: the library adds the rest).
            let text = std::fs::read_to_string(
                crate::common::community_root()
                    .join("src")
                    .join(route.module),
            )
            .expect("the file that builds a library's router");
            let named = route.path.trim_end_matches("{*rest}").trim_end_matches('/');
            assert!(
                text.contains(library) && text.contains(&format!("\"{named}\"")),
                "{} does not build {library} at {named}",
                route.module
            );
            continue;
        }
        let (_, file) = modules
            .iter()
            .find(|(name, _)| name == route.module)
            .unwrap_or_else(|| panic!("no route module is named {}", route.module));
        let text = std::fs::read_to_string(file).expect("module");
        assert!(
            declared_routes(&text)
                .iter()
                .any(|(path, _)| path == route.path),
            "{} is not declared in {}",
            route.path,
            route.module
        );
    }
}

/// Routers a library builds, with no `.route("…")` of this source: the file
/// under `src/` that builds and mounts one, and what it builds. Their rows
/// are held to what is mounted by the live check
/// (`every_route_the_community_assembly_mounts_has_a_row`).
const LIBRARY_ROUTERS: &[(&str, &str)] = &[("openapi.rs", "utoipa_swagger_ui::SwaggerUi")];

/// `(row name, file)` of every source file that declares a route, in the
/// Community crate's `src/` and, where this run has it, the Enterprise
/// workspace's: a route module (`src/routes/<name>.rs`, named by its file
/// name) or any other file with a router of its own (named by its path under
/// `src/`, e.g. `services/token_service/jwks.rs`). A file's test module is
/// not read: what it declares is not mounted.
fn route_modules() -> Vec<(String, std::path::PathBuf)> {
    let mut modules = route_files(&crate::common::community_root().join("src"));
    if let Some(enterprise) = crate::common::enterprise_root() {
        modules.extend(route_files(&enterprise.join("src")));
    }
    modules
}

/// The files under `src` whose code outside the test module declares a
/// route, each with its row name (see [`route_modules`]).
fn route_files(src: &std::path::Path) -> Vec<(String, std::path::PathBuf)> {
    let mut out = Vec::new();
    let mut sources = Vec::new();
    let mut todo = vec![src.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("a source directory")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                todo.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources.push(path);
            }
        }
    }
    // The files a `#[cfg(test)] #[path = "…"]` module names: test modules
    // kept in a file of their own, never mounted.
    let test_modules: std::collections::HashSet<std::path::PathBuf> = sources
        .iter()
        .flat_map(|path| {
            let text = std::fs::read_to_string(path).expect("read");
            let dir = path.parent().expect("a file").to_path_buf();
            test_module_files(&text)
                .into_iter()
                .filter_map(move |p| std::fs::canonicalize(dir.join(p)).ok())
        })
        .collect();
    let mut todo = vec![src.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("a source directory")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                todo.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            if std::fs::canonicalize(&path).is_ok_and(|p| test_modules.contains(&p)) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read");
            if declared_routes(without_tests(&text)).is_empty() {
                continue;
            }
            let relative = path.strip_prefix(src).expect("under src");
            let name = if relative.parent() == Some(std::path::Path::new("routes")) {
                relative
                    .file_name()
                    .expect("a file")
                    .to_string_lossy()
                    .to_string()
            } else {
                relative.to_string_lossy().replace('\\', "/")
            };
            out.push((name, path));
        }
    }
    out.sort();
    out
}

/// The paths of the test modules `text` keeps in files of their own: every
/// `#[path = "…"]` that directly follows a `#[cfg(test)]`.
fn test_module_files(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("#[cfg(test)]") {
        let after = from + i + "#[cfg(test)]".len();
        let rest = text[after..].trim_start();
        if let Some(rest) = rest.strip_prefix("#[path = \"")
            && let Some(end) = rest.find("\"]")
        {
            out.push(rest[..end].to_string());
        }
        from = after;
    }
    out
}

/// `text` without its test module: what a test router declares is not
/// mounted.
fn without_tests(text: &str) -> &str {
    match text.find("#[cfg(test)]\nmod ") {
        Some(at) => &text[..at],
        None => text,
    }
}

/// `(path, methods)` of every `.route("path", get(..).post(..))` in `text`.
pub(crate) fn declared_routes(text: &str) -> Vec<(String, Vec<&'static str>)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find(".route(") {
        let at = from + i + ".route(".len();
        from = at;
        let rest = text[at..].trim_start();
        let (path, tail) = if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"').expect("closing quote");
            (quoted[..end].to_string(), &quoted[end..])
        } else {
            // A path named by a constant of the same file
            // (`.route(TEST_PATH, post(test))`), or prose.
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if name.is_empty() || !rest[name.len()..].trim_start().starts_with(',') {
                continue;
            }
            // A constant of another file is not read here: the route is
            // named by it, so no row can match it and the check that every
            // route has a row names it.
            let path = const_path(text, &name)
                .unwrap_or_else(|| format!("{name} (a constant this file does not declare)"));
            (path, &rest[name.len()..])
        };
        // The handler expression runs to the parenthesis that closes
        // `.route(`.
        let mut depth = 1;
        let mut stop = tail.len();
        for (i, c) in tail.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                stop = i;
                break;
            }
        }
        let handler = &tail[..stop];
        let mut methods = Vec::new();
        for (word, method) in [
            ("get(", "GET"),
            ("post(", "POST"),
            ("put(", "PUT"),
            ("patch(", "PATCH"),
            ("delete(", "DELETE"),
            ("any(", "ANY"),
        ] {
            let found = handler.match_indices(word).any(|(i, _)| {
                // a method router call, not the tail of another identifier
                !handler[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            if found {
                methods.push(method);
            }
        }
        if !methods.is_empty() {
            out.push((path, methods));
        }
    }
    out
}

/// The value of `const NAME: &str = "..."` in `text`.
fn const_path(text: &str, name: &str) -> Option<String> {
    let decl = format!("const {name}: &str = \"");
    let at = text.find(&decl)? + decl.len();
    let end = text[at..].find('"')?;
    Some(text[at..at + end].to_string())
}

#[test]
fn the_route_scan_reads_methods() {
    let text = r#"
        Router::new()
            .route("/a", get(list))
            .route("/{id}", get(read).delete(remove))
            .route(
                "/b",
                post(create).layer(axum::middleware::from_fn(mark)),
            )
            .route("/{server_id}/{*path}", any(proxy))
            .route(TEST_PATH, post(test))
    // prose: .route(this, that)
    pub const TEST_PATH: &str = "/v1/internal/c";
    "#;
    assert_eq!(
        declared_routes(text),
        vec![
            ("/a".to_string(), vec!["GET"]),
            ("/{id}".to_string(), vec!["GET", "DELETE"]),
            ("/b".to_string(), vec!["POST"]),
            ("/{server_id}/{*path}".to_string(), vec!["ANY"]),
            ("/v1/internal/c".to_string(), vec!["POST"]),
        ]
    );
}

/// A test module kept in a file of its own (`#[cfg(test)] #[path = "…"]
/// mod tests;`) is a test module: its routers are not mounted. Only a
/// `#[path]` under `#[cfg(test)]` names one; a `#[path]` module compiled
/// into the binary is read like any other file.
#[test]
fn the_route_scan_knows_a_test_module_in_a_file_of_its_own() {
    let text = r#"
        pub fn served() {}

        #[path = "compiled.rs"]
        mod compiled;

        #[cfg(test)]
        #[path = "served_tests.rs"]
        mod tests;

        #[cfg(test)]
        #[path = "../../tests/support/keys.rs"]
        mod keys;
    "#;
    assert_eq!(
        test_module_files(text),
        vec![
            "served_tests.rs".to_string(),
            "../../tests/support/keys.rs".to_string()
        ]
    );
    assert!(test_module_files("#[path = \"x.rs\"]\nmod x;").is_empty());
}

/// A route whose path is a constant the file does not declare is not
/// skipped: it is read under the constant's name, which no row matches.
#[test]
fn the_route_scan_names_a_path_it_cannot_read() {
    assert_eq!(
        declared_routes(".route(ELSEWHERE, get(read))"),
        vec![(
            "ELSEWHERE (a constant this file does not declare)".to_string(),
            vec!["GET"]
        )]
    );
}

// ---------------------------------------------------------------------------
// A key of a deactivated end user
// ---------------------------------------------------------------------------

/// A key bound to an end user stops being a credential when the user is
/// deactivated, as it does when the key is revoked: on every route of the
/// edition's application the two answer alike. Asked live, both of them, so
/// the comparison holds whatever a route answers a dead key. The control is
/// the matrix's key that stands: the shard has routes that tell it from a
/// revoked one, so "alike" is not "every key answers alike".
pub(crate) async fn a_deactivated_users_key_answers_as_a_revoked_key(pool: PgPool, shard: usize) {
    const BOUND_USER: i32 = 3;
    let world = seed_world(&pool).await;
    common::seed_end_user(&pool, BOUND_USER, TENANT).await;
    common::add_direct_membership(&pool, BOUND_USER, GROUP, TENANT).await;
    let bound = common::seed_api_key(&pool, TENANT, GROUP, Some(BOUND_USER), "matrix-user").await;
    sqlx::query("UPDATE end_users SET is_active = false WHERE id = $1")
        .bind(BOUND_USER)
        .execute(&pool)
        .await
        .expect("deactivate the end user");
    async fn status(app: &Router, route: &Route, key: &str) -> u16 {
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            app.clone()
                .oneshot(request(route, Carry::XApiKey(key.to_string()))),
        )
        .await
        .unwrap_or_else(|_| panic!("{} did not answer", route.name()))
        .expect("router")
        .status()
        .as_u16()
    }

    let mut differs = Vec::new();
    let mut told_apart = 0;
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, _)| i % SHARDS == shard)
    {
        let app = common::edition_app(pool.clone());
        let revoked = status(&app, route, &world.revoked_api_key).await;
        let deactivated = status(&app, route, &bound).await;
        if deactivated != revoked {
            differs.push(format!(
                "{}: a revoked key {revoked}, a deactivated user's key {deactivated}",
                route.name()
            ));
        }
        if status(&app, route, &world.api_key).await != revoked {
            told_apart += 1;
        }
    }
    assert!(
        differs.is_empty(),
        "a key of a deactivated end user is served where a revoked key is refused:\n{}",
        differs.join("\n")
    );
    assert!(
        told_apart >= 3,
        "only {told_apart} routes of shard {shard} tell a key that stands from a revoked one: \
         the comparison proves nothing"
    );
}

macro_rules! deactivated_user_shards {
    ($($name:ident = $shard:expr),+ $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            a_deactivated_users_key_answers_as_a_revoked_key(pool, $shard).await;
        }
    )+};
}

deactivated_user_shards!(
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_0 = 0,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_1 = 1,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_2 = 2,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_3 = 3,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_4 = 4,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_5 = 5,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_6 = 6,
    a_deactivated_users_key_answers_as_a_revoked_key_everywhere_7 = 7,
);

// ---------------------------------------------------------------------------
// A shared key acts for its own tenant
// ---------------------------------------------------------------------------
//
// A shared (`global`-scope) API key is a tenant's own: a tenant administrator
// mints it, bound to one of the tenant's resource groups. It used to
// authenticate for whichever tenant `X-Tenant-ID` named, and later for every
// tenant the operator had listed. Now it acts for its own tenant only: the
// list bounds the platform service key and is about no other. The rule is the key lookup's (`auth::authenticate_request`), so it
// holds on every route: asked here on all of them.

/// Another tenant's shared key, bound to a group of that tenant.
async fn seed_foreign_shared_key(pool: &PgPool) -> String {
    common::seed_resource_group(pool, "rg-matrix-foreign", OTHER_TENANT).await;
    common::seed_shared_group_api_key(pool, OTHER_TENANT, "rg-matrix-foreign", "matrix-foreign")
        .await
}

/// Routes that act for no one tenant (`service_auth::require_service_principal`
/// with no tenant: the audit chains, the evidence service, the control
/// plane's approval decision, what it asks for when it deletes a tenant,
/// which may not be there any more). The request's `X-Tenant-ID` is not what a key
/// is held to there; the route admits the platform service key and an
/// administrator, and answers every tenant's key 403.
const SYSTEM_SCOPED_MOUNTS: &[&str] = &[
    "/v1/audit/",
    "/v1/evidence/",
    "/v1/internal/approvals/",
    "/v1/internal/tenant-data/",
];

/// And the health probes: without a credential they answer the status; a
/// credential asks for the detail, which the platform service key or a
/// system administrator gets (`routes::gateway::health`), every tenant's
/// key 403.
const SYSTEM_SCOPED_PATHS: &[&str] = &["/health", "/healthz"];

fn system_scoped(route: &str) -> bool {
    route.split(' ').nth(1).is_some_and(|p| {
        SYSTEM_SCOPED_MOUNTS
            .iter()
            .any(|mount| p.starts_with(mount))
            || SYSTEM_SCOPED_PATHS.contains(&p)
    })
}

async fn key_status(app: &Router, route: &Route, key: &str) -> u16 {
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        app.clone()
            .oneshot(request(route, Carry::XApiKey(key.to_string()))),
    )
    .await
    .unwrap_or_else(|_| panic!("{} did not answer", route.name()))
    .expect("router")
    .status()
    .as_u16()
}

/// With no allow-list, with a list that names some other tenant and with one
/// that names B, a shared key of tenant A that names tenant B is no
/// credential of B: on every route it answers what a revoked key answers. The control is the
/// matrix's own key: the shard has routes that tell it from a revoked one.
pub(crate) async fn a_foreign_shared_key_answers_as_a_revoked_key(
    pool: PgPool,
    shard: usize,
    allow_list: Option<Vec<String>>,
) {
    assert!(
        brutor_gateway_core::services::auth::configure_global_key_allowed_targets(
            allow_list.clone()
        ),
        "the allow-list was already fixed in this process"
    );
    let world = seed_world(&pool).await;
    let foreign = seed_foreign_shared_key(&pool).await;

    let mut differs = Vec::new();
    let mut told_apart = 0;
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, _)| i % SHARDS == shard)
    {
        let app = common::edition_app(pool.clone());
        let revoked = key_status(&app, route, &world.revoked_api_key).await;
        let got = key_status(&app, route, &foreign).await;
        let own = key_status(&app, route, &world.api_key).await;
        if system_scoped(&route.name()) {
            // No tenant is named to the key lookup here, so the key is its
            // own tenant's key, and it is refused as every key that is not
            // the platform's is: this tenant's own key gets the same 403.
            // (Or the route answers everyone alike: the AAC profile is off.)
            if (got, own) != (403, 403) && got != revoked {
                differs.push(format!(
                    "{}: a system-scoped route answers another tenant's shared key {got} and \
                     this tenant's key {own} (403 for both)",
                    route.name()
                ));
            }
        } else if got != revoked {
            differs.push(format!(
                "{}: a revoked key {revoked}, another tenant's shared key {got}",
                route.name()
            ));
        }
        if own != revoked {
            told_apart += 1;
        }
    }
    assert!(
        differs.is_empty(),
        "allow-list {allow_list:?}: another tenant's shared key is a credential of this tenant \
         on {} routes:\n{}",
        differs.len(),
        differs.join("\n")
    );
    assert!(
        told_apart >= 3,
        "only {told_apart} routes of shard {shard} tell a key that stands from a revoked one: \
         the comparison proves nothing"
    );
}

macro_rules! foreign_shared_key_shards {
    ($($none:ident, $other:ident = $shard:expr),+ $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $none(pool: PgPool) {
            a_foreign_shared_key_answers_as_a_revoked_key(pool, $shard, None).await;
        }
        /// A list that does not name the tenant asked for changes nothing.
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $other(pool: PgPool) {
            a_foreign_shared_key_answers_as_a_revoked_key(
                pool,
                $shard,
                Some(vec!["some-third-tenant".to_string()]),
            )
            .await;
        }
    )+};
}

foreign_shared_key_shards!(
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_0,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_0 = 0,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_1,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_1 = 1,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_2,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_2 = 2,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_3,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_3 = 3,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_4,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_4 = 4,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_5,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_5 = 5,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_6,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_6 = 6,
    with_no_allow_list_a_foreign_shared_key_is_refused_everywhere_7,
    with_another_tenant_listed_a_foreign_shared_key_is_refused_everywhere_7 = 7,
);

macro_rules! listed_tenant_shards {
    ($($name:ident = $shard:expr),+ $(,)?) => {$(
        /// Naming the tenant on the list changes nothing either: the list
        /// bounds the platform service key and admits no tenant's key. (It
        /// admitted every tenant's shared key to a listed tenant.)
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            a_foreign_shared_key_answers_as_a_revoked_key(
                pool,
                $shard,
                Some(vec![TENANT.to_string()]),
            )
            .await;
        }
    )+};
}

listed_tenant_shards!(
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_0 = 0,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_1 = 1,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_2 = 2,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_3 = 3,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_4 = 4,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_5 = 5,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_6 = 6,
    with_the_tenant_listed_a_foreign_shared_key_is_refused_everywhere_7 = 7,
);

/// The platform service key is not a tenant's shared key: the control plane
/// seeds it and no tenant administrator can mint one. It serves every tenant
/// (health checks, the KB uploader, the control plane's routes) with no list,
/// as before; a configured list bounds it, and it alone.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_platform_service_key_acts_for_any_tenant_with_no_list(pool: PgPool) {
    use brutor_gateway_core::services::auth::{
        authenticate_request, configure_global_key_allowed_targets,
    };
    assert!(configure_global_key_allowed_targets(None));
    seed_world(&pool).await;
    let platform = common::seed_key(&pool, OTHER_TENANT, None, true, "matrix-platform").await;
    let state = common::build_test_state(pool.clone());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-api-key", platform.parse().expect("header"));
    let ctx = authenticate_request(
        &headers,
        TENANT,
        &pool,
        &state.credential_verifiers,
        &crate::common::caller(None),
        true,
    )
    .await
    .expect("the platform key acts for the tenant named");
    assert!(ctx.api_key_is_platform);
    assert_eq!(ctx.tenant_id, TENANT);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_configured_list_bounds_the_platform_service_key_too(pool: PgPool) {
    use brutor_gateway_core::services::auth::{
        authenticate_request, configure_global_key_allowed_targets,
    };
    const LISTED: &str = "tenant-matrix-listed";
    assert!(configure_global_key_allowed_targets(Some(vec![
        LISTED.to_string()
    ])));
    seed_world(&pool).await;
    common::seed_tenant(&pool, LISTED).await;
    let platform = common::seed_key(&pool, OTHER_TENANT, None, true, "matrix-platform").await;
    let state = common::build_test_state(pool.clone());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-api-key", platform.parse().expect("header"));
    for (tenant, stands) in [(TENANT, false), (OTHER_TENANT, true), (LISTED, true)] {
        let got = authenticate_request(
            &headers,
            tenant,
            &pool,
            &state.credential_verifiers,
            &crate::common::caller(None),
            true,
        )
        .await;
        assert_eq!(got.is_ok(), stands, "tenant {tenant}");
    }
}

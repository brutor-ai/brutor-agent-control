// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # A2A (Agent-to-Agent) Proxy — Inbound, Outbound, and Discovery
//!
//! This module exposes three endpoints that together make Brutor a
//! participant in the A2A ecosystem:
//!
//! ## `POST /v1/proxy/a2a/outbound` — Outbound invocation
//!
//! The local authenticated caller asks us to invoke a capability on a
//! *remote* agent. The proxy authenticates the caller, enforces the
//! caller's resource-group A2A governance (which restrictively
//! inherits the root-group's tenant ceiling), mints or forks a signed
//! delegation chain, and issues the HTTP call.
//!
//! ## `POST /v1/proxy/a2a/inbound` — Inbound invocation
//!
//! A *remote* agent asks us to run a capability on *their* behalf.
//! The proxy authenticates them (API key / OAuth), verifies any
//! supplied delegation chain, looks up the capability's handler
//! binding (see `agent_card_capabilities.handler_type`), and
//! dispatches. The one handler it runs is a skill (`skill`:
//! `skill_orchestrator::execute_skill` with `handler_ref` as the skill name
//! or id). A call to a capability no handler runs (`noop`, the default of a
//! new card, no handler type, any other type) is refused with `400`
//! `UNSUPPORTED_OPERATION`, as an A2A v1 message is, once every gate has
//! judged it and before anything runs or stays counted.
//!
//! The inbound route writes a proxy_log row with `proxy_type='a2a'`
//! and `proxy_subtype='inbound'` so Mission Control can distinguish
//! the two directions when reconstructing a delegation graph.
//!
//! ## `GET /.well-known/agent-card/{tenant_id}/{card_name}.json`
//!
//! Unauthenticated discovery. Returns the verbatim `card_json` plus
//! the current Ed25519 signature block (if the card is
//! tenant-signed), so external verifiers can resolve the card
//! without needing API credentials. Disabled / revoked / feature-
//! flag-off tenants return 404 to avoid leaking existence.
//!
//! ## Delegation chain
//!
//! The HMAC-signed `x-brutor-delegation-*` headers are the
//! anti-spoofing primitive. A rogue downstream can at most forward
//! the chain it was given; it cannot forge a chain that claims a
//! lower depth or a different root, because the tenant key never
//! leaves the gateway.
//!
//! Authentication
//! ==============
//! - `/v1/proxy/a2a/outbound` and `/v1/proxy/a2a/inbound`: API Key,
//!   Gateway JWT, or OAuth; `features.a2a` must not be explicitly
//!   `false`.
//! - `/.well-known/agent-card/*`: public. No auth, no tenant header.

use crate::services::strict_json::StrictJson;
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use reqwest::header::{HeaderName as ReqHeaderName, HeaderValue as ReqHeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use ulid::Ulid;

use crate::constants;
use crate::middleware::tenant::TenantContext;
use crate::models::auth::AuthContext;
use crate::models::proxy::SkillExecuteRequest;
use crate::routes::route_helpers;
use crate::services::a2a_delegation::{DelegationError, TraceContinuity};
use crate::services::a2a_v1::card_trust;
use crate::services::a2a_v1::errors::{A2aError, A2aErrorKind};
use crate::services::a2a_v1::guardrail as a2a_guardrail;
use crate::services::run_controls::RunScope;
use crate::services::skill_orchestrator::{self, SkillError};
use crate::services::url_params::Path;
use crate::services::{SharedState, a2a_governance, agent_approval, auth, proxy_logger};

// Handler type constants — kept in sync with the Python
// `agent_card_capability.HANDLER_TYPE_*` module constants.
pub const HANDLER_TYPE_SKILL: &str = "skill";

// Proxy subtype values for proxy_logs.proxy_subtype — distinguishes
// inbound vs outbound steps in Mission Control queries.
pub const PROXY_SUBTYPE_INBOUND: &str = "inbound";
pub const PROXY_SUBTYPE_OUTBOUND: &str = "outbound";

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/outbound", post(outbound))
        .route("/inbound", post(inbound))
}

/// Public unauthenticated discovery. Mounted by `main.rs` at the root
/// `/.well-known/agent-card/{tenant_id}/{card_name}.json` path so
/// external agents can resolve cards without any credentials.
///
/// Also mounts the tenant JWK Set at
/// `/.well-known/a2a-jwks/{tenant_id}` (RFC 7517) so verifiers can
/// resolve the `kid` on an Agent Card signature to the signing public
/// key without hitting the admin API.
pub fn discovery_router() -> Router<SharedState> {
    // axum 0.8 forbids path segments that mix a parameter with a literal
    // suffix (e.g. `{card_name}.json`), so the discovery path ends on the
    // card name alone. Brokers still get `application/json` back via the
    // Content-Type header, which is what standard A2A discovery checks.
    Router::new()
        .route(
            "/.well-known/agent-card/{tenant_id}/{card_name}",
            get(discover_card),
        )
        .route("/.well-known/a2a-jwks/{tenant_id}", get(discover_jwks))
}

// ---------------------------------------------------------------------------
// Request / response shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct A2AOutboundRequest {
    /// The gateway's internal ID of the target Agent Card.
    /// (Not the card's `id` field — the DB primary key.)
    pub target_card_id: String,
    /// Dotted A2A capability name, e.g. `billing.refund`. Must match
    /// one of the capabilities advertised on the card.
    pub capability: String,
    /// The A2A message body forwarded verbatim to the remote agent.
    pub message: Value,
}

// ---------------------------------------------------------------------------
// DB rows — scoped to this route; we don't expose them elsewhere.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
struct AgentCardRow {
    pub id: String,
    #[allow(dead_code)]
    pub tenant_id: String,
    pub name: String,
    pub card_json: Value,
    pub trust_tier: String,
    pub enabled: bool,
    pub revoked_at: Option<brutor_time::UtcDateTime>,
    /// The card's effective rule for an unsigned card (`card_trust`).
    pub require_signed: bool,
    /// Tenant-wide A2A limits — served from the card cache so the
    /// quota/delegation checks below never re-SELECT the row.
    pub tenant_limits: Option<Value>,
    /// The card's own A2A policy, judged with the caller's group chain
    /// (`services::a2a_governance`).
    pub tenant_governance: Option<Value>,
    /// The agent identity serving the card: the principal a delegation to
    /// it is bound to.
    pub serving_agent_id: Option<String>,
    /// The declared price of a task created at the card.
    pub task_pricing: std::sync::Arc<crate::services::tool_pricing::CompiledTaskPricing>,
    /// The card is a trusted source of run facts.
    pub trusted_fact_source: bool,
    /// The public keys (a JWK Set) the agent signs its outcome basis with.
    pub outcome_signing_jwks: Option<Value>,
    /// Where the agent is hosted (`agent_cards.region`), the residency
    /// check's input. Never read from the card body.
    pub region: Option<String>,
}

/// Discovery row: the card body, and the document a signed card is
/// published as (`signed_card_json`, its JWS `signatures[]` included), which
/// a partner verifies with the tenant's JWK Set
/// (`/.well-known/a2a-jwks/{tenant_id}`).
#[derive(Debug, Clone, sqlx::FromRow)]
struct AgentCardDiscoveryRow {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub version: String,
    pub card_json: Value,
    pub signed_card_json: Option<Value>,
    /// A partner card that carries its own signatures, exactly as received:
    /// published byte for byte.
    pub received_card: Option<std::sync::Arc<[u8]>>,
    pub require_signed: bool,
    pub trust_tier: String,
    pub enabled: bool,
    pub revoked_at: Option<brutor_time::UtcDateTime>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct AgentCardCapabilityRow {
    pub id: String,
    pub capability_name: String,
    pub enabled: bool,
    pub timeout_secs: Option<i32>,
    /// The capability's own hourly rate (`usage::a2a_capability_dims`).
    pub rate_limit_per_hour: Option<i32>,
    pub data_classification: Option<Value>,
    pub handler_type: Option<String>,
    pub handler_ref: Option<String>,
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/v1/proxy/a2a/outbound",
    tag = "A2A",
    summary = "Outbound A2A invocation",
    description = "Invoke a capability on a remote A2A agent, enforcing tenant outbound \
                   policy and signing the delegation chain.",
    request_body = A2AOutboundRequest,
    responses(
        (status = 200, description = "Remote agent response (relayed)"),
        (status = 400, description = "Malformed request or card"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Blocked by outbound policy"),
        (status = 404, description = "Agent card or capability not found"),
        (status = 502, description = "Remote agent returned an error"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn outbound(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    StrictJson(request): StrictJson<A2AOutboundRequest>,
) -> Response {
    let start = Instant::now();
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let correlation_id = route_helpers::extract_correlation_id(&headers);

    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }

    // The run this hop belongs to, resolved now that the caller is
    // authenticated and judged: a verified delegation chain, a run handle,
    // an asserted run id, or a new root. A handle issued to another caller
    // is refused here.
    let run = match crate::services::run_identity::resolve(&state, &auth_ctx, &headers, &tenant_id)
        .await
    {
        Ok(run) => run,
        Err(refused) => {
            return refused
                .respond(error_response(refused.status(), &refused.message()))
                .await;
        }
    };
    // Every governed response of this hop carries its run, opened in the
    // caller's group (known once it is resolved below).
    let mut acting_group_id: Option<String> = auth_ctx.bound_group_id().map(str::to_owned);
    let mut response = async {

    // 1. Tenant feature gate: `features.a2a` must not be explicitly false.
    //    Missing entry or missing `features` column = enabled-by-default,
    //    matching the Python tenant `is_feature_enabled()` semantics.
    match check_a2a_enabled(&state, &tenant_id).await {
        Ok(true) => {}
        Ok(false) => {
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                None,
                None,
                StatusCode::FORBIDDEN,
                "A2A feature is disabled for this tenant",
            )
            .await;
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.outbound: feature gate query failed");
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                None,
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Feature gate lookup failed",
            )
            .await;
        }
    }

    // 2. Load the agent card.
    let card = match load_agent_card(&state, &tenant_id, &request.target_card_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&request.target_card_id),
                None,
                StatusCode::NOT_FOUND,
                "Agent card not found",
            )
            .await;
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.outbound: card lookup failed");
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&request.target_card_id),
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Card lookup failed",
            )
            .await;
        }
    };

    if !card.enabled {
        return log_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            None,
            StatusCode::FORBIDDEN,
            "Agent card is disabled",
        )
        .await;
    }
    if let Some(refused) = card_trust::refusal(
        &card.trust_tier,
        card.revoked_at.is_some(),
        card.require_signed,
    ) {
        return log_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            None,
            StatusCode::FORBIDDEN,
            refused.message(),
        )
        .await;
    }

    // 2b. The run this call belongs to (resolved above), before either
    // authorization plane, because both need it: the run-scoped controls
    // below refuse a run that is over budget or aborted (for agent and
    // non-agent callers alike), and an approval hold raised by the agent
    // plane must name its run so the ledger and the run clock can see the
    // time spent waiting on a person.
    let chain_key = crate::services::run_identity::chain_signing_key(&state, &tenant_id);
    let current_step_task_id = run.current_task_id;
    let chain_verified = run.continuity() == crate::services::run_identity::Continuity::Chain;

    // Replay guard: a verified inbound chain must also be FRESH. The parent
    // ULID's embedded (signed) timestamp bounds how old a captured header set
    // may be — a stale chain is a replay. Cross-tenant replay is already
    // blocked by the per-tenant key; this bounds same-tenant replay to the
    // freshness window instead of forever.
    if chain_verified {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Err(e) = run.chain.check_fresh(
            now_ms,
            crate::services::a2a_delegation::delegation_max_age_secs(),
            crate::services::a2a_delegation::DELEGATION_FRESHNESS_LEEWAY_SECS,
        ) {
            let msg = e.to_string();
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                None,
                StatusCode::FORBIDDEN,
                &msg,
            )
            .await;
        }
    }

    // This step's own graph-tree IDs. The fork below produces the OUTGOING
    // chain's depth (= downstream's depth); for proxy_logs we want THIS
    // step's depth and run: a verified chain's, a handle's, an asserted
    // run's, or a new root's.
    let my_root = run.chain.root_task_id;
    let my_depth = run.depth();
    let (my_parent_ulid, my_actor, my_subject) = if chain_verified {
        (
            Some(run.chain.parent_task_id),
            run.chain.actor_agent_id.clone(),
            run.chain.subject.clone(),
        )
    } else {
        (None, None, None)
    };
    let mut my_ids = StepLogIds::from_step(current_step_task_id, my_parent_ulid, my_root, my_depth)
        .with_principal(my_actor, my_subject);

    // The run the hop is a step of, for the action gate (step 5) and every
    // row of the hop.
    let trace_root_kind = proxy_logger::root_kind_for_auth(&auth_ctx.auth_type, run.is_root_step());
    // A hop that continues a run (its chain or its handle) starts none; any
    // other starts one for its principal if the run is new.
    // The hop can still be refused after the gate admits it (the chain
    // limit at the fork, an unbound target, the outbound guardrails), so
    // its own depth binding is made once every gate has passed, not by the
    // gate's admission: a refused hop never raises its principal's floor.
    let mut run_scope = run.run_scope(trace_root_kind);
    let depth_binding = run_scope.depth_binding.take();
    // The caller's active group — a group-scoped key carries it; the old
    // check read only `resolved_group_id` (the X-Resource-Group header), so a
    // group key's run was never budgeted here.
    let run_group = auth_ctx.active_resource_group();
    // The hop's canonical action, keyed by the card's id.
    let action = crate::services::run_budget::canonical_action(
        crate::services::run_budget::BookingSurface::A2a,
        &card.id,
        None,
    );
    let data_scope_name = format!("{}{}", crate::services::data_scope::surface::A2A, card.name);
    // A message that creates a task at the card is charged the card's task
    // price; one on an existing task is not priceable.
    let task_price = crate::services::a2a_governance::task_price(
        &card.task_pricing,
        &card.card_json,
        crate::services::a2a_governance::message_skill_id(&request.message),
        crate::services::a2a_governance::message_creates_task(&request.message),
    );

    // The caller's resource group (see step 4b for how it is used). Resolved
    // here because the accepted-caller gate below needs it.
    // A lookup that failed is refused as unavailable, never read as "no
    // group" (a caller with no group is refused every card below).
    let target_group = match crate::services::usage::resolve_target_group_checked(
        &state.db, &auth_ctx, &tenant_id,
    )
    .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %tenant_id, "A2A outbound: caller group lookup failed; refusing (fail closed)");
            return log_and_refuse_as(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                None,
                &my_ids,
                StatusCode::SERVICE_UNAVAILABLE,
                constants::proxy_subtype::ENGINE_FAILURE,
                "The caller's resource group cannot be read right now; try again",
            );
        }
    };
    if let Some(group) = &target_group {
        acting_group_id = Some(group.id.clone());
    }
    // Every check below needs the loaded group, so a group that fails to
    // load must refuse here, not read as "no group".
    let group_data = match &target_group {
        Some(g) => match state
            .group_cache
            .try_get_effective_group(&tenant_id, &g.id)
            .await
        {
            Ok(data) => data,
            Err(e) => {
                tracing::error!(error = %e, tenant_id = %tenant_id, group_id = %g.id, "A2A outbound: caller group load failed; refusing (fail closed)");
                return log_and_refuse_as(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    Some(&g.id),
                    &my_ids,
                    StatusCode::FORBIDDEN,
                    constants::proxy_subtype::ENGINE_FAILURE,
                    crate::services::cache::ResourceGroupCache::UNAVAILABLE_MESSAGE,
                );
            }
        },
        None => None,
    };
    let resolved_group_id = target_group.as_ref().map(|g| g.id.clone());

    // Accepted callers. When the card is a shared service
    // that enforces its accepted callers, a caller system it did not list is
    // refused here: before either authorization plane (an unaccepted caller
    // must not even queue an approval) and before anything is sent. The
    // caller is the group this step's row is attributed to — the one the run
    // ledger resolves to the caller's AI System.
    {
        let caller_group = resolved_group_id
            .as_deref()
            .or(auth_ctx.resolved_group_id.as_deref());
        match crate::services::accepted_callers::check(&state, &tenant_id, caller_group, &card.id)
            .await
        {
            crate::services::accepted_callers::Verdict::Refused(r) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    card_id = %card.id,
                    service = %r.service_system_id,
                    caller = ?r.caller_system_id,
                    "A2A outbound refused: caller is not an accepted client of the service",
                );
                return log_and_refuse_as(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    caller_group,
                    &my_ids,
                    StatusCode::FORBIDDEN,
                    r.subtype(),
                    &r.message,
                );
            }
            crate::services::accepted_callers::Verdict::Unavailable(_) => {
                return log_and_refuse_as(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    caller_group,
                    &my_ids,
                    StatusCode::FORBIDDEN,
                    constants::proxy_subtype::ENGINE_FAILURE,
                    crate::services::accepted_callers::UNAVAILABLE_MESSAGE,
                );
            }
            crate::services::accepted_callers::Verdict::Accepted
            | crate::services::accepted_callers::Verdict::NotApplicable => {}
        }
    }

    // The request's approvals: one object for every plane that can ask a
    // person about this call (`agent_approval::RequestApprovals`).
    let approvals = agent_approval::RequestApprovals::from_headers(&headers);

    // 3. Pick the outbound binding. A2A v1.0 cards advertise a
    //    `supported_interfaces[]` array; we prefer the strictest
    //    (JSONRPC 1.0 > HTTP+JSON 1.0 > JSONRPC 0.3 > HTTP+JSON 0.3)
    //    via `pick_interface`. A card that only carries a top-level
    //    `url` field (where a 0.3 card puts it) is addressed there, with
    //    the request in the `{capability, message}` shape.
    let (remote_url, outbound_dialect) = match pick_outbound_target(&card.card_json) {
        Some((url, dialect)) => (url, dialect),
        None => {
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                None,
                StatusCode::BAD_REQUEST,
                "Agent card has no usable URL (missing `supported_interfaces[]` and the A2A 0.3 `url` field)",
            )
            .await;
        }
    };
    // Tenant-configured destination: an IP-literal URL is judged here
    // (hyper never resolves those); hostnames are judged by the policy
    // resolver on the shared client. See services::outbound_policy.
    if let Err(denied) = crate::services::outbound_policy::check_url(&remote_url) {
        tracing::warn!(card_id = %card.id, %denied, "A2A remote refused by outbound policy");
        return log_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            None,
            StatusCode::FORBIDDEN,
            "Remote agent destination is refused by the outbound policy",
        )
        .await;
    }

    // 4. Load the capability row (source of truth for data_classification
    //    + per-capability timeout overrides). The card_json also carries
    //    capabilities but we trust the denormalised row because
    //    sync_capabilities() rebuilds it on every card upsert.
    let capability = match load_capability(&state, &tenant_id, &card.id, &request.capability).await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                None,
                StatusCode::NOT_FOUND,
                "Capability not found on this agent card",
            )
            .await;
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.outbound: capability lookup failed");
            return log_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Capability lookup failed",
            )
            .await;
        }
    };

    if !capability.enabled {
        return log_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            None,
            StatusCode::FORBIDDEN,
            "Capability is disabled",
        )
        .await;
    }

    // 4b. Resolve caller's resource group + per-group A2A policy.
    // The cache returns:
    //   * effective_agent_card_ids — cards the group (direct + inherited)
    //     is allowed to invoke. Used here for access-control.
    //   * effective_a2a_limits — the chain's A2A limits, merged
    //     restrictively; a2a_governance_levels — each level's own A2A
    //     policy document, judged at step 5.
    // Agent cards are denied by default: the card must be bound to the
    // caller's group or to an ancestor it inherits from. A caller with no
    // group, or a group with no card binding, reaches no card.
    // (`target_group` / `group_data` / `resolved_group_id` are resolved
    // above, before the accepted-caller gate, which needs the caller's group.)
    let card_bound = group_data
        .as_ref()
        .is_some_and(|gd| gd.effective_agent_card_ids.contains(&card.id));
    if !card_bound {
        return log_and_fail_scoped(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            StatusCode::FORBIDDEN,
            "Agent card is not bound to the caller's resource group",
        )
        .await;
    }

    // 5. The A2A policy of the caller's group chain (the tenant's roots for
    //    a caller with no group) and of the card: the one evaluation every
    //    A2A route uses (`services::a2a_governance`). A refusal ends the
    //    call; `approval_required` holds it for a person.
    let policy = match a2a_governance::policy_for(
        &state.db,
        &tenant_id,
        group_data.as_deref(),
        card.tenant_governance.as_ref(),
    )
    .await
    {
        Ok(policy) => policy,
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %tenant_id, "A2A outbound: policy load failed; refusing (fail closed)");
            return log_and_refuse_as(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                constants::proxy_subtype::ENGINE_FAILURE,
                a2a_governance::UNAVAILABLE_MESSAGE,
            );
        }
    };
    // 5. The action gate (`services::action_gate`): the run's controls, the
    //    caller's own plane (an agent's `a2a_call` grants for this card, or,
    //    for any other caller, its AI System's autonomy) with the A2A policy
    //    of the caller's group chain and of the card, the run's data scope on
    //    the message, and one hold for everything that asks for a person. The
    //    hop is one action of the run: held from here, kept when the message
    //    leaves for the remote agent, given back if a later check refuses it.
    let scope_conflicts = match target_group.as_ref() {
        Some(tg) => {
            crate::services::data_scope::capture(
                &state.db,
                &tg.tenant_id,
                &run_scope.run_id,
                headers
                    .get(crate::services::data_scope::SCOPE_HEADER)
                    .and_then(|v| v.to_str().ok()),
            )
            .await
        }
        None => Vec::new(),
    };
    let scope_arguments = crate::services::data_scope::a2a_arguments(&request.message);
    // The policy attachments judge the hop as relayed.
    let attachment_arguments = serde_json::json!({"message": request.message});
    // The approval of this hop is for this message.
    let approval_subject = a2a_governance::approval_subject(
        &state.encryption,
        &card.id,
        Some(&request.capability),
        &request.message,
    );
    let action_name = crate::services::run_budget::display_action(
        crate::services::run_budget::BookingSurface::A2a,
        &card.name,
        None,
    );
    // The skill activation the call presents (the header).
    let presented = crate::services::skill_activation::presented(None, None, Some(&headers));
    let outcome = {
        use crate::services::action_gate::{
            self, Access, GateInput, GateOutcome, GateSurface, GrantAsk, HoldSpec, Judged, Pass,
            ScopeAsk,
        };
        match Judged::of(&auth_ctx) {
            Err(e) => GateOutcome::not_judged(e),
            Ok(auth) => {
                action_gate::decide(GateInput {
                    state: &state,
                    auth,
                    activation: &presented,
                    run: Some(&run_scope),
                    step: Some(crate::services::run_controls::StepKind::Action),
                    tenant_id: &tenant_id,
                    group_id: run_group,
                    surface: GateSurface::A2a,
                    price: task_price.step_price(&card.id, &card.name),
                    action: &action,
                    action_name: &action_name,
                    data_scope_name: Some(&data_scope_name),
                    // The message's data, as the data scope reads it.
                    policy_args: scope_arguments.first().copied(),
                    // The message delegates the run's work to the card.
                    delegates: true,
                    // A hop to another agent asks it to act.
                    call_kind: crate::services::autonomy::classify(a2a_governance::ACTION, &[]),
                    grant: Some(GrantAsk {
                        action_type: a2a_governance::ACTION,
                        target: &card.id,
                        server_id: None,
                        // The declared risk classes of the card capability
                        // the call reaches.
                        tool_risk: &crate::services::tool_risk::card_capability(),
                        // A caller that is not an agent is judged by its
                        // group's AI System: delegating work to another agent
                        // is a side-effecting action.
                        autonomy_group: auth_ctx
                            .api_key_group_id
                            .as_deref()
                            .or(auth_ctx.resolved_group_id.as_deref()),
                    }),
                    access: Access::A2aPolicy {
                        policy: &policy,
                        subject: a2a_governance::Subject {
                            direction: a2a_governance::Direction::Outbound {
                                remote_url: &remote_url,
                            },
                            classifications: capability.data_classification.iter().collect(),
                            work: true,
                        },
                    },
                    // No argument policy judges an A2A message.
                    attachment: Some(crate::services::policy_attachments::AttachmentAsk {
                        point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                        arguments: Some(&attachment_arguments),
                        messages: None,
                        model: None,
                        can_transform: true,
                    }),
                    argument: None,
                    scope: target_group.as_ref().map(|tg| ScopeAsk {
                        group_id: &tg.id,
                        arguments: &scope_arguments,
                        conflicts: &scope_conflicts,
                    }),
                    approvals: &approvals,
                    hold: HoldSpec {
                        scope_ref: &card.id,
                        capability_type: a2a_governance::ACTION,
                        capability_name: &card.id,
                        groups: &[],
                        // The approver is shown the message; the token is
                        // bound to it.
                        call_arguments: Some(&approval_subject.shown),
                        binding: Some(&approval_subject.binding),
                        subject: None,
                        run: run_scope.clone(),
                        // The call leaves for a remote agent: no later gate.
                        downstream: None,
                    },
                    extension_hold: None,
                    extension_refusal: None,
                    pass: Pass::Execute,
                    correlation_id: &correlation_id,
                    provenance: crate::services::run_history::Provenance::GatewayObserved,
                    effect: action_gate::GateEffect::Enforce,
                })
                .await
            }
        }
    };
    // dry_run: the would-block of an observed agent is recorded, whatever
    // became of the call.
    if let Some(o) = outcome.shadow() {
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        let mut log = proxy_logger::build_proxy_log(
            constants::proxy::A2A,
            &auth_ctx,
            "POST",
            "/v1/proxy/a2a/outbound",
            None,
            Some(card.id.as_str()),
            200,
            duration_ms,
            true,
            Some(&o.reason),
            &correlation_id,
        );
        proxy_logger::apply_agent_authz_decision(&mut log, o, false);
        log.proxy_subtype = Some(crate::constants::proxy_subtype::AGENT_AUTHZ_SHADOW.to_string());
        state
            .background_writer
            .write_proxy_log(state.db.clone(), log);
    }
    let mut request = request;
    // The dispatched step's event and record: its outcome completes the
    // event on the response path (`Dispatched`).
    let (step, mut dispatched) = {
        use crate::services::action_gate::{ApprovalRefusal, GateOutcome, GateRefusal, GrantRefusal};
        match outcome {
            GateOutcome::Proceed(proceed) => {
                let dispatched = crate::services::action_gate::Dispatched {
                    event: proceed.event,
                    record: proceed.record,
                    delegate: proceed.delegate,
                };
                // The hop relays what the policy attachments passed on.
                if let Some(t) = proceed.transformed_arguments {
                    match a2a_governance::relayed_message(&t, a2a_governance::Version::Legacy) {
                        Ok(m) => {
                            request.message = m;
                            crate::services::policy_attachments::name_transform(
                                &proceed.transformed_by,
                            );
                        }
                        Err(detail) => {
                            let r = crate::services::policy_attachments::inexpressible(
                                &state,
                                crate::services::action_gate::GateSurface::A2a,
                                crate::services::policy_attachments::AttachmentPoint::PreToolCall
                                    .as_str(),
                                "message",
                                detail,
                            );
                            // A refused step of its run: its event is
                            // completed `refused`, and its row takes the id
                            // the event names.
                            my_ids.record =
                                crate::services::policy_attachments::refused_after_gate(
                                    &state,
                                    dispatched,
                                    &r,
                                    &proceed.transformed_by,
                                )
                                .await;
                            return log_attachment_refusal(
                                &state,
                                &auth_ctx,
                                AttachmentRow {
                                    correlation_id: &correlation_id,
                                    start,
                                    card_id: Some(&card.id),
                                    resource_group_id: resolved_group_id.as_deref(),
                                    ids: &my_ids,
                                },
                                None,
                                &r,
                            )
                            .await;
                        }
                    }
                }
                (proceed.admitted, dispatched)
            }
            GateOutcome::Held { hold, record, .. } => {
                // The 428/202 envelope, and the row that records the hold; a
                // hold the agent's grant asked for names the decision.
                let mut log = proxy_logger::build_proxy_log(
                    constants::proxy::A2A,
                    &auth_ctx,
                    "POST",
                    "/v1/proxy/a2a/outbound",
                    None,
                    Some(card.id.as_str()),
                    hold.status.as_u16(),
                    start.elapsed().as_secs_f64() * 1000.0,
                    false,
                    Some("approval_required"),
                    &correlation_id,
                );
                log.proxy_subtype = Some(constants::proxy_subtype::APPROVAL_REQUIRED.to_string());
                log.mcp_capability_name = Some(card.id.clone());
                log.resource_group_id = resolved_group_id
                    .clone()
                    .or_else(|| auth_ctx.resolved_group_id.clone());
                if let Some(o) = hold.grant.as_ref() {
                    proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                }
                record.apply_to_row(&mut log);
                state
                    .background_writer
                    .write_proxy_log(state.db.clone(), log);
                return (hold.status, Json(hold.envelope)).into_response();
            }
            GateOutcome::Refused {
                refusal, record, ..
            } => {
                // Every row of the refused step takes its record (a
                // run-policy refusal carries the same record itself).
                if !matches!(refusal, GateRefusal::RunPolicy(_)) {
                    my_ids.record = record;
                }
                return match refusal {
                    GateRefusal::RunPolicy(r) => {
                        let mut log = build_outbound_log(
                            &auth_ctx,
                            &correlation_id,
                            Some(&card.id),
                            None,
                            run_group,
                            r.refusal.status,
                            start.elapsed().as_secs_f64() * 1000.0,
                            false,
                            Some(&r.refusal.message()),
                            &my_ids,
                            None,
                            None,
                            None,
                        );
                        r.apply_to_row(&mut log);
                        state
                            .background_writer
                            .write_proxy_log(state.db.clone(), log);
                        r.canonical()
                    }
                    GateRefusal::Run(refusal) => log_and_refuse(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        run_group,
                        &my_ids,
                        &refusal,
                    ),
                    GateRefusal::Grants(GrantRefusal::Denied(o)) => log_actor_denial(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        &card.id,
                        &my_ids,
                        ActorDenial::Grants(&o),
                    ),
                    GateRefusal::Grants(GrantRefusal::Autonomy { reason, resolution }) => {
                        log_actor_denial(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            &card.id,
                            &my_ids,
                            ActorDenial::Autonomy(&reason, &resolution),
                        )
                    }
                    GateRefusal::Grants(GrantRefusal::Unavailable) => {
                        log_and_fail(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            None,
                            StatusCode::FORBIDDEN,
                            "agent_authz_unavailable",
                        )
                        .await
                    }
                    GateRefusal::Grants(
                        GrantRefusal::A2aPolicy(reason)
                        | GrantRefusal::CapabilityDisabled { message: reason },
                    ) => {
                        log_and_fail_scoped(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            resolved_group_id.as_deref(),
                            StatusCode::FORBIDDEN,
                            &reason,
                        )
                        .await
                    }
                    GateRefusal::DataScope(r) => log_and_refuse_as(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        target_group.as_ref().map(|g| g.id.as_str()),
                        &my_ids,
                        StatusCode::FORBIDDEN,
                        r.subtype(),
                        &r.message,
                    ),
                    GateRefusal::Approval(ApprovalRefusal::TokenRefused(reason)) => {
                        log_and_refuse_as(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            resolved_group_id.as_deref(),
                            &my_ids,
                            StatusCode::FORBIDDEN,
                            constants::proxy_subtype::APPROVAL_TOKEN_INVALID,
                            &format!("Approval token invalid: {reason}"),
                        )
                    }
                    GateRefusal::Approval(ApprovalRefusal::HoldFailed { .. }) => {
                        log_and_fail_scoped(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            resolved_group_id.as_deref(),
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Failed to create approval request",
                        )
                        .await
                    }
                    // Nothing is behind the outbound route's gates.
                    GateRefusal::Approval(ApprovalRefusal::RefusedLater(refusal)) => {
                        log_and_fail_scoped(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            resolved_group_id.as_deref(),
                            refusal.status,
                            &refusal.message,
                        )
                        .await
                    }
                    GateRefusal::PolicyAttachment(r) => {
                        log_attachment_refusal(
                            &state,
                            &auth_ctx,
                            AttachmentRow {
                                correlation_id: &correlation_id,
                                start,
                                card_id: Some(&card.id),
                                resource_group_id: resolved_group_id.as_deref(),
                                // The refused step's row takes the id its event names.
                                ids: &my_ids,
                            },
                            None,
                            &r,
                        )
                        .await
                    }
                    GateRefusal::ArgumentPolicy(_) | GateRefusal::Identity(_) => {
                        let message = match &refusal {
                            GateRefusal::Identity(e) => e.message().to_string(),
                            _ => "Refused by the action gate".to_string(),
                        };
                        log_and_fail_scoped(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            Some(&card.id),
                            resolved_group_id.as_deref(),
                            StatusCode::FORBIDDEN,
                            &message,
                        )
                        .await
                    }
                };
            }
            // Only a preview pass returns a would-be hold, and only an
            // evaluation an evaluated outcome.
            GateOutcome::WouldHold(_) | GateOutcome::Evaluated(_) => {
                return log_and_fail(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    None,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the action gate returned a preview for a call",
                )
                .await;
            }
        }
    };
    // The step's id and decisions go on every row it writes from here.
    my_ids.record = dispatched.record.clone();

    // 6a. A2A rate limits: the resource group's (the optional
    //     `a2a_global_limits.frequency` and `invocations` blocks, merged
    //     across the ancestor chain by the group cache), the card's
    //     TENANT-WIDE limits (`agent_cards.tenant_limits`, one aggregate
    //     across all groups, off the cached card) and the capability's own
    //     hourly rate. Admitted TOGETHER on the shared counters: a call one
    //     scope refuses spends none of the others' allowance. Returns 429.
    //     Admitted under a hold: a call a later gate refuses (residency, the
    //     semantic policy, the message guardrail) gives back what was
    //     admitted here (the guard's Drop); a dispatched call keeps it.
    let a2a_hold = {
        let mut a2a_hold = crate::services::limits::PendingHold::of(
            crate::services::limits::HoldId::new(&tenant_id, "a2a-rate"),
        );
        let block = crate::services::usage::admit_a2a_limits(
            &state.usage_state,
            crate::services::usage::A2aLimits {
                group: match (group_data.as_ref(), resolved_group_id.as_deref()) {
                    (Some(gd), Some(rg_id)) => Some((rg_id, gd.effective_a2a_limits.as_ref())),
                    _ => None,
                },
                card: Some((
                    tenant_id.as_str(),
                    card.id.as_str(),
                    card.tenant_limits.as_ref(),
                )),
                capability: Some((
                    capability.id.as_str(),
                    capability.capability_name.as_str(),
                    capability.rate_limit_per_hour,
                )),
            },
            Some(&mut a2a_hold),
        )
        .await;
        let a2a_hold = a2a_hold.held().map(|h| state.usage_state.adopt_hold(h));
        if let Some(block) = block {
            tracing::warn!(
                tenant_id = %tenant_id,
                card_id = %card.id,
                scope = %block.scope,
                limit_type = %block.limit_type,
                retry_after_secs = block.retry_after_secs,
                "A2A outbound rate limit exceeded — 429 returned",
            );
            return log_and_fail_scoped(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                crate::services::limits::refusal_status(Some(block.limit_type)),
                &block.message,
            )
            .await;
        }
        // The group's invocation caps and dollar budgets, judged for their
        // alerts against the counters this call was admitted on.
        if let Some(gd) = group_data.as_ref() {
            crate::services::usage::spawn_a2a_alert_evaluation(
                state.db.clone(),
                state.usage_state.clone(),
                tenant_id.to_string(),
                gd.group.clone(),
                gd.effective_a2a_limits.clone(),
                Some(correlation_id.to_string()),
            );
        }
        a2a_hold
    };

    // 6b. Data residency. The outbound call
    //     leaves our tenant for the remote agent at `remote_url`.
    //     The region is the administrator's setting of the card
    //     (`agent_cards.region`), never a member of the card body: a card
    //     the remote agent wrote cannot say where it is hosted. When unset
    //     the region is unspecified — residency::check then applies the
    //     tenant's block_global / specific-region-required rules just like
    //     an MCP server with a NULL region. No profile = not evaluated; the
    //     request proceeds.
    let target_region = card.region.clone();
    let residency_profile =
        crate::services::residency::load_tenant_profile(&state.db, &tenant_id).await;
    if let Some(crate::services::residency::ResidencyDecision::Blocked { reason }) =
        crate::services::residency::check(residency_profile.as_ref(), target_region.as_deref())
    {
        tracing::warn!(
            tenant_id = %tenant_id,
            card_id = %card.id,
            target_region = ?target_region,
            %reason,
            "A2A outbound residency block — refusing 403",
        );
        return log_residency_violation(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            Some(&remote_url),
            resolved_group_id.as_deref(),
            &reason,
            Some(&request.capability),
        );
    }

    // 7. Fork the delegation chain of the run resolved at step 2b: the
    // child is one below this step's effective depth (a verified chain's,
    // a handle's, or the caller's delegated floor, whichever is deeper), in
    // this step's run, whatever the caller presented.
    if matches!(
        run.trace_continuity,
        TraceContinuity::ClientDropped | TraceContinuity::SigFailed
    ) {
        // The caller claimed a chain but it does not verify (no signature,
        // a signature that does not match, a malformed or too deep header
        // set). Refuse rather than silently mint a new root.
        return log_and_fail_with_chain(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &my_ids,
            StatusCode::FORBIDDEN,
            "Inbound delegation chain rejected: it does not verify",
        )
        .await;
    }
    let outgoing_chain = match run.outgoing_chain(current_step_task_id) {
        Ok(c) => c,
        Err(DelegationError::DepthOverflow { depth }) => {
            let msg = format!(
                "Delegation chain exceeds absolute depth cap ({} > {})",
                depth,
                crate::services::a2a_delegation::ABSOLUTE_MAX_DEPTH
            );
            return log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                &msg,
            )
            .await;
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.outbound: fork_child unexpectedly failed");
            return log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Delegation chain construction failed",
            )
            .await;
        }
    };

    // Carry the agent principal on the outgoing chain. `fork_child` already
    // propagates an inbound principal unchanged; only a fresh root (or a
    // principal-less inbound chain) needs this step's actor/subject stamped, and
    // only when the caller is itself an agent. Non-agent A2A traffic stays a
    // legacy (v1) chain with no principal headers.
    let outgoing_chain =
        if auth_ctx.actor_agent_id.is_some() && outgoing_chain.actor_agent_id.is_none() {
            let subject = auth_ctx
                .api_key_user_id
                .map(|u| format!("user:{}", u))
                .or_else(|| {
                    auth_ctx
                        .gateway_user_id
                        .clone()
                        .map(|u| format!("user:{}", u))
                });
            outgoing_chain.with_principal(auth_ctx.actor_agent_id.clone(), subject)
        } else {
            outgoing_chain
        };

    // Policy-level max_depth check (in addition to the hard cap).
    // Evaluated against the DOWNSTREAM step's depth because the rule
    // configures "don't let me fan out past this depth" — if my depth
    // is 5 and I'd push downstream to depth 6 with cap 5, block.
    //
    // Tenant-wide cap lives on the root resource group's
    // `a2a_global_limits.chain.max_delegation_depth` and inherits
    // down via the cache's restrictive-merged effective view. Child
    // groups can only narrow.
    //
    // A per-card override (`resource_group_agent_cards.limits` for the
    // active group) is restrictive-merged on top, so an operator can
    // tighten the delegation cap for one specific card. (Most-restrictive
    // wins — a per-card row can only narrow the group cap, never widen it.)
    let mut effective_a2a_limits: Option<serde_json::Value> = group_data
        .as_ref()
        .and_then(|gd| gd.effective_a2a_limits.clone());
    // Fold the card's TENANT-WIDE default limits (min-wins) — applies regardless
    // of group. Set via Resources → Agents → <card> → Limits. Read off the
    // cached card (≤300s stale on admin edits, like every resource cache).
    if let Some(ref tl) = card.tenant_limits {
        match effective_a2a_limits {
            Some(ref mut base) => crate::services::usage::restrictive_merge(
                base,
                tl,
                crate::services::usage::LimitFamily::A2a,
            ),
            None => effective_a2a_limits = Some(tl.clone()),
        }
    }
    if let Some(ref rg_id) = resolved_group_id {
        let per_card: Option<(Option<serde_json::Value>,)> = match sqlx::query_as(
            "SELECT limits FROM resource_group_agent_cards \
             WHERE resource_group_id = $1 AND agent_card_id = $2",
        )
        .bind(rg_id)
        .bind(&card.id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(row) => row,
            // An unreadable per-card cap is not an absent one (fail closed):
            // it may be the tighter delegation depth.
            Err(e) => {
                tracing::error!(error = %e, card_id = %card.id, "per-card A2A limits unreadable; refusing");
                return log_and_fail_with_chain(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    resolved_group_id.as_deref(),
                    &my_ids,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Refused: this agent's delegation limits cannot be read right now",
                )
                .await;
            }
        };
        if let Some((Some(card_limits),)) = per_card {
            match effective_a2a_limits {
                Some(ref mut base) => crate::services::usage::restrictive_merge(
                    base,
                    &card_limits,
                    crate::services::usage::LimitFamily::A2a,
                ),
                None => effective_a2a_limits = Some(card_limits),
            }
        }
    }
    let effective_cap = group_max_delegation_depth(effective_a2a_limits.as_ref());
    if let Some(max) = effective_cap
        && i64::from(run.forwarded_depth()) > i64::from(max) {
            let msg = format!(
                "A2A max_delegation_depth {} exceeded (chain depth {}){}",
                max,
                run.forwarded_depth(),
                crate::services::run_identity::depth_source_note(run.depth_source())
            );
            return log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                &msg,
            )
            .await;
        }

    // The delegate this message leaves for is bound to the run at the
    // forwarded depth, so it acts there even if it never sends the chain:
    // its principal is the agent identity serving the card. A card served
    // by no identity cannot be bound; under a depth limit (the group's or
    // card's chain limit, the system's run depth ceiling, or a grant of the
    // caller's that caps the depth) the delegation is refused, since its
    // delegate could otherwise act as a root.
    let serving = crate::services::run_identity::serving_principal(card.serving_agent_id.as_deref());
    if serving.is_none() {
        let grant_caps_depth = match auth_ctx.actor_agent_id.as_deref() {
            Some(agent) => match crate::services::agent_authz::grants_cap_depth(
                &state.db,
                &tenant_id,
                agent,
                "a2a_call",
            )
            .await
            {
                Ok(capped) => capped,
                Err(e) => {
                    tracing::error!(error = %e, card_id = %card.id, "the caller's depth grants cannot be read; refusing (fail closed)");
                    return log_and_fail_with_chain(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        resolved_group_id.as_deref(),
                        &my_ids,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Refused: this agent's delegation limits cannot be read right now",
                    )
                    .await;
                }
            },
            None => false,
        };
        let limit_in_force =
            effective_cap.is_some() || step.run_caps().max_depth.is_some() || grant_caps_depth;
        if let Err(refusal) = crate::services::run_identity::bind_delegation_target(
            &state,
            &tenant_id,
            &run,
            &card.name,
            None,
            limit_in_force,
        )
        .await
        {
            let envelope = log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                refusal.status(),
                &refusal.message(),
            )
            .await;
            return crate::services::refusal_envelope::respond(&refusal.refusal(), envelope).await;
        }
    }

    // 8. Issue the outbound call.
    //
    //    For v1.0 targets we:
    //      * POST to `{base}/message:send` (the v1.0 HTTP path suffix
    //        mandated by section 3.6.1 of the A2A specification for the `SendMessage` method).
    //      * Set `A2A-Version: 1.0` so the receiving gateway can route
    //        through its v1.0 dispatcher without path sniffing.
    //      * Advertise the delegation extension via `A2A-Extensions`,
    //        matching the extension URI the card publishes.
    //      * Wrap the caller's `message` in a `SendMessageRequest`
    //        envelope. If the caller already supplied the full v1.0
    //        envelope (with `message`/`configuration` top-level
    //        fields) we pass it through verbatim.
    //
    //    For 0.3 targets the body is `{capability, message}`: the form
    //    this gateway's own inbound A2A route takes.
    let timeout_secs = capability.timeout_secs.filter(|t| *t > 0).unwrap_or(30) as u64;
    let final_url = compose_outbound_url(&remote_url, outbound_dialect);
    // Of the caller's headers the delegate receives only the A2A
    // allow-list (the trace context, the language): never its cookie, its
    // credential, the CSRF header, forwarding headers or Brutor's own. The
    // gateway's own headers follow.
    let mut req_builder = state
        .http_client(crate::services::tenant_networks::Purpose::A2a)
        .post(&final_url)
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .headers(crate::services::proxy_headers::caller_headers_for_upstream(
            crate::services::proxy_headers::Surface::A2a,
            &headers,
        ))
        .header(
            constants::headers::X_CORRELATION_ID,
            correlation_id.as_str(),
        )
        .header("content-type", "application/json");
    if outbound_dialect == OutboundDialect::V1 {
        req_builder = req_builder
            .header(
                crate::services::a2a_v1::version::HEADER_A2A_VERSION,
                crate::services::a2a_v1::version::VERSION_V1_0,
            )
            .header(
                "a2a-extensions",
                crate::services::a2a_v1::BRUTOR_DELEGATION_EXTENSION_URI,
            );
    }

    // Issued for the delegate: the agent identity serving the card, the
    // principal its own calls back to a gateway present. A card served by no
    // identity gets a chain issued for nobody (correlation only), which no
    // gateway trusts from anyone; the peer's copy is never valid for another
    // principal, nor after it expires.
    let peer_issue = crate::services::a2a_delegation::Issue::now(serving.as_deref());
    for (name, value) in chain_key
        .as_ref()
        .map(|key| outgoing_chain.to_header_pairs(key, &peer_issue))
        .unwrap_or_default()
    {
        if let (Ok(n), Ok(v)) = (
            ReqHeaderName::from_bytes(name.as_bytes()),
            ReqHeaderValue::from_str(&value),
        ) {
            req_builder = req_builder.header(n, v);
        }
    }

    // The hop's replies are judged by the policy attachments as relayed.
    let attachment_scope = if state.policy_attachments.asks() {
        crate::services::policy_attachments::StepScope::of(
            &state,
            crate::services::policy_attachments::StepAsk {
                tenant_id: &tenant_id,
                group_id: run_group,
                auth: &auth_ctx,
                run: Some(&run_scope),
                surface: crate::services::action_gate::GateSurface::A2a,
                point: crate::services::policy_attachments::AttachmentPoint::PreToolCall,
                action: &action,
                arguments: Some(&serde_json::json!({"message": request.message})),
                messages: None,
                model: None,
                effect: crate::services::action_gate::GateEffect::Enforce,
            },
        )
        .await
    } else {
        None
    };
    let mut outbound_body =
        build_outbound_body(outbound_dialect, &request.capability, &request.message);

    // Guardrails on outbound A2A. Scan the payload before
    // we sign and send, so tenant data leaving the platform is
    // checked against the same policies the LLM and MCP surfaces use.
    // The Agent Card's bound user/group resolves the same selectors,
    // so a single tenant-wide policy covers all four surfaces. On
    // block we return a v1.0 PolicyBlocked structured error to the
    // *local* caller (the Brutor-hosted agent that initiated the
    // delegation) — the peer agent never sees the request. On
    // Redacted we splice the rewritten text back into the outbound
    // JSON before signing + sending, so the peer agent receives the
    // redacted version, not the original PII.
    let outbound_text = a2a_guardrail::extract_outbound_text(&outbound_body);

    // Semantic Governance Policy on the a2a_outbound surface — the marquee
    // "agents may not send PII to external peers" case. Shadow logs a
    // would-block and proceeds; enforce+block returns a 403 to the local
    // caller (the peer never sees the request).
    {
        use crate::services::semantic_policy::{self, PolicyContext, PolicyDecision};
        if let Ok(policies) = state
            .semantic_policy_cache
            .get_policies(&tenant_id, resolved_group_id.as_deref(), &state.db)
            .await
            && !policies.is_empty() {
                let ctx = PolicyContext {
                    surface: "a2a_outbound".to_string(),
                    actor_agent_id: auth_ctx.actor_agent_id.clone(),
                    action_type: Some("a2a_call".to_string()),
                    target: Some(card.id.clone()),
                    subject: auth_ctx.gateway_user_id.clone(),
                };
                // The judge's call is a step of this call's run: a child
                // of this step, as the chain forked for the peer above is.
                let judge_chain = Some(outgoing_chain.clone());
                let auth_headers = crate::routes::llm_helpers::judge_self_call_headers_for_child(
                    &state,
                    &headers,
                    &run,
                    judge_chain.as_ref(),
                );
                let outcome = semantic_policy::evaluate(
                    &state.semantic_policy_cache,
                    &state.db,
                    &tenant_id,
                    &policies,
                    &outbound_text,
                    &ctx,
                    state.semantic_policy_judge.as_ref(),
                    &auth_headers,
                    state.config.judge_model.as_deref(),
                )
                .await;
                let write_sgp = |policy_id: &str, blocked: bool, reason: &str| {
                    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
                    let mut log = proxy_logger::build_proxy_log(
                        constants::proxy::A2A,
                        &auth_ctx,
                        "POST",
                        "/v1/proxy/a2a/outbound",
                        None,
                        Some(card.id.as_str()),
                        if blocked { 403 } else { 200 },
                        duration_ms,
                        !blocked,
                        Some(reason),
                        &correlation_id,
                    );
                    log.root_task_id = my_ids.root_task_id.clone();
                    log.current_task_id = my_ids.current_task_id.clone();
                    log.parent_task_id = my_ids.parent_task_id.clone();
                    log.delegation_depth = my_ids.depth;
                    log.resource_group_id = resolved_group_id.clone();
                    proxy_logger::apply_semantic_policy_decision(&mut log, policy_id, blocked);
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                };
                for (pid, reason) in &outcome.shadow_hits {
                    write_sgp(pid, false, reason);
                }
                if outcome.decision == PolicyDecision::Block {
                    let pid = outcome.matched_policy_id.clone().unwrap_or_default();
                    let reason = outcome.reason.clone().unwrap_or_default();
                    write_sgp(&pid, true, &reason);
                    return error_response(
                        StatusCode::FORBIDDEN,
                        &format!("semantic_policy_blocked: {reason}"),
                    );
                }
            }
    }

    match a2a_guardrail::check(
        &state,
        &auth_ctx,
        &tenant_id,
        &outbound_text,
        "a2a_outbound",
    )
    .await
    {
        Err(err) => {
            let req_body = serde_json::to_string(&outbound_body).ok();
            return log_guardrail_block(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                Some(final_url.as_str()),
                resolved_group_id.as_deref(),
                &my_ids,
                PROXY_SUBTYPE_OUTBOUND,
                &err,
                None,
                req_body.as_deref(),
                None,
            );
        }
        Ok(a2a_guardrail::CheckResult::Redacted(new_text)) => {
            // A redaction that cannot be written back refuses the
            // delegation: the peer never receives the original.
            if !a2a_guardrail::apply_outbound_redactions(&mut outbound_body, &new_text) {
                let req_body = serde_json::to_string(&outbound_body).ok();
                return log_guardrail_block(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    Some(final_url.as_str()),
                    resolved_group_id.as_deref(),
                    &my_ids,
                    PROXY_SUBTYPE_OUTBOUND,
                    &a2a_guardrail::redaction_unwritable("a2a_outbound"),
                    None,
                    req_body.as_deref(),
                    None,
                );
            }
        }
        Ok(a2a_guardrail::CheckResult::Pass) => {}
    }

    // Every gate has passed: bind the delegate to the run at the forwarded
    // depth before the message leaves (a binding that cannot be written
    // refuses: the delegate would otherwise act as a root).
    if let Some(principal) = serving.as_deref()
        && let Err(refusal) = crate::services::run_identity::bind_delegation_target(
            &state,
            &tenant_id,
            &run,
            &card.name,
            Some(principal),
            true,
        )
        .await
        {
            let envelope = log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                refusal.status(),
                &refusal.message(),
            )
            .await;
            return crate::services::refusal_envelope::respond(&refusal.refusal(), envelope).await;
        }
    // The delegator's skill restrictions follow the delegation: from now on
    // they bind the delegate's steps in this run. A delegate that cannot be
    // named while restrictions bind the delegator is refused (they could
    // not follow it), as is a lineage that cannot be written.
    if let Err(refusal) = crate::services::skill_activation::bind_delegate(
        &state,
        &tenant_id,
        &run.root_task_id(),
        run.principal_ref.as_deref(),
        serving.as_deref(),
    )
    .await
    {
        let envelope = log_and_fail_with_chain(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &my_ids,
            axum::http::StatusCode::from_u16(refusal.status())
                .unwrap_or(axum::http::StatusCode::FORBIDDEN),
            &refusal.message(),
        )
        .await;
        return crate::services::refusal_envelope::respond(&refusal.to_refusal(), envelope).await;
    }
    // Every gate has passed: the hop binds its principal at the depth its
    // verified chain presented (a binding that cannot be written refuses).
    if let Err(refusal) = crate::services::run_identity::bind_admitted_step(
        &state,
        &tenant_id,
        depth_binding.as_ref(),
    )
    .await
    {
        let envelope = log_and_fail_with_chain(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &my_ids,
            refusal.status(),
            &refusal.message(),
        )
        .await;
        return crate::services::refusal_envelope::respond(&refusal.refusal(), envelope).await;
    }
    // Every gate has passed; the message leaves for the
    // remote agent now. For a two-phase system the `planned` record is
    // sealed before the outcome row (off the request path).
    crate::services::evidence::planned::dispatching(
        &state.db,
        &tenant_id,
        resolved_group_id.as_deref(),
        constants::proxy::A2A,
        "a2a:message",
        my_ids.root_task_id.clone(),
    );
    // The message leaves: the run's action stays counted, and its task
    // price is settled on the remote agent's answer.
    let (step_hold, mut task_charge) = step.split();
    if let Some(hold) = step_hold {
        hold.commit().await;
    }
    task_charge.dispatched();
    if let Some(event) = dispatched.event.as_mut() {
        event.mark_sent();
    }
    if let Some(delegate) = dispatched.delegate.as_mut() {
        delegate.mark_sent();
    }
    if let Some(hold) = a2a_hold {
        hold.commit().await;
    }

    let upstream = match req_builder
        .json(&outbound_body)
        .send()
        .await
        .map_err(crate::services::outbound_policy::told)
    {
        Ok(r) => r,
        Err(e) => {
            // Downstream failure — WARN per error-taxonomy memory, not ERROR.
            tracing::warn!(
                error = %e,
                remote_url = %remote_url,
                card_id = %card.id,
                "a2a.outbound: upstream agent request failed"
            );
            my_ids.price = task_charge
                .answered(crate::services::tool_pricing::Answer::Error)
                .await;
            fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
            return log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::BAD_GATEWAY,
                &format!("Remote agent request failed: {}", e),
            )
            .await;
        }
    };

    let status = upstream.status();
    // The gateway's clock for the delegate's basis: the reply's headers
    // are in.
    let received_at = crate::services::outcome_basis::truncate_to_micros(brutor_time::UtcDateTime::now());
    // The delegate's outcome, if it sent it as a header (sync), with
    // every basis and signature line of the same reply. Read before the
    // body consumes the response.
    let header_outcome = upstream
        .headers()
        .get(crate::services::run_outcome::OUTCOME_ID_HEADER)
        .and_then(crate::services::run_outcome::stored_from_header);
    let header_lines = |name: &str| -> Vec<Vec<u8>> {
        upstream
            .headers()
            .get_all(name)
            .iter()
            .map(|v| v.as_bytes().to_vec())
            .collect()
    };
    let header_basis = crate::services::outcome_basis::ReportedBasis::Header {
        basis: header_lines(crate::services::run_outcome::OUTCOME_BASIS_HEADER),
        signature: header_lines(crate::services::run_outcome::OUTCOME_BASIS_SIGNATURE_HEADER),
    };
    let body_bytes = match upstream.bytes().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "a2a.outbound: upstream body read failed");
            my_ids.price = task_charge
                .answered(crate::services::tool_pricing::Answer::Error)
                .await;
            fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
            return log_and_fail_with_chain(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::BAD_GATEWAY,
                "Remote agent response body read failed",
            )
            .await;
        }
    };

    // The remote agent answered: the task price is settled on how.
    my_ids.price = task_charge
        .answered(crate::services::a2a_governance::task_answer(
            status.as_u16(),
            &body_bytes,
        ))
        .await;

    // OUTPUT guardrails on the peer's RESPONSE coming back into
    // our tenant. Surface is `a2a_inbound` (data ENTERING the tenant).
    // A JSON reply is guarded as one document; an SSE (streamed) reply
    // event by event, each event's text judged and a redaction written
    // into the event it came from ([`guard_hop_reply`]). Any other body
    // (binary artifacts) is relayed unchanged, matching the text-oriented
    // guardrail contract. On block we refuse the response to the local
    // caller (the peer's output, not one event of it, never reaches them).
    let mut relay_bytes = body_bytes;
    // The policy attachments judge the reply first; the output guardrails
    // judge what they let through.
    if attachment_scope.is_some() {
        let refused = match judge_hop_reply(
            &state,
            attachment_scope.as_ref(),
            status.is_success(),
            &relay_bytes,
        )
        .await
        {
            Ok(Some(judged)) => {
                relay_bytes = judged;
                None
            }
            Ok(None) => None,
            Err(r) => Some(r),
        };
        if let Some(r) = refused {
            return log_attachment_refusal(
                &state,
                &auth_ctx,
                AttachmentRow {
                    correlation_id: &correlation_id,
                    start,
                    card_id: Some(&card.id),
                    resource_group_id: resolved_group_id.as_deref(),
                    ids: &my_ids,
                },
                Some(final_url.as_str()),
                &r,
            )
            .await;
        }
    }
    match guard_hop_reply(&state, &auth_ctx, &tenant_id, &relay_bytes).await {
        ReplyGuard::Unchanged => {}
        ReplyGuard::Rewritten(bytes) => relay_bytes = bytes,
        ReplyGuard::Refused { error, text } => {
            tracing::warn!(
                tenant_id = %tenant_id,
                card_id = %card.id,
                "a2a.outbound: peer response blocked by output guardrail",
            );
            fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
            let req_body = serde_json::to_string(&outbound_body).ok();
            return log_guardrail_block(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                Some(final_url.as_str()),
                resolved_group_id.as_deref(),
                &my_ids,
                PROXY_SUBTYPE_OUTBOUND,
                &error,
                None,
                req_body.as_deref(),
                text.as_deref(),
            );
        }
    }

    // Judge the delegate's outcome against the DELEGATE's
    // active contract and hand the checked pair to the caller in both
    // carriers (headers below, final-Task metadata here), so the caller
    // branches on the gateway's verdict, never on the delegate's word.
    // The basis is read from the carrier the outcome id came from: the
    // header id with the header lines, else the metadata id with the basis
    // of the same metadata object.
    let reported = match header_outcome {
        Some(id) => Some(ReportedOutcome {
            id,
            basis: header_basis,
        }),
        None => crate::services::a2a_task_state::reported_outcome_from_reply(&relay_bytes).map(
            |m| ReportedOutcome {
                id: m.id,
                basis: crate::services::outcome_basis::ReportedBasis::Metadata {
                    basis: m.basis,
                    signature: m.signature,
                },
            },
        ),
    };
    let delegate_outcome = judge_delegate_outcome(
        &state,
        &tenant_id,
        &card.id,
        card.outcome_signing_jwks.as_ref(),
        reported,
        received_at,
    )
    .await;
    if let Some(b) =
        crate::services::a2a_task_state::annotate_reply(&relay_bytes, &delegate_outcome.checked())
    {
        relay_bytes = Bytes::from(b);
    }

    // The step's outcome before its reply: the task state the caller is
    // about to receive (or parked until the task's terminal state), with
    // the terminal Task's facts from a trusted card.
    // A delegation through a declared shared service completes its delegate
    // event in the same script, with the call-time verdict on what the
    // delegate reported (never anything the caller sent).
    let card_source = crate::services::run_facts::TrustedSource::from_card(card.trusted_fact_source);
    let reported = crate::services::run_history::Reported {
        outcome_id: delegate_outcome.outcome.outcome_id.as_deref(),
        outcome_conformance: delegate_outcome.outcome.conformance,
        basis_conformance: delegate_outcome.basis.as_ref().and_then(|b| b.conformance),
        basis: delegate_outcome.basis.as_ref().and_then(|b| b.stored.as_ref()),
    };
    let (completed, delegate_record) = crate::services::run_history::complete_a2a_delegated(
        &state,
        dispatched.event.take(),
        dispatched.delegate.as_mut().map(|d| (d, reported)),
        &tenant_id,
        &relay_bytes,
        card_source.as_ref(),
    )
    .await;
    // An earlier step of a task this reply completed rides on this row.
    my_ids.record.run_events.extend(completed);
    my_ids.record.delegate_event = delegate_record;

    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    let success = status.is_success();

    // Stringify the bodies for the proxy_logs row. The outbound body
    // is a serde_json::Value built above; serialize once and reuse.
    // The response body is raw bytes — try as UTF-8, fall back to a
    // marker so the row still records *something* useful for non-text
    // payloads (rare for A2A, but possible for embedded artifacts).
    let request_body_str = serde_json::to_string(&outbound_body).ok();
    let response_body_str = std::str::from_utf8(&relay_bytes)
        .ok()
        .map(str::to_owned)
        .or_else(|| Some(format!("<{} bytes of non-utf8 body>", relay_bytes.len())));

    let mut log = build_outbound_log(
        &auth_ctx,
        &correlation_id,
        Some(&card.id),
        Some(&remote_url),
        resolved_group_id.as_deref(),
        status.as_u16(),
        duration_ms,
        success,
        if success {
            None
        } else {
            Some("remote agent returned non-2xx")
        },
        &my_ids,
        Some(&request.capability),
        request_body_str.as_deref(),
        response_body_str.as_deref(),
    );
    // The task state the caller is about to receive,
    // decided once from the relayed bytes (JSON-RPC, v1/REST or a stream's
    // final status). The single source for run segments and boundary
    // metrics; the stored body may later be pruned by retention.
    log.a2a_task_state = crate::services::a2a_task_state::from_reply(&relay_bytes);
    // This row carries the DELEGATE's reported outcome (the run
    // ledger judges the delegate's segment on it; it is never the caller's
    // run outcome).
    log.outcome_id = delegate_outcome.outcome.outcome_id.clone();
    // The delegate's basis: sealed (record ids and the raw text as keyed
    // hashes, the signature as its verdict), and its clear counterpart
    // outside the chain.
    if let Some(basis) = &delegate_outcome.basis {
        log.outcome_basis = basis.stored.clone();
        log.outcome_basis_clear = basis.clear.clone();
        log.outcome_basis_conformance = basis.conformance.map(str::to_owned);
    }
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);

    // Relay response (post-output-guardrail). Axum status code has the
    // same u16 range.
    let axum_status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response = (axum_status, relay_body(relay_bytes)).into_response();
    set_outcome_headers(response.headers_mut(), &delegate_outcome.checked());
    crate::services::run_policy::stamp_warning(
        response.headers_mut(),
        my_ids.record.warning_header().as_deref(),
    );
    response
    }
    .await;
    crate::services::run_identity::stamp(
        &state,
        response.headers_mut(),
        &run,
        acting_group_id.as_deref(),
    )
    .await;
    response
}

/// What the output guardrails make of a hop's reply ([`guard_hop_reply`]).
enum ReplyGuard {
    /// Relayed as it came.
    Unchanged,
    /// Relayed with the guardrails' redactions written in.
    Rewritten(Bytes),
    /// Refused: the guardrail's error, and the text it judged (for the
    /// audit row; `None` when a redaction could not be written back).
    Refused {
        error: A2aError,
        text: Option<String>,
    },
}

/// Run the output guardrails (surface `a2a_inbound`) on a hop's reply, as
/// the caller will receive it, after the policy attachments: a JSON reply
/// as one document; an SSE stream with every event's data in it, in order
/// (a stream is relayed whole, so each of its events is text the caller
/// receives). A stream is judged in one check over all its events, so a
/// block refuses the whole reply as it refuses a JSON reply, and a
/// redaction is written into the event it came from: a JSON event stays
/// the same kind of JSON event, a text event stays text. A redaction that
/// cannot be written back refuses the reply. Any other body (binary
/// artifacts, a body with no SSE data event) carries no text the guardrails
/// read and is relayed unchanged.
async fn guard_hop_reply(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    body: &[u8],
) -> ReplyGuard {
    use crate::services::a2a_task_state::SseReply;
    // One JSON document; or the events of a stream, each as JSON when it
    // is, as its text otherwise.
    let (mut document, stream) = if let Ok(v) = serde_json::from_slice::<Value>(body) {
        (v, None)
    } else {
        let Some(stream) = SseReply::parse(body) else {
            return ReplyGuard::Unchanged;
        };
        let events = stream.events();
        if events.is_empty() {
            return ReplyGuard::Unchanged;
        }
        let mut indexes = Vec::with_capacity(events.len());
        let mut values = Vec::with_capacity(events.len());
        for (index, data) in events {
            let json = serde_json::from_str::<Value>(&data).ok();
            indexes.push((index, json.is_some()));
            values.push(json.unwrap_or(Value::String(data)));
        }
        (Value::Array(values), Some((stream, indexes)))
    };
    let text = a2a_guardrail::extract_outbound_text(&document);
    let redacted =
        match a2a_guardrail::check_output(state, auth_ctx, tenant_id, &text, "a2a_inbound").await {
            Err(error) => {
                return ReplyGuard::Refused {
                    error,
                    text: Some(text),
                };
            }
            Ok(a2a_guardrail::CheckResult::Pass) => return ReplyGuard::Unchanged,
            Ok(a2a_guardrail::CheckResult::Redacted(redacted)) => redacted,
        };
    let original = document.clone();
    let unwritable = || ReplyGuard::Refused {
        error: a2a_guardrail::redaction_unwritable("a2a_inbound"),
        text: None,
    };
    // The caller never receives the original of a redaction that cannot
    // be written back.
    if !a2a_guardrail::apply_outbound_redactions(&mut document, &redacted) {
        return unwritable();
    }
    let Some((mut stream, indexes)) = stream else {
        return ReplyGuard::Rewritten(Bytes::from(
            serde_json::to_vec(&document).unwrap_or_default(),
        ));
    };
    let (Value::Array(written), Value::Array(original)) = (document, original) else {
        return unwritable();
    };
    for (((index, is_json), event), before) in indexes.into_iter().zip(written).zip(original) {
        if event == before {
            continue;
        }
        let set = match (is_json, &event) {
            (true, _) => stream.set(index, &event),
            (false, Value::String(text)) => stream.set_text(index, text),
            (false, _) => None,
        };
        if set.is_none() {
            return unwritable();
        }
    }
    ReplyGuard::Rewritten(Bytes::from(stream.into_bytes()))
}

/// Judge a hop's reply by the policy attachments, as the caller will
/// receive it: one JSON event, or every event of an SSE stream, in order
/// (a stream is relayed whole, so each of its events is an event the caller
/// receives). `Ok(None)`: relayed as it came; `Ok(Some(bytes))`: relayed with
/// the transformed events written in place; `Err`: refused. A reply that is
/// neither, a stream with no event or with an event that is not JSON cannot
/// be judged and is refused (fail closed).
async fn judge_hop_reply(
    state: &SharedState,
    scope: Option<&crate::services::policy_attachments::StepScope>,
    answered: bool,
    body: &[u8],
) -> Result<Option<Bytes>, crate::services::policy_attachments::AttachmentRefusal> {
    use crate::services::a2a_task_state::SseReply;
    use crate::services::policy_attachments::AttachmentRefusal;
    if let Ok(event) = serde_json::from_slice::<Value>(body) {
        return Ok(judge_hop_event(state, scope, answered, &event)
            .await?
            .map(|v| Bytes::from(serde_json::to_vec(&v).unwrap_or_default())));
    }
    let mut stream = SseReply::parse(body).ok_or_else(AttachmentRefusal::unavailable)?;
    let events = stream.events();
    if events.is_empty() {
        return Err(AttachmentRefusal::unavailable());
    }
    let mut changed = false;
    for (index, data) in events {
        let event =
            serde_json::from_str::<Value>(&data).map_err(|_| AttachmentRefusal::unavailable())?;
        if let Some(v) = judge_hop_event(state, scope, answered, &event).await? {
            stream
                .set(index, &v)
                .ok_or_else(AttachmentRefusal::unavailable)?;
            changed = true;
        }
    }
    Ok(changed.then(|| Bytes::from(stream.into_bytes())))
}

/// Judge one reply event of a hop ([`judge_hop_reply`]): `Ok(Some(event))`
/// is the transform to relay in its place, of the same kind of event.
async fn judge_hop_event(
    state: &SharedState,
    scope: Option<&crate::services::policy_attachments::StepScope>,
    answered: bool,
    event: &Value,
) -> Result<Option<Value>, crate::services::policy_attachments::AttachmentRefusal> {
    use crate::services::policy_attachments::{self, ResponseJudgement, ResponsePoint};
    match policy_attachments::judge_response(
        state,
        scope,
        ResponsePoint::PostToolCall,
        event,
        !answered || event.get("error").is_some(),
    )
    .await
    {
        ResponseJudgement::Unchanged => Ok(None),
        ResponseJudgement::Refused(r) => Err(r),
        ResponseJudgement::Transformed(v) => {
            match a2a_governance::check_relayed_event(event, &v, a2a_governance::Version::Legacy) {
                Ok(()) => Ok(Some(v)),
                Err(detail) => Err(policy_attachments::inexpressible(
                    state,
                    crate::services::action_gate::GateSurface::A2a,
                    ResponsePoint::PostToolCall.as_str(),
                    "reply event",
                    detail,
                )),
            }
        }
    }
}

/// What a delegate reported with its reply: the outcome id and the basis
/// in the same carrier.
pub(crate) struct ReportedOutcome {
    pub id: String,
    pub basis: crate::services::outcome_basis::ReportedBasis,
}

/// The gateway's verdict on a delegate's report.
pub(crate) struct DelegateVerdict {
    pub outcome: crate::services::run_outcome::Judgement,
    /// `None` when no outcome was reported (the basis is not read).
    pub basis: Option<crate::services::outcome_basis::SealedBasis>,
}

impl DelegateVerdict {
    /// What the caller is handed, in headers and metadata alike.
    pub fn checked(&self) -> crate::services::a2a_task_state::CheckedOutcome<'_> {
        crate::services::a2a_task_state::CheckedOutcome {
            outcome_id: self.outcome.outcome_id.as_deref(),
            conformance: self.outcome.conformance,
            basis: self.basis.as_ref().and_then(|b| b.caller_text.as_deref()),
            basis_conformance: self.basis.as_ref().and_then(|b| b.conformance),
        }
    }
}

/// The delegate's reported outcome, judged against the
/// delegate's ACTIVE contract, and the basis it reported with it. The
/// delegate is the AI System a declared `shared_service` edge names for the
/// card (the resolver the accepted-caller gate uses). A card no edge names
/// is no AI System: it has no catalogue, so whatever it reports is
/// `undeclared`.
///
/// Fail-closed toward the caller: if the delegate or its contract cannot be
/// read, the outcome is judged with NO catalogue (`undeclared`, or
/// `unreported` when nothing was reported) — never `declared` on a guess,
/// and the basis is then not judged. The basis is judged only for a
/// `declared` outcome; its signature is verified against the card's
/// registered keys `jwks` whatever the catalogue. The record-id key is read
/// only when a basis value was received; when it cannot be had the basis
/// is `invalid` (`record_key_unavailable`). The request is never failed,
/// delayed or changed in status over the label or the basis; the run
/// ledger re-judges the segment at finalize.
pub(crate) async fn judge_delegate_outcome(
    state: &SharedState,
    tenant_id: &str,
    card_id: &str,
    jwks: Option<&Value>,
    reported: Option<ReportedOutcome>,
    received_at: brutor_time::UtcDateTime,
) -> DelegateVerdict {
    use crate::services::{outcome_basis, record_id, run_outcome};
    let reported_id = reported.as_ref().map(|r| r.id.as_str());
    let catalogue = delegate_catalogue(state, tenant_id, card_id).await;
    let outcome = run_outcome::judge(reported_id, catalogue.as_ref());
    let Some(reported) = reported else {
        return DelegateVerdict {
            outcome,
            basis: None,
        };
    };
    let parsed = outcome_basis::parse(&reported.basis, &reported.id, jwks, received_at);
    let judgement = match (
        outcome.conformance,
        &catalogue,
        outcome.outcome_id.as_deref(),
    ) {
        (run_outcome::conformance::DECLARED, Some(c), Some(id)) => {
            outcome_basis::judge(parsed, c.basis_for(id))
        }
        _ => outcome_basis::unjudged(parsed),
    };
    let key = if judgement.needs_key() {
        let keys = record_id::keys(state);
        let key = record_id::RecordIdKeys::current(&keys, tenant_id, received_at.unix_seconds());
        if let Err(why) = &key {
            tracing::warn!(
                card_id,
                "a2a.outbound: the record-id key is unavailable; the basis is recorded unsealable"
            );
            record_id::record_key_unavailable(state, tenant_id, why);
        }
        Some(key)
    } else {
        None
    };
    let sealed = match &key {
        Some(Ok(k)) => outcome_basis::seal(&judgement, Ok(k), tenant_id),
        Some(Err(why)) => outcome_basis::seal(&judgement, Err(why), tenant_id),
        None => outcome_basis::resealed(&judgement),
    };
    metrics::counter!(
        "brutor_a2a_outcome_basis_total",
        "conformance" => sealed.conformance.unwrap_or("unjudged")
    )
    .increment(1);
    DelegateVerdict {
        outcome,
        basis: Some(sealed),
    }
}

/// The delegate's catalogue: the `outcomes` of the active contract of the
/// AI System the card serves. `None` when the card serves no AI System, the
/// system has no contract, or either cannot be read (judged without one).
async fn delegate_catalogue(
    state: &SharedState,
    tenant_id: &str,
    card_id: &str,
) -> Option<crate::services::run_outcome::Catalogue> {
    use crate::services::run_outcome::active_contracts;
    let system = match state
        .group_cache
        .card_service_system(tenant_id, card_id)
        .await
    {
        Ok(s) => s?,
        Err(e) => {
            tracing::warn!(error = %e, card_id, "a2a.outbound: delegate unresolvable; outcome judged without a contract");
            metrics::counter!("brutor_a2a_outcome_judge_unavailable_total").increment(1);
            return None;
        }
    };
    match active_contracts(&state.db, tenant_id, std::slice::from_ref(&system)).await {
        Ok(mut m) => m.remove(&system).and_then(|c| c.catalogue),
        Err(e) => {
            tracing::warn!(error = %e, card_id, "a2a.outbound: delegate contract unreadable; outcome judged without a contract");
            metrics::counter!("brutor_a2a_outcome_judge_unavailable_total").increment(1);
            None
        }
    }
}

/// The checked outcome on the response to the caller: the id (an id that
/// cannot be a header value is malformed anyway, so `undeclared`, and left
/// out), the conformance (always), and the basis and its conformance when
/// the gateway has them. A delegate's own basis, basis conformance and
/// signature headers never reach the caller.
pub(crate) fn set_outcome_headers(
    headers: &mut HeaderMap,
    checked: &crate::services::a2a_task_state::CheckedOutcome<'_>,
) {
    use crate::services::run_outcome::{
        OUTCOME_BASIS_CONFORMANCE_HEADER, OUTCOME_BASIS_HEADER, OUTCOME_BASIS_SIGNATURE_HEADER,
        OUTCOME_CONFORMANCE_HEADER, OUTCOME_ID_HEADER,
    };
    for name in [
        OUTCOME_ID_HEADER,
        OUTCOME_CONFORMANCE_HEADER,
        OUTCOME_BASIS_HEADER,
        OUTCOME_BASIS_CONFORMANCE_HEADER,
        OUTCOME_BASIS_SIGNATURE_HEADER,
    ] {
        headers.remove(name);
    }
    let mut put = |name: &'static str, value: Option<&str>| {
        if let Some(v) = value.and_then(|v| axum::http::HeaderValue::from_str(v).ok()) {
            headers.insert(name, v);
        }
    };
    put(OUTCOME_ID_HEADER, checked.outcome_id);
    put(OUTCOME_CONFORMANCE_HEADER, Some(checked.conformance));
    put(OUTCOME_BASIS_HEADER, checked.basis);
    put(OUTCOME_BASIS_CONFORMANCE_HEADER, checked.basis_conformance);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// What an outbound step sends its target.
///
/// Picked from the target card's `supported_interfaces[]` array per
/// the v1.0 priority order (see `a2a_v1::version::pick_interface`). A card
/// with no such array and a top-level `url` (where an A2A 0.3 card puts the
/// agent's endpoint) is addressed at that URL, as a 0.3 interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundDialect {
    /// Target advertises an `HTTP+JSON` or `JSONRPC` interface at
    /// `protocolVersion = "1.0"`. Emit v1.0 envelope + headers.
    V1,
    /// The target advertises a `0.3` interface in `supported_interfaces[]`
    /// (or one whose version is not stated as 1.0), or is a card with only
    /// a top-level `url`. It is sent `{capability, message}` at that URL:
    /// the body this gateway's own inbound route takes
    /// ([`build_outbound_body`]).
    V03,
}

/// Pick the outbound URL + dialect from a card's JSON form.
///
/// Preference order:
///   1. `supported_interfaces[]` → best interface via
///      [`a2a_v1::version::pick_interface`].
///   2. Top-level `url` (an A2A 0.3 card) → 0.3.
///   3. Nothing usable → `None` (the handler surfaces a 400).
pub(crate) fn pick_outbound_target(card_json: &Value) -> Option<(String, OutboundDialect)> {
    if let Some(arr) = card_json
        .get("supportedInterfaces")
        .and_then(|v| v.as_array())
    {
        let ifaces: Vec<crate::services::a2a_v1::AgentInterface> = arr
            .iter()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect();
        if let Some(best) = crate::services::a2a_v1::version::pick_interface(&ifaces) {
            let dialect = match crate::services::a2a_v1::version::ProtocolVersion::from_str(
                &best.protocol_version,
            ) {
                crate::services::a2a_v1::version::ProtocolVersion::V1_0 => OutboundDialect::V1,
                crate::services::a2a_v1::version::ProtocolVersion::V0_3
                | crate::services::a2a_v1::version::ProtocolVersion::Unknown => {
                    OutboundDialect::V03
                }
            };
            return Some((best.url.clone(), dialect));
        }
    }
    if let Some(url) = card_json.get("url").and_then(|v| v.as_str()) {
        return Some((url.to_string(), OutboundDialect::V03));
    }
    None
}

/// Tack the v1.0 `/message:send` suffix onto the picked URL for v1
/// targets. For 0.3 the URL is already the endpoint.
pub(crate) fn compose_outbound_url(base: &str, dialect: OutboundDialect) -> String {
    if dialect != OutboundDialect::V1 {
        return base.to_string();
    }
    // Guard against double-suffixing — operators sometimes register
    // cards where `url` already embeds the method path.
    if base.ends_with("/message:send") || base.contains(":send") {
        return base.to_string();
    }
    let trimmed = base.trim_end_matches('/');
    format!("{trimmed}/message:send")
}

/// Build the outbound request body for the chosen dialect.
///
/// v1.0: `SendMessageRequest { message }` at the top level. The
/// caller may pre-supply that envelope (with `message` /
/// `configuration` already shaped correctly), in which case we pass
/// it through verbatim so advanced callers can set configuration
/// fields like `return_immediately` and `history_length`.
///
/// [`OutboundDialect::V03`]: `{capability, message}`.
pub(crate) fn build_outbound_body(
    dialect: OutboundDialect,
    capability: &str,
    message: &Value,
) -> Value {
    match dialect {
        OutboundDialect::V1 => {
            // If the caller supplied a `message` object at the top
            // level, treat the whole thing as a SendMessageRequest.
            if let Value::Object(obj) = message
                && obj.contains_key("message")
            {
                return Value::Object(obj.clone());
            }
            json!({ "message": message })
        }
        OutboundDialect::V03 => {
            json!({
                "capability": capability,
                "message": message,
            })
        }
    }
}

/// An A2A step that failed at or after its dispatch without a reply to
/// relay (the remote agent unreachable, its answer unreadable or blocked):
/// its event is an `error`, on the step's row.
async fn fail_a2a_step(
    state: &SharedState,
    dispatched: &mut crate::services::action_gate::Dispatched,
    ids: &mut StepLogIds,
) {
    // An outbound delegation's delegate event is final with only its
    // delegation: the delegate reported nothing.
    let (step, delegate) = crate::services::run_history::fail_delegated(
        state,
        dispatched.event.take(),
        dispatched.delegate.as_mut(),
    )
    .await;
    ids.record.run_events.extend(step);
    if delegate.is_some() {
        ids.record.delegate_event = delegate;
    }
}

fn error_response(status: StatusCode, message: &str) -> Response {
    crate::services::error_envelope::canonical_error_response(status, message)
}

fn relay_body(body: Bytes) -> Response {
    // Try to pass through as JSON; fall back to raw bytes if not JSON.
    match serde_json::from_slice::<Value>(&body) {
        Ok(v) => Json(v).into_response(),
        Err(_) => (
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            body,
        )
            .into_response(),
    }
}

/// The tenant's `a2a` switch (`tenant_features`), from the tenant status the
/// tenant layer cached. A tenant that does not exist has it off.
async fn check_a2a_enabled(state: &SharedState, tenant_id: &str) -> Result<bool, sqlx::Error> {
    Ok(crate::services::tenant_features::of(state, tenant_id)
        .await?
        .allows(crate::services::tenant_features::Feature::A2a))
}

/// Loads an agent card by id via the in-memory cache.
///
/// Uses `AgentCardCache` so the request hot path doesn't pay a
/// per-invocation Postgres round-trip for the card row. The cache
/// loads from DB on miss, populates both id-key and name-key entries
/// with the same `Arc`, and respects pub/sub invalidations from the
/// control plane (admin edits to a card are reflected without waiting
/// for the 5-minute TTL).
///
/// A database error is returned: the cache used to swallow it and
/// answer `None`, so an outage read as "no such agent card".
async fn load_agent_card(
    state: &SharedState,
    tenant_id: &str,
    card_id: &str,
) -> Result<Option<AgentCardRow>, sqlx::Error> {
    Ok(state
        .agent_card_cache
        .get_by_id(tenant_id, card_id)
        .await?
        .map(|cached| AgentCardRow {
            id: cached.id.clone(),
            tenant_id: cached.tenant_id.clone(),
            name: cached.name.clone(),
            card_json: cached.card_json.clone(),
            trust_tier: cached.trust_tier.clone(),
            enabled: cached.enabled,
            revoked_at: cached.revoked_at,
            require_signed: cached.require_signed,
            tenant_limits: cached.tenant_limits.clone(),
            tenant_governance: cached.tenant_governance.clone(),
            serving_agent_id: cached.serving_agent_id.clone(),
            task_pricing: cached.task_pricing.clone(),
            trusted_fact_source: cached.trusted_fact_source,
            outcome_signing_jwks: cached.outcome_signing_jwks.clone(),
            region: cached.region.clone(),
        }))
}

/// Looks up a capability on a cached agent card.
///
/// Capabilities are loaded together with the card on cache miss
/// (`AgentCardCache::load_capabilities`), so this is an in-memory
/// `BTreeMap` lookup. The route still expects to be told its
/// `tenant_id` because the lookup needs to materialise the cached
/// card first — `card_id` alone wouldn't be enough to walk back to
/// the cache key, since the cache is tenant-scoped.
async fn load_capability(
    state: &SharedState,
    tenant_id: &str,
    card_id: &str,
    capability_name: &str,
) -> Result<Option<AgentCardCapabilityRow>, sqlx::Error> {
    let card = match state.agent_card_cache.get_by_id(tenant_id, card_id).await? {
        Some(c) => c,
        None => return Ok(None),
    };
    Ok(card
        .capabilities
        .get(capability_name)
        .map(|cap| AgentCardCapabilityRow {
            id: cap.id.clone(),
            capability_name: cap.capability_name.clone(),
            enabled: cap.enabled,
            timeout_secs: cap.timeout_secs,
            rate_limit_per_hour: cap.rate_limit_per_hour,
            data_classification: cap.data_classification.clone(),
            handler_type: cap.handler_type.clone(),
            handler_ref: cap.handler_ref.clone(),
        }))
}

/// Pull `max_delegation_depth` from the effective group A2A limits tree
/// (`{chain: {max_delegation_depth}}`). Returns `None` when the group
/// has no rule — the caller then relies on the tenant-wide rule or
/// the absolute cap alone.
fn group_max_delegation_depth(limits: Option<&Value>) -> Option<i32> {
    limits
        .and_then(|v| v.get("chain"))
        .and_then(|c| c.get("max_delegation_depth"))
        .and_then(|n| n.as_i64())
        .map(|n| n as i32)
}

// ---------------------------------------------------------------------------
// Logging helpers
// ---------------------------------------------------------------------------

/// Graph-tree identifiers for a single A2A step.
///
/// Recorded on every proxy_logs row so Mission Control can reconstruct
/// the delegation graph as an actual tree. `current` is the ULID the
/// gateway minted when it entered this step — the "node id". `parent`
/// is the current_task_id of the step that invoked us, or `None` at
/// the root. `root` is always set for A2A traffic.
#[derive(Debug, Clone, Default)]
struct StepLogIds {
    pub root_task_id: Option<String>,
    pub current_task_id: Option<String>,
    pub parent_task_id: Option<String>,
    pub depth: Option<i32>,
    /// Propagated agent principal lifted off the verified delegation chain, so
    /// the proxy_log shows who originated the chain even on a downstream step.
    pub actor_agent_id: Option<String>,
    /// Propagated subject, encoded `kind:id`.
    pub subject: Option<String>,
    /// The step's declared price columns, once it was dispatched (every row
    /// written after that carries them; none before).
    pub price: crate::services::tool_pricing::PriceColumns,
    /// The step's id, decisions and event (the action gate's record), once
    /// the gate let it through.
    pub record: crate::services::action_gate::StepRecord,
}

impl StepLogIds {
    fn none() -> Self {
        Self::default()
    }

    /// Attach the propagated principal (actor + `kind:id` subject) carried on a
    /// verified inbound delegation chain.
    fn with_principal(mut self, actor: Option<String>, subject: Option<String>) -> Self {
        self.actor_agent_id = actor;
        self.subject = subject;
        self
    }

    /// Build the IDs for a step that is SENDING an outbound call or
    /// ENTERING an inbound call. `current_step` is the ULID minted
    /// locally. `inbound_parent` is the `parent_task_id` lifted off an
    /// incoming delegation-chain header — the ULID of the step that
    /// called us. `root_override` lets the caller explicitly set the
    /// root when there is no inbound chain (at the root step,
    /// `root_task_id == current_step`).
    fn from_step(
        current_step: Ulid,
        inbound_parent: Option<Ulid>,
        root_override: Ulid,
        depth: u32,
    ) -> Self {
        Self {
            root_task_id: Some(root_override.to_string()),
            current_task_id: Some(current_step.to_string()),
            parent_task_id: inbound_parent.map(|p| p.to_string()),
            depth: Some(depth as i32),
            actor_agent_id: None,
            subject: None,
            price: Default::default(),
            record: Default::default(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_proxy_log(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    card_id: Option<&str>,
    target_url: Option<&str>,
    resource_group_id: Option<&str>,
    status_code: u16,
    duration_ms: f64,
    success: bool,
    error: Option<&str>,
    ids: &StepLogIds,
    capability: Option<&str>,
    request_body: Option<&str>,
    response_body: Option<&str>,
) {
    let log = build_outbound_log(
        auth_ctx,
        correlation_id,
        card_id,
        target_url,
        resource_group_id,
        status_code,
        duration_ms,
        success,
        error,
        ids,
        capability,
        request_body,
        response_body,
    );
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

#[allow(clippy::too_many_arguments)]
fn build_outbound_log(
    auth_ctx: &AuthContext,
    correlation_id: &str,
    card_id: Option<&str>,
    target_url: Option<&str>,
    resource_group_id: Option<&str>,
    status_code: u16,
    duration_ms: f64,
    success: bool,
    error: Option<&str>,
    ids: &StepLogIds,
    capability: Option<&str>,
    request_body: Option<&str>,
    response_body: Option<&str>,
) -> crate::models::db::ProxyLogInsert {
    let mut log = proxy_logger::build_proxy_log(
        constants::proxy::A2A,
        auth_ctx,
        "POST",
        "/v1/proxy/a2a/outbound",
        target_url,
        card_id,
        status_code,
        duration_ms,
        success,
        error,
        correlation_id,
    );
    log.proxy_subtype = Some(PROXY_SUBTYPE_OUTBOUND.to_string());
    log.root_task_id = ids.root_task_id.clone();
    log.delegation_depth = ids.depth;
    crate::services::tool_pricing::apply_to_row(&mut log, ids.price);
    ids.record.apply_to_row(&mut log);
    log.current_task_id = ids.current_task_id.clone();
    log.parent_task_id = ids.parent_task_id.clone();
    // A principal propagated on the verified chain takes precedence over the
    // local api-key-derived attribution, so the delegation graph shows who
    // ORIGINATED the chain (and on whose behalf) even on a downstream step.
    if ids.actor_agent_id.is_some() {
        log.actor_agent_id = ids.actor_agent_id.clone();
    }
    if let Some(subject) = ids.subject.as_deref() {
        match subject.split_once(':') {
            Some((kind, id)) => {
                log.subject_kind = Some(kind.to_string());
                log.subject_id = Some(id.to_string());
            }
            None => log.subject_id = Some(subject.to_string()),
        }
    }
    // Capability is the dotted name the caller asked us to invoke
    // (e.g. `hello`, `billing.refund`). Stored on
    // `proxy_logs.mcp_capability_name` — the column is named for its
    // historical first user, but A2A reuses it so the admin UI's
    // unified Capability column works for both proxy types without
    // a schema rename.
    log.mcp_capability_name = capability.map(str::to_owned);
    // Request + response bodies. `body_preview` strips null bytes so
    // PostgreSQL text columns accept the value; size is capped by the
    // DB column / scrubber downstream rather than truncated here.
    log.request_body_preview = request_body.map(proxy_logger::body_preview);
    log.response_body_preview = response_body.map(proxy_logger::body_preview);
    // Mark sizes so the UI's "size" cell shows the real payload, not
    // the metadata-only zero we'd otherwise leave.
    if let Some(rb) = request_body {
        log.request_size_bytes = Some(rb.len() as i32);
    }
    if let Some(rb) = response_body {
        log.response_size_bytes = Some(rb.len() as i32);
    }
    // The proxy_logs row picks up resource_group_id so Mission Control
    // and billing queries can aggregate A2A traffic per group. Falls
    // back to what the auth layer resolved (API-key attribution) when
    // we don't have a concrete group for this call.
    log.resource_group_id = resource_group_id
        .map(str::to_owned)
        .or_else(|| auth_ctx.resolved_group_id.clone());
    log
}

/// [`log_and_fail`] for a run-scoped refusal: the row carries the refusal's
/// subtype so the evidence writer seals the verdict it was (a
/// run-cap or abort refusal is `denied`, not a failed call), and the step's
/// own ids so the refusal lands on the run it stopped.
#[allow(clippy::too_many_arguments)]
fn log_and_refuse(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    refusal: &crate::services::run_controls::RunRefusal,
) -> Response {
    let message = refusal.message();
    let mut log = build_outbound_log(
        auth_ctx,
        correlation_id,
        card_id,
        None,
        resource_group_id,
        refusal.status().as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(&message),
        ids,
        None,
        None,
        None,
    );
    refusal.apply_to_row(&mut log);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    run_refusal_response(refusal)
}

/// The answer to a run refusal: a run-context refusal in the canonical
/// envelope with its code and member, any other the route's error shape.
fn run_refusal_response(refusal: &crate::services::run_controls::RunRefusal) -> Response {
    refusal
        .canonical()
        .unwrap_or_else(|| error_response(refusal.status(), &refusal.message()))
}

/// An outbound refusal a gate decided before the call left: the row carries
/// the gate's subtype (sealed as the verdict it was) and this step's ids (so
/// it lands on the run it stopped, where the ledger reads it as an attempted
/// delegation). Nothing is sent to the remote agent.
#[allow(clippy::too_many_arguments)]
fn log_and_refuse_as(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    status: StatusCode,
    subtype: &str,
    message: &str,
) -> Response {
    let mut log = build_outbound_log(
        auth_ctx,
        correlation_id,
        card_id,
        None,
        resource_group_id,
        status.as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ids,
        None,
        None,
        None,
    );
    log.proxy_subtype = Some(subtype.to_string());
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(status, message)
}

/// Which part of the caller's own plane refused an outbound call.
enum ActorDenial<'a> {
    /// The agent's grants, with the decision.
    Grants(&'a crate::services::agent_authz::Outcome),
    /// The autonomy of the caller's AI System: the reason and the level.
    Autonomy(&'a str, &'a crate::services::autonomy::Resolution),
}

/// An outbound call the caller's own plane refused (an agent's grants, or
/// the autonomy of a caller's AI System): 403, and a row that says which
/// plane refused it and on what decision, on the step it stopped.
fn log_actor_denial(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: &str,
    ids: &StepLogIds,
    denial: ActorDenial<'_>,
) -> Response {
    let message = match denial {
        ActorDenial::Grants(o) => format!("agent_not_authorized: {}", o.reason),
        ActorDenial::Autonomy(reason, _) => format!("autonomy_denied: {reason}"),
    };
    let message = message.as_str();
    let mut log = build_outbound_log(
        auth_ctx,
        correlation_id,
        Some(card_id),
        None,
        auth_ctx.resolved_group_id.as_deref(),
        StatusCode::FORBIDDEN.as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ids,
        None,
        None,
        None,
    );
    match denial {
        ActorDenial::Grants(o) => proxy_logger::apply_agent_authz_decision(&mut log, o, true),
        ActorDenial::Autonomy(_, resolution) => {
            proxy_logger::apply_autonomy(&mut log, resolution, true)
        }
    }
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(StatusCode::FORBIDDEN, message)
}

async fn log_and_fail(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    target_url: Option<&str>,
    status: StatusCode,
    message: &str,
) -> Response {
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    write_proxy_log(
        state,
        auth_ctx,
        correlation_id,
        card_id,
        target_url,
        None,
        status.as_u16(),
        duration_ms,
        false,
        Some(message),
        &StepLogIds::none(),
        None,
        None,
        None,
    );
    error_response(status, message)
}

/// Where a refusal of the policy attachments is recorded: the call's row
/// facts.
struct AttachmentRow<'a> {
    correlation_id: &'a str,
    start: Instant,
    card_id: Option<&'a str>,
    resource_group_id: Option<&'a str>,
    ids: &'a StepLogIds,
}

/// A hop the policy attachments refused (or whose transform the surface
/// cannot carry): the refused row with their code, the refusal with their
/// policy in the header.
async fn log_attachment_refusal(
    state: &SharedState,
    auth_ctx: &AuthContext,
    row: AttachmentRow<'_>,
    target_url: Option<&str>,
    refusal: &crate::services::policy_attachments::AttachmentRefusal,
) -> Response {
    let message = refusal.message();
    let mut log = build_outbound_log(
        auth_ctx,
        row.correlation_id,
        row.card_id,
        target_url,
        row.resource_group_id,
        refusal.status().as_u16(),
        row.start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(&message),
        row.ids,
        None,
        None,
        None,
    );
    refusal.apply_to_row(&mut log);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    refusal
        .respond(error_response(refusal.status(), &message))
        .await
}

/// An inbound task the policy attachments refused (or whose transform the
/// surface cannot carry), recorded and answered as
/// [`log_attachment_refusal`] answers a hop.
async fn log_inbound_attachment_refusal(
    state: &SharedState,
    auth_ctx: &AuthContext,
    row: AttachmentRow<'_>,
    capability: Option<&str>,
    refusal: &crate::services::policy_attachments::AttachmentRefusal,
) -> Response {
    let message = refusal.message();
    let mut log = build_inbound_log(
        auth_ctx,
        row.correlation_id,
        row.card_id,
        row.resource_group_id,
        refusal.status().as_u16(),
        row.start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(&message),
        row.ids,
        capability,
    );
    refusal.apply_to_row(&mut log);
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    refusal
        .respond(error_response(refusal.status(), &message))
        .await
}

#[allow(clippy::too_many_arguments)]
async fn log_and_fail_scoped(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    status: StatusCode,
    message: &str,
) -> Response {
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    write_proxy_log(
        state,
        auth_ctx,
        correlation_id,
        card_id,
        None,
        resource_group_id,
        status.as_u16(),
        duration_ms,
        false,
        Some(message),
        &StepLogIds::none(),
        None,
        None,
        None,
    );
    error_response(status, message)
}

#[allow(clippy::too_many_arguments)]
async fn log_and_fail_with_chain(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    status: StatusCode,
    message: &str,
) -> Response {
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    write_proxy_log(
        state,
        auth_ctx,
        correlation_id,
        card_id,
        None,
        resource_group_id,
        status.as_u16(),
        duration_ms,
        false,
        Some(message),
        ids,
        None,
        None,
        None,
    );
    error_response(status, message)
}

/// Write a single A2A **guardrail-block** row with `guardrail_blocked = true`
/// (or, when the guardrails could not be read, sealed `engine_failure`)
/// (and `pii_detected` when the failing check was PII) then return the block
/// response. Mirrors `log_residency_violation`. Without this, A2A guardrail
/// blocks land with `guardrail_blocked = false` and are invisible to Mission
/// Control's Governance tab, whose "Guardrail Blocks" counter is
/// `count(proxy_logs where guardrail_blocked)` — otherwise fed only by the
/// LLM and MCP surfaces. `direction` is the inbound/outbound proxy_subtype so
/// the row still slots into the delegation graph.
#[allow(clippy::too_many_arguments)]
fn log_guardrail_block(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    target_url: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    direction: &str,
    err: &A2aError,
    capability: Option<&str>,
    request_body: Option<&str>,
    response_body: Option<&str>,
) -> Response {
    let status = err.kind().http_status();
    let message = err.message();
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    let path = if direction == PROXY_SUBTYPE_INBOUND {
        "/v1/proxy/a2a/inbound"
    } else {
        "/v1/proxy/a2a/outbound"
    };
    let mut log = proxy_logger::build_proxy_log(
        constants::proxy::A2A,
        auth_ctx,
        "POST",
        path,
        target_url,
        card_id,
        status.as_u16(),
        duration_ms,
        false,
        Some(message),
        correlation_id,
    );
    log.proxy_subtype = Some(direction.to_string());
    log.root_task_id = ids.root_task_id.clone();
    log.delegation_depth = ids.depth;
    crate::services::tool_pricing::apply_to_row(&mut log, ids.price);
    ids.record.apply_to_row(&mut log);
    log.current_task_id = ids.current_task_id.clone();
    log.parent_task_id = ids.parent_task_id.clone();
    log.mcp_capability_name = capability.map(str::to_owned);
    // Request + response bodies so a blocked A2A step carries the same
    // forensic payload detail as `write_proxy_log` / `log_and_fail`.
    log.request_body_preview = request_body.map(proxy_logger::body_preview);
    log.response_body_preview = response_body.map(proxy_logger::body_preview);
    if let Some(rb) = request_body {
        log.request_size_bytes = Some(rb.len() as i32);
    }
    if let Some(rb) = response_body {
        log.response_size_bytes = Some(rb.len() as i32);
    }
    log.resource_group_id = resource_group_id
        .map(str::to_owned)
        .or_else(|| auth_ctx.resolved_group_id.clone());
    if err.kind().engine_failure() {
        // The guardrails could not be read: no policy decided this, so it is
        // sealed `engine_failure`, not counted as a guardrail block.
        log.proxy_subtype = Some(constants::proxy_subtype::ENGINE_FAILURE.to_string());
    } else {
        log.guardrail_blocked = true;
        // The guardrail error message carries the failing check, e.g. "(check=pii)".
        log.pii_detected = message.contains("check=pii");
    }
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(status, message)
}

/// Write a single `residency_violation` audit row and return the 403.
///
/// Mirrors the MCP/LLM residency-block contract: one proxy_log row
/// stamped `proxy_subtype = residency_violation` +
/// `residency_class = blocked` + the resolved `resource_group_id`, then
/// a `region_not_allowed` 403. Used by both A2A directions so the
/// monthly residency report off `proxy_logs` sees A2A blocks too.
#[allow(clippy::too_many_arguments)]
fn log_residency_violation(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    target_url: Option<&str>,
    resource_group_id: Option<&str>,
    reason: &str,
    capability: Option<&str>,
) -> Response {
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    let mut log = proxy_logger::build_proxy_log(
        constants::proxy::A2A,
        auth_ctx,
        "POST",
        "/v1/proxy/a2a/outbound",
        target_url,
        card_id,
        StatusCode::FORBIDDEN.as_u16(),
        duration_ms,
        false,
        Some(reason),
        correlation_id,
    );
    log.proxy_subtype = Some(crate::constants::proxy_subtype::RESIDENCY_VIOLATION.to_string());
    log.mcp_capability_name = capability.map(str::to_owned);
    log.resource_group_id = resource_group_id
        .map(str::to_owned)
        .or_else(|| auth_ctx.resolved_group_id.clone());
    proxy_logger::apply_residency_audit(
        &mut log,
        &crate::services::residency::ResidencyDecision::Blocked {
            reason: reason.to_string(),
        },
    );
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(
        StatusCode::FORBIDDEN,
        &format!("region_not_allowed: {reason}"),
    )
}

// ===========================================================================
// Public discovery — GET /.well-known/agent-card/{tenant_id}/{card_name}.json
// ===========================================================================

/// Response shape for the public discovery endpoint.
///
/// Brutor-specific wrapper around the v1.0 Agent Card. The wrapper
/// carries registry metadata (stable `id`, `trust_tier`, detected
/// dialect) that the spec doesn't cover — external verifiers that
/// only understand the v1.0 spec body read the `card` field and
/// ignore the wrapper.
///
/// The `card` field is **always** a v1.0-shaped AgentCard (see
/// [`a2a_v1::AgentCard`]). Cards stored in the v0.3 form are
/// translated on-the-fly via [`a2a_v1::translator::translate_v03_to_v1`],
/// so a partner never sees the dialect the gateway happens to have
/// at rest. A signed card is never translated: the tenant's is the
/// document it signed, and an imported partner card that carries its own
/// signatures is the bytes it was received as, byte for byte (whitespace,
/// member order, escapes and number spellings included), so the signatures
/// cover what a verifier is served.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct A2ACardDiscoveryResponse {
    /// Stable ULID — external agents pass this back as `target_card_id`
    /// when invoking capabilities, so they never need to resolve names.
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub version: String,
    pub trust_tier: String,
    /// `"1.0"` if the card was either stored as or translated into v1.0
    /// shape. `"0.3"` if translation was skipped (never surfaces today —
    /// we always translate — but kept in the schema for forward-compat).
    pub a2a_version: String,
    /// The v1.0 Agent Card body. Verifiers consume only this field.
    pub card: Value,
}

#[utoipa::path(
    get,
    path = "/.well-known/agent-card/{tenant_id}/{card_name}",
    tag = "A2A",
    summary = "Public Agent Card discovery",
    description = "Unauthenticated. Returns the verbatim card JSON + signature \
                   block for external verifiers. 404 if the tenant has A2A \
                   disabled, the card is disabled, or the card has been revoked.",
    params(
        ("tenant_id" = String, Path, description = "Tenant ID"),
        ("card_name" = String, Path, description = "Agent card name (unique per tenant)"),
    ),
    responses(
        (status = 200, description = "Agent card document", body = A2ACardDiscoveryResponse),
        (status = 404, description = "Card not available for public discovery"),
    ),
)]
pub(crate) async fn discover_card(
    State(state): State<SharedState>,
    Path((tenant_id, card_name)): Path<(String, String)>,
) -> Response {
    // Feature gate: same 404-on-missing behaviour as the Python admin
    // surface so the presence of a tenant's A2A opt-in is not
    // leaked via differential responses.
    match check_a2a_enabled(&state, &tenant_id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => {
            tracing::error!(error = %e, "a2a.discover: feature gate query failed");
            return not_found();
        }
    }

    let card = match load_discovery_card(&state, &tenant_id, &card_name).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found(),
        Err(e) => {
            tracing::error!(error = %e, "a2a.discover: card lookup failed");
            return not_found();
        }
    };

    if !card.enabled {
        return not_found();
    }
    if card_trust::refusal(
        &card.trust_tier,
        card.revoked_at.is_some(),
        card.require_signed,
    )
    .is_some()
    {
        // A revoked card, or an unsigned one a signature is required
        // for, is never published: it stays in the registry for audit.
        return not_found();
    }

    let identity = DiscoveryIdentity {
        id: card.id.clone(),
        tenant_id: card.tenant_id.clone(),
        name: card.name.clone(),
        version: card.version.clone(),
        trust_tier: card.trust_tier.clone(),
        a2a_version: "1.0",
    };

    // A partner card that carries its own signatures is published exactly
    // as it was received: never translated or given the delegation
    // extension, or the partner's signatures would no longer cover what a
    // verifier is served. The bytes are checked to be exactly one strict
    // A2A v1.0 AgentCard (the control plane admits no other), and the
    // `card` member's value is those bytes, every one of them.
    if let Some(received) = card.received_card.as_deref() {
        return match received_card_text(received) {
            Ok(text) => {
                let Ok(head) = serde_json::to_string(&identity) else {
                    return not_found();
                };
                // `head` is one JSON object; the card is its last member.
                let mut body = String::with_capacity(head.len() + text.len() + 10);
                body.push_str(&head[..head.len() - 1]);
                body.push_str(",\"card\":");
                body.push_str(text);
                body.push('}');
                discovery_response(
                    [(
                        axum::http::header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("application/json"),
                    )],
                    body,
                )
            }
            Err(problem) => {
                tracing::warn!(
                    card_id = %card.id,
                    tenant_id = %card.tenant_id,
                    problem,
                    "a2a.discover: the partner card as received is not exactly one A2A v1.0 AgentCard — not published",
                );
                not_found()
            }
        };
    }

    let published = match published_card(&card.card_json, card.signed_card_json.as_ref()) {
        Ok(v) => v,
        Err(NotPublished::Translation(e)) => {
            tracing::warn!(
                card_id = %card.id,
                tenant_id = %card.tenant_id,
                error = %e,
                "a2a.discover: card translation failed — serving 404 to avoid leaking malformed cards",
            );
            return not_found();
        }
        Err(NotPublished::NotAnAgentCard(e)) => {
            tracing::warn!(
                card_id = %card.id,
                tenant_id = %card.tenant_id,
                error = %e,
                "a2a.discover: the card is not exactly an A2A v1.0 AgentCard — not published",
            );
            return not_found();
        }
    };

    let body = A2ACardDiscoveryResponse {
        id: identity.id,
        tenant_id: identity.tenant_id,
        name: identity.name,
        version: identity.version,
        trust_tier: identity.trust_tier,
        a2a_version: identity.a2a_version.to_string(),
        card: published,
    };
    discovery_response((), Json(body))
}

/// Why a stored card is not published.
#[derive(Debug)]
enum NotPublished {
    /// The stored body is no card the translator reads.
    Translation(crate::services::a2a_v1::translator::TranslateError),
    /// What would be published is not exactly an A2A v1.0 AgentCard.
    NotAnAgentCard(serde_json::Error),
}

/// The card published for a stored body (`card_json`) and the tenant's
/// signed document, if any.
///
/// Translate v0.3 → v1.0 on read. Cards stored in v1.0 shape are
/// deep-cloned and augmented with the Brutor delegation extension
/// (idempotent). Translation failures yield 404 rather than 500 so the
/// discovery surface never tells a partner "we have a card here but it's
/// broken" — they just see "no such card" and move on. A card the tenant
/// signed is published exactly as it was signed: the signed document is the
/// control plane's published form already (v1.0, with the delegation
/// extension), served as signed, never translated or augmented, or the
/// signature would no longer cover what a partner is served.
///
/// What is published is exactly an A2A v1.0 AgentCard: every member at
/// every level is one the specification defines (`deny_unknown_fields`),
/// and `signatures` is an array (never `null`: the control plane stores a
/// card with none without the member). A stored body carrying anything else
/// (a gateway setting such as a skill's handler or a root `region` among
/// them) is never served: the control plane refuses to save one, so a row
/// that holds one was written around it.
fn published_card(card_json: &Value, signed: Option<&Value>) -> Result<Value, NotPublished> {
    let published = match signed {
        Some(signed) => signed.clone(),
        None => crate::services::a2a_v1::translator::translate_v03_to_v1(card_json)
            .map(without_signatures)
            .map_err(NotPublished::Translation)?,
    };
    serde_json::from_value::<crate::services::a2a_v1::AgentCard>(published.clone())
        .map_err(NotPublished::NotAnAgentCard)?;
    Ok(published)
}

/// The registry identity of a discovery response, in the order
/// [`A2ACardDiscoveryResponse`] serialises it, without the card.
#[derive(serde::Serialize)]
struct DiscoveryIdentity {
    id: String,
    tenant_id: String,
    name: String,
    version: String,
    trust_tier: String,
    a2a_version: &'static str,
}

/// A 200 discovery response with its caching and A2A version headers.
fn discovery_response(
    headers: impl axum::response::IntoResponseParts,
    body: impl IntoResponse,
) -> Response {
    (
        StatusCode::OK,
        [
            (axum::http::header::CACHE_CONTROL, "public, max-age=60"),
            (
                axum::http::header::HeaderName::from_static(
                    crate::services::a2a_v1::version::HEADER_A2A_VERSION,
                ),
                crate::services::a2a_v1::version::VERSION_V1_0,
            ),
        ],
        headers,
        body,
    )
        .into_response()
}

/// The text of a partner card as received, when it is exactly one strict
/// A2A v1.0 AgentCard: UTF-8 (no byte order mark), one JSON value with
/// nothing but whitespace around it, no member named twice at any depth
/// (readers that keep the first and the last would read two cards; names
/// are compared exactly, as the control plane compares them), no number out
/// of range, every member one the specification defines. The error says
/// which (never what the card holds).
fn received_card_text(received: &[u8]) -> Result<&str, &'static str> {
    use crate::services::strict_json;

    let text = std::str::from_utf8(received).map_err(|_| "not UTF-8")?;
    let value = strict_json::parse_exact(text.as_bytes()).map_err(|refused| match refused {
        strict_json::Refused::DuplicateKey => "a member named twice",
        strict_json::Refused::Syntax => "not one JSON document",
    })?;
    serde_json::from_value::<crate::services::a2a_v1::AgentCard>(value)
        .map_err(|_| "not a strict A2A v1.0 AgentCard")?;
    Ok(text)
}

/// A card the gateway publishes unsigned carries no signatures: any the
/// stored body still holds (a partner card an administrator edited) cover
/// another document, not this one.
fn without_signatures(mut card: Value) -> Value {
    if let Some(obj) = card.as_object_mut()
        && obj
            .get("signatures")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    {
        obj.remove("signatures");
    }
    card
}

fn not_found() -> Response {
    // Plain JSON 404 — matches the rest of the proxy's error shape.
    (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response()
}

/// Discovery uses the same cache as the invocation paths — the
/// signature columns are part of `CachedAgentCard` so external
/// verifiers benefit from the cache too.
async fn load_discovery_card(
    state: &SharedState,
    tenant_id: &str,
    card_name: &str,
) -> Result<Option<AgentCardDiscoveryRow>, sqlx::Error> {
    Ok(state
        .agent_card_cache
        .get_by_name(tenant_id, card_name)
        .await?
        .map(|cached| AgentCardDiscoveryRow {
            id: cached.id.clone(),
            tenant_id: cached.tenant_id.clone(),
            name: cached.name.clone(),
            version: cached.version.clone(),
            card_json: cached.card_json.clone(),
            signed_card_json: cached.signed_card_json.clone(),
            received_card: cached.received_card.clone(),
            require_signed: cached.require_signed,
            trust_tier: cached.trust_tier.clone(),
            enabled: cached.enabled,
            revoked_at: cached.revoked_at,
        }))
}

// ===========================================================================
// Public JWK Set — GET /.well-known/a2a-jwks/{tenant_id}
// ===========================================================================

#[utoipa::path(
    get,
    path = "/.well-known/a2a-jwks/{tenant_id}",
    tag = "A2A",
    summary = "Public JWK Set for a tenant's Agent Card signatures",
    description = "Unauthenticated. Returns an RFC 7517 JWK Set of the tenant's \
                   Agent Card signing keys (ES256, `kid` = the JWK thumbprint): \
                   the key that signs first, then a staged successor, then each \
                   replaced key until the end of its overlap. A verifier matches \
                   the `kid` in a card signature's JWS protected header.",
    params(
        ("tenant_id" = String, Path, description = "Tenant ID"),
    ),
    responses(
        (status = 200, description = "JWK Set"),
        (status = 404, description = "Tenant unknown, A2A disabled, or no key published"),
    ),
)]
pub(crate) async fn discover_jwks(
    State(state): State<SharedState>,
    Path(tenant_id): Path<String>,
) -> Response {
    // Feature gate first — a disabled tenant's existence is hidden
    // behind a 404 for symmetry with `discover_card`.
    match check_a2a_enabled(&state, &tenant_id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => {
            tracing::error!(error = %e, "a2a.jwks: feature gate query failed");
            return not_found();
        }
    }

    let set = match crate::services::a2a_v1::jwks::tenant_jwk_set(&state.db, &tenant_id).await {
        Ok(Some(set)) => set,
        Ok(None) => return not_found(),
        Err(e) => {
            tracing::error!(error = %e, "a2a.jwks: key lookup failed");
            return not_found();
        }
    };
    (
        StatusCode::OK,
        [
            (axum::http::header::CACHE_CONTROL, "public, max-age=300"),
            // Spec-compliant JWK Sets use `application/jwk-set+json`
            // per RFC 7517 §8.5, but `application/json` is also
            // accepted. We emit both so old parsers and new ones are
            // happy — Axum will set `application/json` from `Json`,
            // and any JWK-aware client checks only the charset.
            (axum::http::header::CONTENT_TYPE, "application/jwk-set+json"),
        ],
        Json(set),
    )
        .into_response()
}

// ===========================================================================
// Inbound — POST /v1/proxy/a2a/inbound
// ===========================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct A2AInboundRequest {
    /// Stable card ID (not name). External callers get this from the
    /// discovery response.
    pub target_card_id: String,
    /// Dotted capability name, e.g. `billing.refund`.
    pub capability: String,
    /// Opaque message body passed to the handler. For `handler_type=skill`
    /// this is mapped into `SkillExecuteRequest.input_params`.
    pub message: Value,
    /// Optional group override for skill dispatch. Ignored by `noop`.
    #[serde(default)]
    pub group_id: Option<String>,
}

#[utoipa::path(
    post,
    path = "/v1/proxy/a2a/inbound",
    tag = "A2A",
    summary = "Inbound A2A invocation",
    description = "Accept a capability invocation from a remote agent and \
                   dispatch it to the configured local handler.",
    request_body = A2AInboundRequest,
    responses(
        (status = 200, description = "Handler result"),
        (status = 202, description = "Handler accepted (async dispatch)"),
        (status = 400, description = "Malformed request"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Blocked by policy or feature flag"),
        (status = 404, description = "Card or capability not found"),
        (status = 501, description = "Handler not configured"),
    ),
    security(("api_key" = []), ("bearer" = []))
)]
pub(crate) async fn inbound(
    State(state): State<SharedState>,
    client_addr: crate::routes::request::Caller,
    headers: HeaderMap,
    tenant: Option<axum::Extension<TenantContext>>,
    StrictJson(mut request): StrictJson<A2AInboundRequest>,
) -> Response {
    let start = Instant::now();
    let tenant_id = match route_helpers::extract_tenant_id(tenant) {
        Ok(t) => t,
        Err(r) => return r.into(),
    };
    let correlation_id = route_helpers::extract_correlation_id(&headers);

    let mut auth_ctx = match auth::authenticate_request(
        &headers,
        &tenant_id,
        &state.db,
        &state.credential_verifiers,
        &client_addr,
        true,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(e) => return error_response(e.status_code(), &e.to_string()),
    };
    if let Err(e) = crate::services::identity_policy::judge_call(&state, &mut auth_ctx).await {
        return crate::services::identity_policy::refusal_response(
            &e,
            error_response(e.status_code(), &e.to_string()),
        )
        .await;
    }

    // The run this task belongs to, resolved now that the caller is
    // authenticated and judged. A handle issued to another caller is
    // refused here.
    let run = match crate::services::run_identity::resolve(&state, &auth_ctx, &headers, &tenant_id)
        .await
    {
        Ok(run) => run,
        Err(refused) => {
            return refused
                .respond(error_response(refused.status(), &refused.message()))
                .await;
        }
    };
    // Every governed response of this task carries its run, opened in the
    // caller's group (known once it is resolved below).
    let mut acting_group_id: Option<String> = auth_ctx.bound_group_id().map(str::to_owned);
    let mut response = async {

    // Feature gate.
    match check_a2a_enabled(&state, &tenant_id).await {
        Ok(true) => {}
        Ok(false) => {
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                None,
                None,
                &StepLogIds::none(),
                StatusCode::FORBIDDEN,
                "A2A feature is disabled for this tenant",
                Some(&request.capability),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.inbound: feature gate query failed");
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                None,
                None,
                &StepLogIds::none(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "Feature gate lookup failed",
                Some(&request.capability),
            );
        }
    }

    // Resolve caller's group — same logic as outbound. For external
    // callers the auth context's api_key_group_id is the primary
    // driver; authenticated portal users fall through to their group
    // membership.
    // A lookup that failed is refused as unavailable, never read as "no
    // group".
    let target_group = match crate::services::usage::resolve_target_group_checked(
        &state.db, &auth_ctx, &tenant_id,
    )
    .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %tenant_id, "A2A inbound: caller group lookup failed; refusing (fail closed)");
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&request.target_card_id),
                None,
                &StepLogIds::none(),
                StatusCode::SERVICE_UNAVAILABLE,
                "The caller's resource group cannot be read right now; try again",
                Some(&request.capability),
            );
        }
    };
    // As on the outbound route — the checks below need the loaded group, so
    // a failed load refuses rather than skipping them.
    let group_data = match &target_group {
        Some(g) => match state
            .group_cache
            .try_get_effective_group(&tenant_id, &g.id)
            .await
        {
            Ok(data) => data,
            Err(e) => {
                tracing::error!(error = %e, tenant_id = %tenant_id, group_id = %g.id, "A2A inbound: caller group load failed; refusing (fail closed)");
                return log_inbound_and_fail(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&request.target_card_id),
                    Some(&g.id),
                    &StepLogIds::none(),
                    StatusCode::FORBIDDEN,
                    crate::services::cache::ResourceGroupCache::UNAVAILABLE_MESSAGE,
                    Some(&request.capability),
                );
            }
        },
        None => None,
    };
    let resolved_group_id = target_group.as_ref().map(|g| g.id.clone());
    if resolved_group_id.is_some() {
        acting_group_id = resolved_group_id.clone();
    }

    // Card lookup — same shape as the outbound route.
    let card = match load_agent_card(&state, &tenant_id, &request.target_card_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&request.target_card_id),
                resolved_group_id.as_deref(),
                &StepLogIds::none(),
                StatusCode::NOT_FOUND,
                "Agent card not found",
                Some(&request.capability),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.inbound: card lookup failed");
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&request.target_card_id),
                resolved_group_id.as_deref(),
                &StepLogIds::none(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "Card lookup failed",
                Some(&request.capability),
            );
        }
    };

    let refused = if card.enabled {
        card_trust::refusal(
            &card.trust_tier,
            card.revoked_at.is_some(),
            card.require_signed,
        )
        .map(card_trust::CardRefusal::message)
    } else {
        Some("Agent card is disabled")
    };
    if let Some(message) = refused {
        return log_inbound_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &StepLogIds::none(),
            StatusCode::FORBIDDEN,
            message,
            Some(&request.capability),
        );
    }

    // Group access — agent cards are denied by default: the target card must
    // be bound to the caller's group or to an ancestor it inherits from. A
    // caller with no group, or a group with no card binding, reaches no
    // card; a card bound to no group is registry-only.
    let card_bound = group_data
        .as_ref()
        .is_some_and(|gd| gd.effective_agent_card_ids.contains(&card.id));
    if !card_bound {
        return log_inbound_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &StepLogIds::none(),
            StatusCode::FORBIDDEN,
            "Agent card is not bound to the caller's resource group",
            Some(&request.capability),
        );
    }

    // This card may be a Brutor-hosted shared service that
    // enforces its accepted callers. The caller is identified by its
    // credential's group (the group this row is attributed to), walked to
    // its nearest AI System — the same rule as the outbound gate.
    {
        let caller_group = resolved_group_id
            .as_deref()
            .or(auth_ctx.resolved_group_id.as_deref());
        let refused = match crate::services::accepted_callers::check(
            &state,
            &tenant_id,
            caller_group,
            &card.id,
        )
        .await
        {
            crate::services::accepted_callers::Verdict::Refused(r) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    card_id = %card.id,
                    service = %r.service_system_id,
                    caller = ?r.caller_system_id,
                    "A2A inbound refused: caller is not an accepted client of the service",
                );
                Some((r.subtype(), r.message))
            }
            crate::services::accepted_callers::Verdict::Unavailable(_) => Some((
                constants::proxy_subtype::ENGINE_FAILURE,
                crate::services::accepted_callers::UNAVAILABLE_MESSAGE.to_string(),
            )),
            _ => None,
        };
        if let Some((subtype, message)) = refused {
            return log_inbound_and_refuse_as(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                caller_group,
                &StepLogIds::none(),
                StatusCode::FORBIDDEN,
                subtype,
                &message,
                Some(&request.capability),
            );
        }
    }

    let capability = match load_capability(&state, &tenant_id, &card.id, &request.capability).await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &StepLogIds::none(),
                StatusCode::NOT_FOUND,
                "Capability not found on this agent card",
                Some(&request.capability),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "a2a.inbound: capability lookup failed");
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &StepLogIds::none(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "Capability lookup failed",
                Some(&request.capability),
            );
        }
    };

    if !capability.enabled {
        return log_inbound_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &StepLogIds::none(),
            StatusCode::FORBIDDEN,
            "Capability is disabled",
            Some(&request.capability),
        );
    }

    // NOTE (G8 residency): the inbound route dispatches to a LOCAL
    // handler (skill / noop) — there is no external provider/region the
    // call routes to, so data-residency has nothing to evaluate here.
    // Residency is enforced on the OUTBOUND route, where the call
    // actually leaves our tenant for a remote agent.

    // The run's chain, if the caller supplied one (resolved above).
    // Missing chain is fine — this is often the root step (external caller
    // starts a new delegation graph). Present-but-invalid is NOT fine; we
    // refuse rather than silently minting a root.
    let current_step_task_id = run.current_task_id;
    let chain_verified = run.continuity() == crate::services::run_identity::Continuity::Chain;
    // This step's own graph-tree IDs, before dispatch, so both success and
    // error paths record the same node: a verified chain's, a handle's, an
    // asserted run's, or a new root's.
    let my_root = run.chain.root_task_id;
    let my_depth = run.depth();
    let (my_parent_ulid, my_actor, my_subject) = if chain_verified {
        (
            Some(run.chain.parent_task_id),
            run.chain.actor_agent_id.clone(),
            run.chain.subject.clone(),
        )
    } else {
        (None, None, None)
    };
    let mut my_ids = StepLogIds::from_step(current_step_task_id, my_parent_ulid, my_root, my_depth)
        .with_principal(my_actor, my_subject);

    // Replay guard: a verified inbound chain must also be FRESH (see the
    // outbound path for the rationale — the parent ULID's signed timestamp
    // bounds replay of a captured header set to the freshness window).
    if chain_verified {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Err(e) = run.chain.check_fresh(
            now_ms,
            crate::services::a2a_delegation::delegation_max_age_secs(),
            crate::services::a2a_delegation::DELEGATION_FRESHNESS_LEEWAY_SECS,
        ) {
            let msg = e.to_string();
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                &msg,
                Some(&request.capability),
            );
        }
    }

    // We fork the chain only to validate the absolute depth cap and
    // surface the same errors as outbound — the forked chain itself
    // is not used again (inbound doesn't re-emit a downstream chain).
    match run.trace_continuity {
        TraceContinuity::Verified => match run.chain.fork_child(current_step_task_id) {
            Ok(_) => {}
            Err(DelegationError::DepthOverflow { depth }) => {
                let msg = format!(
                    "Delegation chain exceeds absolute depth cap ({} > {})",
                    depth,
                    crate::services::a2a_delegation::ABSOLUTE_MAX_DEPTH
                );
                return log_inbound_and_fail(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    resolved_group_id.as_deref(),
                    &my_ids,
                    StatusCode::FORBIDDEN,
                    &msg,
                    Some(&request.capability),
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "a2a.inbound: fork_child unexpectedly failed");
                return log_inbound_and_fail(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    resolved_group_id.as_deref(),
                    &my_ids,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Delegation chain construction failed",
                    Some(&request.capability),
                );
            }
        },
        TraceContinuity::ClientDropped | TraceContinuity::SigFailed => {
            return log_inbound_and_fail(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                "Inbound delegation chain rejected: it does not verify",
                Some(&request.capability),
            );
        }
        TraceContinuity::Minted
        | TraceContinuity::ClientAsserted
        | TraceContinuity::Handle => {}
    };

    // A task that continues a run (its chain or its handle) starts none;
    // any other starts one for its principal if the run is new.
    let run_scope =
        run.run_scope(proxy_logger::root_kind_for_auth(&auth_ctx.auth_type, run.is_root_step()));
    // The task is one action of the run, whatever its handler does (a
    // skill it runs is part of it).
    let action = crate::services::run_budget::canonical_action(
        crate::services::run_budget::BookingSurface::A2a,
        &card.id,
        None,
    );
    let data_scope_name = format!("{}{}", crate::services::data_scope::surface::A2A, card.name);
    // A task at the card is charged the card's task price, unless it
    // continues a verified delegation chain: the sending gateway charged
    // that hop when the message left it.
    let task_price = crate::services::a2a_governance::task_price(
        &card.task_pricing,
        &card.card_json,
        crate::services::a2a_governance::message_skill_id(&request.message),
        crate::services::a2a_governance::message_creates_task(&request.message)
            && run.trace_continuity != TraceContinuity::Verified,
    );

    // A task a skill runs passes the skill's own gates after these. The
    // request's approvals are one object for all of them, and the skill's
    // gates are named to this route's, so a call both hold is held once,
    // for both (`agent_approval::RequestApprovals`).
    let approvals = std::sync::Arc::new(agent_approval::RequestApprovals::from_headers(&headers));
    let skill_request = (capability.handler_type.as_deref() == Some(HANDLER_TYPE_SKILL))
        .then(|| {
            inbound_skill_request(
                &capability,
                &request,
                &request.message,
                &correlation_id,
                &approvals,
            )
        })
        .flatten();
    let skill_gates = skill_request.as_ref().map(|request| GuardedSkillGates {
        state: &state,
        auth: &auth_ctx,
        tenant_id: &tenant_id,
        request,
        correlation_id: &correlation_id,
        run: &run_scope,
    });
    let downstream = skill_gates
        .as_ref()
        .map(|gates| gates as &dyn agent_approval::Downstream);
    // The A2A policy of the caller's group chain (the tenant's roots for a
    // caller with no group) and of the card: the one evaluation every A2A
    // route uses (`services::a2a_governance`), judged by the action gate.
    let policy = match a2a_governance::policy_for(
        &state.db,
        &tenant_id,
        group_data.as_deref(),
        card.tenant_governance.as_ref(),
    )
    .await
    {
        Ok(policy) => policy,
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %tenant_id, "A2A inbound: policy load failed; refusing (fail closed)");
            return log_inbound_and_refuse_as(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                Some(&card.id),
                resolved_group_id.as_deref(),
                &my_ids,
                StatusCode::FORBIDDEN,
                constants::proxy_subtype::ENGINE_FAILURE,
                a2a_governance::UNAVAILABLE_MESSAGE,
                Some(&request.capability),
            );
        }
    };
    // The action gate (`services::action_gate`), here where the run is
    // known, so a hold names the run it holds: the run's controls (inbound
    // had none before: a stopped run could still hand work to a local
    // handler), the caller's own plane (an agent's `a2a_call` grants for this
    // card, or, for any other caller, its AI System's autonomy) with the A2A
    // policy of the caller's group chain and of the card, and one hold for
    // everything that asks, raised with the skill's own when a skill handles
    // the task. The task is one action of the run, whatever its handler does
    // (a skill it runs is part of it); a refused or held call gives it back.
    let action_name = crate::services::run_budget::display_action(
        crate::services::run_budget::BookingSurface::A2a,
        &card.name,
        None,
    );
    // The policy attachments judge the incoming message's text.
    let attachment_messages =
        crate::services::policy_attachments::external_messages(&request.message);
    // The approval of this task is for this message.
    let approval_subject = a2a_governance::approval_subject(
        &state.encryption,
        &card.id,
        Some(&request.capability),
        &request.message,
    );
    // The skill activation the call presents (the header).
    let presented = crate::services::skill_activation::presented(None, None, Some(&headers));
    let outcome = {
        use crate::services::action_gate::{
            self, Access, GateInput, GateOutcome, GateSurface, GrantAsk, HoldSpec, Judged, Pass,
        };
        match Judged::of(&auth_ctx) {
            Err(e) => GateOutcome::not_judged(e),
            Ok(auth) => {
                action_gate::decide(GateInput {
                    state: &state,
                    auth,
                    activation: &presented,
                    run: Some(&run_scope),
                    step: Some(crate::services::run_controls::StepKind::Action),
                    tenant_id: &tenant_id,
                    group_id: resolved_group_id.as_deref(),
                    surface: GateSurface::A2a,
                    price: task_price.step_price(&card.id, &card.name),
                    action: &action,
                    action_name: &action_name,
                    data_scope_name: Some(&data_scope_name),
                    // The message's data, as the data scope reads it.
                    policy_args: crate::services::data_scope::a2a_arguments(&request.message)
                        .first()
                        .copied(),
                    delegates: false,
                    call_kind: crate::services::autonomy::classify(a2a_governance::ACTION, &[]),
                    grant: Some(GrantAsk {
                        action_type: a2a_governance::ACTION,
                        target: &card.id,
                        server_id: None,
                        // The declared risk classes of the card capability
                        // the call reaches.
                        tool_risk: &crate::services::tool_risk::card_capability(),
                        autonomy_group: resolved_group_id
                            .as_deref()
                            .or(auth_ctx.api_key_group_id.as_deref()),
                    }),
                    access: Access::A2aPolicy {
                        policy: &policy,
                        subject: a2a_governance::Subject {
                            direction: a2a_governance::Direction::Inbound,
                            classifications: capability.data_classification.iter().collect(),
                            work: true,
                        },
                    },
                    attachment: Some(crate::services::policy_attachments::AttachmentAsk {
                        point: crate::services::policy_attachments::AttachmentPoint::Input,
                        arguments: None,
                        messages: Some(&attachment_messages),
                        model: None,
                        can_transform: true,
                    }),
                    argument: None,
                    // The caller's AI System judged its message by its data
                    // scope when it left; an inbound task names no rule of
                    // this system's.
                    scope: None,
                    approvals: &approvals,
                    hold: HoldSpec {
                        scope_ref: &card.id,
                        capability_type: a2a_governance::ACTION,
                        capability_name: &card.id,
                        groups: &[],
                        // An inbound message is never stored on the hold
                        // (`ApprovalSubject::shown`); the token is bound to it.
                        call_arguments: None,
                        binding: Some(&approval_subject.binding),
                        subject: None,
                        run: run_scope.clone(),
                        downstream,
                    },
                    extension_hold: None,
                    extension_refusal: None,
                    pass: Pass::Execute,
                    correlation_id: &correlation_id,
                    provenance: crate::services::run_history::Provenance::GatewayObserved,
                    effect: action_gate::GateEffect::Enforce,
                })
                .await
            }
        }
    };
    // dry_run: the would-block of an observed agent is recorded, whatever
    // became of the call.
    if let Some(o) = outcome.shadow() {
        let mut log = build_inbound_log(
            &auth_ctx,
            &correlation_id,
            Some(&card.id),
            resolved_group_id.as_deref(),
            200,
            start.elapsed().as_secs_f64() * 1000.0,
            true,
            Some(&o.reason),
            &my_ids,
            Some(&request.capability),
        );
        proxy_logger::apply_agent_authz_decision(&mut log, o, false);
        log.proxy_subtype = Some(constants::proxy_subtype::AGENT_AUTHZ_SHADOW.to_string());
        state
            .background_writer
            .write_proxy_log(state.db.clone(), log);
    }
    // The dispatched step's event and record: its outcome completes the
    // event on the response path (`Dispatched`).
    let (step, mut dispatched) = {
        use crate::services::action_gate::{ApprovalRefusal, GateOutcome, GateRefusal, GrantRefusal};
        // Every row of a refused step takes its record (a run-policy
        // refusal carries the same record itself).
        if let GateOutcome::Refused {
            refusal, record, ..
        } = &outcome
            && !matches!(refusal, GateRefusal::RunPolicy(_))
        {
            my_ids.record = record.clone();
        }
        let inbound_row = |status: u16, error: &str| {
            build_inbound_log(
                &auth_ctx,
                &correlation_id,
                Some(&card.id),
                resolved_group_id.as_deref(),
                status,
                start.elapsed().as_secs_f64() * 1000.0,
                false,
                Some(error),
                &my_ids,
                Some(&request.capability),
            )
        };
        let write = |log| state.background_writer.write_proxy_log(state.db.clone(), log);
        match outcome {
            GateOutcome::Proceed(proceed) => {
                let dispatched = crate::services::action_gate::Dispatched {
                    event: proceed.event,
                    record: proceed.record,
                    delegate: proceed.delegate,
                };
                // The task is handled with what the policy attachments passed
                // on: their text written back into the message's text parts.
                if let Some(view) = proceed.transformed_arguments {
                    if let Err(detail) = crate::services::policy_attachments::write_external_text(
                        &mut request.message,
                        &view,
                        Some("external"),
                    ) {
                        let r = crate::services::policy_attachments::inexpressible(
                            &state,
                            crate::services::action_gate::GateSurface::A2a,
                            crate::services::policy_attachments::AttachmentPoint::Input.as_str(),
                            "message",
                            detail,
                        );
                        // A refused step of its run: its event is completed
                        // `refused`, and its row takes the id the event
                        // names.
                        my_ids.record = crate::services::policy_attachments::refused_after_gate(
                            &state,
                            dispatched,
                            &r,
                            &proceed.transformed_by,
                        )
                        .await;
                        return log_inbound_attachment_refusal(
                            &state,
                            &auth_ctx,
                            AttachmentRow {
                                correlation_id: &correlation_id,
                                start,
                                card_id: Some(&card.id),
                                resource_group_id: resolved_group_id.as_deref(),
                                ids: &my_ids,
                            },
                            Some(&request.capability),
                            &r,
                        )
                        .await;
                    }
                    crate::services::policy_attachments::name_transform(&proceed.transformed_by);
                }
                (proceed.admitted, dispatched)
            }
            GateOutcome::Held { hold, record, .. } => {
                let mut log = inbound_row(hold.status.as_u16(), "approval_required");
                record.apply_to_row(&mut log);
                if let Some(o) = hold.grant.as_ref() {
                    proxy_logger::apply_agent_authz_decision(&mut log, o, false);
                }
                log.proxy_subtype = Some(constants::proxy_subtype::APPROVAL_REQUIRED.to_string());
                let preview = hold.envelope.to_string();
                log.response_size_bytes = Some(preview.len() as i32);
                log.response_body_preview = Some(proxy_logger::body_preview(&preview));
                write(log);
                return (hold.status, Json(hold.envelope)).into_response();
            }
            GateOutcome::Refused { refusal, .. } => {
                let refuse_as = |status: StatusCode, subtype: &str, message: &str| {
                    log_inbound_and_refuse_as(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        resolved_group_id.as_deref(),
                        &my_ids,
                        status,
                        subtype,
                        message,
                        Some(&request.capability),
                    )
                };
                let fail = |status: StatusCode, message: &str| {
                    log_inbound_and_fail(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        resolved_group_id.as_deref(),
                        &my_ids,
                        status,
                        message,
                        Some(&request.capability),
                    )
                };
                return match refusal {
                    GateRefusal::Run(refusal) => {
                        let mut log = inbound_row(refusal.status().as_u16(), &refusal.message());
                        refusal.apply_to_row(&mut log);
                        write(log);
                        run_refusal_response(&refusal)
                    }
                    GateRefusal::RunPolicy(r) => {
                        let mut log = inbound_row(r.refusal.status, &r.refusal.message());
                        r.apply_to_row(&mut log);
                        write(log);
                        r.canonical()
                    }
                    GateRefusal::Grants(GrantRefusal::Denied(o)) => {
                        let message = format!("agent_not_authorized: {}", o.reason);
                        let mut log = inbound_row(StatusCode::FORBIDDEN.as_u16(), &message);
                        proxy_logger::apply_agent_authz_decision(&mut log, &o, true);
                        write(log);
                        error_response(StatusCode::FORBIDDEN, &message)
                    }
                    GateRefusal::Grants(GrantRefusal::Autonomy { reason, resolution }) => {
                        let message = format!("autonomy_denied: {reason}");
                        let mut log = inbound_row(StatusCode::FORBIDDEN.as_u16(), &message);
                        proxy_logger::apply_autonomy(&mut log, &resolution, true);
                        write(log);
                        error_response(StatusCode::FORBIDDEN, &message)
                    }
                    // Fail closed because the engine could not decide:
                    // recorded as an engine failure, not as a denial nobody
                    // made.
                    GateRefusal::Grants(GrantRefusal::Unavailable) => refuse_as(
                        StatusCode::FORBIDDEN,
                        constants::proxy_subtype::ENGINE_FAILURE,
                        "agent_authz_unavailable",
                    ),
                    GateRefusal::Grants(
                        GrantRefusal::A2aPolicy(reason)
                        | GrantRefusal::CapabilityDisabled { message: reason },
                    ) => fail(StatusCode::FORBIDDEN, &reason),
                    GateRefusal::Approval(ApprovalRefusal::TokenRefused(reason)) => refuse_as(
                        StatusCode::FORBIDDEN,
                        constants::proxy_subtype::APPROVAL_TOKEN_INVALID,
                        &format!("Approval token invalid: {reason}"),
                    ),
                    GateRefusal::Approval(ApprovalRefusal::HoldFailed { .. }) => fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Failed to create approval request",
                    ),
                    // The skill the task is dispatched to would refuse it:
                    // refused here with that answer, nothing held, no token
                    // spent.
                    GateRefusal::Approval(ApprovalRefusal::RefusedLater(refusal)) => {
                        inbound_skill_refusal(
                            &state,
                            &auth_ctx,
                            &correlation_id,
                            start,
                            InboundStep {
                                card_id: &card.id,
                                resource_group_id: resolved_group_id.as_deref(),
                                ids: &my_ids,
                                capability: &request.capability,
                            },
                            SkillRefusal {
                                status: refusal.status,
                                message: &refusal.message,
                                subtype: refusal.subtype,
                                argument_policy_denied: refusal.argument_policy_denied,
                                // The code the skill's refusal names.
                                error_type: refusal.error_type,
                            },
                        )
                    }
                    GateRefusal::Identity(e) => refuse_as(
                        StatusCode::FORBIDDEN,
                        constants::proxy_subtype::ACCESS_DENIED,
                        e.message(),
                    ),
                    GateRefusal::PolicyAttachment(r) => {
                        log_inbound_attachment_refusal(
                            &state,
                            &auth_ctx,
                            AttachmentRow {
                                correlation_id: &correlation_id,
                                start,
                                card_id: Some(&card.id),
                                resource_group_id: resolved_group_id.as_deref(),
                                ids: &my_ids,
                            },
                            Some(&request.capability),
                            &r,
                        )
                        .await
                    }
                    // No argument policy or data scope is asked here.
                    GateRefusal::ArgumentPolicy(_) | GateRefusal::DataScope(_) => refuse_as(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        constants::proxy_subtype::ENGINE_FAILURE,
                        "the action gate answered a question it was not asked",
                    ),
                };
            }
            GateOutcome::WouldHold(_) | GateOutcome::Evaluated(_) => {
                return log_inbound_and_refuse_as(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    resolved_group_id.as_deref(),
                    &my_ids,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    constants::proxy_subtype::ENGINE_FAILURE,
                    "the action gate returned a preview for a call",
                    Some(&request.capability),
                );
            }
        }
    };
    // The step's id and decisions go on every row it writes from here.
    my_ids.record = dispatched.record.clone();
    // The caller may make this call and the policy lets it through: now
    // what it costs. A2A rate limits: the caller group's, the card's own
    // (one aggregate for the card, whatever route reaches it) and the
    // capability's hourly rate, admitted together under a hold. A call the
    // gates above refused or held never reaches this, so it spends no
    // allowance; one the input guardrail below blocks gives back what was
    // admitted here (the guard's Drop); a dispatched call keeps it.
    let mut a2a_hold = crate::services::limits::PendingHold::of(
        crate::services::limits::HoldId::new(&tenant_id, "a2a-rate"),
    );
    let block = crate::services::usage::admit_a2a_limits(
        &state.usage_state,
        crate::services::usage::A2aLimits {
            group: match (group_data.as_ref(), resolved_group_id.as_deref()) {
                (Some(gd), Some(rg_id)) => Some((rg_id, gd.effective_a2a_limits.as_ref())),
                _ => None,
            },
            card: Some((
                tenant_id.as_str(),
                card.id.as_str(),
                card.tenant_limits.as_ref(),
            )),
            capability: Some((
                capability.id.as_str(),
                capability.capability_name.as_str(),
                capability.rate_limit_per_hour,
            )),
        },
        Some(&mut a2a_hold),
    )
    .await;
    let a2a_hold = a2a_hold.held().map(|h| state.usage_state.adopt_hold(h));
    if let Some(block) = block {
        tracing::warn!(
            tenant_id = %tenant_id,
            card_id = %card.id,
            scope = %block.scope,
            limit_type = %block.limit_type,
            retry_after_secs = block.retry_after_secs,
            "A2A inbound rate limit exceeded — 429 returned",
        );
        return log_inbound_and_fail(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            Some(&card.id),
            resolved_group_id.as_deref(),
            &my_ids,
            crate::services::limits::refusal_status(Some(block.limit_type)),
            &block.message,
            Some(&request.capability),
        );
    }
    // The group's invocation caps and dollar budgets, judged for their
    // alerts against the counters this call was admitted on.
    if let Some(gd) = group_data.as_ref() {
        crate::services::usage::spawn_a2a_alert_evaluation(
            state.db.clone(),
            state.usage_state.clone(),
            tenant_id.to_string(),
            gd.group.clone(),
            gd.effective_a2a_limits.clone(),
            Some(correlation_id.to_string()),
        );
    }

    // INPUT guardrails on the external agent's inbound message,
    // run BEFORE dispatch so unguarded ingress can't feed skill / agent
    // execution. Surface is `a2a_inbound` (data ENTERING our tenant).
    // The inbound message is free-form JSON, so we use the outbound
    // text walker + splice helpers (same pair the outbound request path
    // uses). On block → 403 PolicyBlocked to the caller; on redact →
    // splice the rewritten text into `request.message` in place so the
    // handler sees the sanitised payload.
    // The message as the caller sent it: what an approval of the skill it
    // is dispatched to is bound to, whatever the guardrail removes.
    let message_as_sent = request.message.clone();
    let mut request = request;
    {
        let input_text = a2a_guardrail::extract_outbound_text(&request.message);
        match a2a_guardrail::check(&state, &auth_ctx, &tenant_id, &input_text, "a2a_inbound").await
        {
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    card_id = %card.id,
                    "a2a.inbound: message blocked by input guardrail",
                );
                // Inbound dispatches to a LOCAL handler — there is no external
                // target URL, so target_url stays None.
                let req_body = serde_json::to_string(&request.message).ok();
                return log_guardrail_block(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    None,
                    resolved_group_id.as_deref(),
                    &my_ids,
                    PROXY_SUBTYPE_INBOUND,
                    &err,
                    Some(&request.capability),
                    req_body.as_deref(),
                    None,
                );
            }
            Ok(a2a_guardrail::CheckResult::Redacted(new_text)) => {
                // A redaction that cannot be written back refuses the
                // message: the handler never sees the original.
                if !a2a_guardrail::apply_outbound_redactions(&mut request.message, &new_text) {
                    let req_body = serde_json::to_string(&request.message).ok();
                    return log_guardrail_block(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        None,
                        resolved_group_id.as_deref(),
                        &my_ids,
                        PROXY_SUBTYPE_INBOUND,
                        &a2a_guardrail::redaction_unwritable("a2a_inbound"),
                        Some(&request.capability),
                        req_body.as_deref(),
                        None,
                    );
                }
            }
            Ok(a2a_guardrail::CheckResult::Pass) => {}
        }
    }
    // The handler is given the message as the guardrail left it.
    let skill_request = (capability.handler_type.as_deref() == Some(HANDLER_TYPE_SKILL))
        .then(|| {
            inbound_skill_request(
                &capability,
                &request,
                &message_as_sent,
                &correlation_id,
                &approvals,
            )
        })
        .flatten();

    // A call no handler of this gateway runs (`noop`, no handler type, a
    // type this route does not dispatch) is refused as an A2A v1 message is
    // (`UnsupportedOperationError`), once every gate has judged it and before
    // anything runs or stays counted: an acknowledgement would read as a
    // served call. The step and the hold end uncommitted.
    if let Err(why) = legacy_runnable(capability.handler_type.as_deref()) {
        return refuse_unsupported(
            &state,
            &auth_ctx,
            &correlation_id,
            start,
            InboundStep {
                card_id: &card.id,
                resource_group_id: resolved_group_id.as_deref(),
                ids: &my_ids,
                capability: &request.capability,
            },
            &why,
        );
    }

    // Every gate of this surface has passed and the handler is dispatched
    // next: the run's action and the rate allowance stay counted; the task
    // price is settled on the handler's answer.
    let (step_hold, mut task_charge) = step.split();
    if let Some(hold) = step_hold {
        hold.commit().await;
    }
    task_charge.dispatched();
    if let Some(event) = dispatched.event.as_mut() {
        event.mark_sent();
    }
    if let Some(hold) = a2a_hold {
        hold.commit().await;
    }

    // The one handler this route runs: a skill (`legacy_runnable`).
    let (status, response_body) = match dispatch_skill(
        &state,
        &auth_ctx,
        &correlation_id,
        // The request the gates above were told about: it carries
        // the request's approvals, so the skill's gate finds its
        // token (or its question answered).
        skill_request.as_ref(),
        &run_scope,
    )
    .await
    {
        Ok((v, skill_record)) => {
            // The execution's event rides on the task's rows.
            my_ids.record.fold(skill_record);
            (StatusCode::ACCEPTED, v)
        }
        Err(mut e) => {
            let status =
                StatusCode::from_u16(e.status_code).unwrap_or(StatusCode::BAD_GATEWAY);
            // The skill's refused step (or its execution's event) rides on
            // the task's row.
            my_ids.record.fold(std::mem::take(&mut e.record));
            // The handler did not answer with a task: the step's
            // event is an `error` (held for a person, it never ran).
            fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
            if e.refusal == Some(constants::proxy_subtype::APPROVAL_REQUIRED) {
                // Held for a person: the task has not run, and its
                // price goes back.
                task_charge.unsent().await;
            } else {
                my_ids.price = task_charge
                    .answered(crate::services::tool_pricing::Answer::Error)
                    .await;
            }
            // The skill execution is held for a person. The answer
            // is the approval envelope itself (the request to poll,
            // where to poll it), as on the skill and MCP routes: the
            // caller retries the same call with `X-Approval-Token`
            // once it is approved.
            if e.refusal == Some(constants::proxy_subtype::APPROVAL_REQUIRED)
                && let Some(envelope) = e.body {
                    let mut log = build_inbound_log(
                        &auth_ctx,
                        &correlation_id,
                        Some(&card.id),
                        resolved_group_id.as_deref(),
                        status.as_u16(),
                        start.elapsed().as_secs_f64() * 1000.0,
                        false,
                        Some(&e.message),
                        &my_ids,
                        Some(&request.capability),
                    );
                    log.proxy_subtype =
                        Some(constants::proxy_subtype::APPROVAL_REQUIRED.to_string());
                    let preview = envelope.to_string();
                    log.response_size_bytes = Some(preview.len() as i32);
                    log.response_body_preview =
                        Some(crate::services::proxy_logger::body_preview(&preview));
                    state
                        .background_writer
                        .write_proxy_log(state.db.clone(), log);
                    return (status, Json(envelope)).into_response();
                }
            return inbound_skill_refusal(
                &state,
                &auth_ctx,
                &correlation_id,
                start,
                InboundStep {
                    card_id: &card.id,
                    resource_group_id: resolved_group_id.as_deref(),
                    ids: &my_ids,
                    capability: &request.capability,
                },
                SkillRefusal {
                    status,
                    message: &e.message,
                    subtype: e.refusal,
                    argument_policy_denied: e.argument_policy_denied,
                    error_type: e.error_type,
                },
            );
        }
    };

    // The handler answered: the task price is settled on how.
    my_ids.price = task_charge
        .answered(crate::services::a2a_governance::task_answer(
            status.as_u16(),
            &serde_json::to_vec(&response_body).unwrap_or_default(),
        ))
        .await;

    // OUTPUT guardrails on the dispatch RESULT we return to the
    // external caller. Surface is `a2a_outbound` (the result LEAVES our
    // tenant). On block → 403 PolicyBlocked (the handler output never
    // reaches the caller); on redact → splice the rewritten text into
    // the response body before returning + logging.
    let mut response_body = response_body;
    // The policy attachments judge the reply first (its text parts, as on
    // the request side); the output guardrails judge what they let through.
    let attachment_scope = if state.policy_attachments.asks() {
        crate::services::policy_attachments::StepScope::of(
            &state,
            crate::services::policy_attachments::StepAsk {
                tenant_id: &tenant_id,
                group_id: resolved_group_id.as_deref(),
                auth: &auth_ctx,
                run: Some(&run_scope),
                surface: crate::services::action_gate::GateSurface::A2a,
                point: crate::services::policy_attachments::AttachmentPoint::Input,
                action: &action,
                arguments: None,
                messages: Some(&crate::services::policy_attachments::external_messages(
                    &request.message,
                )),
                model: None,
                effect: crate::services::action_gate::GateEffect::Enforce,
            },
        )
        .await
    } else {
        None
    };
    let refused = match crate::services::policy_attachments::judge_response(
        &state,
        attachment_scope.as_ref(),
        crate::services::policy_attachments::ResponsePoint::Output,
        &response_body,
        !status.is_success(),
    )
    .await
    {
        crate::services::policy_attachments::ResponseJudgement::Unchanged => None,
        crate::services::policy_attachments::ResponseJudgement::Refused(r) => Some(r),
        crate::services::policy_attachments::ResponseJudgement::Transformed(view) => {
            match crate::services::policy_attachments::write_external_text(
                &mut response_body,
                &view,
                None,
            ) {
                Ok(()) => None,
                Err(detail) => Some(crate::services::policy_attachments::inexpressible(
                    &state,
                    crate::services::action_gate::GateSurface::A2a,
                    crate::services::policy_attachments::ResponsePoint::Output.as_str(),
                    "reply event",
                    detail,
                )),
            }
        }
    };
    if let Some(r) = refused {
        return log_inbound_attachment_refusal(
            &state,
            &auth_ctx,
            AttachmentRow {
                correlation_id: &correlation_id,
                start,
                card_id: Some(&card.id),
                resource_group_id: resolved_group_id.as_deref(),
                ids: &my_ids,
            },
            Some(&request.capability),
            &r,
        )
        .await;
    }
    {
        let out_text = a2a_guardrail::extract_outbound_text(&response_body);
        match a2a_guardrail::check_output(&state, &auth_ctx, &tenant_id, &out_text, "a2a_outbound")
            .await
        {
            Err(err) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    card_id = %card.id,
                    "a2a.inbound: dispatch result blocked by output guardrail",
                );
                fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
                // Inbound dispatch is a LOCAL handler — no external target URL.
                let req_body = serde_json::to_string(&request.message).ok();
                let resp_body = serde_json::to_string(&response_body).ok();
                return log_guardrail_block(
                    &state,
                    &auth_ctx,
                    &correlation_id,
                    start,
                    Some(&card.id),
                    None,
                    resolved_group_id.as_deref(),
                    &my_ids,
                    PROXY_SUBTYPE_INBOUND,
                    &err,
                    Some(&request.capability),
                    req_body.as_deref(),
                    resp_body.as_deref(),
                );
            }
            Ok(a2a_guardrail::CheckResult::Redacted(new_text)) => {
                // A redaction that cannot be written back refuses the
                // answer: the caller never receives the original.
                if !a2a_guardrail::apply_outbound_redactions(&mut response_body, &new_text) {
                    fail_a2a_step(&state, &mut dispatched, &mut my_ids).await;
                    let req_body = serde_json::to_string(&request.message).ok();
                    return log_guardrail_block(
                        &state,
                        &auth_ctx,
                        &correlation_id,
                        start,
                        Some(&card.id),
                        None,
                        resolved_group_id.as_deref(),
                        &my_ids,
                        PROXY_SUBTYPE_INBOUND,
                        &a2a_guardrail::redaction_unwritable("a2a_outbound"),
                        Some(&request.capability),
                        req_body.as_deref(),
                        None,
                    );
                }
            }
            Ok(a2a_guardrail::CheckResult::Pass) => {}
        }
    }

    // The step's outcome before its reply: the task the caller receives (a
    // caller's request is no fact source).
    let body = serde_json::to_vec(&response_body).unwrap_or_default();
    let completed =
        crate::services::run_history::complete_a2a(&state, dispatched.event.take(), &tenant_id, &body, None)
            .await;
    my_ids.record.run_events.extend(completed);
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    write_inbound_proxy_log(
        &state,
        &auth_ctx,
        &correlation_id,
        Some(&card.id),
        resolved_group_id.as_deref(),
        status.as_u16(),
        duration_ms,
        status.is_success(),
        None,
        &my_ids,
        Some(&request.capability),
    );
    let mut response = (status, Json(response_body)).into_response();
    crate::services::run_policy::stamp_warning(
        response.headers_mut(),
        my_ids.record.warning_header().as_deref(),
    );
    response
    }
    .await;
    crate::services::run_identity::stamp(
        &state,
        response.headers_mut(),
        &run,
        acting_group_id.as_deref(),
    )
    .await;
    response
}

/// Whether this route runs a call to a capability bound to `handler_type`:
/// a skill only. `Err` says why not, for the caller's
/// `UnsupportedOperationError`. The built-in demonstration handler is an
/// A2A v1 dialog and is never run here.
fn legacy_runnable(handler_type: Option<&str>) -> Result<(), String> {
    match handler_type.map(str::trim) {
        Some(HANDLER_TYPE_SKILL) => Ok(()),
        // `noop` is no handler of this gateway (a row a hand-written schema
        // could still hold).
        Some("noop") => Err(
            "The capability is bound to no handler (noop): nothing would run the call".to_string(),
        ),
        None | Some("") => {
            Err("The capability names no handler type: nothing would run the call".to_string())
        }
        Some(other) => Err(format!(
            "No handler of this route runs the capability's handler type `{other}`"
        )),
    }
}

/// The refusal of a call no handler runs: `400`, `UNSUPPORTED_OPERATION`, in
/// the route's canonical envelope with the card named, and its audit row.
fn refuse_unsupported(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    step: InboundStep<'_>,
    why: &str,
) -> Response {
    let refusal = crate::services::refusal_envelope::Refusal {
        status: A2aErrorKind::UnsupportedOperation.http_status(),
        code: A2aErrorKind::UnsupportedOperation.reason(),
        sentence: why.to_string(),
        member: Some(("card_id", Value::from(step.card_id))),
        detail_type: None,
        fields: Vec::new(),
        header: None,
    };
    write_inbound_proxy_log(
        state,
        auth_ctx,
        correlation_id,
        Some(step.card_id),
        step.resource_group_id,
        refusal.status.as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(&refusal.message()),
        step.ids,
        Some(step.capability),
    );
    crate::services::refusal_envelope::canonical(&refusal)
}

/// The gates of the skill behind an inbound task, asked about the input the
/// skill would be given: the task's message as the input guardrail leaves
/// it. The route's gates run before the guardrail (a refused or held call
/// costs nothing), and a hold they raise for the skill must be for what the
/// approved retry will carry to the skill's own gate, and must not put into
/// the approval queue what the guardrail removes. A message the guardrail
/// blocks has no skill hold: the route refuses it when it gets there.
struct GuardedSkillGates<'a> {
    state: &'a SharedState,
    auth: &'a AuthContext,
    tenant_id: &'a str,
    request: &'a SkillExecuteRequest,
    correlation_id: &'a str,
    /// The run the task is a step of: the skill's run.
    run: &'a RunScope,
}

impl agent_approval::Downstream for GuardedSkillGates<'_> {
    fn holds(
        &self,
    ) -> futures::future::BoxFuture<
        '_,
        Result<Vec<agent_approval::DownstreamHold>, agent_approval::DownstreamRefusal>,
    > {
        Box::pin(async move {
            let mut request = self.request.clone();
            if let Some(message) = request.input_params.as_mut() {
                let text = a2a_guardrail::extract_outbound_text(message);
                match a2a_guardrail::check(
                    self.state,
                    self.auth,
                    self.tenant_id,
                    &text,
                    "a2a_inbound",
                )
                .await
                {
                    Err(_) => return Ok(Vec::new()),
                    // A redaction that cannot be written back is refused by
                    // the route, as a block is: no skill hold for it.
                    Ok(a2a_guardrail::CheckResult::Redacted(redacted)) => {
                        if !a2a_guardrail::apply_outbound_redactions(message, &redacted) {
                            return Ok(Vec::new());
                        }
                    }
                    Ok(a2a_guardrail::CheckResult::Pass) => {}
                }
            }
            let gates = skill_orchestrator::SkillGates {
                state: self.state,
                auth: self.auth,
                request: &request,
                correlation_id: self.correlation_id,
                run: self.run,
            };
            agent_approval::Downstream::holds(&gates).await
        })
    }
}

/// The skill execution an inbound task bound to a skill is: built once, for
/// the gates of the route (which name the skill's gates beside their own)
/// and for the dispatch. `None` when the capability names no skill.
fn inbound_skill_request(
    capability: &AgentCardCapabilityRow,
    request: &A2AInboundRequest,
    // The message as the caller sent it, before the input guardrail.
    message_as_sent: &Value,
    correlation_id: &str,
    approvals: &std::sync::Arc<agent_approval::RequestApprovals>,
) -> Option<SkillExecuteRequest> {
    let handler_ref = capability.handler_ref.as_deref()?;

    // handler_ref may be either a skill_id or a name. skill_orchestrator
    // accepts both via separate params — we disambiguate by shape: a
    // prefixed id (`skill-` current, `ask-` legacy) or a bare ULID is a
    // skill_id; anything else is a skill name.
    let (skill_id, skill_name) = if handler_ref.starts_with("skill-")
        || handler_ref.starts_with("ask-")
        || Ulid::from_string(handler_ref).is_ok()
    {
        (Some(handler_ref.to_string()), None)
    } else {
        (None, Some(handler_ref.to_string()))
    };

    Some(SkillExecuteRequest {
        skill_id,
        skill_name,
        input_params: Some(request.message.clone()),
        group_id: request.group_id.clone(),
        correlation_id: Some(correlation_id.to_string()),
        parent_execution_id: None,
        // The request's tokens are its headers'.
        approval_token: None,
        approvals: approvals.clone(),
        data_scope_conflicts: Vec::new(),
        input_as_sent: Some(message_as_sent.clone()),
        input_view: crate::models::proxy::SkillInputView::A2aMessage,
        // An A2A capability runs the skill, not a named script.
        script: None,
        activation: None,
    })
}

/// Run the skill an inbound task is bound to. `Ok` is the task's answer and
/// the skill execution's record; `Err` the skill's refusal or failure, its
/// record ([`SkillError::record`]: the refused step its gate recorded, or
/// the execution's completed event) carried with it. The execution has no
/// row of its own: its record rides on the task's ([`StepRecord::fold`]),
/// so its event is written with the task's row.
///
/// [`StepRecord::fold`]: crate::services::action_gate::StepRecord::fold
async fn dispatch_skill(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    skill_req: Option<&SkillExecuteRequest>,
    run: &RunScope,
) -> Result<(Value, crate::services::action_gate::StepRecord), SkillError> {
    let skill_req = skill_req.ok_or_else(|| SkillError {
        status_code: 404,
        message: "Skill handler_ref is null; handler not fully configured".to_string(),
        body: None,
        refusal: None,
        argument_policy_denied: false,
        run_refusal: None,
        run_policy: None,
        record: Default::default(),
        error_type: None,
    })?;

    // The inbound route admitted this task as the run's action. A refusal
    // of the skill's gate carries the refused step's record.
    let mut result = skill_orchestrator::execute_skill(
        state,
        auth_ctx,
        skill_req,
        correlation_id,
        run,
        crate::services::run_controls::StepKind::PartOfAction,
    )
    .await?;

    // Run the dispatched execution and settle it. This path used to
    // return here with `execution_status: RUNNING`: nothing ran the skill and
    // the RUNNING row held one of the group's concurrent-execution slots for
    // good.
    let settlement = skill_orchestrator::run_and_settle(
        state,
        auth_ctx,
        &auth_ctx.tenant_id,
        &mut result,
        skill_req.input_params.as_ref(),
    )
    .await;
    // The execution's event, completed by the settlement.
    let record = std::mem::take(&mut result.dispatched.record);
    let refused = |status_code: u16,
                   message: String,
                   refusal: Option<&'static str>,
                   error_type: Option<&'static str>,
                   record: crate::services::action_gate::StepRecord| SkillError {
        status_code,
        message,
        body: None,
        refusal,
        argument_policy_denied: false,
        run_refusal: None,
        run_policy: None,
        record: Box::new(record),
        error_type,
    };
    let output = match settlement {
        skill_orchestrator::Settlement::Ran { output, .. } => output,
        skill_orchestrator::Settlement::OutputBlocked { message, .. } => {
            return Err(refused(403, message, None, None, record));
        }
        // The policy attachments refused the output: nothing leaves.
        skill_orchestrator::Settlement::Refused(r) => {
            let mut record = record;
            record.name_refusing_policy(&r.policy_ref);
            return Err(refused(
                r.status().as_u16(),
                r.message(),
                Some(r.row_subtype()),
                Some(r.code),
                record,
            ));
        }
        // Cancelled while it ran (a revocation of its version): nothing leaves.
        skill_orchestrator::Settlement::Cancelled { message } => {
            return Err(SkillError {
                status_code: 409,
                message,
                body: None,
                refusal: None,
                argument_policy_denied: false,
                run_refusal: None,
                run_policy: None,
                record: Default::default(),
                error_type: None,
            });
        }
        skill_orchestrator::Settlement::GuardrailsUnavailable(e) => {
            tracing::error!(error = %e, "guardrail configs unavailable for A2A skill output; refusing (fail closed)");
            return Err(refused(
                503,
                "guardrails_unavailable: refusing to return an unchecked skill result".to_string(),
                Some(constants::proxy_subtype::ENGINE_FAILURE),
                None,
                record,
            ));
        }
    };

    Ok((
        json!({
            "handler": "skill",
            "execution_id": result.execution_id,
            "skill_id": result.skill_id,
            "skill_name": result.skill_name,
            "skill_version": result.skill_version,
            "execution_status": result.execution_status,
            "correlation_id": result.correlation_id,
            "group_id": result.group_id,
            "group_name": result.group_name,
            "output": output,
        }),
        record,
    ))
}

#[allow(clippy::too_many_arguments)]
fn write_inbound_proxy_log(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    status_code: u16,
    duration_ms: f64,
    success: bool,
    error: Option<&str>,
    ids: &StepLogIds,
    capability: Option<&str>,
) {
    let log = build_inbound_log(
        auth_ctx,
        correlation_id,
        card_id,
        resource_group_id,
        status_code,
        duration_ms,
        success,
        error,
        ids,
        capability,
    );
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

/// The inbound step's audit row, for callers that stamp more on it.
#[allow(clippy::too_many_arguments)]
fn build_inbound_log(
    auth_ctx: &AuthContext,
    correlation_id: &str,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    status_code: u16,
    duration_ms: f64,
    success: bool,
    error: Option<&str>,
    ids: &StepLogIds,
    capability: Option<&str>,
) -> crate::models::db::ProxyLogInsert {
    let mut log = proxy_logger::build_proxy_log(
        constants::proxy::A2A,
        auth_ctx,
        "POST",
        "/v1/proxy/a2a/inbound",
        None,
        card_id,
        status_code,
        duration_ms,
        success,
        error,
        correlation_id,
    );
    log.proxy_subtype = Some(PROXY_SUBTYPE_INBOUND.to_string());
    log.root_task_id = ids.root_task_id.clone();
    log.delegation_depth = ids.depth;
    crate::services::tool_pricing::apply_to_row(&mut log, ids.price);
    ids.record.apply_to_row(&mut log);
    log.current_task_id = ids.current_task_id.clone();
    log.parent_task_id = ids.parent_task_id.clone();
    // Capability is the dotted name the caller asked us to invoke
    // (e.g. `hello`, `billing.refund`). Stored on
    // `proxy_logs.mcp_capability_name` — same column the outbound
    // writer uses so the admin Agent Usage panel can aggregate
    // across both directions. Without this, inbound rows land with
    // NULL and the panel's per-capability rollup shows
    // "Capability calls: 0" even when requests succeeded.
    log.mcp_capability_name = capability.map(str::to_owned);
    log.resource_group_id = resource_group_id
        .map(str::to_owned)
        .or_else(|| auth_ctx.resolved_group_id.clone());
    log
}

/// The inbound task a refusal answers: its card, its group, its step's ids
/// and the capability it asked for.
struct InboundStep<'a> {
    card_id: &'a str,
    resource_group_id: Option<&'a str>,
    ids: &'a StepLogIds,
    capability: &'a str,
}

/// A gate's refusal of the skill an inbound task is dispatched to.
struct SkillRefusal<'a> {
    status: StatusCode,
    message: &'a str,
    /// The refusal subtype of the gate that said no, when it names one.
    subtype: Option<&'a str>,
    /// An argument policy on the skill's input denied the call.
    argument_policy_denied: bool,
    /// The code the refusal names (a policy attachment's), for the row's
    /// `error_type`.
    error_type: Option<&'static str>,
}

/// The answer to an inbound task the skill's gates refuse, and its audit
/// row: the same whether the refusal is met at the skill or foreseen by the
/// route's own gate (`a2a_governance::Outcome::RefusedLater`). A gate's
/// refusal keeps its subtype (data scope, run controls, engine failure), so
/// it is sealed as the verdict it is, not as a failed step; an
/// argument-policy denial is the flagged denial the REST skill route
/// records.
fn inbound_skill_refusal(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    step: InboundStep<'_>,
    refusal: SkillRefusal<'_>,
) -> Response {
    let InboundStep {
        card_id,
        resource_group_id,
        ids,
        capability,
    } = step;
    let SkillRefusal {
        status,
        message,
        subtype,
        argument_policy_denied,
        error_type,
    } = refusal;
    if !argument_policy_denied && subtype.is_none() {
        return log_inbound_and_fail(
            state,
            auth_ctx,
            correlation_id,
            start,
            Some(card_id),
            resource_group_id,
            ids,
            status,
            message,
            Some(capability),
        );
    }
    let mut log = build_inbound_log(
        auth_ctx,
        correlation_id,
        Some(card_id),
        resource_group_id,
        status.as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ids,
        Some(capability),
    );
    match subtype {
        _ if argument_policy_denied => crate::services::proxy_logger::apply_policy_deny(&mut log),
        Some(subtype) => log.proxy_subtype = Some(subtype.to_string()),
        None => {}
    }
    if let Some(error_type) = error_type {
        log.error_type = Some(error_type.to_owned());
    }
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(status, message)
}

/// An inbound refusal a gate decided before any handler ran, stamped with
/// the gate's subtype so it is sealed as the verdict it was.
#[allow(clippy::too_many_arguments)]
fn log_inbound_and_refuse_as(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    status: StatusCode,
    subtype: &str,
    message: &str,
    capability: Option<&str>,
) -> Response {
    let mut log = build_inbound_log(
        auth_ctx,
        correlation_id,
        card_id,
        resource_group_id,
        status.as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
        false,
        Some(message),
        ids,
        capability,
    );
    log.proxy_subtype = Some(subtype.to_string());
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
    error_response(status, message)
}

#[allow(clippy::too_many_arguments)]
fn log_inbound_and_fail(
    state: &SharedState,
    auth_ctx: &AuthContext,
    correlation_id: &str,
    start: Instant,
    card_id: Option<&str>,
    resource_group_id: Option<&str>,
    ids: &StepLogIds,
    status: StatusCode,
    message: &str,
    capability: Option<&str>,
) -> Response {
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    write_inbound_proxy_log(
        state,
        auth_ctx,
        correlation_id,
        card_id,
        resource_group_id,
        status.as_u16(),
        duration_ms,
        false,
        Some(message),
        ids,
        capability,
    );
    error_response(status, message)
}

// ---------------------------------------------------------------------------
// Unit tests — dispatch, discovery and wire shapes. The A2A policy is
// tested where it is evaluated (`services::a2a_governance`) and over HTTP
// in `tests/integration/a2a_governance.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------
    // The published card, from the body the control plane stores.
    // -----------------------------------------------------------------

    /// An unsigned partner card as the control plane stores it
    /// (`card_as_stored`): it had `"signatures": null` (or `[]`) as
    /// received, and is stored without the member.
    fn stored_unsigned_partner_card() -> Value {
        serde_json::json!({
            "name": "partner",
            "description": "d",
            "version": "2.0.0",
            "supportedInterfaces": [{"url": "https://partner.example/a2a",
                                     "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{"id": "s1", "name": "S", "description": "d", "tags": ["t"]}]
        })
    }

    #[test]
    fn an_unsigned_partner_card_as_stored_is_published() {
        let published = published_card(&stored_unsigned_partner_card(), None).expect("published");
        assert!(published.get("signatures").is_none());
        assert_eq!(published["name"], "partner");
        let with_none = {
            let mut card = stored_unsigned_partner_card();
            card["signatures"] = serde_json::json!([]);
            card
        };
        assert!(published_card(&with_none, None).is_ok());
    }

    #[test]
    fn a_body_with_null_signatures_is_never_published() {
        // serde refuses `null` for the card's `signatures` array: the
        // control plane must never store one (it stores none as absent).
        let mut card = stored_unsigned_partner_card();
        card["signatures"] = Value::Null;
        assert!(matches!(
            published_card(&card, None),
            Err(NotPublished::NotAnAgentCard(_))
        ));
    }

    // -----------------------------------------------------------------
    // Inbound handler dispatch — decision logic only, no HTTP.
    // -----------------------------------------------------------------

    #[test]
    fn only_a_skill_runs_on_the_legacy_route() {
        assert_eq!(legacy_runnable(Some("skill")), Ok(()));
        for unrun in [
            Some("noop"),
            None,
            Some(""),
            Some("  "),
            Some("multi_turn_demo"),
            Some("webhook"),
            Some("SKILL"),
        ] {
            assert!(legacy_runnable(unrun).is_err(), "{unrun:?} is not run");
        }
    }

    #[test]
    fn discovery_response_carries_no_flat_signature_fields() {
        // A signed card's signatures are the JWS `signatures[]` of the
        // published card; the response carries no other signature.
        let resp = A2ACardDiscoveryResponse {
            id: "x".into(),
            tenant_id: "t".into(),
            name: "n".into(),
            version: "1.0.0".into(),
            trust_tier: "tenant_signed".into(),
            a2a_version: "1.0".into(),
            card: json!({"name": "n", "signatures": [{"protected": "p", "signature": "s"}]}),
        };
        let v = serde_json::to_value(&resp).unwrap();
        for gone in ["signature", "signature_algorithm", "signed_by", "signed_at"] {
            assert!(v.get(gone).is_none(), "{gone}");
        }
        assert_eq!(v["card"]["signatures"][0]["protected"], "p");
    }

    #[test]
    fn handler_type_constants_match_python() {
        // Synchronisation guard — the Python model declares
        // HANDLER_TYPE_SKILL="skill" (and no "noop": a capability bound to
        // no handler is refused, never acknowledged).
        assert_eq!(HANDLER_TYPE_SKILL, "skill");
    }

    #[test]
    fn discovery_router_builds_without_path_conflicts() {
        // `/.well-known/agent-card/{tenant_id}/{card_name}` and
        // `/.well-known/a2a-jwks/{tenant_id}` share the well-known
        // prefix; constructing the router proves axum resolves
        // them without ambiguity.
        let _ = discovery_router();
    }

    #[test]
    fn proxy_subtype_constants_are_stable() {
        // Mission Control queries will key on these strings when
        // rendering the inbound/outbound columns of the delegation
        // graph — silent renames would break the UI.
        assert_eq!(PROXY_SUBTYPE_INBOUND, "inbound");
        assert_eq!(PROXY_SUBTYPE_OUTBOUND, "outbound");
    }

    // -----------------------------------------------------------------
    // Graph-tree identifier construction
    // -----------------------------------------------------------------

    #[test]
    fn step_log_ids_none_are_all_empty() {
        let ids = StepLogIds::none();
        assert!(ids.root_task_id.is_none());
        assert!(ids.current_task_id.is_none());
        assert!(ids.parent_task_id.is_none());
        assert!(ids.depth.is_none());
    }

    #[test]
    fn step_log_ids_at_root_have_no_parent() {
        let root = Ulid::new();
        let ids = StepLogIds::from_step(root, None, root, 0);
        assert_eq!(
            ids.root_task_id.as_deref(),
            Some(root.to_string()).as_deref()
        );
        assert_eq!(
            ids.current_task_id.as_deref(),
            Some(root.to_string()).as_deref()
        );
        assert!(
            ids.parent_task_id.is_none(),
            "root step must have null parent"
        );
        assert_eq!(ids.depth, Some(0));
    }

    #[test]
    fn step_log_ids_mid_chain_record_own_depth_and_parent() {
        // An A2A step that received an inbound chain at depth=2 logs
        // its OWN depth (2), not the downstream's depth (3). This
        // was the semantic bug corrected when StepLogIds was
        // introduced.
        let root = Ulid::new();
        let parent = Ulid::new();
        let me = Ulid::new();
        let ids = StepLogIds::from_step(me, Some(parent), root, 2);
        assert_eq!(
            ids.root_task_id.as_deref(),
            Some(root.to_string()).as_deref()
        );
        assert_eq!(
            ids.current_task_id.as_deref(),
            Some(me.to_string()).as_deref()
        );
        assert_eq!(
            ids.parent_task_id.as_deref(),
            Some(parent.to_string()).as_deref()
        );
        assert_eq!(ids.depth, Some(2));
    }

    #[test]
    fn step_log_ids_distinguish_root_from_descendant_at_depth_zero() {
        // Paranoia guard: at the root, parent_task_id MUST be null
        // even though depth=0. Confusing these lets Mission Control
        // draw a self-loop edge which renders as a broken tree.
        let me = Ulid::new();
        let root_ids = StepLogIds::from_step(me, None, me, 0);
        assert!(root_ids.parent_task_id.is_none());

        // Contrast — if somehow a depth=0 row appeared with a parent,
        // the fields carry the parent through so the operator sees
        // the inconsistency instead of it being silently normalised.
        let fake_parent = Ulid::new();
        let odd_ids = StepLogIds::from_step(me, Some(fake_parent), me, 0);
        assert_eq!(
            odd_ids.parent_task_id.as_deref(),
            Some(fake_parent.to_string()).as_deref()
        );
    }

    // -- Outbound dialect selection -----------------------------------------

    #[test]
    fn pick_outbound_prefers_v1_jsonrpc_interface() {
        let card = json!({
            "supportedInterfaces": [
                {"url": "https://x/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
                {"url": "https://x/rest", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"},
                {"url": "https://x/legacy", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"}
            ]
        });
        let (url, dialect) = pick_outbound_target(&card).unwrap();
        assert_eq!(url, "https://x/rpc");
        assert_eq!(dialect, OutboundDialect::V1);
    }

    #[test]
    fn pick_outbound_falls_back_to_v03_interface() {
        let card = json!({
            "supportedInterfaces": [
                {"url": "https://x/legacy", "protocolBinding": "JSONRPC", "protocolVersion": "0.3"}
            ]
        });
        let (url, dialect) = pick_outbound_target(&card).unwrap();
        assert_eq!(url, "https://x/legacy");
        assert_eq!(dialect, OutboundDialect::V03);
    }

    #[test]
    fn pick_outbound_speaks_0_3_to_a_card_with_only_a_top_level_url() {
        let card = json!({ "url": "https://peer03.example/agent" });
        let (url, dialect) = pick_outbound_target(&card).unwrap();
        assert_eq!(url, "https://peer03.example/agent");
        assert_eq!(dialect, OutboundDialect::V03);
    }

    #[test]
    fn pick_outbound_none_when_card_has_nothing_usable() {
        let card = json!({ "supportedInterfaces": [] });
        assert!(pick_outbound_target(&card).is_none());
        let empty = json!({});
        assert!(pick_outbound_target(&empty).is_none());
    }

    #[test]
    fn compose_outbound_url_v1_appends_method_suffix() {
        assert_eq!(
            compose_outbound_url("https://x/agent", OutboundDialect::V1),
            "https://x/agent/message:send",
        );
    }

    #[test]
    fn compose_outbound_url_v1_idempotent_when_base_already_ends_with_suffix() {
        let same = "https://x/agent/message:send";
        assert_eq!(compose_outbound_url(same, OutboundDialect::V1), same,);
    }

    #[test]
    fn compose_outbound_url_v03_does_not_change_path() {
        assert_eq!(
            compose_outbound_url("https://peer/agent", OutboundDialect::V03),
            "https://peer/agent",
        );
    }

    #[test]
    fn build_outbound_body_v1_wraps_plain_message_in_envelope() {
        let msg = json!({"messageId": "m1", "role": "ROLE_USER", "parts": []});
        let body = build_outbound_body(OutboundDialect::V1, "billing.refund", &msg);
        assert_eq!(body, json!({"message": msg}));
    }

    #[test]
    fn build_outbound_body_v1_passes_preformed_envelope_through() {
        // Caller already shaped the envelope themselves — don't double-wrap.
        let envelope = json!({
            "message": {"messageId": "m1", "role": "ROLE_USER", "parts": []},
            "configuration": {"returnImmediately": true},
        });
        let body = build_outbound_body(OutboundDialect::V1, "unused", &envelope);
        assert_eq!(body, envelope);
    }

    #[test]
    fn build_outbound_body_v03_uses_capability_and_message_shape() {
        let msg = json!({"any": "json"});
        let body = build_outbound_body(OutboundDialect::V03, "billing.refund", &msg);
        assert_eq!(
            body,
            json!({"capability": "billing.refund", "message": msg})
        );
    }
}

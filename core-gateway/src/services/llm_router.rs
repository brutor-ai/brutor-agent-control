// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//
// LLM routing — resolves model, builds upstream request, handles
// fallback chains, routing groups, and streaming.
//
// This is the router of the proxy layer. Provider-specific URL
// discovery, parameter mapping, and parameter dropping are handled
// by the `providers` module.
//
// Implements these routing strategies:
//   - usage-based-routing-v2 (lowest TPM with RPM/TPM limit enforcement)
//   - least-busy (fewest active requests)
//   - latency-based-routing (lowest EMA latency)
//   - cost-based-routing (cheapest by blended input+output rate; deterministic,
//     so across capability tiers it is a static pin, not an optimisation)
//   - simple-shuffle (weighted random)
//
// Plus: cooldown tracking, system prompt injection, context window
// pre-call filtering, concurrency limiting, and response caching.

use std::time::Duration;

use crate::services::upstream_send::{self, ProviderAuth, ProviderClient, UpstreamRequest};
use serde_json::Value;
use sqlx::PgPool;

use crate::models::db::{LlmModel, LlmRoutingGroup};
use crate::models::proxy::{ChatCompletionRequest, UsageInfo};
use crate::services::db_errors::DbResultExt;
use crate::services::encryption::EncryptionService;
use crate::services::llm_adapter::error_class::{self, UpstreamClass};
use crate::services::prompt_caching::PromptCacheSession;
use crate::services::providers;
use crate::services::router_state::RouterState;

tokio::task_local! {
    /// Prompt-derived signals for content-aware routing strategies, scoped by
    /// the preflight path just around model resolution.
    ///
    /// Model selection is otherwise deliberately content-blind — selectors see
    /// candidate models and rate-limit state, never the prompt. The
    /// `complexity-based-routing` strategy is the one exception, and it reads
    /// the prompt through here rather than by widening `resolve_model`'s public
    /// signature for a strategy almost nobody enables. Unset (the default, and
    /// the case for every caller that does not opt in) means content-aware
    /// strategies fall back to the group's ordinary behaviour.
    pub static ROUTING_REQUEST_CONTEXT: Option<RoutingRequestContext>;
}

/// The slice of a request that content-aware routing may look at.
///
/// Deliberately narrow: the latest user turn, the system instructions, and how
/// many tools were offered. No history, no tool *contents*, no identifiers —
/// a routing strategy has no business reading more of the prompt than it
/// scores, and keeping this small bounds what a future strategy can reach for.
#[derive(Debug, Clone, Default)]
pub struct RoutingRequestContext {
    pub user_text: String,
    pub system_text: Option<String>,
    pub tool_count: usize,
}

impl RoutingRequestContext {
    /// Extract routing signals from a raw JSON request body.
    ///
    /// Returns `None` when the body is absent, unparseable, or carries no user
    /// turn — all of which mean "no content to route on", never an error. This
    /// runs on the hot path for every request, so it must never fail loudly and
    /// must never panic on a hostile body.
    pub fn from_body(body: Option<&str>) -> Option<Self> {
        let raw = body?;
        let json: serde_json::Value = serde_json::from_str(raw).ok()?;

        // Tools may be declared as `tools` (chat/Anthropic) or `functions`
        // (legacy). Count only; contents are never read.
        let tool_count = json
            .get("tools")
            .or_else(|| json.get("functions"))
            .and_then(|t| t.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        // Anthropic carries the system prompt as a top-level field; OpenAI
        // carries it as a message role. Collect both shapes.
        let mut system_parts: Vec<String> = Vec::new();
        if let Some(sys) = json.get("system")
            && let Some(s) = content_to_text(sys)
        {
            system_parts.push(s);
        }

        let mut user_text: Option<String> = None;
        if let Some(messages) = json.get("messages").and_then(|m| m.as_array()) {
            // Walk backwards: the latest user turn is the request, and earlier
            // turns are context we deliberately do not score.
            for msg in messages.iter().rev() {
                let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("");
                let text = msg.get("content").and_then(content_to_text);
                match (role, text) {
                    ("user", Some(t)) if user_text.is_none() && !t.trim().is_empty() => {
                        user_text = Some(t);
                    }
                    ("system" | "developer", Some(t)) if !t.trim().is_empty() => {
                        system_parts.push(t);
                    }
                    _ => {}
                }
            }
        }

        // Completions-style bodies have no messages at all.
        let user_text = user_text.or_else(|| {
            json.get("prompt")
                .and_then(content_to_text)
                .or_else(|| json.get("input").and_then(content_to_text))
        })?;

        Some(Self {
            user_text,
            system_text: if system_parts.is_empty() {
                None
            } else {
                system_parts.reverse();
                Some(system_parts.join(" "))
            },
            tool_count,
        })
    }
}

/// Flatten a `content` value to plain text.
///
/// Handles the three shapes providers use: a bare string, an array of content
/// parts (`[{"type":"text","text":"..."}]`), and an array of bare strings.
/// Non-text parts (images, audio) contribute nothing rather than erroring —
/// a multimodal request simply scores on whatever text it carries.
fn content_to_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(parts) => {
            let joined: Vec<String> = parts
                .iter()
                .filter_map(|p| match p {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Object(_) => p
                        .get("text")
                        .and_then(|t| t.as_str())
                        .map(|s| s.to_string()),
                    _ => None,
                })
                .collect();
            if joined.is_empty() {
                None
            } else {
                Some(joined.join(" "))
            }
        }
        _ => None,
    }
}

tokio::task_local! {
    /// The exact JSON body POSTed to the upstream provider for the
    /// current request, captured by the deepest forward function just
    /// before send. The route handler scopes this and reads it so the
    /// proxy log records *what was actually sent to the LLM* — resolved
    /// real model, provider-translated shape (e.g. OpenAI→Anthropic
    /// Messages), injected system prompt, and prompt-cache markers —
    /// rather than the inbound client body. Audit fidelity: the log
    /// matches the bytes the provider received.
    pub static OUTBOUND_REQUEST_BODY: std::cell::RefCell<Option<String>>;
}

/// Record the final outbound provider body for proxy logging. No-op
/// unless the caller scoped [`OUTBOUND_REQUEST_BODY`] (so internal
/// callers / tests that don't care are unaffected). Call this at every
/// upstream send site, after all request mutations are applied.
pub fn record_outbound_body(body: &Value) {
    let _ = OUTBOUND_REQUEST_BODY.try_with(|cell| {
        *cell.borrow_mut() = Some(serde_json::to_string(body).unwrap_or_default());
    });
}

#[derive(Debug)]
pub struct LlmRouteResult {
    pub model: LlmModel,
    pub response_body: Value,
    pub usage: Option<UsageInfo>,
    pub status_code: u16,
    pub used_fallback: bool,
    pub fallback_reason: Option<String>,
}

// =========================================================================
// Model resolution
// =========================================================================

/// Open the row's two stored credentials in place: `api_key` and
/// `provider_config` (JSON, cloud credentials). One rule for every loader
/// (the model cache, the router's own queries, the batch loops)):
///
/// * the columns hold ciphertext and nothing else (the Control Plane
///   encrypts both, and refuses to store either without its encryption
///   service). A stored ciphertext that decrypts is replaced with its
///   plaintext;
/// * a stored value the gateway cannot open (written under another
///   `ENCRYPTION_KEY`, an envelope the gateway cannot unwrap, or a value
///   that is not ciphertext at all) is removed and the row is marked
///   `credential_unreadable`, which `providers::dispatch_refusal` refuses.
///   It is never used as the credential: sent as read, it would hand the
///   provider whatever is stored as the bearer;
/// * a row is opened once (`credentials_opened`). A row the cache opened
///   can pass here again and is left as it is: whether a value is stored
///   or opened is a fact carried on the row, never read from its shape.
///
/// The log line names the row, never the value.
pub fn open_model_credentials(model: &mut LlmModel, encryption: &EncryptionService) {
    if model.credentials_opened {
        return;
    }
    model.credentials_opened = true;
    for (field, name) in [
        (&mut model.api_key, "api_key"),
        (&mut model.provider_config, "provider_config"),
    ] {
        let Some(stored) = field.as_deref().filter(|v| !v.is_empty()) else {
            continue;
        };
        let row = crate::services::encryption::Row::new(
            "llm_model",
            name,
            &model.id,
            Some(&model.tenant_id),
        );
        match encryption.decrypt_row(row, stored) {
            Ok(plain) => *field = Some(plain),
            Err(e) => {
                tracing::error!(
                    tenant_id = %model.tenant_id,
                    model_id = %model.id,
                    field = name,
                    "stored model credential is not a ciphertext this gateway can open ({e}); \
                     the model is refused until it is saved again under this ENCRYPTION_KEY"
                );
                *field = None;
                model.credential_unreadable = true;
            }
        }
    }
}

/// Resolve a model by name or ID, considering routing groups and tenant scope.
/// Uses ModelCache when available (cache-first, DB on miss).
/// Decrypts the model's `api_key` field if it's encrypted (Fernet token).
/// Route a "virtual" routing-group selector model to one of its
/// member models. The control plane creates one `LlmModel` per
/// routing group (an id of its own, model_name = the group's
/// id, mode = "routing", api_key = NULL, provider = the synthetic
/// `routing_group` provider) so admins can target the group as
/// if it were any other model. Without this redirect, that
/// virtual row gets returned to the request pipeline verbatim,
/// the proxy treats it as a real upstream, sends it (with no
/// API key) to the routing_group "provider" — which isn't a real
/// upstream — and the user sees a misleading 401 from OpenAI
/// because the proxy fell through to its default endpoint.
///
/// We catch every exit from `resolve_model` (cache hit, cache
/// miss, by-id, by-name) so the redirect happens regardless of
/// the path the admin used to address the group.
async fn redirect_if_routing(
    model: LlmModel,
    db: &PgPool,
    tenant_id: &str,
    router_state: &RouterState,
    encryption: Option<&EncryptionService>,
    provider_cache: Option<&std::sync::Arc<crate::services::cache::ProviderCache>>,
) -> Result<LlmModel, LlmRouterError> {
    // Pass-through for the common case — direct model.
    if model.mode.as_deref() != Some("routing") {
        return Ok(model);
    }

    // Routing virtual model. The `routing_group_id` column on
    // the virtual row points at the parent group; look it up by
    // id (NOT by name — `ModelCache::get_routing_group` keys on
    // name and would miss the convention `model_name = group.id`
    // used by the control plane's `create_routing_group`).
    let group_id = model.routing_group_id.as_deref().ok_or_else(|| {
        LlmRouterError::ModelNotFound(format!(
            "virtual routing model {} has mode=routing but routing_group_id is NULL — \
             control-plane create_routing_group bug",
            model.id
        ))
    })?;

    let group: LlmRoutingGroup = sqlx::query_as(
        "SELECT * FROM llm_routing_group WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(group_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
    .map_err(|e| LlmRouterError::DbError(e.to_string()))?
    .ok_or_else(|| {
        LlmRouterError::ModelNotFound(format!(
            "routing group {group_id} (referenced by virtual model {}) not found or disabled",
            model.id
        ))
    })?;

    let mut selected = select_from_routing_group(
        db,
        &group,
        tenant_id,
        router_state,
        &std::collections::HashSet::new(),
    )
    .await?;
    if let Some(pc) = provider_cache {
        pc.stamp_one(&mut selected).await;
    }
    // Member API keys are encrypted at rest. The virtual row
    // had no key — we MUST decrypt the chosen member's,
    // otherwise the upstream call goes out with the ciphertext
    // bytes (or no auth header at all) and 401s. This was the
    // exact failure mode the user hit before this redirect was
    // wired in.
    if let Some(enc) = encryption {
        open_model_credentials(&mut selected, enc);
    }
    tracing::debug!(
        virtual_model_id = %model.id,
        group_id = %group.id,
        group_name = %group.name,
        selected_model_id = %selected.id,
        selected_model_name = %selected.model_name,
        selected_provider = %selected.provider,
        "Redirected routing-group virtual model to member"
    );
    Ok(selected)
}

/// Refuse a model whose endpoint the outbound policy denies.
///
/// `api_url` is tenant-configured. The policy client's DNS resolver drops
/// denied addresses for hostnames, but hyper never resolves an IP-literal
/// host, so `http://169.254.169.254/…` or `http://[fd00:ec2::254]/` would
/// be fetched directly. A model with no `api_url` uses a provider default
/// (a public hostname) and passes. Called on every model the router can
/// dispatch to: [`resolve_model`], fallback candidates, sticky pins, batch
/// jobs, video jobs and the catalog probe.
pub fn guard_model_url(model: &LlmModel) -> Result<(), LlmRouterError> {
    let Some(url) = model
        .api_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    else {
        return Ok(());
    };
    crate::services::outbound_policy::check_url(url).map_err(|denied| {
        tracing::warn!(
            model_id = %model.id,
            host = %denied.host,
            reason = denied.reason,
            "model endpoint refused by outbound policy"
        );
        LlmRouterError::OutboundDenied(denied.to_string())
    })
}

/// Resolve the model a request names, then refuse it if its endpoint is
/// not a permitted outbound destination ([`guard_model_url`]).
pub async fn resolve_model(
    db: &PgPool,
    tenant_id: &str,
    model_name: Option<&str>,
    model_id: Option<&str>,
    router_state: &RouterState,
    encryption: Option<&EncryptionService>,
    model_cache: Option<&crate::services::cache::ModelCache>,
    provider_cache: Option<&std::sync::Arc<crate::services::cache::ProviderCache>>,
) -> Result<LlmModel, LlmRouterError> {
    let model = resolve_model_unchecked(
        db,
        tenant_id,
        model_name,
        model_id,
        router_state,
        encryption,
        model_cache,
        provider_cache,
    )
    .await?;
    guard_model_url(&model)?;
    Ok(model)
}

async fn resolve_model_unchecked(
    db: &PgPool,
    tenant_id: &str,
    model_name: Option<&str>,
    model_id: Option<&str>,
    router_state: &RouterState,
    encryption: Option<&EncryptionService>,
    model_cache: Option<&crate::services::cache::ModelCache>,
    provider_cache: Option<&std::sync::Arc<crate::services::cache::ProviderCache>>,
) -> Result<LlmModel, LlmRouterError> {
    tracing::debug!(
        model_name = ?model_name,
        model_id = ?model_id,
        tenant_id,
        "Resolving model"
    );

    // By explicit ID
    if let Some(id) = model_id {
        // Cache-first lookup
        if let Some(cache) = model_cache {
            if let Some(model) = cache.get_model_by_id(tenant_id, id).await {
                tracing::debug!(
                    model_id = %model.id,
                    model_name = %model.model_name,
                    provider = %model.provider,
                    cached = true,
                    "Resolved model by ID (cached)"
                );
                // ModelCache already decrypts api_key on load.
                // Routing-virtual models still need to redirect
                // to a real member — see `redirect_if_routing`.
                return Box::pin(redirect_if_routing(
                    model.as_ref().clone(),
                    db,
                    tenant_id,
                    router_state,
                    encryption,
                    provider_cache,
                ))
                .await;
            }
            return Err(LlmRouterError::ModelNotFound(id.to_string()));
        }

        // Fallback: direct DB query (no cache available)
        let model: Option<LlmModel> = sqlx::query_as(concat!(
            "SELECT * FROM llm_model WHERE id = $1 AND tenant_id = $2 AND ",
            crate::model_available_sql!("")
        ))
        .bind(id)
        .bind(tenant_id)
        .fetch_optional(db)
        .await
        .map_err(|e| LlmRouterError::DbError(e.to_string()))?;

        let mut model = model.ok_or_else(|| LlmRouterError::ModelNotFound(id.to_string()))?;
        if let Some(pc) = provider_cache {
            pc.stamp_one(&mut model).await;
        }
        tracing::debug!(
            model_id = %model.id,
            model_name = %model.model_name,
            provider = %model.provider,
            "Resolved model by ID"
        );

        if let Some(enc) = encryption {
            open_model_credentials(&mut model, enc);
        }
        return Box::pin(redirect_if_routing(
            model,
            db,
            tenant_id,
            router_state,
            encryption,
            provider_cache,
        ))
        .await;
    }

    // By model_name (provider model string like "gpt-4o")
    if let Some(name) = model_name {
        // Cache-first: check routing group, then direct model
        if let Some(cache) = model_cache {
            // Check routing group first
            // A failed read is a database error (503), not a miss that
            // falls through to "Model not found".
            if let Some(group) = cache
                .get_routing_group(tenant_id, name)
                .await
                .map_err(|e| LlmRouterError::DbError(e.to_string()))?
            {
                tracing::debug!(
                    group_name = %group.name,
                    strategy = ?group.routing_strategy,
                    cached = true,
                    "Resolved as routing group (cached), selecting model"
                );
                let mut model = select_from_routing_group(
                    db,
                    &group,
                    tenant_id,
                    router_state,
                    &Default::default(),
                )
                .await?;
                if let Some(enc) = encryption {
                    open_model_credentials(&mut model, enc);
                }
                return Ok(model);
            }

            // Direct model lookup via cache. Note: a request
            // with `model = <routing_group_id>` lands here when
            // the cache's name-keyed routing-group lookup misses
            // (it keys on `name`, not `id`, while the virtual
            // model's `model_name` is the group's id). The
            // virtual row IS findable via this direct lookup;
            // `redirect_if_routing` then dispatches it to a
            // member. Without that helper the proxy would
            // forward the virtual row upstream and 401 because
            // it has no API key.
            if let Some(model) = cache.get_model(tenant_id, name).await {
                tracing::debug!(
                    model_id = %model.id,
                    model_name = %model.model_name,
                    provider = %model.provider,
                    cached = true,
                    "Resolved model by name (cached)"
                );
                return Box::pin(redirect_if_routing(
                    model.as_ref().clone(),
                    db,
                    tenant_id,
                    router_state,
                    encryption,
                    provider_cache,
                ))
                .await;
            }
            return Err(LlmRouterError::ModelNotFound(name.to_string()));
        }

        // Fallback: direct DB queries (no cache available)

        // First check if it's a routing group name
        let group: Option<LlmRoutingGroup> = sqlx::query_as(
            "SELECT * FROM llm_routing_group WHERE name = $1 AND tenant_id = $2 AND enabled = true",
        )
        .bind(name)
        .bind(tenant_id)
        .fetch_optional(db)
        .await
        .map_err(|e| LlmRouterError::DbError(e.to_string()))?;

        if let Some(group) = group {
            tracing::debug!(
                group_name = %group.name,
                strategy = ?group.routing_strategy,
                "Resolved as routing group, selecting model"
            );
            let mut model =
                select_from_routing_group(db, &group, tenant_id, router_state, &Default::default())
                    .await?;
            if let Some(enc) = encryption {
                open_model_credentials(&mut model, enc);
            }
            return Ok(model);
        }

        // Direct model lookup
        let model: Option<LlmModel> = sqlx::query_as(concat!(
            "SELECT * FROM llm_model \
                 WHERE (model_name = $1 OR name = $1 OR id = $1) AND tenant_id = $2 AND ",
            crate::model_available_sql!(""),
            " ORDER BY routing_weight DESC NULLS LAST LIMIT 1"
        ))
        .bind(name)
        .bind(tenant_id)
        .fetch_optional(db)
        .await
        .map_err(|e| LlmRouterError::DbError(e.to_string()))?;

        let mut model = model.ok_or_else(|| LlmRouterError::ModelNotFound(name.to_string()))?;
        if let Some(pc) = provider_cache {
            pc.stamp_one(&mut model).await;
        }
        tracing::debug!(
            model_id = %model.id,
            model_name = %model.model_name,
            provider = %model.provider,
            "Resolved model by name"
        );

        if let Some(enc) = encryption {
            open_model_credentials(&mut model, enc);
        }
        return Box::pin(redirect_if_routing(
            model,
            db,
            tenant_id,
            router_state,
            encryption,
            provider_cache,
        ))
        .await;
    }

    Err(LlmRouterError::NoModelSpecified)
}

// =========================================================================
// Routing strategy selection
// =========================================================================

/// Select a model from a routing group based on the group's strategy.
///
/// Pre-call checks applied before strategy selection:
///   1. Filter out cooled-down models
///   2. Filter out models that exceeded RPM limits
///   3. Filter out models that exceeded TPM limits
///
/// Nothing else is checked here: the group's `enable_pre_call_checks`,
/// `region_filter` and `min_context_window` were never read,
/// and the group's concurrency and rate caps are dimensions of
/// the call's admission, not of selection.
///
/// With no member left the error is `AllModelsBusy`, carrying the shortest
/// wait after which one is available again.
async fn select_from_routing_group(
    db: &PgPool,
    group: &LlmRoutingGroup,
    tenant_id: &str,
    router_state: &RouterState,
    // Members this request has already asked (its fallback walk's visited
    // set): never chosen again.
    exclude: &std::collections::HashSet<String>,
) -> Result<LlmModel, LlmRouterError> {
    // Spend caps used to be enforced here against the routing
    // group's own `budget_limit_usd` / `current_month_cost_usd`
    // columns. Those columns were removed because the platform
    // already enforces tenant + group + user spend limits via
    // the resource-group `usage_limits` system, which integrates
    // with per-request cost accounting. Routing-group-only
    // budgets were a duplicate path that never got wired into
    // the cost-write loop, so they were effectively dead.

    // Group concurrency (`max_parallel_requests`) is NOT acquired here.
    // It used to be taken as a `RouterState` counter at selection time and never
    // released, so the group wedged permanently after `max_parallel_requests`
    // lifetime requests. It is now enforced as an RAII slot in
    // `usage::acquire_llm_concurrency` (keyed `llm:rg:{tenant_id}:{group_id}`), acquired once
    // the request is admitted and released on Drop — see the selected member's
    // `routed_via_group_id` stamp below, which the handler passes through.

    let mut models = get_group_models(db, &group.id, tenant_id)
        .await
        .map_err(|e| LlmRouterError::DbError(e.to_string()))?;

    // Filter out virtual routing models (mode = "routing")
    models.retain(|m| m.mode.as_deref() != Some("routing") && !exclude.contains(&m.id));

    if models.is_empty() {
        return Err(LlmRouterError::ModelNotFound(format!(
            "No enabled models in routing group '{}'",
            group.name
        )));
    }

    // Members that lack a capability the group requires are never picked
    // (`required_capabilities`). Not a transient state: no retry hint.
    models.retain(|m| {
        let missing = crate::services::routing_capabilities::missing_capabilities(group, m);
        if missing.is_empty() {
            return true;
        }
        tracing::debug!(
            group = %group.name,
            model = %m.model_name,
            missing = %missing.join(", "),
            "Model excluded: lacks a required capability"
        );
        false
    });
    if models.is_empty() {
        return Err(LlmRouterError::ModelNotFound(format!(
            "No model in routing group '{}' declares the capabilities it requires",
            group.name
        )));
    }

    let cooldowns_disabled = group.disable_cooldowns.unwrap_or(false);
    // When each member left out below is available again, in seconds: the
    // shortest is the retry hint if none is left.
    let mut available_in: Vec<u64> = Vec::new();

    // Filter out cooled-down models
    if !cooldowns_disabled {
        let before = models.len();
        models.retain(|m| match router_state.cooldown_remaining(&m.id) {
            Some(left) => {
                available_in.push(left.as_secs() + u64::from(left.subsec_nanos() > 0));
                false
            }
            None => true,
        });
        let filtered = before - models.len();
        if filtered > 0 {
            tracing::debug!(
                group = %group.name,
                filtered_cooldown = filtered,
                remaining = models.len(),
                "Filtered cooled-down models"
            );
        }
    }

    // Filter out models that exceeded RPM limits
    {
        let before = models.len();
        models.retain(|m| {
            if let Some(rpm_limit) = m.rate_limit_rpm
                && rpm_limit > 0
                && router_state.check_rpm(&m.id, rpm_limit)
            {
                tracing::debug!(
                    model = %m.model_name,
                    rpm_limit,
                    current_rpm = router_state.get_rpm(&m.id),
                    "Model excluded: RPM limit reached"
                );
                available_in.push(router_state.seconds_until_rate_window_ends());
                return false;
            }
            true
        });
        let filtered = before - models.len();
        if filtered > 0 {
            tracing::debug!(group = %group.name, filtered_rpm = filtered, "Filtered RPM-exceeded models");
        }
    }

    // Filter out models that exceeded TPM limits
    {
        let before = models.len();
        models.retain(|m| {
            if let Some(tpm_limit) = m.rate_limit_tpm
                && tpm_limit > 0
                && router_state.check_tpm(&m.id, tpm_limit)
            {
                tracing::debug!(
                    model = %m.model_name,
                    tpm_limit,
                    current_tpm = router_state.get_tpm(&m.id),
                    "Model excluded: TPM limit reached"
                );
                available_in.push(router_state.seconds_until_rate_window_ends());
                return false;
            }
            true
        });
        let filtered = before - models.len();
        if filtered > 0 {
            tracing::debug!(group = %group.name, filtered_tpm = filtered, "Filtered TPM-exceeded models");
        }
    }

    // The group-level RPM/TPM caps are not decided here: they are dimensions
    // of the call's admission (`routing_limit_dims`), reserved atomically on
    // the shared counters with every other limit of the call. The per-model
    // filters above only steer selection away from a member this replica has
    // seen saturated; the admission is what enforces.

    if models.is_empty() {
        return Err(LlmRouterError::AllModelsBusy {
            group_id: group.id.clone(),
            group: group.name.clone(),
            retry_after_secs: available_in.iter().copied().min().map(|s| s.max(1)),
        });
    }

    let strategy = group
        .routing_strategy
        .as_deref()
        .unwrap_or("usage-based-routing-v2");

    tracing::debug!(
        group = %group.name,
        strategy,
        model_count = models.len(),
        models = %models.iter().map(|m| m.model_name.as_str()).collect::<Vec<_>>().join(", "),
        "Selecting from routing group"
    );

    let mut selected = match strategy {
        "simple-shuffle" => select_simple_shuffle(&models),
        "usage-based-routing" | "usage-based-routing-v2" => {
            select_usage_based(&models, router_state)
        }
        "least-busy" => select_least_busy(&models, router_state),
        "latency-based-routing" => select_latency_based(&models, router_state),
        "complexity-based-routing" => {
            select_complexity_based(db, group, tenant_id, &models, router_state).await
        }
        "cost-based-routing" => match select_cost_based(
            &models,
            cost_output_ratio(group.routing_strategy_args.as_ref()),
        ) {
            Some(m) => Ok(m),
            None => {
                // No candidate carries pricing, so there is no cost decision to
                // make. Fall through rather than dressing an arbitrary pick up
                // as one.
                tracing::warn!(
                    group_id = %group.id,
                    "cost-based routing: no model in the group has pricing — \
                     falling back to usage-based-routing"
                );
                select_usage_based(&models, router_state)
            }
        },
        _ => {
            // Unknown strategy — fall back to usage-based
            tracing::warn!(
                strategy,
                "Unknown routing strategy, using usage-based-routing-v2"
            );
            select_usage_based(&models, router_state)
        }
    }?;

    // Selection heuristics (usage-based, least-busy) read these local counts.
    if group.rpm_limit.is_some_and(|l| l > 0) {
        router_state.increment_rpm(&group.id);
    }
    // Always stamp the routing group: its `max_parallel_requests` and its
    // RPM/TPM caps bind every call routed through it. (Stamped only when a
    // TPM cap was set, the group's concurrency cap went unenforced.)
    selected.routed_via_group_id = Some(group.id.clone());
    // And its first-chunk timeout for a streamed call, when it states one.
    selected.routed_stream_timeout = group.stream_timeout.filter(|t| t.is_finite() && *t > 0.0);
    Ok(selected)
}

/// The per-minute caps of a call, as admission dimensions: the model's own
/// `rate_limit_rpm` / `rate_limit_tpm` on every call it takes (a direct
/// call, a routing-group member, a fallback), and, for a call routed
/// through a routing group, the group's `rpm_limit` / `tpm_limit`. Rolling
/// buckets on the shared counters, so they hold across replicas and under
/// concurrency (they were per-pod counts read before acting). `Err` when the
/// group cannot be read (fail closed). A model with no cap, called directly,
/// has none and reads nothing.
pub async fn routing_limit_dims(
    db: &sqlx::PgPool,
    tenant_id: &str,
    model: &LlmModel,
) -> Result<Vec<crate::services::limits::LimitDim>, sqlx::Error> {
    use crate::services::cache::usage_state::{Dim, Measure};
    use crate::services::limits::{DimRefusal, LimitDim, RateRetry};
    // The routing group's caps apply to a call routed through it; the
    // model's own caps apply to every call the model takes.
    let rg = model.routed_via_group_id.as_deref();
    let (g_rpm, g_tpm, g_name) = match rg {
        Some(rg) => {
            let row: Option<(Option<i32>, Option<i32>, String)> = sqlx::query_as(
                "SELECT rpm_limit, tpm_limit, name FROM llm_routing_group \
                 WHERE id = $1 AND tenant_id = $2",
            )
            .bind(rg)
            .bind(tenant_id)
            .fetch_optional(db)
            .await?;
            row.unwrap_or((None, None, rg.to_string()))
        }
        None => (None, None, String::new()),
    };
    let rg = rg.unwrap_or_default();
    let mut dims = Vec::new();
    for (scope, key, limit, measure, label, what) in [
        (
            "routing_group",
            format!("brutor:rgl:{tenant_id}:{rg}:rpm"),
            g_rpm,
            Measure::One,
            "rpm",
            format!(
                "Routing group '{g_name}' RPM limit ({}) reached",
                g_rpm.unwrap_or(0)
            ),
        ),
        (
            "routing_group",
            format!("brutor:rgl:{tenant_id}:{rg}:tpm"),
            g_tpm,
            Measure::TotalTokens,
            "tpm",
            format!(
                "Routing group '{g_name}' TPM limit ({}) reached",
                g_tpm.unwrap_or(0)
            ),
        ),
        (
            "model",
            format!("brutor:mdl:{}:rpm", model.id),
            model.rate_limit_rpm,
            Measure::One,
            "rpm",
            format!(
                "Model '{}' RPM limit ({}) reached",
                model.model_name,
                model.rate_limit_rpm.unwrap_or(0)
            ),
        ),
        (
            "model",
            format!("brutor:mdl:{}:tpm", model.id),
            model.rate_limit_tpm,
            Measure::TotalTokens,
            "tpm",
            format!(
                "Model '{}' TPM limit ({}) reached",
                model.model_name,
                model.rate_limit_tpm.unwrap_or(0)
            ),
        ),
    ] {
        let Some(limit) = limit.filter(|l| *l > 0) else {
            continue;
        };
        dims.push(LimitDim {
            dim: Dim::bucket(key, limit as f64, limit as f64 / 60.0, measure),
            refusal: DimRefusal::Rate {
                scope,
                limit_type: label,
                what,
                retry: RateRetry::Bucket {
                    cooldown_secs: None,
                },
            },
        });
    }
    Ok(dims)
}

/// Simple shuffle: weighted random selection.
pub fn select_simple_shuffle(models: &[LlmModel]) -> Result<LlmModel, LlmRouterError> {
    let total_weight: i32 = models.iter().map(|m| m.routing_weight.unwrap_or(1)).sum();

    if total_weight <= 0 {
        return Ok(models[0].clone());
    }

    let mut rng_val = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as i32)
        % total_weight;

    for model in models {
        rng_val -= model.routing_weight.unwrap_or(1);
        if rng_val < 0 {
            return Ok(model.clone());
        }
    }
    Ok(models[0].clone())
}

/// Usage-based routing v2: select the model with the lowest current TPM usage.
/// The selection logic:
///   1. Filter models not at RPM/TPM limits (already done in pre-call checks)
///   2. Select the one with lowest TPM ratio (current_tpm / tpm_limit)
///   3. Tie-break by weight
pub fn select_usage_based(
    models: &[LlmModel],
    router_state: &RouterState,
) -> Result<LlmModel, LlmRouterError> {
    let mut best: Option<&LlmModel> = None;
    let mut best_ratio = f64::MAX;

    for model in models {
        let current_tpm = router_state.get_tpm(&model.id) as f64;
        let tpm_limit = model.rate_limit_tpm.unwrap_or(1_000_000) as f64;

        // Ratio of usage — lower is better
        let ratio = if tpm_limit > 0.0 {
            current_tpm / tpm_limit
        } else {
            0.0
        };

        if ratio < best_ratio
            || (ratio == best_ratio
                && best.is_none_or(|b| {
                    model.routing_weight.unwrap_or(1) > b.routing_weight.unwrap_or(1)
                }))
        {
            best_ratio = ratio;
            best = Some(model);
        }
    }

    Ok(best.unwrap_or(&models[0]).clone())
}

/// Least-busy routing: select the model with the fewest active requests.
pub fn select_least_busy(
    models: &[LlmModel],
    router_state: &RouterState,
) -> Result<LlmModel, LlmRouterError> {
    let mut best: Option<&LlmModel> = None;
    let mut min_active = i64::MAX;

    for model in models {
        let active = router_state.get_active_requests(&model.id);
        if active < min_active
            || (active == min_active
                && best.is_none_or(|b| {
                    model.routing_weight.unwrap_or(1) > b.routing_weight.unwrap_or(1)
                }))
        {
            min_active = active;
            best = Some(model);
        }
    }

    Ok(best.unwrap_or(&models[0]).clone())
}

/// Latency-based routing: select the model with the lowest EMA latency.
pub fn select_latency_based(
    models: &[LlmModel],
    router_state: &RouterState,
) -> Result<LlmModel, LlmRouterError> {
    let mut best: Option<&LlmModel> = None;
    let mut min_latency = f64::MAX;

    for model in models {
        let avg = router_state.get_avg_latency(&model.id);
        if avg < min_latency {
            min_latency = avg;
            best = Some(model);
        }
    }

    Ok(best.unwrap_or(&models[0]).clone())
}

// =========================================================================
// Complexity-based routing (opt-in)
// =========================================================================

/// Load a routing group's tier → model-id mapping, ordered by preference.
async fn get_group_tier_models(
    db: &PgPool,
    group_id: &str,
    tenant_id: &str,
    tier: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT llm_model_id FROM llm_routing_group_tier \
         WHERE routing_group_id = $1 AND tenant_id = $2 AND tier = $3 \
         ORDER BY position ASC",
    )
    .bind(group_id)
    .bind(tenant_id)
    .bind(tier)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Does this group have any tier mapping at all?
///
/// Distinguishes "configured but this tier is empty" from "never configured",
/// which decide differently: the former escalates, the latter means the
/// strategy is inert and we fall back silently.
async fn group_has_tier_mappings(
    db: &PgPool,
    group_id: &str,
    tenant_id: &str,
) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT COUNT(*) FROM llm_routing_group_tier \
         WHERE routing_group_id = $1 AND tenant_id = $2",
    )
    .bind(group_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(n,)| n > 0).unwrap_or(false))
}

/// Build the scorer config for a group: stored overrides merged over defaults.
///
/// A malformed `complexity_config` degrades to defaults rather than failing the
/// request — a bad config value must never take inference down.
fn complexity_config_for(group: &LlmRoutingGroup) -> crate::services::complexity::ComplexityConfig {
    use crate::services::complexity::ComplexityConfig;

    let mut cfg = ComplexityConfig::default();
    let Some(raw) = group.complexity_config.as_ref() else {
        return cfg;
    };

    if let Some(b) = raw.get("boundaries") {
        if let Some(v) = b.get("simple_max").and_then(|x| x.as_f64()) {
            cfg.boundaries.simple_max = v;
        }
        if let Some(v) = b.get("medium_max").and_then(|x| x.as_f64()) {
            cfg.boundaries.medium_max = v;
        }
        if let Some(v) = b.get("complex_max").and_then(|x| x.as_f64()) {
            cfg.boundaries.complex_max = v;
        }
    }

    let str_list = |key: &str| -> Option<Vec<String>> {
        raw.get(key)?.as_array().map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(|s| s.to_lowercase()))
                .collect()
        })
    };
    if let Some(v) = str_list("code_keywords") {
        cfg.code_keywords = v;
    }
    if let Some(v) = str_list("reasoning_keywords") {
        cfg.reasoning_keywords = v;
    }
    if let Some(v) = str_list("technical_keywords") {
        cfg.technical_keywords = v;
    }
    if let Some(v) = str_list("simple_keywords") {
        cfg.simple_keywords = v;
    }

    if let Some(w) = raw.get("weights") {
        let set = |key: &str, target: &mut f64| {
            if let Some(v) = w.get(key).and_then(|x| x.as_f64())
                && v.is_finite()
                && v >= 0.0
            {
                *target = v;
            }
        };
        set("token_count", &mut cfg.weights.token_count);
        set("code_presence", &mut cfg.weights.code_presence);
        set("reasoning_markers", &mut cfg.weights.reasoning_markers);
        set("technical_terms", &mut cfg.weights.technical_terms);
        set("simple_indicators", &mut cfg.weights.simple_indicators);
        set("multi_step", &mut cfg.weights.multi_step);
        set("question_complexity", &mut cfg.weights.question_complexity);
        set("tool_presence", &mut cfg.weights.tool_presence);
    }

    cfg
}

/// Complexity-based routing: score the prompt locally, then pick from the
/// models mapped to the resulting tier.
///
/// Governance properties, all load-bearing:
///
/// * **Never widens access.** The tier's models are intersected with
///   `candidates`, which the caller has already filtered for access, health,
///   cooldown and rate limits. A tier mapping can therefore only ever *narrow*
///   what was already permitted — it cannot reach a model the caller could not
///   otherwise use, even if an operator maps one there.
/// * **Floor tier is enforced after scoring.** `complexity_floor_tier` raises
///   the tier, never lowers it — the quality control for a scorer that has no
///   confidence value to threshold.
/// * **Fails open to the group's ordinary behaviour.** No request context, no
///   tier mappings, an empty tier, or a database error all fall through to
///   usage-based selection over the full candidate list. A cost optimisation
///   must never be able to fail a request.
async fn select_complexity_based(
    db: &PgPool,
    group: &LlmRoutingGroup,
    tenant_id: &str,
    candidates: &[LlmModel],
    router_state: &RouterState,
) -> Result<LlmModel, LlmRouterError> {
    use crate::services::complexity::{self, ClassifyInput, ComplexityTier};

    // The prompt is only in scope when the preflight path opted in. Every
    // other caller gets the group's ordinary behaviour.
    let ctx = ROUTING_REQUEST_CONTEXT
        .try_with(|c| c.clone())
        .ok()
        .flatten();

    let Some(ctx) = ctx else {
        tracing::debug!(
            group_id = %group.id,
            "complexity routing: no request context in scope — using usage-based selection"
        );
        return select_usage_based(candidates, router_state);
    };

    let cfg = complexity_config_for(group);
    let verdict = complexity::classify(
        &ClassifyInput {
            user_text: &ctx.user_text,
            system_text: ctx.system_text.as_deref(),
            tool_count: ctx.tool_count,
        },
        &cfg,
    );

    // The floor raises, never lowers — `Ord` on ComplexityTier is cheapest-first.
    let floor = group
        .complexity_floor_tier
        .as_deref()
        .and_then(ComplexityTier::from_str);
    let effective_tier = match floor {
        Some(f) => verdict.tier.max(f),
        None => verdict.tier,
    };

    let signals = verdict.signals.join(",");
    tracing::debug!(
        group_id = %group.id,
        scored_tier = %verdict.tier,
        effective_tier = %effective_tier,
        score = verdict.score,
        signals = %signals,
        floored = floor.is_some_and(|f| f > verdict.tier),
        "complexity routing verdict"
    );

    let tier_model_ids =
        match get_group_tier_models(db, &group.id, tenant_id, effective_tier.as_str()).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(
                    group_id = %group.id,
                    error = %e,
                    "complexity routing: tier lookup failed — using usage-based selection"
                );
                return select_usage_based(candidates, router_state);
            }
        };

    // Intersect with the already-authorized, already-healthy candidate list.
    // This is the "never widens access" guarantee, and it is why the
    // intersection direction matters: we filter `candidates`, we do not load
    // models from the tier mapping.
    let pool: Vec<LlmModel> = candidates
        .iter()
        .filter(|m| tier_model_ids.iter().any(|id| id == &m.id))
        .cloned()
        .collect();

    if pool.is_empty() {
        // Configured-but-unavailable and never-configured are different
        // situations; only the first is worth an operator's attention.
        match group_has_tier_mappings(db, &group.id, tenant_id).await {
            Ok(true) => tracing::warn!(
                group_id = %group.id,
                tier = %effective_tier,
                "complexity routing: no healthy, permitted model mapped to this tier — \
                 using usage-based selection over the full group"
            ),
            _ => tracing::debug!(
                group_id = %group.id,
                "complexity routing: group has no tier mappings — strategy inert"
            ),
        }
        return select_usage_based(candidates, router_state);
    }

    // A tier may map to several models; the group's ordinary balancing picks
    // within the tier. The tier selects the pool, not the member.
    let mut chosen = select_usage_based(&pool, router_state)?;
    chosen.routed_via_tier = Some(effective_tier.as_str().to_string());
    chosen.routed_tier_signals = if signals.is_empty() {
        None
    } else {
        Some(signals)
    };
    Ok(chosen)
}

/// Default weight applied to a model's output-token rate when blending it with
/// the input rate for cost ranking.
///
/// Ranking on the input rate alone is wrong: output tokens are typically priced
/// 3–5× input, so a model that is cheaper per input token can be markedly more
/// expensive per request. Summing the two raw rates is the
/// other extreme — it implicitly assumes one output token per input token,
/// which no real workload produces. Chat and especially agent traffic are
/// heavily input-weighted (long system prompts, tool definitions and history
/// against a short completion), so the output rate is weighted down.
///
/// Only the *relative order* of the blend matters for selection, so a fixed
/// ratio is sufficient and a per-request estimate would be false precision.
/// Operators can override per routing group via
/// `routing_strategy_args.cost_output_ratio` (set it to `1.0` for the
/// sum-the-rates behaviour other gateways use).
pub const DEFAULT_COST_OUTPUT_RATIO: f64 = 0.3;

/// Read the output-rate weight for cost ranking from a group's
/// `routing_strategy_args`, falling back to [`DEFAULT_COST_OUTPUT_RATIO`].
///
/// Non-finite or negative values are rejected rather than propagated into the
/// comparison, where they would silently corrupt the ordering.
fn cost_output_ratio(strategy_args: Option<&serde_json::Value>) -> f64 {
    strategy_args
        .and_then(|args| args.get("cost_output_ratio"))
        .and_then(|v| v.as_f64())
        .filter(|r| r.is_finite() && *r >= 0.0)
        .unwrap_or(DEFAULT_COST_OUTPUT_RATIO)
}

/// Blended per-token rate used to rank a model for cost, or `None` when the
/// model carries no pricing at all.
///
/// A model priced on only one side is still rankable — the missing side
/// contributes nothing rather than disqualifying the model.
pub fn blended_token_cost(model: &LlmModel, output_ratio: f64) -> Option<f64> {
    match (model.cost_per_input_token, model.cost_per_output_token) {
        (None, None) => None,
        (input, output) => Some(input.unwrap_or(0.0) + output.unwrap_or(0.0) * output_ratio),
    }
}

/// Cost-based routing: select the cheapest model by blended input+output rate.
///
/// Returns `None` when **no** candidate carries pricing. The caller must then
/// fall through to another strategy: returning `models[0]` in that case (the
/// previous behaviour) presents an arbitrary pick as a cost decision, which is
/// the kind of quiet lie that costs a governance product its credibility.
///
/// Note this strategy is deterministic — with heterogeneous models it selects
/// the same model on every request, which is a static pin, not a per-request
/// optimisation. It is intended for arbitrage between *equivalent* deployments
/// (same model at two providers, reserved vs on-demand) plus failover, where
/// the health pre-filter is what makes it interesting.
pub fn select_cost_based(models: &[LlmModel], output_ratio: f64) -> Option<LlmModel> {
    let mut cheapest: Option<(&LlmModel, f64)> = None;

    for m in models {
        match blended_token_cost(m, output_ratio) {
            Some(cost) => {
                if cheapest.is_none_or(|(_, best)| cost < best) {
                    cheapest = Some((m, cost));
                }
            }
            None => {
                // Unpriced models rank last by exclusion. Warn: an operator who
                // chose cost routing and silently never sees a model is owed the
                // reason.
                tracing::warn!(
                    model_id = %m.id,
                    model_name = %m.model_name,
                    "cost-based routing: model has no input or output pricing — not \
                     considered for selection"
                );
            }
        }
    }

    cheapest.map(|(m, _)| m.clone())
}

// =========================================================================
// DB queries
// =========================================================================

/// Get routing group configuration for a model.
pub async fn get_routing_group(
    db: &PgPool,
    group_id: &str,
    tenant_id: &str,
) -> Result<Option<LlmRoutingGroup>, sqlx::Error> {
    sqlx::query_as(
        "SELECT * FROM llm_routing_group WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(group_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await
}

/// Get all models in a routing group (for fallback selection).
pub async fn get_group_models(
    db: &PgPool,
    group_id: &str,
    tenant_id: &str,
) -> Result<Vec<LlmModel>, sqlx::Error> {
    // Bare model load — caller stamps `provider` slug from
    // `provider_cache` before any adapter dispatch.
    sqlx::query_as(concat!(
        "SELECT * FROM llm_model WHERE routing_group_id = $1 AND tenant_id = $2 AND ",
        crate::model_available_sql!(""),
        " ORDER BY routing_weight DESC NULLS LAST"
    ))
    .bind(group_id)
    .bind(tenant_id)
    .fetch_all(db)
    .await
}

// Fallback has two sources, and both are read where a call fails over:
// the routing group's (`fallback_models`, `default_fallbacks` and the two
// conditional lists on `llm_routing_groups`) for a call routed through a
// group, and the model's own `llm_model.fallback_models` chain
// (`FallbackWalk`), which a direct call walks too. A candidate is
// served only if it is available (enabled, not retired, provider enabled).

// =========================================================================
// Provider helpers
// =========================================================================

/// Build the upstream provider URL for a model (delegates to providers module).
///
/// `stream` matters only for providers with distinct streaming URLs
/// (Gemini's `:streamGenerateContent`). Pass `false` for plain JSON
/// responses; pass `true` for SSE.
pub fn build_provider_url(model: &LlmModel, endpoint: &str, stream: bool) -> String {
    providers::build_url(model, endpoint, stream)
}

// =========================================================================
// System prompt injection
// =========================================================================
//
// The canonical implementation lives in `services::providers::inject_system_prompt`
// and is invoked as part of `providers::prepare_request` — see the call
// sites in `forward_chat_completion*` below. The local copy that used
// to live here was a vestigial duplicate; under the merge
// semantics it would double-prepend.

// =========================================================================
// Forward chat completion (non-streaming)
// =========================================================================

/// Forward a chat completion request to the upstream provider.
/// Integrates RouterState for:
///   - RPM increment
///   - System prompt injection
///   - Active request tracking
///   - Response caching
pub async fn forward_chat_completion(
    client: &ProviderClient,
    model: &LlmModel,
    request: &ChatCompletionRequest,
    stream: bool,
    router_state: &RouterState,
) -> Result<(Value, u16), LlmRouterError> {
    forward_chat_completion_impl(client, model, request, stream, router_state, None).await
}

/// Variant that takes the request's prompt-cache session
/// (`services::prompt_caching`). The session, when there is one, is asked
/// to mark the outbound body for the provider's cache; what it marks and
/// how is the session's business. Used by the chat/completions entry
/// point, which opens the session per request before dispatching.
pub async fn forward_chat_completion_with_prompt_cache(
    client: &ProviderClient,
    model: &LlmModel,
    request: &ChatCompletionRequest,
    stream: bool,
    router_state: &RouterState,
    prompt_cache: Option<&dyn PromptCacheSession>,
) -> Result<(Value, u16), LlmRouterError> {
    forward_chat_completion_impl(client, model, request, stream, router_state, prompt_cache).await
}

async fn forward_chat_completion_impl(
    client: &ProviderClient,
    model: &LlmModel,
    request: &ChatCompletionRequest,
    stream: bool,
    router_state: &RouterState,
    prompt_cache: Option<&dyn PromptCacheSession>,
) -> Result<(Value, u16), LlmRouterError> {
    // The dispatch layer of the response cache, when the route scoped one
    // (`response_cache::with_dispatch_cache`). Which requests it answers,
    // for whom and for how long is the cache's business; with none
    // installed, or for a caller the cache declined, there is nothing here
    // and the request goes upstream. A streamed answer is never read from
    // or written to it.
    let dispatch_cache = if stream {
        None
    } else {
        crate::services::response_cache::current_dispatch_cache()
    };
    if let Some(cache) = dispatch_cache.as_ref()
        && let Some((cached_resp, cached_status)) = cache.lookup(router_state, model, request)
    {
        tracing::debug!(
            model = %model.model_name,
            "Cache hit for chat completion"
        );
        // Answered from memory: the tenant's plan counts it like one sent.
        crate::services::governed_calls::passed_on();
        return Ok((cached_resp, cached_status));
    }

    // A member or fallback the gateway cannot dispatch to is not
    // sent anywhere; the caller moves on to the next candidate.
    if let Some(refusal) = providers::dispatch_refusal(model, providers::ProviderApi::ChatForward) {
        return Err(LlmRouterError::UpstreamError(refusal.reason));
    }
    // Its credential ready (a Microsoft Entra ID row signs in).
    if let Err(refusal) = providers::authorize(client, model).await {
        return Err(LlmRouterError::UpstreamError(refusal.reason));
    }
    // A Bedrock row served through Converse (`bedrock_runtime`): its own
    // URL, a SigV4 signature in place of the adapter's headers, and the
    // body translated once it is final. No cloud credential of a row is
    // ever put in a header; a row with a cloud `auth_type` this
    // forwarder cannot authenticate was refused above.
    let converse = crate::services::bedrock_runtime::serves_chat(model);
    let mut url = providers::build_url(model, "/chat/completions", stream && !converse);

    let mut body = serde_json::to_value(request)
        .map_err(|e| LlmRouterError::SerializationError(e.to_string()))?;

    // `prepare_request` runs the full pipeline including
    // `inject_system_prompt` (which now merges server + caller systems
    // rather than skipping when a caller-supplied system is present).
    providers::prepare_request(&mut body, model).map_err(LlmRouterError::UnsupportedParameter)?;

    // Provider-side prompt caching, when the caller opened a session for
    // it (`services::prompt_caching`). Asked AFTER `prepare_request`, so
    // that when the Anthropic adapter has moved `system` messages to the
    // top-level `system` field the marks travel with the content. What is
    // marked, and how, is the session's business; the caller reads the
    // actual cache usage from the response body.
    if let Some(session) = prompt_cache
        && let Some(decision) = session.mark(&mut body, model).await
    {
        crate::services::prompt_caching::record_decision(&decision);
        if decision.applied {
            tracing::debug!(
                provider = %model.provider,
                breakpoints = decision.breakpoints_inserted,
                "Prompt cache markers applied",
            );
        } else {
            tracing::debug!(
                provider = %model.provider,
                reason = decision.reason,
                "Prompt cache skipped",
            );
        }
    }

    // Set stream flag.
    //
    // Most providers accept `stream: bool` as a body field. Gemini's
    // native REST API rejects it with 400 ("Unknown name 'stream'") —
    // streaming is encoded entirely in the URL path
    // (`:streamGenerateContent` vs `:generateContent`). We use that
    // routing already (see `GeminiAdapter::chat_endpoint`), so the
    // body field is both redundant and harmful here.
    let body_takes_stream_flag =
        !converse && !matches!(model.provider.as_str(), "gemini" | "google_ai_studio");
    if body_takes_stream_flag && let Some(obj) = body.as_object_mut() {
        obj.insert("stream".into(), Value::Bool(stream));
    }

    tracing::debug!(
        provider = %model.provider,
        model_name = %model.model_name,
        url = %url,
        stream,
        has_tools = body.get("tools").and_then(|t| t.as_array()).is_some_and(|a| !a.is_empty()),
        has_system = body.get("messages").and_then(|m| m.as_array()).is_some_and(|msgs| {
            msgs.iter().any(|m| m.get("role").and_then(|r| r.as_str()) == Some("system"))
        }),
        max_tokens = ?body.get("max_tokens").and_then(|v| v.as_i64()),
        "Forwarding chat completion request"
    );

    // Converse: the prepared body becomes the Converse body, signed as the
    // bytes that are sent. A request the model cannot serve (a feature it
    // does not have) is not sent; as a fallback or a member the caller
    // moves on to the next candidate.
    // The SigV4 headers and the exact bytes they cover.
    let signed: Option<(Vec<(String, String)>, Vec<u8>)> = if converse {
        let wire = crate::services::bedrock_runtime::converse::to_converse(&body, model, false)
            .map_err(LlmRouterError::from_converse)?;
        let call = crate::services::bedrock_runtime::signed_call(model, "converse", &wire)
            .map_err(LlmRouterError::UpstreamError)?;
        url = call.url;
        body = wire;
        Some((call.headers, call.body))
    } else {
        None
    };

    // Increment RPM counter
    router_state.increment_rpm(&model.id);

    // Track active request
    router_state.begin_request(&model.id);

    let timeout_secs = model.timeout.map(|t| t as u64).unwrap_or(120);

    // Inline single retry, only where the provider provably did NOT
    // process the request. Further retries belong in
    // `forward_with_fallbacks`.
    //
    // Retried (rejected or never reached the origin):
    //   529  Anthropic "Overloaded" (refused before generation)
    //   503  Service Unavailable
    //   521  Cloudflare "Web server is down"
    //   522  Cloudflare "Connection timed out" (to the origin)
    //   523  Cloudflare "Origin is unreachable"
    //
    // NOT retried, recorded as ambiguous: the origin had the request and
    // may have generated, and billed, a completion we never saw. Retrying
    // could buy it twice with the first cost never recorded.
    //   502  Bad Gateway
    //   504  Gateway Timeout
    //   520  Cloudflare "Web server returned an unknown error"
    //   524  Cloudflare "A timeout occurred" (origin accepted, did not answer)
    //
    // A timeout after sending is ambiguous for the same reason.
    fn is_unprocessed(status: u16) -> bool {
        matches!(status, 503 | 521 | 522 | 523 | 529)
    }

    // Capture the exact body we're about to POST upstream (resolved
    // model, provider-translated shape, injected system prompt, prompt
    // -cache markers) so the route can log what the provider actually
    // received. `body` is final here — all mutations are applied above.
    record_outbound_body(&body);

    let mut status: u16 = 0;
    let mut resp_body: Value = Value::Null;
    let mut last_err: Option<String> = None;
    let mut sent_and_lost = false;
    // Bedrock names its error in a header.
    let mut bedrock_error_type: Option<String> = None;
    for attempt in 0u8..2 {
        // `.timeout(..)` bounds the WHOLE request (connect + send +
        // upstream generation). The TCP/TLS connect phase is bounded
        // separately by the shared client's `connect_timeout` (10s, set
        // in `main.rs`) — `connect_timeout` is a client-level setting and
        // cannot be overridden per-request, so an unreachable host fails
        // in ~10s instead of hanging to the full `timeout_secs` deadline.
        // The final send attaches the authentication, the model's extra
        // headers and the call-chain headers, and reports the response.
        let req = match &signed {
            // The bytes the signature covers.
            Some((headers, bytes)) => {
                UpstreamRequest::post(&url, model, ProviderAuth::Signed(headers))
                    .header("content-type", "application/json")
                    .body(bytes.clone())
            }
            None => UpstreamRequest::post(
                &url,
                model,
                ProviderAuth::Adapter {
                    model,
                    endpoint: "/chat/completions",
                },
            )
            .json(&body),
        }
        .timeout(Duration::from_secs(timeout_secs));
        let send_result = upstream_send::send(client, req).await;
        match send_result {
            Ok(resp) => {
                if converse {
                    bedrock_error_type = resp
                        .headers()
                        .get("x-amzn-errortype")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                }
                let s = resp.status().as_u16();
                let parsed: Result<Value, _> = resp.json().await;
                match parsed {
                    Ok(v) => {
                        status = s;
                        resp_body = v;
                        last_err = None;
                    }
                    Err(e) => {
                        last_err = Some(format!("Failed to parse response: {e}"));
                        status = s;
                    }
                }
            }
            Err(e) => {
                sent_and_lost = e.possibly_processed();
                if e.possibly_processed() {
                    crate::services::evidence::request::record_ambiguous_upstream(
                        if e.is_timeout() {
                            "llm: timeout after the request was sent"
                        } else {
                            "llm: transport error after the request was sent"
                        },
                    );
                }
                last_err = Some(e.to_string());
            }
        }

        if is_ambiguous_status(status) {
            crate::services::evidence::request::record_ambiguous_upstream(&format!(
                "llm: HTTP {status} after the request was sent"
            ));
        }
        if is_unprocessed(status) && attempt == 0 {
            tracing::warn!(
                provider = %model.provider,
                model_name = %model.model_name,
                status,
                "Upstream returned transient gateway error — retrying once after 500ms"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        break;
    }

    // End active request tracking
    router_state.end_request(&model.id);

    if let Some(e) = last_err {
        if sent_and_lost {
            return Err(LlmRouterError::UpstreamAmbiguous(e));
        }
        return Err(LlmRouterError::UpstreamError(e));
    }

    // Normalize non-OpenAI response formats to OpenAI chat completion format
    if converse {
        resp_body = if (200..300).contains(&status) {
            // A 2xx that is not a Converse answer, or has no usage, is a
            // provider failure, not an empty completion.
            crate::services::bedrock_runtime::converse::response_to_openai(&resp_body, model)
                .map_err(LlmRouterError::UpstreamError)?
        } else {
            crate::services::bedrock_runtime::error_body(
                status,
                &resp_body,
                bedrock_error_type.as_deref(),
            )
        };
    }
    if (200..300).contains(&status) {
        if !converse {
            providers::normalize_response(&model.provider, &mut resp_body)
                .map_err(LlmRouterError::UnmappableResponse)?;
        }

        let usage = resp_body.get("usage");
        let prompt_tokens = usage
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(|v| v.as_i64());
        let completion_tokens = usage
            .and_then(|u| u.get("completion_tokens"))
            .and_then(|v| v.as_i64());

        tracing::debug!(
            provider = %model.provider,
            model_name = %model.model_name,
            status,
            prompt_tokens = ?prompt_tokens,
            completion_tokens = ?completion_tokens,
            "Upstream response OK"
        );

        // Track TPM usage (per-model, and the routing group if this
        // request was routed through one — keeps the group-level TPM counter
        // that `select_from_routing_group` checks in sync).
        if let Some(total) = prompt_tokens.zip(completion_tokens).map(|(p, c)| p + c) {
            router_state.add_tpm(&model.id, total);
            if let Some(ref rg) = model.routed_via_group_id {
                router_state.add_tpm(rg, total);
            }
        }

        // A successful answer is offered to the dispatch layer of the
        // response cache, if this request has one (see the lookup above).
        if let Some(cache) = dispatch_cache.as_ref() {
            cache.store(router_state, model, request, &resp_body, status);
        }
    } else {
        tracing::warn!(
            provider = %model.provider,
            model_name = %model.model_name,
            status,
            error = %resp_body.to_string().chars().take(500).collect::<String>(),
            "Upstream response error"
        );
        if let Some(refused) = provider_refused_parameter(model, status, &resp_body) {
            return Err(refused);
        }
    }

    Ok((resp_body, status))
}

/// A provider `400` that names a parameter it does not take: the caller's
/// parameter, not the model's health. Answered as the gateway's own
/// `unsupported_parameter` (one shape whatever the provider), and logged for
/// the administrator, who can add the parameter to the model's dropped list.
fn provider_refused_parameter(
    model: &LlmModel,
    status: u16,
    body: &Value,
) -> Option<LlmRouterError> {
    let (param, message) = crate::services::llm_adapter::rejected_parameter(status, body)?;
    tracing::warn!(
        provider = %model.provider,
        model_name = %model.model_name,
        param = %param,
        "The provider refused a request parameter; answered 400 unsupported_parameter"
    );
    Some(LlmRouterError::UnsupportedParameter(
        crate::services::llm_adapter::UnsupportedParameter::rejected_by_provider(
            &param, model, &message,
        ),
    ))
}

// =========================================================================
// Fallback resolution
// =========================================================================

/// Return true when the candidate
/// fallback model should be skipped because its provider's
/// region isn't allowed by the tenant's residency profile.
///
/// `None` profile → never blocks (no enforcement).
/// Provider cache miss → treats region as unspecified, which the
/// residency check itself decides (a no-profile tenant or a
/// `block_global=false` profile lets it pass).
async fn residency_blocks_candidate(
    profile: Option<&crate::services::residency::ResidencyProfile>,
    provider_cache: Option<&std::sync::Arc<crate::services::cache::ProviderCache>>,
    tenant_id: &str,
    candidate: &LlmModel,
) -> bool {
    let Some(profile) = profile else {
        return false;
    };
    let region = match provider_cache {
        Some(pc) => pc
            .get(tenant_id, &candidate.provider_id)
            .await
            .and_then(|p| p.region.clone()),
        None => None,
    };
    match crate::services::residency::check(Some(profile), region.as_deref()) {
        Some(crate::services::residency::ResidencyDecision::Blocked { reason }) => {
            tracing::debug!(
                tenant_id,
                candidate = %candidate.model_name,
                provider = %candidate.provider,
                candidate_region = ?region,
                %reason,
                "Fallback candidate skipped — residency block",
            );
            true
        }
        _ => false,
    }
}

/// Why the router moved off the model it tried first: the
/// class of the outcome that made it fall over, recorded on the audit row.
pub fn fallback_reason(class: Option<UpstreamClass>, served_by: &LlmModel) -> String {
    match class {
        Some(c) => format!("{} -> {}", c.code(), served_by.model_name),
        None => format!("upstream_transport -> {}", served_by.model_name),
    }
}

/// A fallback candidate that answered.
pub struct CandidateAnswer {
    pub body: Value,
    pub status: u16,
    pub model: LlmModel,
    /// The candidate's own admission, when the call holds one and the
    /// candidate has limits of its own ([`crate::services::usage::admit_fallback_candidate`]).
    pub hold: Option<crate::services::usage::FallbackHold>,
    /// The candidate's dispatch guard (breaker and concurrency slots), held
    /// until the call ends.
    pub guard: Option<crate::services::llm_resilience::DispatchGuard>,
}

/// What one walk of fallback lists ended with.
pub enum WalkEnd {
    /// A candidate answered 2xx.
    Served(CandidateAnswer),
    /// A candidate refused (a refusal or a billing stop): the walk ends and
    /// its answer goes to the caller (a refusal never falls
    /// over, from a fallback either).
    Refused(CandidateAnswer),
    /// No candidate served.
    Exhausted,
}

/// One request's walk over its fallback lists.
///
/// * **One visited set** across the model's, the group's, the default and
///   the context-window lists: no candidate is asked twice, and the model
///   the request was first sent to is never asked again as its own
///   fallback.
/// * **One attempt budget** for the request (`max_fallbacks`, default 5),
///   spent by every list.
/// * **The primary's checks** on every candidate before it is sent, none of
///   which spends an attempt: the dispatch check, the outbound policy, the
///   tenant's residency profile, the requested routing group's
///   `required_capabilities`, the cooldown, and, with the gateway's state,
///   the health gate, the circuit breaker, the concurrency slots and the
///   candidate's own admission.
///
/// The chat lists are walked by [`FallbackWalk::walk`]; a non-chat model's
/// `fallback_models` by [`send_with_model_fallbacks`], with
/// [`FallbackWalk::api`] set to the API the candidates are sent on.
pub struct FallbackWalk<'a> {
    pub client: &'a ProviderClient,
    pub db: &'a PgPool,
    pub tenant_id: &'a str,
    pub router_state: &'a RouterState,
    pub state: Option<&'a crate::services::SharedState>,
    /// The API the candidates are sent on: the dispatch check of each is
    /// made for it. [`providers::ProviderApi::ChatForward`] unless set.
    pub api: providers::ProviderApi,
    pub residency: Option<&'a crate::services::residency::ResidencyProfile>,
    /// The routing group the request was routed through, whose
    /// `disable_cooldowns` and `required_capabilities` bind its fallbacks.
    pub routing_group: Option<&'a LlmRoutingGroup>,
    /// The entitlement group the call was admitted under.
    pub target_group: Option<&'a crate::models::db::ResourceGroup>,
    /// The call's admission hold and the model it was admitted for.
    pub admission: Option<(&'a str, &'a LlmModel)>,
    visited: std::collections::HashSet<String>,
    remaining: usize,
}

impl<'a> FallbackWalk<'a> {
    /// A walk with an empty budget: [`FallbackWalk::with_budget`] sets it.
    pub fn new(
        client: &'a ProviderClient,
        db: &'a PgPool,
        tenant_id: &'a str,
        router_state: &'a RouterState,
        state: Option<&'a crate::services::SharedState>,
    ) -> Self {
        Self {
            client,
            db,
            tenant_id,
            router_state,
            state,
            api: providers::ProviderApi::ChatForward,
            residency: None,
            routing_group: None,
            target_group: None,
            admission: None,
            visited: std::collections::HashSet::new(),
            remaining: 0,
        }
    }

    /// The request's one attempt budget for its fallbacks.
    pub fn with_budget(mut self, budget: usize) -> Self {
        self.remaining = budget;
        self
    }

    /// Mark a model as asked (the primary, before any list is walked).
    pub fn visit(&mut self, model_id: &str) {
        self.visited.insert(model_id.to_string());
    }

    /// Attempts left in the request's budget.
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    fn cooldowns_disabled(&self) -> bool {
        self.routing_group
            .and_then(|g| g.disable_cooldowns)
            .unwrap_or(false)
    }

    /// How long a model that failed for its health cools down: the routing
    /// group's `cooldown_time`, else a minute.
    fn cooldown_secs(&self) -> i32 {
        self.routing_group
            .and_then(|g| g.cooldown_time)
            .unwrap_or(60)
    }

    /// The candidates `name` stands for: a routing group's members not yet
    /// asked (one chosen by the group's strategy), or a model.
    async fn resolve(&self, name: &str) -> Option<(LlmModel, Option<i32>)> {
        let group: Option<LlmRoutingGroup> = sqlx::query_as(
            "SELECT * FROM llm_routing_group WHERE (id = $1 OR name = $1) AND tenant_id = $2 AND enabled = true",
        )
        .bind(name)
        .bind(self.tenant_id)
        .fetch_optional(self.db)
        .await
        // Degrade (logged and counted): an unreadable fallback is skipped; the
        // request still fails or succeeds on its other candidates.
        .or_logged(None);
        if let Some(grp) = group {
            return select_from_routing_group(
                self.db,
                &grp,
                self.tenant_id,
                self.router_state,
                &self.visited,
            )
            .await
            .ok()
            .map(|m| (m, grp.cooldown_time));
        }
        let model: Option<LlmModel> = sqlx::query_as(concat!(
            "SELECT * FROM llm_model \
                 WHERE (model_name = $1 OR id = $1) AND tenant_id = $2 AND ",
            crate::model_available_sql!("")
        ))
        .bind(name)
        .bind(self.tenant_id)
        .fetch_optional(self.db)
        .await
        .or_logged(None);
        model.map(|m| (m, None))
    }

    /// Every check the primary passed, on a candidate about to be sent. `Ok`
    /// carries what the attempt holds; `Err(reason)` skips the candidate
    /// without spending an attempt.
    async fn admit(
        &self,
        model: &LlmModel,
    ) -> Result<
        (
            Option<crate::services::llm_resilience::DispatchGuard>,
            Option<crate::services::usage::FallbackHold>,
        ),
        String,
    > {
        if let Some(refusal) = providers::dispatch_refusal(model, self.api) {
            return Err(format!("not dispatchable: {}", refusal.error_type));
        }
        if guard_model_url(model).is_err() {
            return Err("endpoint refused by the outbound policy".into());
        }
        // A credential that cannot be made ready (a Microsoft Entra ID row
        // whose sign-in fails): nothing could be sent.
        if let Err(refusal) = providers::authorize(self.client, model).await {
            return Err(format!("sign-in failed: {}", refusal.error_type));
        }
        let provider_cache = self.state.map(|s| &s.provider_cache);
        if residency_blocks_candidate(self.residency, provider_cache, self.tenant_id, model).await {
            return Err("region blocked by the tenant's residency profile".into());
        }
        if let Some(group) = self.routing_group {
            let missing = crate::services::routing_capabilities::missing_capabilities(group, model);
            if !missing.is_empty() {
                return Err(format!(
                    "lacks the routing group's required capabilities: {}",
                    missing.join(", ")
                ));
            }
        }
        if !self.cooldowns_disabled() && self.router_state.cooldown_remaining(&model.id).is_some() {
            return Err("cooling down".into());
        }
        let Some(state) = self.state else {
            return Ok((None, None));
        };
        let guard = crate::services::llm_resilience::gate_dispatch(
            state,
            model,
            self.tenant_id,
            self.target_group,
        )
        .await
        .map_err(|rej| format!("gated: {rej}"))?;
        let hold = match (self.admission, self.target_group) {
            (Some((hold_id, admitted)), Some(group)) => {
                match crate::services::usage::admit_fallback_candidate(
                    &state.usage_state,
                    &state.db,
                    group,
                    hold_id,
                    admitted,
                    model,
                )
                .await
                {
                    crate::services::usage::CandidateAdmission::Admitted(hold) => hold,
                    crate::services::usage::CandidateAdmission::Refused(why) => {
                        guard.abandon();
                        return Err(format!("admission refused: {why}"));
                    }
                }
            }
            _ => None,
        };
        Ok((Some(guard), hold))
    }

    /// The names one list holds (a JSON array of model or group names, or
    /// objects of such arrays), in order.
    pub fn names(list: &Value) -> Vec<String> {
        let Some(arr) = list.as_array() else {
            return Vec::new();
        };
        arr.iter()
            .flat_map(|item| -> Vec<String> {
                if let Some(s) = item.as_str() {
                    vec![s.to_string()]
                } else if let Some(obj) = item.as_object() {
                    obj.values()
                        .filter_map(|v| v.as_array())
                        .flat_map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)))
                        .collect()
                } else {
                    Vec::new()
                }
            })
            .collect()
    }

    /// The next candidate of `names` that passes every check, with what its
    /// attempt holds; its attempt is spent. `None` when the list or the
    /// budget is used up.
    pub async fn next_candidate(
        &mut self,
        names: &mut std::collections::VecDeque<String>,
    ) -> Option<Attempt> {
        while let Some(name) = names.pop_front() {
            if self.remaining == 0 {
                tracing::debug!(tenant_id = self.tenant_id, "fallback attempt budget spent");
                return None;
            }
            let Some((mut model, group_cooldown)) = self.resolve(&name).await else {
                continue;
            };
            if self.visited.contains(&model.id) {
                tracing::debug!(candidate = %model.id, "fallback candidate already asked — skipped");
                continue;
            }
            if let Some(state) = self.state {
                state.provider_cache.stamp_one(&mut model).await;
                open_model_credentials(&mut model, &state.encryption);
            }
            match self.admit(&model).await {
                Ok((guard, hold)) => {
                    self.visited.insert(model.id.clone());
                    self.remaining -= 1;
                    return Some(Attempt {
                        model,
                        cooldown_secs: group_cooldown.unwrap_or(60),
                        hold,
                        guard,
                    });
                }
                Err(reason) => tracing::debug!(
                    tenant_id = self.tenant_id,
                    candidate = %model.id,
                    %reason,
                    "fallback candidate skipped"
                ),
            }
        }
        None
    }

    /// A candidate that did not serve: its health is recorded for a health
    /// failure only, its admission settled, its guard finalised. `status`
    /// is the provider's answer (0 for none), `class` its class (`None` for
    /// a transport failure, `Some(Refusal(BadRequest))`-like classes for the
    /// caller's parameter), `ambiguous` whether the request may have been
    /// processed.
    pub fn not_served(
        &self,
        attempt: Attempt,
        status: u16,
        class: Option<UpstreamClass>,
        ambiguous: bool,
        detail: String,
    ) {
        let health = class.is_none_or(UpstreamClass::is_health_signal);
        if health {
            self.router_state.record_failure(
                &attempt.model.id,
                status,
                attempt.cooldown_secs,
                "Fallback attempt failed",
            );
        }
        if let Some(g) = attempt.guard {
            if health {
                g.record_failure(detail);
            } else {
                g.abandon();
            }
        }
        if let (Some(h), Some(state)) = (attempt.hold, self.state) {
            h.not_served(&state.usage_state, ambiguous);
        }
    }

    /// A candidate that passed every check and was then not sent (it cannot
    /// take the request as it stands): its attempt is given back, its guard
    /// abandoned and its admission settled to nothing used.
    pub fn not_sent(&mut self, attempt: Attempt) {
        self.remaining += 1;
        if let Some(g) = attempt.guard {
            g.abandon();
        }
        if let (Some(h), Some(state)) = (attempt.hold, self.state) {
            h.not_served(&state.usage_state, false);
        }
    }

    /// Walk one list, non-streamed: each candidate is sent until one serves,
    /// or one refuses (the walk ends with its answer).
    pub async fn walk(
        &mut self,
        list: &Value,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> WalkEnd {
        let mut names: std::collections::VecDeque<String> = Self::names(list).into();
        while let Some(attempt) = self.next_candidate(&mut names).await {
            let result = forward_chat_completion(
                self.client,
                &attempt.model,
                request,
                stream,
                self.router_state,
            )
            .await;
            match result {
                Ok((body, status)) if (200..300).contains(&status) => {
                    self.router_state.record_success(&attempt.model.id);
                    return WalkEnd::Served(attempt.answered(body, status));
                }
                Ok((body, status)) => {
                    let class = error_class::classify_error(status, &body);
                    let model = attempt.model.clone();
                    self.not_served(
                        attempt,
                        status,
                        Some(class),
                        is_ambiguous_status(status),
                        format!("HTTP {status}"),
                    );
                    if !class.may_fall_over() && class != UpstreamClass::ContextWindow {
                        return WalkEnd::Refused(CandidateAnswer {
                            body,
                            status,
                            model,
                            hold: None,
                            guard: None,
                        });
                    }
                }
                // The caller's parameter, not this candidate's health: the
                // next candidate may take it.
                Err(LlmRouterError::UnsupportedParameter(_)) => self.not_served(
                    attempt,
                    0,
                    Some(UpstreamClass::Refusal(error_class::RefusalKind::BadRequest)),
                    false,
                    String::new(),
                ),
                Err(e) => {
                    let ambiguous = matches!(e, LlmRouterError::UpstreamAmbiguous(_));
                    self.not_served(attempt, 0, None, ambiguous, e.to_string());
                }
            }
        }
        WalkEnd::Exhausted
    }
}

/// One fallback attempt: a candidate that passed every check, and what it
/// holds until it is finalised.
pub struct Attempt {
    pub model: LlmModel,
    cooldown_secs: i32,
    hold: Option<crate::services::usage::FallbackHold>,
    guard: Option<crate::services::llm_resilience::DispatchGuard>,
}

impl Attempt {
    /// The candidate answered 2xx.
    pub fn answered(self, body: Value, status: u16) -> CandidateAnswer {
        CandidateAnswer {
            body,
            status,
            model: self.model,
            hold: self.hold,
            guard: self.guard,
        }
    }
}

// =========================================================================
// Model-level fallback for NON-chat modes (embeddings / images / audio)
// =========================================================================
//
// These modes don't go through routing groups, so a model's own ordered
// `fallback_models` chain is their failover. `send_with_model_fallbacks`
// asks the requested model, then walks its chain with one `FallbackWalk`:
// one visited set, one attempt budget, the requested model's checks on
// every candidate, and the class of each failure deciding what follows.

/// How a candidate that did not serve failed, as the walk reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateFailure {
    /// Nothing was sent: the candidate cannot take the request as it stands
    /// (a parameter it has no field for, a provider that does not serve the
    /// route). No attempt is spent, nothing is recorded against it, and the
    /// walk goes on.
    NotSent,
    /// The provider answered `status`, of `class`.
    Answered { status: u16, class: UpstreamClass },
    /// No answer came back, or one that cannot be read. `ambiguous`: the
    /// provider may have processed (and billed) the request.
    NoAnswer { ambiguous: bool },
}

impl CandidateFailure {
    /// A provider's non-2xx answer, classified from its status and body
    /// (`llm_adapter::error_class`; a body that is not JSON is classified by
    /// its status alone).
    pub fn answered(status: u16, body: &Value) -> Self {
        Self::Answered {
            status,
            class: error_class::classify_error(status, body),
        }
    }

    /// [`Self::answered`] from the body's text.
    pub fn answered_text(status: u16, raw: &str) -> Self {
        Self::answered(status, &serde_json::from_str(raw).unwrap_or(Value::Null))
    }

    /// The provider's status (0 for none).
    pub fn status(self) -> u16 {
        match self {
            Self::Answered { status, .. } => status,
            _ => 0,
        }
    }

    /// The class of the provider's answer; `None` without one.
    pub fn class(self) -> Option<UpstreamClass> {
        match self {
            Self::Answered { class, .. } => Some(class),
            _ => None,
        }
    }

    /// Whether another candidate may be tried after it: a throttle, an
    /// availability failure, no answer, nothing sent. A refusal and a
    /// billing stop never fall over.
    pub fn may_fall_over(self) -> bool {
        match self {
            Self::Answered { class, .. } => class.may_fall_over(),
            Self::NoAnswer { .. } | Self::NotSent => true,
        }
    }

    /// Whether it says something about the model's health (cooldown,
    /// breaker): a throttle, an availability failure, no answer.
    pub fn is_health_signal(self) -> bool {
        match self {
            Self::Answered { class, .. } => class.is_health_signal(),
            Self::NoAnswer { .. } => true,
            Self::NotSent => false,
        }
    }

    /// Whether the request may have been processed without an answer.
    pub fn ambiguous(self) -> bool {
        match self {
            Self::Answered { status, .. } => is_ambiguous_status(status),
            Self::NoAnswer { ambiguous } => ambiguous,
            Self::NotSent => false,
        }
    }
}

/// A non-chat candidate's error: how it failed, for the walk.
pub trait CandidateError: std::fmt::Display {
    fn failure(&self) -> CandidateFailure;
}

/// What [`send_with_model_fallbacks`] ended with.
pub struct NonChatSend<T, E> {
    /// The serving model's answer, or the failure the caller is answered
    /// with: a refusal that ended the walk, else the last failure of a
    /// candidate that was sent.
    pub result: Result<T, E>,
    /// The model `result` is from.
    pub model: LlmModel,
    pub used_fallback: bool,
    /// How the requested model failed, and its error as text, when it did
    /// not serve: its own dispatch guard is the route's to finalise from it.
    pub primary_failure: Option<(CandidateFailure, String)>,
    /// The serving fallback's own admission and dispatch guard, held until
    /// the call ends.
    pub fallback_hold: Option<crate::services::usage::FallbackHold>,
    pub fallback_guard: Option<crate::services::llm_resilience::DispatchGuard>,
}

/// Ask `primary` (`send(model)`), then, if its failure may fall over, the
/// candidates of its `fallback_models`, until one serves.
///
/// * The requested model's failure is classified: a refusal or a billing
///   stop ends the call with its answer; only a throttle, an availability
///   failure or no answer falls over, and only those cool it down.
/// * One [`FallbackWalk`] walks the chain, on `api`: one visited set (the
///   requested model is never asked again as its own fallback, no candidate
///   twice), one attempt budget (the routing group's `max_fallbacks`, else
///   5), and the requested model's checks on every candidate before it is
///   sent (the dispatch check, the outbound policy, the sign-in, residency,
///   cooldown, health gate, breaker and concurrency slots, and, when the
///   call holds an admission, the candidate's own admission), none of which
///   spends an attempt.
/// * A candidate that fails is finalised (`FallbackWalk::not_served`); its
///   refusal ends the walk too. A candidate that serves hands back its
///   admission and dispatch guard for the call to settle and close.
pub async fn send_with_model_fallbacks<T, E, F, Fut>(
    state: &crate::services::SharedState,
    primary: &LlmModel,
    api: providers::ProviderApi,
    target_group: Option<&crate::models::db::ResourceGroup>,
    admission_hold: Option<&str>,
    mut send: F,
) -> NonChatSend<T, E>
where
    F: FnMut(LlmModel) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
    E: CandidateError,
{
    let error = match send(primary.clone()).await {
        Ok(value) => {
            return NonChatSend {
                result: Ok(value),
                model: primary.clone(),
                used_fallback: false,
                primary_failure: None,
                fallback_hold: None,
                fallback_guard: None,
            };
        }
        Err(e) => e,
    };
    let primary_failure = error.failure();
    let primary_detail = error.to_string();
    let mut last = NonChatSend {
        result: Err(error),
        model: primary.clone(),
        used_fallback: false,
        primary_failure: Some((primary_failure, primary_detail.clone())),
        fallback_hold: None,
        fallback_guard: None,
    };
    let routing_group = match primary.routing_group_id.as_deref() {
        Some(gid) => get_routing_group(&state.db, gid, &primary.tenant_id)
            .await
            .unwrap_or(None),
        None => None,
    };
    let residency = match primary.fallback_models.as_ref() {
        Some(_) if primary_failure.may_fall_over() => {
            crate::services::residency::load_tenant_profile(&state.db, &primary.tenant_id).await
        }
        _ => None,
    };
    let mut walk = FallbackWalk::new(
        &state.provider_client,
        &state.db,
        &primary.tenant_id,
        &state.router_state,
        Some(state),
    )
    .with_budget(
        routing_group
            .as_ref()
            .and_then(|g| g.max_fallbacks)
            .unwrap_or(5)
            .max(0) as usize,
    );
    walk.api = api;
    walk.residency = residency.as_ref();
    walk.routing_group = routing_group.as_ref();
    walk.target_group = target_group;
    walk.admission = admission_hold.map(|h| (h, primary));
    walk.visit(&primary.id);

    if primary_failure.is_health_signal() {
        state.router_state.record_failure(
            &primary.id,
            primary_failure.status(),
            walk.cooldown_secs(),
            "model-level fallback",
        );
    }
    if !primary_failure.may_fall_over() {
        return last;
    }
    let Some(chain) = primary.fallback_models.as_ref() else {
        return last;
    };
    let mut names: std::collections::VecDeque<String> = FallbackWalk::names(chain).into();
    while let Some(attempt) = walk.next_candidate(&mut names).await {
        match send(attempt.model.clone()).await {
            Ok(value) => {
                state.router_state.record_success(&attempt.model.id);
                tracing::info!(model = %attempt.model.model_name, ?api, "served via model-level fallback");
                return NonChatSend {
                    result: Ok(value),
                    model: attempt.model,
                    used_fallback: true,
                    primary_failure: Some((primary_failure, primary_detail.clone())),
                    fallback_hold: attempt.hold,
                    fallback_guard: attempt.guard,
                };
            }
            Err(e) => {
                let failure = e.failure();
                let model = attempt.model.clone();
                if failure == CandidateFailure::NotSent {
                    tracing::debug!(candidate = %model.id, reason = %e, "fallback candidate not sent");
                    walk.not_sent(attempt);
                    continue;
                }
                walk.not_served(
                    attempt,
                    failure.status(),
                    failure.class(),
                    failure.ambiguous(),
                    e.to_string(),
                );
                let stop = !failure.may_fall_over();
                last.result = Err(e);
                last.model = model;
                last.used_fallback = true;
                // A fallback's refusal ends the walk too.
                if stop {
                    break;
                }
            }
        }
    }
    last
}

/// A non-2xx answer and its class (`llm_adapter::error_class`). The body is
/// read to classify it and put back, so the caller reads the answer as the
/// provider sent it. A body that cannot be read is classified by its status
/// alone.
async fn classified(resp: reqwest::Response) -> (reqwest::Response, UpstreamClass) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.bytes().await.unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let class = error_class::classify_error(status.as_u16(), &body);
    let mut rebuilt = axum::http::Response::new(reqwest::Body::from(bytes));
    *rebuilt.status_mut() = status;
    *rebuilt.headers_mut() = headers;
    (reqwest::Response::from(rebuilt), class)
}

/// How one candidate of [`send_candidate`] is asked.
pub enum CandidateSend {
    /// One request, sent by the final send (`upstream_send::send`).
    Request(Box<UpstreamRequest>),
    /// A candidate that is not one request: the future answers its response
    /// however it obtains it, each of its requests through the final send
    /// (a Bedrock embedding row is one InvokeModel call per text,
    /// `bedrock_runtime::embeddings`).
    Deferred(
        std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<reqwest::Response, upstream_send::UpstreamSendError>,
                    > + Send,
            >,
        >,
    ),
}

/// A candidate of [`send_candidate`] that did not answer 2xx.
pub enum UpstreamFailure {
    /// The provider's non-2xx answer, as it sent it, and its class.
    Answered {
        response: Box<reqwest::Response>,
        class: UpstreamClass,
    },
    /// The send failed.
    Transport(upstream_send::UpstreamSendError),
}

impl std::fmt::Display for UpstreamFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Answered { response, class } => {
                write!(f, "HTTP {} ({})", response.status().as_u16(), class.code())
            }
            Self::Transport(e) => write!(f, "{e}"),
        }
    }
}

impl CandidateError for UpstreamFailure {
    fn failure(&self) -> CandidateFailure {
        match self {
            Self::Answered { response, class } => CandidateFailure::Answered {
                status: response.status().as_u16(),
                class: *class,
            },
            // A request that never left is not ambiguous; one that was
            // lost after leaving may have been processed.
            Self::Transport(upstream_send::UpstreamSendError::NotSent(_)) => {
                CandidateFailure::NoAnswer { ambiguous: false }
            }
            Self::Transport(e) => CandidateFailure::NoAnswer {
                ambiguous: !e.is_connect(),
            },
        }
    }
}

/// Ask one candidate: its 2xx response, or its failure. Every request goes
/// through the final send on `client`, which reports each response to the
/// run, so the provider's request id is the one of the model that answered.
pub async fn send_candidate(
    client: &ProviderClient,
    send: CandidateSend,
) -> Result<reqwest::Response, UpstreamFailure> {
    let resp = match send {
        CandidateSend::Request(request) => upstream_send::send(client, *request).await,
        CandidateSend::Deferred(answer) => answer.await,
    }
    .map_err(UpstreamFailure::Transport)?;
    if resp.status().is_success() {
        return Ok(resp);
    }
    // The class of the answer decides, from the provider's error codes: its
    // body is read, and handed back unchanged when the answer goes to the
    // caller.
    let (response, class) = classified(resp).await;
    Err(UpstreamFailure::Answered {
        response: Box::new(response),
        class,
    })
}

// =========================================================================
// Forward with fallbacks (non-streaming)
// =========================================================================

/// Forward a chat completion request with its fallbacks.
///
/// The primary is tried first (with the group's `num_retries` for a
/// throttle or an availability failure). Its outcome is classified by
/// `llm_adapter::error_class`, and the class decides what may follow:
///   * a refusal (content policy, permission, authentication, bad request)
///     or a billing stop: nothing; the provider's answer goes to the caller;
///   * a prompt too long for the model: the routing group's
///     `context_window_fallbacks` only;
///   * a throttle or an availability failure: the model's own
///     `fallback_models`, then the group's `fallback_models`, then its
///     `default_fallbacks`.
///
/// One [`FallbackWalk`] covers every list: one visited set, one attempt
/// budget, and the primary's checks on every candidate.
pub async fn forward_with_fallbacks(
    client: &ProviderClient,
    db: &PgPool,
    primary_model: &LlmModel,
    request: &ChatCompletionRequest,
    stream: bool,
    router_state: &RouterState,
    // The request's prompt-cache session (`services::prompt_caching`), or
    // `None` for a caller that is not asking for prompt caching.
    prompt_cache: Option<&dyn PromptCacheSession>,
    resilience: Option<&crate::services::SharedState>,
    // Entitlement group the caller was authorized under — carries the
    // RG concurrency cap (`llm_global_limits.concurrency`) that the gate
    // enforces at group + model scope. `None` on legacy/test paths.
    target_group: Option<&crate::models::db::ResourceGroup>,
    // The call's admission hold (`AuthContext::admission_hold`): a fallback
    // candidate is admitted against its own limits beside it.
    admission_hold: Option<&str>,
) -> Result<Forwarded, LlmRouterError> {
    let tenant_id = &primary_model.tenant_id;
    // The model the call was admitted for (a sticky pin may swap the one it
    // is sent to).
    let admitted_model = primary_model;

    // Load the tenant's residency profile
    // once per fallback walk. The profile is shared across all
    // candidate evaluations (`FallbackWalk` holds it by
    // reference) so the runtime cost is one PK lookup per chain
    // run regardless of how many fallback candidates are tried.
    let residency_profile = crate::services::residency::load_tenant_profile(db, tenant_id).await;
    let residency_profile_ref = residency_profile.as_ref();

    // Load routing group if model belongs to one
    let routing_group = if let Some(ref gid) = primary_model.routing_group_id {
        get_routing_group(db, gid, tenant_id).await.unwrap_or(None)
    } else {
        None
    };

    // Sticky-routing pin lookup. If a sibling model in the same
    // routing group already warmed a provider-side prompt cache for
    // this prefix within the TTL window, swap it in as the primary —
    // round-robin / weighted routing would otherwise cold-start the
    // cache on every call and torpedo hit rate. The pin is bounded by
    // policy.ttl_seconds and self-expires; clear-on-failure below
    // ensures a dead pin never wedges traffic.
    let sticky_pin: Option<LlmModel> = match prompt_cache {
        Some(session) => session.pinned_model(primary_model, request).await,
        None => None,
    };

    // Decrypt the pinned model before it can become the
    // primary.
    //
    // The session returns the sibling as it is stored, untouched, but `api_key` and `provider_config` are
    // Fernet-encrypted at rest. Every other load path decrypts — `resolve_model`
    // does, and `FallbackWalk` does so explicitly for this exact reason:
    // otherwise the adapter sends the ciphertext as the bearer token, the
    // provider 401s, and the breaker then opens on a model that was perfectly
    // healthy. The sticky path was the one that never got the treatment.
    //
    // With no `SharedState` (legacy and test call paths) there is no key to
    // decrypt with, so the pin is declined rather than honoured: falling back
    // to the original primary costs a warm provider-side cache, while
    // dispatching ciphertext costs a guaranteed 401 and a tripped breaker.
    let sticky_pin: Option<LlmModel> = match (sticky_pin, resilience) {
        (Some(mut pinned), Some(state)) => {
            // The pin must clear residency before it can
            // become the primary.
            //
            // Every other way a model is chosen runs this check: the fallback
            // walk skips a candidate whose provider region the tenant's
            // profile forbids. The sticky path swapped in a sibling from the
            // same routing group without asking, so a prompt-cache warm-up
            // could quietly move a tenant's traffic to a region they had
            // explicitly blocked — and residency is the one control whose
            // whole value is that it is not best-effort.
            if residency_blocks_candidate(
                residency_profile_ref,
                Some(&state.provider_cache),
                tenant_id,
                &pinned,
            )
            .await
            {
                tracing::warn!(
                    tenant_id,
                    pinned_model = %pinned.model_name,
                    "sticky pin declined — the pinned model's region is blocked by the \
                     tenant's residency profile"
                );
                None
            } else if guard_model_url(&pinned).is_err() {
                // The pinned model's endpoint is refused by the
                // outbound policy; decline the pin.
                None
            } else {
                open_model_credentials(&mut pinned, &state.encryption);
                Some(pinned)
            }
        }
        (Some(pinned), None) => {
            tracing::warn!(
                pinned_model = %pinned.model_name,
                "sticky pin resolved but no encryption service is in scope — \
                 declining the pin rather than dispatching an encrypted key"
            );
            None
        }
        (None, _) => None,
    };

    // Effective primary: either the pinned model or the original.
    let primary_model: &LlmModel = sticky_pin.as_ref().unwrap_or(primary_model);
    if let Some(ref pinned) = sticky_pin {
        tracing::debug!(
            tenant = %tenant_id,
            pinned_model = %pinned.model_name,
            "Sticky-routing pin honoured — overriding primary"
        );
    }

    // One attempt budget for the request's fallbacks, across every list.
    let max_fallbacks = routing_group
        .as_ref()
        .and_then(|g| g.max_fallbacks)
        .unwrap_or(5)
        .max(0) as usize;

    let cooldown_time = routing_group
        .as_ref()
        .and_then(|g| g.cooldown_time)
        .unwrap_or(60);

    // Determine retry count from group config
    let num_retries = routing_group
        .as_ref()
        .and_then(|g| g.num_retries)
        .unwrap_or(0) as usize;

    tracing::debug!(
        model = %primary_model.model_name,
        provider = %primary_model.provider,
        routing_group = ?routing_group.as_ref().map(|g| g.name.as_str()),
        num_retries,
        max_fallbacks,
        stream,
        "Starting forward_with_fallbacks"
    );

    // Gate the primary via the resilience layer (health check + circuit
    // breaker + concurrency limiter). On rejection we skip the primary
    // retry loop entirely and fall through to fallback selection —
    // burning retries against a known-bad upstream wastes latency
    // budget and amplifies load on a recovering provider.
    //
    // `resilience = None` preserves legacy behaviour for callers that
    // don't have SharedState handy (tests, programmatic clients).
    let primary_gate = match resilience {
        Some(state) => {
            match crate::services::llm_resilience::gate_dispatch(
                state,
                primary_model,
                tenant_id,
                target_group,
            )
            .await
            {
                Ok(guard) => Some(Ok(guard)),
                Err(rej) => {
                    tracing::debug!(
                        model = %primary_model.model_name,
                        reason = %rej,
                        "Primary model rejected at dispatch — failing over",
                    );
                    Some(Err(rej))
                }
            }
        }
        None => None,
    };

    // Try primary model (with retries) unless the gate refused us.
    let primary_was_gate_rejected = matches!(primary_gate, Some(Err(_)));
    let mut last_result: Option<Result<(Value, u16), LlmRouterError>> = None;

    if !primary_was_gate_rejected {
        for attempt in 0..=num_retries {
            if attempt > 0 {
                // Retry delay from group config
                let delay_ms = routing_group
                    .as_ref()
                    .and_then(|g| g.retry_after)
                    .unwrap_or(1) as u64
                    * 1000;
                tokio::time::sleep(Duration::from_millis(delay_ms.min(5000))).await;
                tracing::debug!(model = %primary_model.model_name, attempt, "Retrying primary model");
            }

            match forward_chat_completion_with_prompt_cache(
                client,
                primary_model,
                request,
                stream,
                router_state,
                prompt_cache,
            )
            .await
            {
                Ok((body, status)) if (200..300).contains(&status) => {
                    // Record success — clears cooldown
                    router_state.record_success(&primary_model.id);
                    // Feed the resilience layer so the breaker resets.
                    if let Some(Ok(guard)) = primary_gate {
                        guard.record_success();
                    }
                    let class = error_class::classify_success(&body);
                    return Ok(Forwarded::primary(body, status, primary_model, class));
                }
                // The caller's parameter, not the model's health: no retry,
                // no fallback (the request is the same everywhere it goes),
                // nothing for the breaker.
                Err(LlmRouterError::UnsupportedParameter(p)) => {
                    if let Some(Ok(guard)) = primary_gate {
                        guard.abandon();
                    }
                    return Err(LlmRouterError::UnsupportedParameter(p));
                }
                result => {
                    // After an outcome that may have been billed, do
                    // not buy it again from the same model.
                    let ambiguous = outcome_is_ambiguous(&result);
                    // A refusal, a billing stop or an oversized prompt
                    // is answered the same every time: never asked again.
                    let retryable = match &result {
                        Ok((body, status)) => {
                            error_class::classify_error(*status, body).may_retry()
                        }
                        Err(_) => true,
                    };
                    last_result = Some(result);
                    if ambiguous {
                        tracing::warn!(
                            model = %primary_model.model_name,
                            attempt,
                            "Upstream outcome unknown (may have been billed); not retrying this model"
                        );
                        break;
                    }
                    if !retryable {
                        break;
                    }
                }
            }
        }
    }

    // The class of the primary's outcome, from the
    // provider's own error codes (`llm_adapter::error_class`). A gate
    // rejection is the primary being unavailable; a transport failure too.
    let class = match &last_result {
        Some(Ok((body, status))) => error_class::classify_error(*status, body),
        _ => UpstreamClass::Availability,
    };

    // Feed the breaker once. A refusal, a billing stop and an oversized
    // prompt say nothing about the model's health: counted, they would gate
    // the model and so send later calls round the refusal.
    if let Some(Ok(guard)) = primary_gate {
        match &last_result {
            _ if !class.is_health_signal() => guard.abandon(),
            Some(Ok((_, status))) => guard.record_failure(format!("HTTP {status}")),
            Some(Err(e)) => guard.record_failure(format!("{e}")),
            None => guard.record_failure("no attempts made"),
        }
    }

    // When the primary was gate-rejected there is no upstream answer: the
    // caller is answered 503 if no fallback serves.
    if primary_was_gate_rejected && last_result.is_none() {
        last_result = Some(Ok((
            serde_json::json!({
                "error": {
                    "message": "primary gated by resilience layer",
                    "type": "gateway_resilience_gated"
                }
            }),
            503,
        )));
    }

    // Cool the primary down for a health failure only.
    if class.is_health_signal()
        && let Some(Ok((_, status))) = &last_result
    {
        router_state.record_failure(
            &primary_model.id,
            *status,
            cooldown_time,
            "Primary model failed",
        );
    }

    // Primary failed — drop any sticky pin so the next call can
    // re-pick a different model in the group instead of waiting for
    // the TTL to expire on a known-bad pin. Cheap and safe: an
    // already-cleared key is a no-op.
    if let Some(session) = prompt_cache {
        session.clear_pin(request, primary_model).await;
    }

    let mut walk = FallbackWalk::new(client, db, tenant_id, router_state, resilience)
        .with_budget(max_fallbacks);
    walk.residency = residency_profile_ref;
    walk.routing_group = routing_group.as_ref();
    walk.target_group = target_group;
    walk.admission = admission_hold.map(|h| (h, admitted_model));
    // Neither the model the request was sent to nor the one it named is
    // ever its own fallback.
    walk.visit(&primary_model.id);
    walk.visit(&admitted_model.id);

    // The lists this outcome may reach, in order: a prompt too long for the
    // model reaches only the context-window list; a refusal or a billing
    // stop reaches none; anything else reaches the model's own chain, then
    // the group's, then the defaults.
    let lists: Vec<&Value> = match class {
        UpstreamClass::ContextWindow => routing_group
            .as_ref()
            .and_then(|g| g.context_window_fallbacks.as_ref())
            .into_iter()
            .collect(),
        c if c.may_fall_over() => [
            primary_model.fallback_models.as_ref(),
            routing_group
                .as_ref()
                .and_then(|g| g.fallback_models.as_ref()),
            routing_group
                .as_ref()
                .and_then(|g| g.default_fallbacks.as_ref()),
        ]
        .into_iter()
        .flatten()
        .collect(),
        _ => Vec::new(),
    };
    if !lists.is_empty() {
        tracing::warn!(
            model = %primary_model.model_name,
            class = class.code(),
            "Primary model failed, trying fallbacks"
        );
    }
    for list in lists {
        match walk.walk(list, request, stream).await {
            WalkEnd::Served(answer) => {
                let success_class = error_class::classify_success(&answer.body);
                return Ok(Forwarded::fallback(answer, class, success_class));
            }
            WalkEnd::Refused(answer) => {
                let refusal = error_class::classify_error(answer.status, &answer.body);
                return Ok(Forwarded::fallback(answer, class, Some(refusal)));
            }
            WalkEnd::Exhausted => {}
        }
    }

    // No fallback served: the primary's own outcome goes to the caller.
    match last_result {
        Some(Ok((body, status))) => {
            Ok(Forwarded::primary(body, status, primary_model, Some(class)))
        }
        Some(Err(e)) => Err(e),
        None => Err(LlmRouterError::UpstreamError(
            "No response from primary model".into(),
        )),
    }
}

/// What [`forward_with_fallbacks`] answered.
pub struct Forwarded {
    pub body: Value,
    pub status: u16,
    /// The model that produced `body`: the primary, or the fallback that
    /// served (or refused).
    pub model: LlmModel,
    pub used_fallback: bool,
    /// Why the router fell over, for the audit row (`None` when it did not).
    pub fallback_reason: Option<String>,
    /// The class of the answer (`None` for an ordinary 2xx): a 2xx that
    /// stopped for content policy is a refusal too.
    pub class: Option<UpstreamClass>,
    /// The serving fallback's own admission and dispatch guard, held until
    /// the call ends.
    pub fallback_hold: Option<crate::services::usage::FallbackHold>,
    pub fallback_guard: Option<crate::services::llm_resilience::DispatchGuard>,
}

impl Forwarded {
    fn primary(body: Value, status: u16, model: &LlmModel, class: Option<UpstreamClass>) -> Self {
        Self {
            body,
            status,
            model: model.clone(),
            used_fallback: false,
            fallback_reason: None,
            class,
            fallback_hold: None,
            fallback_guard: None,
        }
    }

    fn fallback(
        answer: CandidateAnswer,
        cause: UpstreamClass,
        class: Option<UpstreamClass>,
    ) -> Self {
        let reason = fallback_reason(Some(cause), &answer.model);
        Self {
            body: answer.body,
            status: answer.status,
            model: answer.model,
            used_fallback: true,
            fallback_reason: Some(reason),
            class,
            fallback_hold: answer.hold,
            fallback_guard: answer.guard,
        }
    }
}

// =========================================================================
// Streaming
// =========================================================================

/// A stream that started, and which model is producing it.
pub struct StreamServed {
    pub response: reqwest::Response,
    /// The model producing the stream: the primary, or the fallback that
    /// opened it. The route logs, prices and settles the call as this model.
    pub model: LlmModel,
    pub used_fallback: bool,
    pub fallback_reason: Option<String>,
    /// The serving fallback's own admission and dispatch guard, held until
    /// the stream ends.
    pub fallback_hold: Option<crate::services::usage::FallbackHold>,
    pub fallback_guard: Option<crate::services::llm_resilience::DispatchGuard>,
}

/// Streaming counterpart of [`forward_with_fallbacks`]: try the primary, and
/// if the upstream fails BEFORE the stream starts (a transport error or a
/// non-2xx), fall over as the non-streamed call would. Once bytes are
/// flowing nothing is retried. The candidates are the model's own
/// `fallback_models`, walked by one [`FallbackWalk`]: one visited set, one
/// attempt budget (the routing group's `max_fallbacks`, default 5), and the
/// primary's checks (residency included) on every candidate. A refusal or a
/// billing stop never falls over.
pub async fn forward_streaming_with_model_fallback(
    state: &crate::services::SharedState,
    primary: &LlmModel,
    request: &ChatCompletionRequest,
    target_group: Option<&crate::models::db::ResourceGroup>,
    admission_hold: Option<&str>,
) -> Result<StreamServed, LlmRouterError> {
    let primary_err = match forward_chat_completion_streaming(
        &state.provider_client,
        primary,
        request,
        &state.router_state,
    )
    .await
    {
        Ok(response) => {
            return Ok(StreamServed {
                response,
                model: primary.clone(),
                used_fallback: false,
                fallback_reason: None,
                fallback_hold: None,
                fallback_guard: None,
            });
        }
        Err(e) => e,
    };
    let class = match &primary_err {
        LlmRouterError::UpstreamHttpError { status, body } => {
            error_class::classify_error(*status, body)
        }
        // A parameter the caller chose that this model cannot take: the
        // request is the same everywhere it goes.
        LlmRouterError::UnsupportedParameter(_) => return Err(primary_err),
        _ => UpstreamClass::Availability,
    };
    if !class.may_fall_over() {
        return Err(primary_err);
    }
    let status = match &primary_err {
        LlmRouterError::UpstreamHttpError { status, .. } => *status,
        _ => 0,
    };
    let routing_group = match primary.routing_group_id.as_deref() {
        Some(gid) => get_routing_group(&state.db, gid, &primary.tenant_id)
            .await
            .unwrap_or(None),
        None => None,
    };
    state.router_state.record_failure(
        &primary.id,
        status,
        routing_group
            .as_ref()
            .and_then(|g| g.cooldown_time)
            .unwrap_or(60),
        "streaming model-level fallback",
    );
    let Some(chain) = primary.fallback_models.as_ref() else {
        return Err(primary_err);
    };

    let residency =
        crate::services::residency::load_tenant_profile(&state.db, &primary.tenant_id).await;
    let mut walk = FallbackWalk::new(
        &state.provider_client,
        &state.db,
        &primary.tenant_id,
        &state.router_state,
        Some(state),
    )
    .with_budget(
        routing_group
            .as_ref()
            .and_then(|g| g.max_fallbacks)
            .unwrap_or(5)
            .max(0) as usize,
    );
    walk.residency = residency.as_ref();
    walk.routing_group = routing_group.as_ref();
    walk.target_group = target_group;
    walk.admission = admission_hold.map(|h| (h, primary));
    walk.visit(&primary.id);

    let mut names: std::collections::VecDeque<String> = FallbackWalk::names(chain).into();
    let mut last_err = primary_err;
    while let Some(attempt) = walk.next_candidate(&mut names).await {
        match forward_chat_completion_streaming(
            &state.provider_client,
            &attempt.model,
            request,
            &state.router_state,
        )
        .await
        {
            Ok(response) => {
                state.router_state.record_success(&attempt.model.id);
                tracing::info!(model = %attempt.model.model_name, "streaming: served via model-level fallback");
                let reason = fallback_reason(Some(class), &attempt.model);
                return Ok(StreamServed {
                    response,
                    model: attempt.model,
                    used_fallback: true,
                    fallback_reason: Some(reason),
                    fallback_hold: attempt.hold,
                    fallback_guard: attempt.guard,
                });
            }
            Err(e) => {
                let (status, cand_class) = match &e {
                    LlmRouterError::UpstreamHttpError { status, body } => {
                        (*status, Some(error_class::classify_error(*status, body)))
                    }
                    LlmRouterError::UnsupportedParameter(_) => (
                        0,
                        Some(UpstreamClass::Refusal(error_class::RefusalKind::BadRequest)),
                    ),
                    _ => (0, None),
                };
                let ambiguous = is_ambiguous_status(status);
                walk.not_served(attempt, status, cand_class, ambiguous, e.to_string());
                let stop = cand_class.is_some_and(|c| {
                    !c.may_fall_over() && !matches!(e, LlmRouterError::UnsupportedParameter(_))
                });
                last_err = e;
                // A fallback's refusal ends the walk too.
                if stop {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

pub async fn forward_chat_completion_streaming(
    client: &ProviderClient,
    model: &LlmModel,
    request: &ChatCompletionRequest,
    router_state: &RouterState,
) -> Result<reqwest::Response, LlmRouterError> {
    if let Some(refusal) = providers::dispatch_refusal(model, providers::ProviderApi::ChatForward) {
        return Err(LlmRouterError::UpstreamError(refusal.reason));
    }
    // Its credential ready (a Microsoft Entra ID row signs in).
    if let Err(refusal) = providers::authorize(client, model).await {
        return Err(LlmRouterError::UpstreamError(refusal.reason));
    }
    // A Bedrock row served through ConverseStream: see the non-streaming
    // forwarder.
    let converse = crate::services::bedrock_runtime::serves_chat(model);
    let mut url = providers::build_url(model, "/chat/completions", true);

    let mut body = serde_json::to_value(request)
        .map_err(|e| LlmRouterError::SerializationError(e.to_string()))?;

    // `prepare_request` injects the model's system prompt (merging
    // with any caller-supplied system messages).
    providers::prepare_request(&mut body, model).map_err(LlmRouterError::UnsupportedParameter)?;

    // Force streaming on and request usage in final chunk
    // (OpenAI-compatible providers).
    //
    // Gemini's native REST encodes streaming in the URL path
    // (`:streamGenerateContent`) and rejects `stream` in the body —
    // skip the body flag for that family. Same gating as the
    // non-streaming dispatcher above.
    let body_takes_stream_flag =
        !converse && !matches!(model.provider.as_str(), "gemini" | "google_ai_studio");
    if body_takes_stream_flag && let Some(obj) = body.as_object_mut() {
        obj.insert("stream".into(), Value::Bool(true));
        if !providers::needs_stream_normalization(&model.provider) {
            obj.insert(
                "stream_options".into(),
                serde_json::json!({"include_usage": true}),
            );
        }
    }

    // The SigV4 headers and the exact bytes they cover.
    let signed: Option<(Vec<(String, String)>, Vec<u8>)> = if converse {
        let wire = crate::services::bedrock_runtime::converse::to_converse(&body, model, true)
            .map_err(LlmRouterError::from_converse)?;
        let call = crate::services::bedrock_runtime::signed_call(model, "converse-stream", &wire)
            .map_err(LlmRouterError::UpstreamError)?;
        url = call.url;
        body = wire;
        Some((call.headers, call.body))
    } else {
        None
    };

    // Increment RPM counter
    router_state.increment_rpm(&model.id);

    // Track active request (caller must call end_request after stream completes)
    router_state.begin_request(&model.id);

    let timeout_secs = model.timeout.map(|t| t as u64).unwrap_or(120);
    // `.timeout(..)` bounds the WHOLE streaming request; the TCP/TLS
    // connect phase is bounded separately by the shared client's
    // `connect_timeout` (10s, set in `main.rs`). `connect_timeout` is a
    // client-level setting that cannot be set per-request, so an
    // unreachable host fails fast (~10s) rather than hanging to
    // `timeout_secs`.
    // Capture the exact streaming body POSTed upstream for audit logging
    // (same rationale as the non-streaming path).
    record_outbound_body(&body);

    // The final send attaches the authentication, the model's extra headers
    // and the call-chain headers, and reports the response (on the success
    // and error paths alike: a disputed call is usually a failed one, and
    // that is exactly when the vendor asks for its request id).
    let req = match &signed {
        // The bytes the signature covers.
        Some((headers, bytes)) => UpstreamRequest::post(&url, model, ProviderAuth::Signed(headers))
            .header("content-type", "application/json")
            .body(bytes.clone()),
        None => UpstreamRequest::post(
            &url,
            model,
            ProviderAuth::Adapter {
                model,
                endpoint: "/chat/completions",
            },
        )
        .json(&body),
    }
    .timeout(Duration::from_secs(timeout_secs));
    // The routing group's `stream_timeout`: the longest this member is
    // waited for to send its FIRST chunk. A member that stays silent past
    // it is given up on (an upstream error with no status, which the
    // caller fails over on) instead of being waited for to the model's
    // whole-request timeout. Not set: the model's timeout alone applies.
    let first_chunk_deadline = first_chunk_deadline(model.routed_stream_timeout);
    let no_first_chunk = |limit: f64| {
        router_state.end_request(&model.id);
        LlmRouterError::UpstreamError(format!(
            "the model sent no first chunk within the routing group's stream_timeout ({limit} s)"
        ))
    };
    let sent = match first_chunk_deadline {
        Some((limit, deadline)) => {
            tokio::time::timeout_at(deadline, upstream_send::send(client, req))
                .await
                .map_err(|_| no_first_chunk(limit))?
        }
        None => upstream_send::send(client, req).await,
    };
    let mut resp = sent.map_err(|e| {
        // End request tracking on connection error
        router_state.end_request(&model.id);
        LlmRouterError::UpstreamError(e.to_string())
    })?;

    // The answer's head is here; its first chunk has to be, too, before
    // the deadline. The chunk read here is put back in front of the rest.
    if let (Some((limit, deadline)), true) = (first_chunk_deadline, resp.status().is_success()) {
        let first = match tokio::time::timeout_at(deadline, resp.chunk()).await {
            Err(_) => return Err(no_first_chunk(limit)),
            Ok(Err(e)) => {
                router_state.end_request(&model.id);
                return Err(LlmRouterError::UpstreamError(e.to_string()));
            }
            Ok(Ok(first)) => first,
        };
        resp = with_first_chunk(resp, first);
    }

    if !resp.status().is_success() {
        // End request tracking on error
        router_state.end_request(&model.id);
        let status = resp.status().as_u16();
        let error_type = resp
            .headers()
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut body: Value = crate::services::providers::upstream_json(resp).await;
        if converse {
            body =
                crate::services::bedrock_runtime::error_body(status, &body, error_type.as_deref());
        }
        if let Some(refused) = provider_refused_parameter(model, status, &body) {
            return Err(refused);
        }
        return Err(LlmRouterError::UpstreamHttpError { status, body });
    }

    // Note: caller is responsible for calling router_state.end_request()
    // and router_state.record_latency() after the stream completes.
    if converse {
        // The event stream as the SSE of an OpenAI-compatible provider.
        return Ok(crate::services::bedrock_runtime::converse::openai_sse_response(resp, model));
    }
    Ok(resp)
}

/// `resp` again, with the chunk that was read off its body (`first`; `None`
/// when the body had already ended) in front of what is left of it.
fn with_first_chunk(resp: reqwest::Response, first: Option<bytes::Bytes>) -> reqwest::Response {
    use futures::StreamExt;
    let status = resp.status();
    let headers = resp.headers().clone();
    let rest = resp.bytes_stream();
    let body = futures::stream::iter(first.map(Ok::<_, reqwest::Error>)).chain(rest);
    let mut rebuilt = axum::http::Response::new(reqwest::Body::wrap_stream(body));
    *rebuilt.status_mut() = status;
    *rebuilt.headers_mut() = headers;
    reqwest::Response::from(rebuilt)
}

// =========================================================================
// Post-stream helpers (called from route handler after streaming completes)
// =========================================================================

/// Record post-stream metrics: end active request, record latency, record TPM, record success.
///
/// `routed_via_group_id` is `Some` when the request was routed through a routing
/// group with a TPM cap — the group-level TPM counter (checked by
/// `select_from_routing_group`) is then charged the same token total, so the
/// group throughput limit actually enforces on the streaming path too.
pub fn record_stream_success(
    router_state: &RouterState,
    model_id: &str,
    latency_ms: f64,
    total_tokens: Option<i64>,
    routed_via_group_id: Option<&str>,
) {
    router_state.end_request(model_id);
    router_state.record_latency(model_id, latency_ms);
    if let Some(tokens) = total_tokens {
        router_state.add_tpm(model_id, tokens);
        if let Some(rg) = routed_via_group_id {
            router_state.add_tpm(rg, tokens);
        }
    }
    router_state.record_success(model_id);
}

/// Record post-stream failure: end active request, record failure for cooldown.
pub fn record_stream_failure(
    router_state: &RouterState,
    model_id: &str,
    status_code: u16,
    cooldown_time: i32,
) {
    router_state.end_request(model_id);
    router_state.record_failure(model_id, status_code, cooldown_time, "Stream failed");
}

// =========================================================================
// Errors
// =========================================================================

/// Whether an attempt's result leaves its outcome unknown: a status that
/// says the origin had the request and did not answer, or a send that was
/// lost after leaving.
pub(crate) fn outcome_is_ambiguous(result: &Result<(Value, u16), LlmRouterError>) -> bool {
    match result {
        Ok((_, status)) => is_ambiguous_status(*status),
        Err(LlmRouterError::UpstreamAmbiguous(_)) => true,
        Err(LlmRouterError::UpstreamHttpError { status, .. }) => is_ambiguous_status(*status),
        Err(_) => false,
    }
}

/// 502, 504, 520 and 524: the origin (or an edge in front of it) had the
/// request and gave no answer.
pub(crate) fn is_ambiguous_status(status: u16) -> bool {
    matches!(status, 502 | 504 | 520 | 524)
}

#[derive(Debug, thiserror::Error)]
pub enum LlmRouterError {
    #[error("No model specified in request")]
    NoModelSpecified,
    #[error("Model not found: {0}")]
    ModelNotFound(String),
    #[error("Database error: {0}")]
    DbError(String),
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Upstream error: {0}")]
    UpstreamError(String),
    /// The request was sent and then timed out or broke: the provider may
    /// have generated (and billed) a completion we never saw. Never
    /// retried against the same model.
    #[error("Upstream error (outcome unknown, may have been billed): {0}")]
    UpstreamAmbiguous(String),
    // Body is `serde_json::Value` which `Display`s as compact JSON —
    // good enough for `health_check_error` storage and tracing logs.
    // Without including the body here, `e.to_string()` at the
    // `record_llm_failure` callsites in `routes/llm.rs` produces a
    // useless "Upstream HTTP error" with no diagnostic value, and
    // operators see "HTTP 400" / similar in the Admin Console with
    // no clue why their model is unhealthy.
    #[error("Upstream HTTP {status}: {body}")]
    UpstreamHttpError { status: u16, body: Value },
    /// The routing group exists and has members, and none can take a call
    /// now: each is cooling down after failures or has used up its own
    /// per-minute rate. `retry_after_secs` is the shortest wait after which
    /// one of them is available again, as this replica knows it.
    #[error("All models busy or in cooldown for group '{group}'")]
    AllModelsBusy {
        group_id: String,
        group: String,
        retry_after_secs: Option<u64>,
    },
    #[error("Rate limit exceeded: {0}")]
    RateLimitExceeded(String),
    #[error("Concurrency limit reached for group '{0}'")]
    ConcurrencyLimitReached(String),
    /// The model's endpoint is refused by the outbound policy.
    #[error("Model endpoint refused by outbound policy: {0}")]
    OutboundDenied(String),
    /// The caller asked for a parameter this model's provider cannot take.
    /// Nothing was sent; the caller is answered `400 unsupported_parameter`.
    #[error("{0}")]
    UnsupportedParameter(crate::services::llm_adapter::UnsupportedParameter),
    /// The provider answered with something the OpenAI shape cannot hold.
    #[error("{0}")]
    UnmappableResponse(crate::services::llm_adapter::UnmappableResponse),
}

impl LlmRouterError {
    /// The response for an error that is the caller's, not the provider's:
    /// `400 unsupported_parameter` in the OpenAI error shape. `None` for
    /// every other error.
    /// A request the Converse translation refused: a parameter the model
    /// cannot take is the caller's `400`; anything else is not sent.
    pub fn from_converse(e: crate::services::bedrock_runtime::converse::ConverseError) -> Self {
        use crate::services::bedrock_runtime::converse::ConverseError;
        match e {
            ConverseError::Parameter(p) => Self::UnsupportedParameter(p),
            ConverseError::Request(reason) => Self::UpstreamError(reason),
        }
    }

    pub fn caller_error(&self) -> Option<(u16, Value)> {
        match self {
            Self::UnsupportedParameter(p) => Some((400, p.body())),
            _ => None,
        }
    }
}

// =========================================================================
// Tests
// =========================================================================

/// The routing group's `stream_timeout` as stated (for the refusal's text)
/// and the deadline it sets from now; `None` when it states no positive
/// number. A value above the ceiling configuration may state is the ceiling
/// (`configured_duration`).
fn first_chunk_deadline(stream_timeout: Option<f64>) -> Option<(f64, tokio::time::Instant)> {
    let t = stream_timeout?;
    let wait = crate::services::configured_duration::positive_secs(t)?;
    Some((t, tokio::time::Instant::now() + wait))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A routing group's `stream_timeout` above what a deadline can hold
    /// is the ceiling, not a panic; one that is not a positive number sets
    /// no deadline.
    #[tokio::test]
    async fn a_huge_stream_timeout_sets_the_ceiling_as_the_first_chunk_deadline() {
        let ceiling = crate::services::configured_duration::MAX_CONFIGURED_DURATION;
        for huge in [1e300, f64::MAX, 1.9e19, 1e15] {
            let before = tokio::time::Instant::now();
            let (stated, deadline) = first_chunk_deadline(Some(huge)).expect("a deadline");
            assert_eq!(stated, huge);
            assert!(
                deadline >= before + ceiling && deadline <= tokio::time::Instant::now() + ceiling
            );
        }
        for none in [
            None,
            Some(0.0),
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
        ] {
            assert!(first_chunk_deadline(none).is_none(), "{none:?}");
        }
    }

    /// A model endpoint the outbound policy denies is refused; a
    /// public endpoint and the provider default (no api_url) pass.
    #[test]
    fn guard_model_url_refuses_denied_ip_literal_endpoints() {
        let mut m = make_test_model("m-d32", "gpt-x", "openai");
        for denied in ["http://169.254.169.254/v1", "http://[fd00:ec2::254]/"] {
            m.api_url = Some(denied.into());
            let err = guard_model_url(&m).expect_err(denied);
            assert!(
                matches!(err, LlmRouterError::OutboundDenied(_)),
                "{denied}: {err:?}"
            );
            assert!(
                err.to_string().contains("refused by outbound policy"),
                "{err}"
            );
        }
        m.api_url = Some("https://api.openai.com/v1".into());
        assert!(guard_model_url(&m).is_ok());
        m.api_url = None;
        assert!(guard_model_url(&m).is_ok());
        m.api_url = Some("  ".into());
        assert!(
            guard_model_url(&m).is_ok(),
            "blank falls back to the provider default"
        );
    }
    use serde_json::json;

    use crate::models::db::LlmModel;
    use crate::services::router_state::RouterState;

    /// The outbound-body capture is a no-op when unscoped (existing
    /// callers / tests unaffected) and round-trips the exact JSON when the
    /// caller scopes the task-local — that's how the route logs what was
    /// actually sent to the provider.
    #[tokio::test]
    async fn record_outbound_body_roundtrips_within_scope() {
        // Unscoped: must not panic, just silently no-op.
        record_outbound_body(&json!({"model": "x"}));

        let translated = json!({
            "model": "claude-haiku-4-5-20251001",
            "messages": [{"role": "user", "content": "hi"}],
            "max_tokens": 512,
            "stream": true
        });

        let captured = OUTBOUND_REQUEST_BODY
            .scope(std::cell::RefCell::new(None), async {
                record_outbound_body(&translated);
                OUTBOUND_REQUEST_BODY.with(|c| c.borrow().clone())
            })
            .await;

        let captured = captured.expect("body captured within scope");
        let parsed: serde_json::Value = serde_json::from_str(&captured).unwrap();
        // The captured body is the resolved/translated one, NOT a routing
        // group name or OpenAI-only null fields.
        assert_eq!(parsed["model"], "claude-haiku-4-5-20251001");
        assert_eq!(parsed["max_tokens"], 512);
        assert_eq!(parsed["stream"], true);
    }

    /// Outside any scope, the last-write does not leak into a later scope
    /// (each request's scope starts empty).
    #[tokio::test]
    async fn record_outbound_body_scope_starts_empty() {
        let captured = OUTBOUND_REQUEST_BODY
            .scope(std::cell::RefCell::new(None), async {
                OUTBOUND_REQUEST_BODY.with(|c| c.borrow().clone())
            })
            .await;
        assert!(captured.is_none(), "fresh scope must start empty");
    }

    // ----- Regression coverage for the encrypted-api_key boundary.
    //     Direct DB readers (video_pipeline::load_model,
    //     search_server::load_provider_config) used to forward
    //     Fernet ciphertext as `Authorization: Key …`, which fal
    //     rejected as "Cannot access application…". The shared
    //     `open_model_credentials` here is the one opener —
    //     these tests pin its behaviour so a future refactor
    //     can't silently re-introduce the "ship the ciphertext"
    //     bug.

    #[test]
    fn only_availability_and_throttle_statuses_fall_over() {
        use crate::services::llm_adapter::error_class::classify_error;
        // Fail over on "this model is unavailable or throttled": a
        // timeout, a conflict, a rate limit, a server error.
        for s in [404u16, 408, 409, 429, 500, 502, 503, 504, 529] {
            assert!(
                classify_error(s, &Value::Null).may_fall_over(),
                "status {s} should fail over"
            );
        }
        // Never fail over a refusal: a malformed request,
        // an authentication or permission refusal, a bill.
        for s in [400u16, 401, 402, 403, 422] {
            assert!(
                !classify_error(s, &Value::Null).may_fall_over(),
                "status {s} must NOT fail over"
            );
        }
    }

    #[test]
    fn open_model_credentials_decrypts_the_key_in_place() {
        let enc = EncryptionService::new("regression-test-key");
        let plaintext = "sk_brutor_api_some-real-looking-value-123";
        let ciphertext = enc
            .encrypt_row(model_row("llm-1", "api_key"), plaintext)
            .unwrap();

        let mut model = make_test_model("llm-1", "test-model", "openai");
        model.api_key = Some(ciphertext);

        open_model_credentials(&mut model, &enc);
        assert_eq!(
            model.api_key.as_deref(),
            Some(plaintext),
            "plaintext should land back on the model row after decrypt"
        );
    }

    /// The columns hold ciphertext and nothing else. A stored value that is
    /// not a ciphertext the gateway can open is never the credential: it is
    /// removed and the row is refused at dispatch, as for a ciphertext
    /// written under another key.
    #[test]
    fn open_model_credentials_removes_a_stored_value_that_is_not_ciphertext() {
        let enc = EncryptionService::new("any-key");
        let mut by_key = make_test_model("llm-2", "test-model", "fal_ai");
        by_key.api_key = Some("plaintext-fal-key-that-isnt-fernet".to_string());
        let mut by_config = make_test_model("llm-3", "claude-3-haiku", "bedrock");
        by_config.api_key = None;
        by_config.provider_config = Some(r#"{"region":"eu-west-1"}"#.to_string());
        for mut model in [by_key, by_config] {
            open_model_credentials(&mut model, &enc);
            assert_eq!((&model.api_key, &model.provider_config), (&None, &None));
            assert!(model.credential_unreadable);
            assert!(providers::unreadable_credential_refusal(&model).is_some());
        }
    }

    /// A row is opened once. Passing an opened row again (the cache opened
    /// it, a loader passes it on) leaves the plaintext where it is: "opened"
    /// is a fact about the row, not a guess from the shape of its value.
    #[test]
    fn open_model_credentials_opens_a_row_once() {
        let enc = EncryptionService::new("any-key");
        let mut model = make_test_model("llm-2", "test-model", "openai");
        model.api_key = Some(
            enc.encrypt_row(model_row("llm-2", "api_key"), "sk-made-up")
                .unwrap(),
        );
        open_model_credentials(&mut model, &enc);
        open_model_credentials(&mut model, &enc);
        assert_eq!(model.api_key.as_deref(), Some("sk-made-up"));
        assert!(!model.credential_unreadable);
        // A row with nothing stored is opened too, and stays readable.
        let mut none = make_test_model("llm-4", "test-model", "openai");
        none.api_key = None;
        open_model_credentials(&mut none, &enc);
        open_model_credentials(&mut none, &enc);
        assert!(!none.credential_unreadable);
    }

    /// A ciphertext that does not decrypt is never
    /// the credential: it is removed, and the row is refused at dispatch on
    /// every API.
    #[test]
    fn open_model_credentials_removes_a_ciphertext_that_does_not_decrypt() {
        let enc = EncryptionService::new("this-gateways-key");
        let other = EncryptionService::new("another-installations-key");
        let token = other
            .encrypt_row(model_row("llm-2", "api_key"), "sk-made-up")
            .unwrap();
        for stored in [
            token.clone(),
            format!("BAEv1:aws_kms:YWJjZA:{token}"),
            format!("BAEv1:vault:YWJjZA:{token}"),
        ] {
            let mut by_key = make_test_model("llm-2", "test-model", "openai");
            by_key.api_url = Some("http://127.0.0.1:9/v1".into());
            by_key.api_key = Some(stored.clone());
            let mut by_config = make_test_model("llm-2", "claude-3-haiku", "bedrock");
            by_config.api_key = None;
            by_config.provider_config = Some(stored.clone());
            for mut model in [by_key, by_config] {
                open_model_credentials(&mut model, &enc);
                assert_eq!((&model.api_key, &model.provider_config), (&None, &None));
                assert!(model.credential_unreadable);
                for api in [
                    providers::ProviderApi::Llm,
                    providers::ProviderApi::ChatForward,
                    providers::ProviderApi::Batch,
                ] {
                    let refusal = providers::dispatch_refusal(&model, api).expect("refused");
                    assert_eq!(refusal.error_type, "provider_credential_missing");
                    assert!(!refusal.reason.contains(&stored));
                }
            }
        }
    }

    #[test]
    fn open_model_credentials_preserves_none() {
        // Some adapters legitimately have api_key=None (e.g. when
        // upstream auth comes from a separate idp_id field). The
        // helper must not synthesize an empty string or panic.
        let enc = EncryptionService::new("any-key");
        let mut model = make_test_model("llm-3", "test-model", "ollama");
        model.api_key = None;

        open_model_credentials(&mut model, &enc);
        assert!(model.api_key.is_none());
    }

    /// The row of a `make_test_model` model's `column`.
    fn model_row<'a>(id: &'a str, column: &'a str) -> crate::services::encryption::Row<'a> {
        crate::services::encryption::Row::new("llm_model", column, id, Some("tenant-1"))
    }

    /// A key sealed for another model, column or tenant is not this
    /// model's: it does not open, and the model is refused.
    #[test]
    fn open_model_credentials_refuses_a_key_sealed_for_another_row() {
        let enc = EncryptionService::new("this-gateways-key");
        for other in [
            model_row("llm-other", "api_key"),
            model_row("llm-1", "provider_config"),
            crate::services::encryption::Row::new(
                "llm_model",
                "api_key",
                "llm-1",
                Some("tenant-2"),
            ),
        ] {
            let mut model = make_test_model("llm-1", "test-model", "openai");
            model.api_key = Some(enc.encrypt_row(other, "sk-made-up").unwrap());
            open_model_credentials(&mut model, &enc);
            assert_eq!(model.api_key, None);
            assert!(model.credential_unreadable);
        }
    }

    fn make_test_model(id: &str, model_name: &str, provider: &str) -> LlmModel {
        LlmModel {
            id: id.to_string(),
            tenant_id: "tenant-1".to_string(),
            name: format!("Test {}", model_name),
            description: None,
            usage: None,
            provider_id: format!("prov-{}", provider),
            provider: provider.to_string(),
            provider_additional_drop_params: None,
            model_name: model_name.to_string(),
            mode: None,
            parameters: None,
            tags: None,
            api_url_auto_discovered: None,
            api_url: None,
            auth_type: None,
            api_key: Some("sk-test".to_string()),
            default_temperature: None,
            default_max_tokens: None,
            system_prompt: None,
            top_p: None,
            n: None,
            stop_sequences: None,
            seed: None,
            presence_penalty: None,
            frequency_penalty: None,
            logit_bias: None,
            response_format: None,
            logprobs: None,
            top_logprobs: None,
            stream_options: None,
            supports_streaming: None,
            supports_function_calling: None,
            supports_vision: None,
            tools: None,
            tool_choice: None,
            parallel_tool_calls: None,
            user_identifier: None,
            api_version: None,
            extra_headers: None,
            drop_params: None,
            additional_drop_params: None,
            thinking_enabled: None,
            routing_group_id: None,
            routed_via_group_id: None,
            routed_stream_timeout: None,
            routed_via_tier: None,
            routed_tier_signals: None,
            routing_weight: None,
            fallback_models: None,
            rate_limit_rpm: None,
            rate_limit_tpm: None,
            cost_per_input_token: None,
            cost_per_output_token: None,
            cost_per_image: None,
            supported_image_sizes: None,
            supported_image_qualities: None,
            max_images_per_request: None,
            cost_per_audio_char: None,
            supported_voices: None,
            supported_audio_formats: None,
            cost_per_audio_minute: None,
            max_audio_duration_seconds: None,
            supported_input_formats: None,
            supported_response_formats: None,
            cost_per_video_second: None,
            supported_video_resolutions: None,
            supported_video_durations: None,
            max_video_duration_seconds: None,
            timeout: None,
            max_concurrent_requests: None,
            allowed_fails: None,
            cooldown_time: None,
            enabled: true,
            capabilities: None,
            health_status: None,
            last_health_check: None,
            last_health_success: None,
            consecutive_health_failures: None,
            health_check_error: None,
            total_requests: None,
            failed_requests: None,
            total_tokens_consumed: None,
            avg_latency_ms: None,
            supports_batch: None,
            provider_config: None,
            credential_unreadable: false,
            credentials_opened: false,
            created_at: None,
            updated_at: None,
        }
    }

    // =====================================================================
    // select_simple_shuffle
    // =====================================================================

    #[test]
    fn simple_shuffle_single_model_returns_that_model() {
        let m = make_test_model("m1", "gpt-4o", "openai");
        let result = select_simple_shuffle(std::slice::from_ref(&m)).unwrap();
        assert_eq!(result.id, "m1");
    }

    #[test]
    fn simple_shuffle_multiple_models_returns_one_of_them() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.routing_weight = Some(3);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.routing_weight = Some(7);

        let result = select_simple_shuffle(&[m1, m2]).unwrap();
        assert!(result.id == "m1" || result.id == "m2");
    }

    #[test]
    fn simple_shuffle_zero_weight_does_not_crash() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.routing_weight = Some(0);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.routing_weight = Some(0);

        let result = select_simple_shuffle(&[m1, m2]).unwrap();
        // total_weight <= 0 branch returns first model
        assert_eq!(result.id, "m1");
    }

    #[test]
    fn simple_shuffle_no_weight_does_not_crash() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let result = select_simple_shuffle(&[m1, m2]).unwrap();
        assert!(result.id == "m1" || result.id == "m2");
    }

    // =====================================================================
    // select_usage_based
    // =====================================================================

    #[test]
    fn usage_based_picks_lowest_tpm_ratio() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.rate_limit_tpm = Some(1000);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.rate_limit_tpm = Some(1000);

        let state = RouterState::new(None);
        // m1 has higher usage so m2 should be selected
        state.add_tpm("m1", 500);

        let result = select_usage_based(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn usage_based_equal_usage_picks_higher_weight() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.routing_weight = Some(1);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.routing_weight = Some(10);

        let state = RouterState::new(None);
        // No usage for either — ratio is 0 for both, tie-break by weight
        let result = select_usage_based(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn usage_based_no_usage_recorded_picks_first_or_highest_weight() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let state = RouterState::new(None);
        let result = select_usage_based(&[m1, m2], &state).unwrap();
        // Both have ratio 0, same weight (None = 1), so first wins
        assert_eq!(result.id, "m1");
    }

    // =====================================================================
    // select_least_busy
    // =====================================================================

    #[test]
    fn least_busy_picks_fewest_active() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let state = RouterState::new(None);
        state.begin_request("m1");
        state.begin_request("m1");
        state.begin_request("m2");

        let result = select_least_busy(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn least_busy_equal_active_picks_higher_weight() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.routing_weight = Some(1);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.routing_weight = Some(10);

        let state = RouterState::new(None);
        state.begin_request("m1");
        state.begin_request("m2");

        let result = select_least_busy(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn least_busy_no_active_picks_first() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let state = RouterState::new(None);
        let result = select_least_busy(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m1");
    }

    // =====================================================================
    // select_latency_based
    // =====================================================================

    #[test]
    fn latency_based_picks_lowest_latency() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let state = RouterState::new(None);
        state.record_latency("m1", 200.0);
        state.record_latency("m2", 50.0);

        let result = select_latency_based(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn latency_based_no_latency_picks_first() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        let state = RouterState::new(None);
        // No latency recorded — both return f64::MAX, first wins
        let result = select_latency_based(&[m1, m2], &state).unwrap();
        assert_eq!(result.id, "m1");
    }

    // =====================================================================
    // select_cost_based
    // =====================================================================

    #[test]
    fn cost_based_picks_cheapest() {
        let mut m1 = make_test_model("m1", "gpt-4o", "openai");
        m1.cost_per_input_token = Some(0.03);
        let mut m2 = make_test_model("m2", "claude-3", "anthropic");
        m2.cost_per_input_token = Some(0.01);

        let result = select_cost_based(&[m1, m2], DEFAULT_COST_OUTPUT_RATIO).unwrap();
        assert_eq!(result.id, "m2");
    }

    #[test]
    fn cost_based_none_costs_yields_no_decision() {
        let m1 = make_test_model("m1", "gpt-4o", "openai");
        let m2 = make_test_model("m2", "claude-3", "anthropic");

        // Previously both priced at f64::MAX so the first model "won" and an
        // arbitrary pick was returned as though it were a cost decision. With
        // nothing priced there is no decision to make: the selector declines
        // and the caller falls through to another strategy.
        assert!(select_cost_based(&[m1, m2], DEFAULT_COST_OUTPUT_RATIO).is_none());
    }

    // inject_system_prompt tests live alongside the canonical
    // implementation in `services::providers::tests`. The local
    // duplicate function was removed as part of the merge
    // fix — keeping two copies risked double-prepending the server
    // prompt when merge semantics replaced the old skip-on-present
    // behavior.

    // =====================================================================
    // record_stream_success
    // =====================================================================

    #[test]
    fn record_stream_success_updates_state() {
        let state = RouterState::new(None);
        state.begin_request("m1");
        assert_eq!(state.get_active_requests("m1"), 1);

        record_stream_success(&state, "m1", 150.0, Some(500), None);

        // Active requests decremented
        assert_eq!(state.get_active_requests("m1"), 0);
        // Latency recorded
        assert!(state.get_avg_latency("m1") < f64::MAX);
        // TPM recorded
        assert_eq!(state.get_tpm("m1"), 500);
        // Cooldown cleared (record_success clears cooldowns)
        assert!(!state.is_cooled_down("m1"));
    }

    #[test]
    fn record_stream_success_no_tokens() {
        let state = RouterState::new(None);
        state.begin_request("m1");

        record_stream_success(&state, "m1", 100.0, None, None);

        assert_eq!(state.get_active_requests("m1"), 0);
        assert_eq!(state.get_tpm("m1"), 0);
    }

    #[test]
    fn record_stream_success_charges_routing_group_tpm() {
        // Regression: routing-group TPM limits were dead because only the
        // per-model counter (`m.id`) was ever charged, while the group check
        // reads the `group.id` counter. When a request is routed through a
        // group, the group's TPM counter must be charged the same tokens.
        let state = RouterState::new(None);
        state.begin_request("m1");

        record_stream_success(&state, "m1", 120.0, Some(500), Some("grp-routing-1"));

        // Both the per-model and the routing-group counters advanced.
        assert_eq!(state.get_tpm("m1"), 500);
        assert_eq!(state.get_tpm("grp-routing-1"), 500);
    }

    // =====================================================================
    // record_stream_failure
    // =====================================================================

    #[test]
    fn record_stream_failure_updates_state() {
        let state = RouterState::new(None);
        state.begin_request("m1");
        assert_eq!(state.get_active_requests("m1"), 1);

        // 500 triggers cooldown
        record_stream_failure(&state, "m1", 500, 60);

        assert_eq!(state.get_active_requests("m1"), 0);
        assert!(state.is_cooled_down("m1"));
    }

    #[test]
    fn record_stream_failure_non_cooldown_status() {
        let state = RouterState::new(None);
        state.begin_request("m1");

        // 400 does NOT trigger cooldown per should_cooldown logic
        record_stream_failure(&state, "m1", 400, 60);

        assert_eq!(state.get_active_requests("m1"), 0);
        assert!(!state.is_cooled_down("m1"));
    }

    // ===================================================================
    // Cloud auth integration tests
    // ===================================================================

    #[test]
    fn bedrock_claude_routes_via_native_pipeline_on_openai_surface() {
        // Bedrock regression guard: Bedrock-Claude requests
        // hitting /v1/proxy/llm/chat/completions are dispatched through
        // the native Anthropic pipeline (via
        // `anthropic_adapter::should_route_via_openai_surface`) BEFORE
        // the standard `forward_chat_completion_*` path runs. Without
        // this short-circuit the row would go to the generic forwarder,
        // which cannot serve it.
        //
        // The assertion below is on the routing predicate, not on the
        // post-build_url URL: the predicate is what guarantees the
        // generic forward path is never reached for Bedrock-Claude.
        let model = make_test_model("m1", "anthropic.claude-sonnet-4-5", "bedrock");
        assert!(
            crate::services::anthropic_adapter::should_route_via_openai_surface(&model),
            "Bedrock-Claude must route via the native Anthropic pipeline"
        );

        // The generic forwarder has no destination for the row (it must never
        // answer `https://api.openai.com/v1/chat/completions`), and
        // refuses it before building a URL.
        let mut model_with_creds = model.clone();
        model_with_creds.api_url = None;
        model_with_creds.auth_type = Some("aws_iam".into());
        model_with_creds.provider_config = Some(
            serde_json::json!({
                "aws_access_key_id": "AKIATEST",
                "aws_secret_access_key": "secret123",
                "aws_region": "us-east-1"
            })
            .to_string(),
        );
        let url = providers::build_url(&model_with_creds, "/chat/completions", false);
        assert_eq!(url, "no-upstream-base://bedrock/chat/completions");
        assert!(
            providers::dispatch_refusal(&model_with_creds, providers::ProviderApi::Llm).is_some()
        );
    }

    // ── a cloud credential never becomes a request header ─────────

    /// A row of an OpenAI-compatible provider with a cloud `auth_type` and
    /// the cloud credential in its `provider_config`.
    fn cloud_auth_row(auth_type: &str, config: serde_json::Value) -> LlmModel {
        let mut model = make_test_model("m1", "gpt-4", "openai");
        model.auth_type = Some(auth_type.into());
        model.provider_config = Some(config.to_string());
        model
    }

    fn refusal_type(model: &LlmModel) -> Option<&'static str> {
        providers::dispatch_refusal(model, providers::ProviderApi::ChatForward)
            .map(|r| r.error_type)
    }

    fn headers_carry(model: &LlmModel, secret: &str) -> bool {
        providers::auth_headers(model, "")
            .iter()
            .any(|(k, v)| v.contains(secret) || k.starts_with("x-brutor-"))
    }

    #[test]
    fn an_aws_iam_row_on_the_generic_forwarder_is_refused_and_its_secret_is_in_no_header() {
        let mut model = cloud_auth_row(
            "aws_iam",
            serde_json::json!({
                "aws_access_key_id": "AKIATEST",
                "aws_secret_access_key": "secret123",
                "aws_region": "eu-west-1"
            }),
        );
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
        assert!(!headers_carry(&model, "secret123"));
        assert!(!headers_carry(&model, "AKIATEST"));
        // An API key beside it does not make the forwarder an AWS client.
        model.api_key = Some("sk-beside".into());
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
    }

    /// An Azure OpenAI row with `azure_ad` signs in with Microsoft Entra ID:
    /// it is dispatched with a usable configuration (and sent with its token,
    /// `azure_entra`), refused with one it cannot use, and its client secret
    /// and API key are in no header. A row of another provider with
    /// `azure_ad` is refused, an API key beside it or not.
    #[test]
    fn an_azure_ad_row_signs_in_with_entra_and_another_providers_is_refused() {
        let entra = serde_json::json!({
            "azure_auth_method": "client_secret",
            "azure_client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "azure_client_secret": "client-secret-1",
            "azure_tenant_id": "11111111-2222-3333-4444-555555555555"
        });
        let mut model = cloud_auth_row("azure_ad", entra.clone());
        model.provider = "azure".into();
        model.api_url = Some("https://res.openai.azure.com/openai/deployments/d".into());
        model.api_key = Some("azure-api-key".into());
        assert_eq!(refusal_type(&model), None);
        assert!(!headers_carry(&model, "client-secret-1"));
        assert!(!headers_carry(&model, "azure-api-key"));

        let mut half = entra.clone();
        half.as_object_mut().unwrap().remove("azure_client_secret");
        let mut model = cloud_auth_row("azure_ad", half);
        model.provider = "azure".into();
        assert_eq!(refusal_type(&model), Some("provider_credential_missing"));

        let mut other = cloud_auth_row("azure_ad", entra);
        other.api_key = Some("sk-beside".into());
        assert_eq!(refusal_type(&other), Some("provider_auth_unsupported"));
    }

    #[test]
    fn a_gcp_service_account_row_on_the_generic_forwarder_is_refused() {
        let mut model = cloud_auth_row(
            "gcp_service_account",
            serde_json::json!({
                "gcp_project_id": "proj-1",
                "gcp_location": "europe-west4",
                "gcp_credentials_json": "{\"type\":\"service_account\",\"private_key\":\"sa-key\"}"
            }),
        );
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
        assert!(!headers_carry(&model, "sa-key"));
        model.api_key = Some("sk-beside".into());
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
    }

    /// Google Cloud Speech-to-Text authenticates with the row's own service
    /// account on the transcription route (and needs it for long audio,
    /// which goes through Cloud Storage): it is not refused there, for
    /// `google`, `google_cloud` and `google-cloud`, and its key goes in no
    /// header. Every other route, and every other provider, still refuses
    /// the auth type (`provider_auth_unsupported`).
    #[test]
    fn a_google_speech_to_text_row_with_a_service_account_is_served_on_the_transcription_route_only()
     {
        let config = serde_json::json!({
            "gcp_credentials_json": "{\"type\":\"service_account\",\"private_key\":\"sa-key\"}"
        });
        let on =
            |model: &LlmModel, api| providers::dispatch_refusal(model, api).map(|r| r.error_type);
        for provider in ["google", "google_cloud", "google-cloud", "Google"] {
            let mut model = cloud_auth_row("gcp_service_account", config.clone());
            model.provider = provider.into();
            model.model_name = "latest_long".into();
            assert_eq!(
                on(&model, providers::ProviderApi::Transcription),
                None,
                "{provider}"
            );
            assert!(!headers_carry(&model, "sa-key"), "{provider}");
            for api in [
                providers::ProviderApi::ChatForward,
                providers::ProviderApi::Embeddings,
                providers::ProviderApi::Speech,
            ] {
                assert_eq!(
                    on(&model, api),
                    Some("provider_auth_unsupported"),
                    "{provider} {api:?}"
                );
            }
        }
        let mut other = cloud_auth_row("gcp_service_account", config);
        other.provider = "openai".into();
        assert_eq!(
            on(&other, providers::ProviderApi::Transcription),
            Some("provider_auth_unsupported")
        );
    }

    #[test]
    fn an_api_key_row_is_not_refused_for_its_auth_type() {
        let mut model = make_test_model("m1", "gpt-4", "openai");
        model.auth_type = Some("api_key".into());
        assert_eq!(refusal_type(&model), None);
    }

    #[test]
    fn a_row_with_no_auth_type_is_not_refused_for_it() {
        let model = make_test_model("m1", "gpt-4", "openai");
        assert_eq!(refusal_type(&model), None);
    }

    #[test]
    fn a_cloud_auth_row_without_a_provider_config_is_refused() {
        let mut model = make_test_model("m1", "gpt-4", "openai");
        model.auth_type = Some("aws_iam".into());
        model.provider_config = None;
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
    }

    #[test]
    fn a_cloud_auth_row_with_an_unreadable_provider_config_is_refused() {
        let mut model = make_test_model("m1", "gpt-4", "openai");
        model.auth_type = Some("aws_iam".into());
        model.provider_config = Some("not-json".into());
        assert_eq!(refusal_type(&model), Some("provider_auth_unsupported"));
        assert!(
            providers::auth_headers(&model, "")
                .iter()
                .all(|(k, _)| !k.starts_with("x-brutor-"))
        );
    }

    #[test]
    fn open_model_credentials_decrypts_the_provider_config() {
        // Use the encryption service to encrypt, then verify decryption
        let encryption = EncryptionService::new("QM2FwRHuJRzTTRZR7AqB3dSxMUYFGnbVHYKVTR76b00=");
        let plain_json = r#"{"aws_access_key_id":"AKIATEST","aws_secret_access_key":"secret"}"#;
        let encrypted = encryption
            .encrypt_row(model_row("m1", "provider_config"), plain_json)
            .unwrap();

        let mut model = make_test_model("m1", "claude-3-haiku", "bedrock");
        model.provider_config = Some(encrypted);

        open_model_credentials(&mut model, &encryption);

        assert_eq!(model.provider_config.as_deref(), Some(plain_json));
    }

    #[test]
    fn open_model_credentials_noop_when_there_is_no_provider_config() {
        let encryption = EncryptionService::new("QM2FwRHuJRzTTRZR7AqB3dSxMUYFGnbVHYKVTR76b00=");
        let mut model = make_test_model("m1", "gpt-4o", "openai");
        model.provider_config = None;

        open_model_credentials(&mut model, &encryption);

        assert!(model.provider_config.is_none());
    }

    // ──────────────────────────────────────────────────────────────────────
    // redirect_if_routing — virtual routing-group selector dispatch
    //
    // The control plane creates one virtual `LlmModel` per
    // routing group (mode="routing", model_name=<group_id>,
    // provider="routing_group", api_key=NULL). Without the
    // redirect helper, `resolve_model` would return that
    // virtual row to the request pipeline, the proxy would
    // forward it upstream as if it were a real model, and the
    // upstream would 401 because the row has no API key. The
    // user hit exactly that 401 storm before this redirect was
    // wired in.
    //
    // Tests below lock in the contract:
    //   - Non-routing models pass through unchanged.
    //   - A routing virtual model with `routing_group_id=NULL`
    //     surfaces as a clear error (control-plane bug
    //     indicator) instead of a misleading 401 from upstream.
    //
    // The dispatch happy-path needs a real DB (lookup of the
    // routing group + member models) so it lives in the
    // integration test module under `tests/`, not here.
    // ──────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn redirect_if_routing_passes_non_routing_models_through() {
        // A normal model — mode is None or anything other than
        // "routing" — must come back from the helper unchanged.
        // The helper has no DB / state side-effects in this
        // path, so we can pass dummy refs without setting up a
        // pool.
        use std::time::Duration;
        let model = make_test_model("m1", "gpt-4o", "openai");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(1))
            .connect_lazy("postgres://test:test@localhost:5432/test")
            .expect("connect_lazy never fails on a syntactically-valid URL");
        let state = RouterState::new(None);

        let returned = redirect_if_routing(model.clone(), &pool, "tenant-1", &state, None, None)
            .await
            .expect("non-routing pass-through must not fail");

        assert_eq!(returned.id, model.id);
        assert_eq!(returned.model_name, model.model_name);
        // The dispatch DB query is never issued — no Postgres
        // connection was made, proven by the 1-ms acquire
        // timeout above which would have failed any real query.
    }

    #[tokio::test]
    async fn redirect_if_routing_errors_clearly_when_routing_group_id_missing() {
        // A virtual row with mode="routing" but no
        // routing_group_id is a control-plane bug — the
        // create_routing_group flow stamps the FK at insert
        // time. If we ever see one, surfacing a clear
        // ModelNotFound error here is far better than the
        // pre-redirect failure mode (401 from OpenAI). This
        // test catches a regression in `create_routing_group`
        // that forgets to set `routing_group_id`.
        use std::time::Duration;
        let mut model = make_test_model("rg-orphan", "orphan", "routing_group");
        model.mode = Some("routing".to_string());
        model.routing_group_id = None;
        model.api_key = None;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(1))
            .connect_lazy("postgres://test:test@localhost:5432/test")
            .expect("connect_lazy never fails on a syntactically-valid URL");
        let state = RouterState::new(None);

        let err = redirect_if_routing(model, &pool, "tenant-1", &state, None, None)
            .await
            .expect_err("orphan virtual model must surface as an error, not a pass-through");

        match err {
            LlmRouterError::ModelNotFound(msg) => {
                // Error must explicitly reference the bad invariant
                // so an operator reading logs can fix it. Vague
                // "model not found" is the bug we're guarding
                // against.
                assert!(
                    msg.contains("routing_group_id is NULL"),
                    "error must name the missing FK; got: {msg}"
                );
            }
            other => panic!("expected ModelNotFound, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // residency_blocks_candidate
    //
    // Pure-function tests. The helper takes a profile + provider
    // cache + candidate model and decides whether the chain
    // walker should skip the candidate. No DB or network — the
    // provider cache path is exercised via `None` (forces the
    // "region unspecified" branch) since we can't easily stand up
    // a real ProviderCache in a unit test.
    // -----------------------------------------------------------------------

    use crate::services::residency::ResidencyProfile;

    fn profile_with(allowed: &[&str], block_global: bool) -> ResidencyProfile {
        ResidencyProfile {
            allowed_regions: allowed.iter().map(|s| s.to_string()).collect(),
            block_global,
        }
    }

    #[tokio::test]
    async fn residency_blocks_candidate_no_profile_never_blocks() {
        // No profile = no enforcement. Even if the candidate has
        // no region info (we pass `None` for provider_cache so
        // region resolves to None), the walker proceeds.
        let candidate = make_test_model("m-1", "model-1", "openai");
        let blocked = residency_blocks_candidate(None, None, "tenant-1", &candidate).await;
        assert!(!blocked, "no-profile path must never block");
    }

    #[tokio::test]
    async fn residency_blocks_candidate_blocks_when_block_global_and_no_region() {
        // Tenant with block_global=true + provider_cache=None
        // (region resolves to None) → blocked. This is the
        // common path: tenant requires region pinning, candidate
        // hasn't been stamped, so the chain walker skips it.
        let candidate = make_test_model("m-2", "model-2", "openai");
        let profile = profile_with(&["eu-west-1"], true);
        let blocked =
            residency_blocks_candidate(Some(&profile), None, "tenant-1", &candidate).await;
        assert!(blocked, "block_global must skip an unstamped candidate");
    }

    #[tokio::test]
    async fn residency_blocks_candidate_blocks_when_allowed_regions_explicit_and_no_region() {
        // Tenant listed specific regions (block_global irrelevant)
        // — unspecified candidate is presumed unsafe. The chain
        // walker skips it.
        let candidate = make_test_model("m-3", "model-3", "anthropic");
        let profile = profile_with(&["eu-west-1"], false);
        let blocked =
            residency_blocks_candidate(Some(&profile), None, "tenant-1", &candidate).await;
        assert!(
            blocked,
            "candidate with no region must skip when tenant requires a specific region"
        );
    }

    #[tokio::test]
    async fn residency_blocks_candidate_passes_when_no_constraint() {
        // Empty allowed_regions + block_global=false = "no
        // constraint". Even an unstamped candidate passes.
        let candidate = make_test_model("m-4", "model-4", "openai");
        let profile = profile_with(&[], false);
        let blocked =
            residency_blocks_candidate(Some(&profile), None, "tenant-1", &candidate).await;
        assert!(!blocked, "empty-allowlist + block_global=false must pass");
    }

    // ===================================================================
    // Cost-based routing — blended input+output ranking
    // ===================================================================

    /// Build a model priced at the given per-token rates.
    fn priced_model(id: &str, input: Option<f64>, output: Option<f64>) -> LlmModel {
        let mut m = make_test_model(id, id, "openai");
        m.cost_per_input_token = input;
        m.cost_per_output_token = output;
        m
    }

    #[test]
    fn cost_ranking_counts_output_tokens_not_just_input() {
        // The regression this whole change exists for: `cheap-in` wins on the
        // input rate alone but is far more expensive to actually run, because
        // output tokens are priced ~10x here. Ranking on input only picked it.
        let cheap_in_dear_out = priced_model("cheap-in", Some(1.0), Some(100.0));
        let balanced = priced_model("balanced", Some(2.0), Some(3.0));
        let models = vec![cheap_in_dear_out, balanced];

        let picked = select_cost_based(&models, DEFAULT_COST_OUTPUT_RATIO)
            .expect("priced models must yield a selection");

        assert_eq!(
            picked.id, "balanced",
            "ranking must blend the output rate, not rank on input alone"
        );
    }

    #[test]
    fn cost_output_ratio_of_one_sums_the_raw_rates() {
        // ratio 1.0 == "one output token per input token", the behaviour other
        // gateways ship. Kept reachable so an operator can opt into it.
        // blended: a = 5 + 5 = 10, b = 1 + 20 = 21  -> a wins
        let a = priced_model("a", Some(5.0), Some(5.0));
        let b = priced_model("b", Some(1.0), Some(20.0));
        let models = vec![a, b];

        let picked = select_cost_based(&models, 1.0).expect("selection");
        assert_eq!(picked.id, "a");
    }

    #[test]
    fn cost_ranking_tolerates_one_sided_pricing() {
        // A model priced on only one side is still rankable; the missing side
        // contributes nothing rather than disqualifying it.
        let input_only = priced_model("input-only", Some(1.0), None);
        let dearer = priced_model("dearer", Some(9.0), Some(9.0));
        let models = vec![dearer, input_only];

        let picked = select_cost_based(&models, DEFAULT_COST_OUTPUT_RATIO).expect("selection");
        assert_eq!(picked.id, "input-only");
    }

    #[test]
    fn cost_ranking_skips_entirely_unpriced_models() {
        // Unpriced models are excluded, not treated as free — the opposite
        // mistake would route everything to whatever we know least about.
        let unpriced = priced_model("unpriced", None, None);
        let priced = priced_model("priced", Some(50.0), Some(50.0));
        let models = vec![unpriced, priced];

        let picked = select_cost_based(&models, DEFAULT_COST_OUTPUT_RATIO).expect("selection");
        assert_eq!(picked.id, "priced");
    }

    #[test]
    fn cost_ranking_returns_none_when_nothing_is_priced() {
        // No pricing anywhere means there is no cost decision to make. The
        // caller falls through to another strategy; previously this returned
        // models[0] and presented an arbitrary pick as a cost decision.
        let models = vec![priced_model("a", None, None), priced_model("b", None, None)];

        assert!(
            select_cost_based(&models, DEFAULT_COST_OUTPUT_RATIO).is_none(),
            "an all-unpriced group must not fabricate a cost decision"
        );
    }

    #[test]
    fn blended_cost_applies_the_configured_ratio() {
        let m = priced_model("m", Some(2.0), Some(10.0));
        assert_eq!(
            blended_token_cost(&m, 0.0),
            Some(2.0),
            "ratio 0 = input only"
        );
        assert_eq!(blended_token_cost(&m, 0.5), Some(7.0));
        assert_eq!(blended_token_cost(&m, 1.0), Some(12.0));
        assert_eq!(
            blended_token_cost(&priced_model("u", None, None), 0.5),
            None
        );
    }

    // ---- cost_output_ratio config extraction ----

    // ===================================================================
    // RoutingRequestContext extraction
    // ===================================================================

    #[test]
    fn extracts_latest_user_turn_and_system_prompt() {
        let body = serde_json::json!({
            "messages": [
                {"role": "system", "content": "You are a Python assistant."},
                {"role": "user", "content": "first question"},
                {"role": "assistant", "content": "an answer"},
                {"role": "user", "content": "the actual request"}
            ]
        })
        .to_string();

        let ctx = RoutingRequestContext::from_body(Some(&body)).expect("context");
        assert_eq!(
            ctx.user_text, "the actual request",
            "must score the LATEST user turn, not the first"
        );
        assert_eq!(
            ctx.system_text.as_deref(),
            Some("You are a Python assistant.")
        );
        assert_eq!(ctx.tool_count, 0);
    }

    #[test]
    fn counts_tools_without_reading_them() {
        let body = serde_json::json!({
            "messages": [{"role": "user", "content": "go"}],
            "tools": [{"function": {"name": "a"}}, {"function": {"name": "b"}}]
        })
        .to_string();
        let ctx = RoutingRequestContext::from_body(Some(&body)).expect("context");
        assert_eq!(ctx.tool_count, 2);
    }

    #[test]
    fn handles_anthropic_top_level_system_field() {
        let body = serde_json::json!({
            "system": "Be concise.",
            "messages": [{"role": "user", "content": "hi"}]
        })
        .to_string();
        let ctx = RoutingRequestContext::from_body(Some(&body)).expect("context");
        assert_eq!(ctx.system_text.as_deref(), Some("Be concise."));
    }

    #[test]
    fn flattens_content_part_arrays_and_skips_non_text() {
        // Multimodal content: score the text, ignore the image part rather
        // than failing the extraction.
        let body = serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe this"},
                    {"type": "image_url", "image_url": {"url": "data:..."}},
                    {"type": "text", "text": "in detail"}
                ]
            }]
        })
        .to_string();
        let ctx = RoutingRequestContext::from_body(Some(&body)).expect("context");
        assert_eq!(ctx.user_text, "describe this in detail");
    }

    #[test]
    fn falls_back_to_prompt_and_input_shapes() {
        for key in ["prompt", "input"] {
            let body = serde_json::json!({ key: "legacy shape" }).to_string();
            let ctx = RoutingRequestContext::from_body(Some(&body))
                .unwrap_or_else(|| panic!("{key} shape must extract"));
            assert_eq!(ctx.user_text, "legacy shape");
        }
    }

    #[test]
    fn extraction_never_errors_on_hostile_or_absent_bodies() {
        // This runs on the hot path for every request. "No content to route
        // on" is a None, never a failure.
        assert!(RoutingRequestContext::from_body(None).is_none());
        assert!(RoutingRequestContext::from_body(Some("")).is_none());
        assert!(RoutingRequestContext::from_body(Some("not json")).is_none());
        assert!(RoutingRequestContext::from_body(Some("{}")).is_none());
        assert!(RoutingRequestContext::from_body(Some("[]")).is_none());
        assert!(RoutingRequestContext::from_body(Some(r#"{"messages":[]}"#)).is_none());
        // Messages present but no user turn.
        assert!(
            RoutingRequestContext::from_body(Some(
                r#"{"messages":[{"role":"assistant","content":"hi"}]}"#
            ))
            .is_none()
        );
        // Wrong types everywhere.
        assert!(
            RoutingRequestContext::from_body(Some(
                r#"{"messages":"nope","tools":42,"system":true}"#
            ))
            .is_none()
        );
    }

    #[test]
    fn blank_user_turn_is_not_treated_as_content() {
        let body = r#"{"messages":[{"role":"user","content":"   "}]}"#;
        assert!(RoutingRequestContext::from_body(Some(body)).is_none());
    }

    // ===================================================================
    // complexity_config_for — overrides merged over defaults
    // ===================================================================

    fn group_with_complexity(cfg: Option<serde_json::Value>) -> LlmRoutingGroup {
        LlmRoutingGroup {
            id: "rg-1".into(),
            tenant_id: "t-1".into(),
            name: "g".into(),
            routing_strategy: Some("complexity-based-routing".into()),
            complexity_config: cfg,
            ..Default::default()
        }
    }

    #[test]
    fn complexity_config_defaults_when_absent_or_malformed() {
        use crate::services::complexity::ComplexityConfig;
        let default = ComplexityConfig::default();

        assert_eq!(complexity_config_for(&group_with_complexity(None)), default);
        // Malformed shapes must degrade to defaults, never fail the request.
        for junk in [
            serde_json::json!("a string"),
            serde_json::json!({"boundaries": "nope"}),
            serde_json::json!({"weights": {"code_presence": "heavy"}}),
            serde_json::json!({"code_keywords": "not an array"}),
        ] {
            assert_eq!(
                complexity_config_for(&group_with_complexity(Some(junk.clone()))),
                default,
                "malformed config {junk} must degrade to defaults"
            );
        }
    }

    #[test]
    fn complexity_config_applies_operator_overrides() {
        let cfg = complexity_config_for(&group_with_complexity(Some(serde_json::json!({
            "boundaries": { "simple_max": 0.05, "medium_max": 0.5 },
            "weights": { "code_presence": 0.9 },
            "reasoning_keywords": ["ponder", "MUSE"]
        }))));

        assert_eq!(cfg.boundaries.simple_max, 0.05);
        assert_eq!(cfg.boundaries.medium_max, 0.5);
        // Untouched boundary keeps its default.
        assert_eq!(
            cfg.boundaries.complex_max,
            crate::services::complexity::Boundaries::default().complex_max
        );
        assert_eq!(cfg.weights.code_presence, 0.9);
        // Keyword overrides are lowercased for matching.
        assert_eq!(cfg.reasoning_keywords, vec!["ponder", "muse"]);
    }

    #[test]
    fn complexity_config_rejects_negative_weights() {
        let cfg = complexity_config_for(&group_with_complexity(Some(serde_json::json!({
            "weights": { "code_presence": -5.0 }
        }))));
        assert_eq!(
            cfg.weights.code_presence,
            crate::services::complexity::Weights::default().code_presence,
            "a negative weight would invert the dimension — reject it"
        );
    }

    #[test]
    fn cost_output_ratio_defaults_when_unset() {
        assert_eq!(cost_output_ratio(None), DEFAULT_COST_OUTPUT_RATIO);
        let empty = serde_json::json!({});
        assert_eq!(cost_output_ratio(Some(&empty)), DEFAULT_COST_OUTPUT_RATIO);
    }

    #[test]
    fn cost_output_ratio_reads_the_operator_override() {
        let args = serde_json::json!({ "cost_output_ratio": 0.75 });
        assert_eq!(cost_output_ratio(Some(&args)), 0.75);
    }

    #[test]
    fn cost_output_ratio_rejects_nonsense_values() {
        // A negative or non-numeric ratio would silently invert/corrupt the
        // ordering. Fall back to the default rather than propagate it.
        for bad in [
            serde_json::json!({ "cost_output_ratio": -1.0 }),
            serde_json::json!({ "cost_output_ratio": "cheap" }),
            serde_json::json!({ "cost_output_ratio": null }),
        ] {
            assert_eq!(
                cost_output_ratio(Some(&bad)),
                DEFAULT_COST_OUTPUT_RATIO,
                "bad ratio {bad} must fall back to the default"
            );
        }
    }
}

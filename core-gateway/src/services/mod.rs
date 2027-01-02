// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

pub mod a2a_delegation;
pub mod a2a_governance;
pub mod a2a_task_state;
pub mod a2a_v1;
pub mod accepted_callers;
pub mod action_gate;
pub mod address;
pub mod agent_approval;
pub mod agent_authz;
pub mod agent_impl;
pub mod agent_releases;
pub mod api_key_usage;
pub mod approval_window;
pub mod asserted_id_key;
pub mod carried_continuity;
pub mod carried_possession;
pub mod chain_key;
// Which AI System does this call belong to?
pub mod ai_system;
pub mod anthropic_adapter;
pub mod argument_policy;
pub mod assurance_checks;
pub mod assurance_inbox;
pub mod audit_admission;
pub mod audit_chain;
pub mod audit_verify;
pub mod audit_wal;
pub mod auth;
pub mod bedrock_runtime;
// A run may touch only the records it is for.
pub mod data_scope;
// Distinct records per requester across runs.
pub mod autonomy;
pub mod azure_entra;
pub mod background_writer;
pub mod cache;
pub mod call_chain;
pub mod catalog_probe;
pub mod cel_profile;
pub mod cimd;
pub mod circuit_breaker;
pub mod cloud_auth;
pub mod cloud_batch;
pub mod cloud_hosts;
pub mod complexity;
pub mod compliance;
pub mod configured_duration;
pub mod context_enrichment;
pub mod credential_verifier;
pub mod data_retention;
pub mod db_errors;
pub mod diagnostics;
pub mod dot_segments;
pub mod err_response;
pub mod evidence;
pub mod facade_grants;
pub mod federation_link;
pub mod mcp_access_token;
pub mod mcp_answer;
pub mod mcp_catalog;
pub mod mcp_limits;
pub mod mcp_listing;
pub mod mcp_skills_ext;
pub mod mcp_skills_server;
pub mod mcp_upstream_url;
pub mod member_credentials;
pub mod mfa_policy;
pub mod network_sightings;
pub mod record_id;
pub mod record_reach;
pub mod redis_policy;
pub mod refusal_envelope;
pub mod refused_agent_credential;
pub mod routing_capabilities;
pub mod row_bound;
// Is this AI System behaving differently, and why?
pub mod drift;
pub mod edition;
pub mod edition_guard;
pub mod encryption;
pub mod error_envelope;
pub mod extension_state;
pub mod governed_calls;
pub mod guardrails;
pub mod icon_cache;
pub mod identity_policy;
pub mod installation_limits;
pub mod installation_list;
pub mod instance_lease;
pub mod integration_forward;
pub mod internal_call;
pub mod jcs;
pub mod json_body;
pub mod jsonrpc_body;
pub mod strict_json;
pub mod url_params;
pub mod vocabulary;
// Is this AI System still doing anything at all?
pub mod egress_proxy;
pub mod extra_ca;
pub mod lanes;
pub mod limits;
pub mod liveness;
pub mod llm_adapter;
pub mod llm_governance;
pub mod llm_preflight;
pub mod llm_refusal;
pub mod llm_resilience;
pub mod llm_router;
pub mod mcp_health;
pub mod mcp_wire;
pub mod media_governance;
pub mod media_storage;
pub mod model_metrics_aggregator;
pub mod multimodal_pipeline;
pub mod oauth_iss;
pub mod oauth_token_manager;
pub mod open_work;
pub mod outbound_policy;
pub mod plan_pause;
pub mod policy_attachments;
// A delegate's outcome basis: parsed, judged and sealed in one place.
pub mod outcome_basis;
pub mod pool_saturation_monitor;
pub mod prompt_cache_usage;
pub mod prompt_caching;
pub mod providers;
pub mod proxy_headers;
pub mod proxy_logger;
pub mod proxy_metrics;
pub mod public_route_tenant;
pub mod readiness;
pub mod residency;
pub mod response_cache;
pub mod retry;
pub mod risk_tier;
pub mod router_state;
pub mod sighting_gaps;
pub mod source_network;
/// The verdict of the identity policy's rule on network classes, opaque
/// (its facts stay in `source_network`): what a judged context stores with
/// the ladder's verdict.
pub use source_network::key_refusal::KeyNetworkVerdict;
pub mod tls_crypto;
// Roll proxy_logs steps up into runs.
pub mod otel_ingest;
pub mod replay;
pub mod run_admission;
pub mod run_barrier;
pub mod run_budget;
pub mod run_continuity;
pub mod run_controls;
pub mod run_facts;
pub mod run_history;
pub mod run_history_durable;
pub mod run_identity;
pub mod run_intervention;
pub mod run_ledger;
// Run limits while the limits store cannot be reached: their durable base.
pub mod degraded_run_ledger;
pub mod run_outcome;
pub mod run_policy;
pub mod run_segments;
pub mod search_providers;
pub mod search_server;
pub mod semantic_policy;
pub mod service_auth;
pub mod service_tokens;
pub mod session_budget;
pub mod session_cookie;
pub mod skill_activation;
pub mod skill_bundle;
pub mod skill_check;
pub mod skill_contract;
pub mod skill_distribution;
pub mod skill_evidence;
pub mod skill_frontmatter;
pub mod skill_lifecycle;
pub mod skill_limits;
pub mod skill_orchestrator;
pub mod skill_runner_client;
pub mod skill_runner_status;
pub mod skill_scan_worker;
pub mod sse;
pub mod stream_guard;
// skill_source_sync removed: config-import work belongs in the
// control plane. See app/services/skill_source_sync/ in
// brutor-gateway-control for the Python replacement.
pub mod skill_types;
pub mod spiffe_id;
pub mod system_alerts;
pub mod system_alerts_resolver;
// Postgres LISTEN consumer for System Operations Console
// NOTIFY channels (counters reset, cache invalidate, scheduler trigger /
// pause / resume, session revoke, log level, maintenance).
pub mod system_notify;
// Per-tick beacon writer. Each gateway-core
// scheduler stamps `scheduler_runtime_state.last_beacon_at` at the
// top of every tick so the operator console can render state=running
// for healthy loops.
pub mod spool_claim;
pub mod system_ops_beacon;
pub mod system_server;
pub mod telemetry;
pub mod tenant_cache;
pub mod tenant_features;
pub mod tenant_gate;
pub mod tenant_limits;
pub mod tenant_networks;
pub mod tenant_paths;
pub mod token_service;
pub mod tool_metadata_scan;
pub mod tool_pricing;
pub mod tool_provenance;
pub mod tool_risk;
pub mod trusted_proxies;
pub mod upstream_send;
pub mod usage;
pub mod usage_spool;
pub mod verified_token_cache;
pub mod video_pipeline;
pub mod vmcp_catalog;
pub mod workload_audience;
pub mod workload_identity;

// Proof of possession: DPoP proofs (RFC 9449), their replay cache and
// server nonces.
pub mod dpop;
pub mod dpop_nonce;
pub mod dpop_replay;
// The forwarded-certificate self-test.
pub mod forwarded_self_test;
// The keys session tokens are verified with.
pub mod session_issuer_keys;

use std::sync::Arc;

use sqlx::PgPool;

use tokio_util::sync::CancellationToken;

use crate::config::AppConfig;
use crate::services::argument_policy::ArgumentPolicyCache;
use crate::services::background_writer::BackgroundWriter;
use crate::services::cache::{
    AgentCardCache, AgentSkillCache, McpServerCache, ModelCache, ProviderCache, ResourceGroupCache,
    UsageState,
};
use crate::services::circuit_breaker::CircuitBreakerRegistry;
use crate::services::encryption::EncryptionService;
use crate::services::guardrails::GuardrailsCache;
use crate::services::icon_cache::IconCache;
use crate::services::mcp_health::McpHealthUpdater;
use crate::services::oauth_token_manager::OAuthTokenManager;
use crate::services::router_state::RouterState;
use crate::services::telemetry::TelemetryState;

/// Shared application state, available to all request handlers via axum State.
pub struct AppState {
    pub config: AppConfig,
    pub db: PgPool,
    /// Redis, through the limits store's connection: every command under
    /// the store's deadline, none while the store is known unreachable
    /// (`usage_state::store::StoreConn`).
    pub redis: Option<cache::usage_state::store::StoreConn>,
    /// Where an MCP session's `initialize` clientInfo is kept for
    /// the session's later requests, on any replica (Redis when configured).
    pub mcp_sessions: crate::services::agent_impl::SessionStore,
    /// The client of whatever a tenant's setting names ([`Self::http_client`]).
    http: Arc<outbound_policy::PolicyClient>,
    /// The client of every send to an LLM provider: taken only by
    /// `upstream_send::send`, and it follows no redirect.
    pub provider_client: upstream_send::ProviderClient,
    pub background_writer: BackgroundWriter,
    /// Refused agent credentials of this instance not yet written.
    pub refused_credentials: Arc<refused_agent_credential::Recorder>,
    /// The evidence surface of each mount an extension registered:
    /// what a refusal recorded by authentication on such a route is a row
    /// of. Empty in a Community composition.
    pub route_surfaces: refused_agent_credential::RouteSurfaces,
    pub guardrails_cache: GuardrailsCache,
    /// Semantic Governance Policy cache (TTL) + judge. Shares the resource
    /// cache TTL; the judge self-calls the gateway's own governed chat route.
    pub semantic_policy_cache: crate::services::semantic_policy::SemanticPolicyCache,
    pub semantic_policy_judge: std::sync::Arc<dyn crate::services::semantic_policy::Judge>,
    /// Cache for AST-aware argument policies (POLICY-10). Shares the
    /// pub/sub invalidation channel with the other resource caches —
    /// admin writes propagate to all pods without restart.
    pub argument_policy_cache: ArgumentPolicyCache,
    /// Process-local view of open run aborts. Fed by the
    /// `brutor_run_abort` NOTIFY listener, by Redis, and by the sweeper's
    /// reconcile; read on every governed action.
    pub run_abort_cache: crate::services::run_intervention::RunAbortCache,
    /// This replica's answers about held principals (`run_intervention::
    /// principal_held`): fed by the `brutor_principal_hold` NOTIFY listener,
    /// checked against the Redis hold epoch on every hit, rebuilt by the
    /// sweeper.
    pub principal_hold_cache: crate::services::run_intervention::PrincipalHoldCache,
    pub encryption: EncryptionService,
    pub oauth_token_manager: OAuthTokenManager,
    /// The service tokens this process holds, one per MCP server registered
    /// with `oauth_client_credentials` (`services::service_tokens`).
    pub service_tokens: service_tokens::ServiceTokens,
    pub telemetry: TelemetryState,
    /// LLM router state: cooldowns, rate limits, latency tracking, etc.
    pub router_state: RouterState,
    /// In-memory cache for MCP server icons (avoids repeated DB queries).
    pub icon_cache: IconCache,
    /// In-memory cache for LLM models and routing groups (eliminates DB queries on hot path).
    pub model_cache: ModelCache,
    /// In-memory cache for `llm_providers` rows. The proxy resolves
    /// `LlmModel.provider_id` → slug via this cache so adapter
    /// dispatch can match on `"openai"` etc. without a JOIN on every
    /// model lookup. Wrapped in `Arc` because the model loaders
    /// borrow it from inside async closures.
    pub provider_cache: Arc<ProviderCache>,
    /// In-memory cache for resource groups with effective inheritance (eliminates access control queries).
    pub group_cache: ResourceGroupCache,
    /// In-memory cache for MCP server configurations.
    pub mcp_cache: McpServerCache,
    /// Per-tenant `tenants.maintenance_mode`, cached for 1s and read by
    /// `middleware::maintenance`. Held here (rather than owned by the layer)
    /// so the `brutor:maintenance` NOTIFY consumer can drop an entry the
    /// moment an operator toggles the flag, instead of the tenant waiting
    /// out the TTL.
    pub maintenance_cache: crate::middleware::maintenance::MaintenanceCache,
    /// In-memory cache for agent skill configurations.
    pub skill_cache: AgentSkillCache,
    /// In-memory cache for A2A agent cards + their capabilities.
    /// Eliminates 1-3 DB queries per A2A invocation (`routes/a2a.rs`,
    /// `routes/a2a_v1.rs`).
    pub agent_card_cache: AgentCardCache,
    /// Event-driven A2A task-stream fan-out. SSE streams subscribe here;
    /// `task_store::write` fires `pg_notify`, the per-pod listener relays it,
    /// and the hub wakes the local subscribers. Replaces the 500ms poll in
    /// `build_task_stream` (a long reconcile tick remains as a safety net).
    pub a2a_stream_hub: Arc<crate::services::a2a_v1::stream_hub::A2aStreamHub>,
    /// Redis-backed usage counters (RPM, TPM, cooldowns, active requests). Survives pod restarts.
    /// `Arc` so the RAII `LlmConcurrencyGuard` (whose async slot-release is spawned
    /// on drop) can hold an owned `'static` handle to it.
    pub usage_state: Arc<UsageState>,
    /// The response cache the LLM routes ask: one lookup
    /// before the model is called, one store plan committed after the output
    /// guardrail's verdict. `NoResponseCache` (every lookup misses, nothing
    /// is stored) unless an extension installed a cache behind it.
    pub response_cache: std::sync::Arc<dyn response_cache::ResponseCache>,
    /// The prompt-cache hook: what the request path asks
    /// before it sends a request to a provider. `NoPromptCaching` until an
    /// implementation is installed (the Enterprise service lives in the
    /// extension state of the extension that installs it).
    pub prompt_cache_policy: std::sync::Arc<dyn prompt_caching::PromptCachePolicy>,
    /// The context-enricher hook: what the chat route and
    /// the admission ask about grounding a request in retrieved documents.
    /// `NoContextEnrichment` until an implementation is installed.
    pub context_enricher: std::sync::Arc<dyn context_enrichment::ContextEnricher>,
    /// The credential-verifier hook: the token-type registry
    /// `auth::authenticate_request` asks about every session token. A state
    /// nothing was installed on verifies administrators' sessions and
    /// service tokens and refuses every other type (`RefuseUnregistered`);
    /// the portal registers its sessions (`portal_session`).
    pub credential_verifiers: credential_verifier::CredentialVerifiers,
    /// Which Enterprise pieces were installed on this state:
    /// none, as `AppState::new` leaves it, is the Community Edition. Each
    /// Enterprise piece's `install` adds its feature; the Enterprise-data
    /// check at start (`edition_guard`) reads the edition from it.
    pub composition: edition::Composition,
    /// The provenances beyond the Community two this composition records,
    /// which every run-policy set is compiled with (`run_policy::
    /// Provenances`). None, as `AppState::new` leaves it, in the Community
    /// Edition; the runtime hooks register `host_reported`.
    pub run_provenances: run_policy::Provenances,
    /// What a proof-of-possession check reads (trust bundles, the public
    /// URL), handed to every request's `routes::request::Caller`.
    pub pop: Arc<dpop::PopServices>,
    /// What the tenant layer requires of each path: whether
    /// a tenant is resolved, required, and blocked when suspended. The
    /// Community Edition's paths until a piece or an extension registers
    /// its own; a path nobody registered gets the most restrictive rule.
    pub tenant_paths: tenant_paths::TenantPaths,
    /// A reason other than suspension to refuse a tenant's runtime requests
    /// (`tenant_gate`). The default, as
    /// `AppState::new` leaves it, gates nothing: in the Community Edition
    /// only suspension blocks a tenant. The Enterprise Edition installs its
    /// own here: the trial's, or that of its customers' states.
    pub tenant_gate: std::sync::Arc<dyn tenant_gate::TenantGate>,
    /// What each tenant may take of what all share, and where its settings
    /// may lead (`services::tenant_limits`). The default gives everybody
    /// everything.
    pub tenant_limits: Arc<dyn tenant_limits::TenantLimits>,
    /// What a tenant's plan counts of its calls and requests
    /// (`governed_calls`). The default counts nothing.
    pub call_meter: Arc<dyn governed_calls::CallMeter>,
    /// The streams and connections each tenant has open, for a gate that
    /// ends them (`open_work`).
    pub open_work: open_work::OpenWork,
    /// Asked before a governed step joins a run and at every run opening
    /// (`run_admission`). The default, as `AppState::new` leaves it, asks
    /// nothing and admits every run; an extension installs its own.
    pub run_admission: std::sync::Arc<dyn run_admission::RunAdmission>,
    /// Judges a governed step against the policies attached to its AI
    /// System, first in the action gate and on what comes back
    /// (`policy_attachments`). The default, as `AppState::new` leaves it,
    /// asks nothing; an extension installs its own.
    pub policy_attachments: std::sync::Arc<dyn policy_attachments::PolicyAttachments>,
    /// Whether each extension can serve (`readiness`): the checks the
    /// builder collected from the extensions, which `/ready` and `/health`
    /// ask. `AppState::new` leaves none.
    pub readiness: readiness::ExtensionReadiness,
    /// Circuit breaker registry for MCP server resilience.
    pub circuit_breakers: CircuitBreakerRegistry,
    /// This instance's MCP calls in flight per server: the retry budget's
    /// load estimate. A server's concurrency allowance is an admitted slot
    /// (`mcp_limits::server_slot_dim`), never this.
    pub mcp_in_flight: mcp_limits::InFlightGauge,
    /// Live health status updater for MCP servers.
    pub mcp_health: McpHealthUpdater,
    /// Circuit breaker registry for LLM upstream resilience. Separate
    /// from `circuit_breakers` (which is MCP-only) so trip thresholds
    /// can be tuned independently — LLM providers have different
    /// failure profiles than MCP servers (longer tail latencies, more
    /// rate-limit 429s, etc.). Keyed by `llm_model.id`.
    pub llm_circuit_breakers: CircuitBreakerRegistry,
    /// Global retry budget — caps in-flight retries as a fraction of
    /// in-flight requests per upstream. Prevents thundering-herd
    /// amplification during partial outages.
    pub retry_budget: crate::services::retry::RetryBudget,
    /// Last time a recovery probe was allowed through the health gate
    /// for each LLM model that is currently `health_status='unhealthy'`
    /// in the DB. The gate uses this to let exactly one request slip
    /// through every `HEALTH_PROBE_INTERVAL` so a recovered upstream
    /// can flip its own flag back to healthy — without a periodic
    /// background probe. Keyed by `llm_model.id`.
    pub llm_health_probes: dashmap::DashMap<String, std::time::Instant>,
    /// Cancelled on shutdown to terminate long-lived SSE streams.
    pub shutdown_token: CancellationToken,
    /// Multimodal Files API backend. Always set —
    /// defaults to `InMemoryStorage` so dev/test paths work
    /// without provisioning a bucket. The builder swaps in
    /// `FilesystemStorage` or `S3Storage` post-construction when the
    /// configuration chooses one (`BRUTOR_MEDIA_STORAGE_BACKEND`).
    pub media_storage: std::sync::Arc<dyn crate::services::media_storage::Storage>,
    /// The filesystem media store, when it is the one in use: the store whose
    /// signed download links the gateway serves itself (`routes::media`).
    /// `None` for every other store, and `/v1/media/` then answers 404.
    pub media_downloads: Option<std::sync::Arc<crate::services::media_storage::FilesystemStorage>>,
    /// Tiny dedicated DB pool used exclusively for diagnostic
    /// snapshots (`pg_stat_activity`) by the slow-request middleware
    /// and the pool saturation monitor. Reachable even when the main
    /// pool is starved — the whole point. `None` when it could not be
    /// opened, or a test configuration turns it off. See
    /// [`crate::services::diagnostics`] for usage.
    pub diagnostic_pool: Option<std::sync::Arc<PgPool>>,
    /// In-process counter aggregator that batches the
    /// per-request `UPDATE llm_model SET total_requests=…` writes.
    /// Eliminates row-level lock contention that previously blocked
    /// the admin reset-resilience endpoint under load. Flushed by a
    /// background task spawned in `main.rs`. See
    /// [`crate::services::model_metrics_aggregator`].
    pub model_metrics: model_metrics_aggregator::ModelMetricsAggregator,
    /// TTL cache for the two DB lookups the tenant
    /// middleware does on every request (api_key→tenant,
    /// tenant→status). Drops ~30% of pool acquires under sustained
    /// chat load. See [`crate::services::tenant_cache`].
    pub tenant_cache: tenant_cache::TenantCache,
    /// Negative cache for MCP servers that don't speak the
    /// optional Streamable-HTTP SSE listener channel.
    ///
    /// Populated when an inbound `GET /v1/proxy/mcp/{id}` is
    /// forwarded upstream and the response carries a non
    /// `text/event-stream` content type (e.g. AWS Knowledge MCP
    /// returning the GitHub README HTML). On a cache hit we
    /// short-circuit subsequent SSE-listen GETs to a clean 405
    /// without round-tripping upstream — that's the documented
    /// signal for MCP SDK clients to stop reopening the listener
    /// stream, breaking the otherwise-tight reconnect loop.
    ///
    /// Keyed by `mcp_servers.id`. Value is the timestamp the row
    /// was inserted; the lookup honours `NON_SSE_CACHE_TTL` and
    /// re-probes after expiry so a server that gains SSE support
    /// recovers without an operator action. In-process only — a
    /// fresh proxy instance re-probes from cold; that's
    /// intentional, the cost of one cold probe per replica is
    /// trivial compared to the loop it prevents.
    pub non_sse_mcp_servers: dashmap::DashMap<String, std::time::Instant>,
    /// State an extension owns, one value per type, filled
    /// before the state is shared. Nothing built in lives here; see
    /// `extension_state` and `tests/extension_state_guard.rs`.
    pub extensions: extension_state::ExtensionState,
    /// The invalidation handlers the listener consults: the
    /// built-in ones and the extensions'. Set by the builder; a state
    /// built by hand holds the built-in ones.
    pub invalidation: cache::InvalidationRegistry,
    /// The cache layers of the System Operations
    /// console beyond the Community ones (`policy`, `group`, `tool`), which
    /// `system_notify` flushes and reports by name. None until an extension
    /// registers its own.
    pub cache_layers: cache::layers::CacheLayers,
    /// The instance lease this gateway holds:
    /// set by the builder when it took one. `None` for a composition that
    /// runs as several instances, and for a state built by hand.
    pub instance_lease: Option<Arc<instance_lease::InstanceLease>>,
    /// Whether the Redis the limits live on keeps them (its
    /// `maxmemory-policy` is `noeviction`): the gateway's readiness
    /// (`/ready`), re-read by the `redis_policy_watch` task.
    pub redis_policy: Arc<redis_policy::RedisPolicy>,
    /// Ceilings of the installation above every tenant's own limits
    /// (`services::installation_limits`). None in a state as `new` leaves
    /// it; an extension that knows the installation's ceilings sets them
    /// while the state is composed.
    pub installation_limits: installation_limits::InstallationLimits,
    /// Who answers the control plane's cache-statistics
    /// request. Nobody is installed in a Community state: `system_notify`
    /// answers with one reply for the one instance. The clustering
    /// extension installs its own.
    pub cache_stats_responder: system_notify::CacheStatsResponder,
    /// What the audit writer classifies client addresses with: the
    /// operator's cloud range files and IP intelligence databases, reloaded
    /// when they change. Nothing loaded, as `new` leaves it: special ranges
    /// and `other` only. Detection only, never an enforcement input.
    pub network_classification: source_network::Classification,
    /// The name an extension gives this instance in the answers that
    /// describe one instance. None in a Community state: one instance.
    pub instance_name: system_notify::InstanceName,
    /// The partner-finding forward of the mTLS listener: the `mtls`
    /// integration credentials it looks up and the Control Plane it
    /// forwards to. Unconfigured, as `new` leaves it (the builder sets the
    /// one `BRUTOR_CONTROL_PLANE_INTERNAL_URL` configures).
    pub integration_forward: Arc<integration_forward::IntegrationForward>,
    /// Whose the address of a request is, where addresses belong to tenants
    /// (`services::address`): it stands in front of the application. `None`:
    /// the installation has one address for everybody.
    pub addresses: Option<Arc<dyn address::TenantAddresses>>,
}

impl AppState {
    /// The client of whatever a tenant's setting names (an MCP server, an
    /// agent, an identity provider): the one of the outbound policy this work
    /// runs under. Take it where the work begins and hand it on: it keeps the
    /// policy where the work is spawned. `purpose`: what the call is for, by
    /// which a tenant's private network lets it in.
    pub fn http_client(&self, purpose: tenant_networks::Purpose) -> reqwest::Client {
        self.http.now_for(purpose)
    }

    /// Take `shared` for work of no tenant in place of the client this state
    /// was made with. A test's: the gateway is made with its own.
    pub fn use_http_client(&mut self, shared: reqwest::Client) {
        self.http = Arc::new(outbound_policy::PolicyClient::with_shared(
            None,
            shared,
            outbound_policy::with_gateway_settings,
        ));
    }

    /// [`Self::http_client`] for a service that is kept: it asks when it
    /// calls out ([`outbound_policy::PolicyClient::now_for`]).
    pub fn http_clients(&self) -> Arc<outbound_policy::PolicyClient> {
        self.http.clone()
    }

    pub fn new(
        config: AppConfig,
        db: PgPool,
        redis: Option<redis::aio::ConnectionManager>,
        http_client: reqwest::Client,
        provider_client: upstream_send::ProviderClient,
        telemetry: TelemetryState,
    ) -> Self {
        let cache_ttl = config.guardrail_cache_ttl_secs;
        // The same connection settings for every tenant's policy.
        let http = Arc::new(outbound_policy::PolicyClient::with_shared(
            None,
            http_client,
            outbound_policy::with_gateway_settings,
        ));

        // Loaded from `issuer_signing_keys` at start (`GatewayBuilder`), then on
        // every change and every 30 s: none until then, and no session verifies.
        let session_keys = session_issuer_keys::SessionIssuerKeys::none();
        let refused_credentials = Arc::new(refused_agent_credential::Recorder::for_instance(
            &config.public_url,
        ));

        let encryption = EncryptionService::new(&config.encryption_key);
        let redis_policy = redis_policy::RedisPolicy::from_env();
        let token_manager = OAuthTokenManager::new(encryption.clone(), db.clone(), http.clone());

        let provider_cache = Arc::new(ProviderCache::new(db.clone()));
        let model_cache = ModelCache::new(db.clone(), encryption.clone(), provider_cache.clone());
        let group_cache = ResourceGroupCache::new(db.clone());
        let mcp_cache = McpServerCache::new(db.clone());
        let skill_cache = AgentSkillCache::new(db.clone());
        let agent_card_cache = AgentCardCache::new(db.clone());
        let usage_state =
            Arc::new(UsageState::new(redis).without_redis(config.limits_without_redis));
        // Every other caller of Redis shares the limits store's connection:
        // one deadline, one view of whether the store answers.
        let redis = usage_state.store_conn();
        // The DPoP replay cache shares that connection too.
        let pop = Arc::new(dpop::PopServices::for_state(
            &config,
            &encryption,
            redis.clone(),
            redis_policy.clone(),
        ));
        let audit_loss_policy = config.audit_loss_policy;
        let network_classification = source_network::Classification::unconfigured();
        let spool_max_items = config.spool_max_items;
        let dead_policy = crate::services::usage_spool::DeadLetterPolicy {
            ttl: config.usage_dead_letter_ttl,
            ..Default::default()
        };

        Self {
            config,
            db,
            redis: redis.clone(),
            mcp_sessions: crate::services::agent_impl::SessionStore::new(redis.clone()),
            http,
            provider_client,
            // The writer stamps the audit rows' networks from the
            // classification this state holds (one shared object: the
            // builder's load and the reload task reach both).
            background_writer: BackgroundWriter::new()
                .with_shadow_redis(redis.clone())
                .with_loss_policy(audit_loss_policy)
                .with_classification(network_classification.clone())
                .with_placeholder_keys(encryption.clone())
                .with_spool_limits(spool_max_items, dead_policy),
            refused_credentials,
            route_surfaces: refused_agent_credential::RouteSurfaces::default(),
            guardrails_cache: GuardrailsCache::new(cache_ttl, encryption.clone()),
            semantic_policy_cache: crate::services::semantic_policy::SemanticPolicyCache::new(
                cache_ttl,
            ),
            semantic_policy_judge: std::sync::Arc::new(
                crate::services::semantic_policy::SelfCallJudge {
                    http_client: internal_call::client(),
                },
            ),
            run_abort_cache: crate::services::run_intervention::RunAbortCache::new(),
            principal_hold_cache: crate::services::run_intervention::PrincipalHoldCache::new(),
            argument_policy_cache: ArgumentPolicyCache::new(cache_ttl),
            encryption,
            oauth_token_manager: token_manager,
            service_tokens: service_tokens::ServiceTokens::new(),
            telemetry,
            router_state: RouterState::new(redis),
            icon_cache: IconCache::new(),
            model_cache,
            provider_cache,
            group_cache,
            mcp_cache,
            maintenance_cache: crate::middleware::maintenance::MaintenanceCache::new(),
            skill_cache,
            agent_card_cache,
            a2a_stream_hub: Arc::new(crate::services::a2a_v1::stream_hub::A2aStreamHub::new()),
            usage_state,
            response_cache: Arc::new(response_cache::NoResponseCache),
            prompt_cache_policy: Arc::new(prompt_caching::NoPromptCaching),
            context_enricher: Arc::new(context_enrichment::NoContextEnrichment),
            credential_verifiers: credential_verifier::CredentialVerifiers::community(
                credential_verifier::RefuseUnregistered,
            )
            .with_session_keys(session_keys),
            composition: edition::Composition::community(),
            run_provenances: run_policy::Provenances::community(),
            pop,
            tenant_paths: tenant_paths::TenantPaths::community(),
            tenant_gate: Arc::new(tenant_gate::NoTenantGate),
            tenant_limits: Arc::new(tenant_limits::NoTenantLimits),
            call_meter: Arc::new(governed_calls::NoCallMeter),
            open_work: open_work::OpenWork::default(),
            run_admission: Arc::new(run_admission::NoRunAdmission),
            policy_attachments: Arc::new(policy_attachments::NoPolicyAttachments),
            readiness: readiness::ExtensionReadiness::default(),
            circuit_breakers: CircuitBreakerRegistry::new(),
            mcp_in_flight: mcp_limits::InFlightGauge::default(),
            mcp_health: McpHealthUpdater::new(),
            llm_circuit_breakers: CircuitBreakerRegistry::new(),
            retry_budget: crate::services::retry::RetryBudget::new(),
            llm_health_probes: dashmap::DashMap::new(),
            shutdown_token: CancellationToken::new(),
            media_storage: std::sync::Arc::new(
                crate::services::media_storage::InMemoryStorage::new(),
            ),
            media_downloads: None,
            // Set later in `main.rs` after the diagnostic pool is
            // built, OR left as None when it is turned off (tests).
            diagnostic_pool: None,
            model_metrics: model_metrics_aggregator::ModelMetricsAggregator::new(),
            tenant_cache: tenant_cache::TenantCache::new(),
            non_sse_mcp_servers: dashmap::DashMap::new(),
            extensions: extension_state::ExtensionState::new(),
            invalidation: cache::InvalidationRegistry::builtin(),
            cache_layers: cache::layers::CacheLayers::community(),
            instance_lease: None,
            redis_policy,
            installation_limits: installation_limits::InstallationLimits::default(),
            cache_stats_responder: system_notify::CacheStatsResponder::community(),
            network_classification,
            instance_name: system_notify::InstanceName::default(),
            integration_forward: Arc::new(integration_forward::IntegrationForward::unconfigured()),
            addresses: None,
        }
    }
}

pub type SharedState = Arc<AppState>;

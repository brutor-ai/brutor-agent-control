// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use crate::env_registry::{Env, EnvError, EnvVar, Problem};
use crate::env_vars;

pub mod tls;

/// Values that were environment variables and are fixed in code: internal
/// tuning nobody set to anything but these. `AppConfig` still carries them so a test can pass
/// its own.
pub mod fixed {
    /// The diagnostic pool (slow-request captures, pool gauges, the
    /// saturation alert) is always opened; a failure to open it is logged
    /// and the gateway serves without it.
    pub const DIAGNOSTIC_POOL_ENABLED: bool = true;
    /// Connections of the diagnostic pool.
    pub const DIAGNOSTIC_POOL_SIZE: u32 = 2;
    /// Seconds between samples of the PostgreSQL pool.
    pub const POOL_SAMPLER_INTERVAL_SECS: u64 = 5;
    /// Seconds the pool must stay without an idle connection before the
    /// saturation alert.
    pub const POOL_SATURATION_SUSTAINED_SECS: u64 = 60;
    /// Seconds between writes of the per-model counters.
    pub const MODEL_METRICS_FLUSH_INTERVAL_SECS: u64 = 5;
    /// Largest opaque MCP request state, in bytes.
    pub const MCP_REQUEST_STATE_MAX_BYTES: usize = 64 * 1024;
    /// Bound, in seconds, on guardrail-cache staleness when a Redis
    /// invalidation is lost.
    pub const GUARDRAIL_CACHE_TTL_SECS: u64 = 60;
    /// Seconds between media retention sweeps.
    pub const MEDIA_GC_INTERVAL_SECS: u64 = 21_600;
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub listen_addr: String,
    /// The longest a stop takes (`crate::stop`).
    /// `BRUTOR_GATEWAY_STOP_GRACE_SECS`.
    pub stop_grace_secs: u64,
    /// Where `/metrics` is served when `BRUTOR_METRICS_ENABLED`: its own
    /// listener, never the public one. `BRUTOR_METRICS_LISTEN_ADDR`.
    pub metrics_listen_addr: String,
    /// Origins that may read the non-protocol routes cross-origin
    /// (`middleware::cors`). `BRUTOR_CORS_ORIGINS`, shared with the control plane.
    pub cors_origins: Vec<String>,
    /// Proxies whose `X-Forwarded-For` is believed
    /// (`services::trusted_proxies`). `BRUTOR_TRUSTED_PROXIES`; empty: none.
    pub trusted_proxies: crate::services::trusted_proxies::TrustedProxies,
    pub public_url: String,
    /// The TLS listeners (mTLS, proxy), their handshake limits and the
    /// forwarded-certificate mode (`BRUTOR_GATEWAY_MTLS_*`,
    /// `BRUTOR_GATEWAY_PROXY_*`, `BRUTOR_FORWARDED_CLIENT_CERT*`).
    pub tls: tls::TlsSettings,
    pub database_url: String,
    pub db_pool_size: u32,
    /// The installation's ceiling on every tenant's maximum price per call
    /// (`BRUTOR_TOOL_PRICE_CEILING_USD`), US dollars.
    pub tool_price_ceiling_usd: i64,
    pub redis_url: Option<String>,
    /// The extra trust roots (`BRUTOR_EXTRA_CA_FILE`, PEM), added to the
    /// system's for the gateway's own TLS connections (`services::extra_ca`).
    pub extra_ca_pem: Option<Vec<u8>>,
    pub default_mcp_timeout_secs: u64,
    pub guardrail_cache_ttl_secs: u64,
    pub encryption_key: String,
    pub jwt_expires_in: i64,
    /// The absolute lifetime of an OAuth facade grant: its refresh tokens
    /// expire this long after the code's redemption
    /// (`BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS`).
    pub oauth_refresh_token_lifetime_secs: i64,

    // Multimodal Files API. Backend selection:
    //   - "filesystem" → files under BRUTOR_MEDIA_FILESYSTEM_DIR, one
    //                gateway instance; the default when that is set.
    //   - "memory" → in-process bytes (dev / unit tests only); the default
    //                otherwise.
    //   - "s3"     → any number of instances. Hits BRUTOR_MEDIA_S3_ENDPOINT
    //                if set (MinIO / R2 / etc.) or AWS S3 by region.
    pub media_storage_backend: String,
    /// `BRUTOR_MEDIA_FILESYSTEM_DIR`: the filesystem store's directory.
    pub media_filesystem_dir: Option<std::path::PathBuf>,
    /// `BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES`: its size limit.
    pub media_filesystem_max_bytes: u64,
    pub media_bucket: Option<String>,
    pub media_s3_region: String,
    pub media_s3_endpoint: Option<String>,
    /// Public S3 endpoint used **only** when minting presigned
    /// download URLs for browsers. Set this when the proxy and the
    /// browser see different hosts for the same store — most
    /// importantly the trial-bundle layout where the proxy talks
    /// to MinIO over the docker network at `http://minio:9000`
    /// but the browser must reach `http://localhost:9000`. Leave
    /// unset on AWS S3 — the SDK's region-based resolver is the
    /// public host.
    pub media_s3_public_endpoint: Option<String>,
    pub media_s3_force_path_style: bool,
    pub media_s3_access_key_id: Option<String>,
    pub media_s3_secret_access_key: Option<String>,
    pub media_signed_url_ttl_secs: u64,
    pub media_gc_interval_secs: u64,

    /// Ceiling on the opaque MRTR `requestState` an
    /// upstream may hand our clients (spec sets no limit; a governance
    /// proxy states one). Default 64 KiB.
    pub mcp_request_state_max_bytes: usize,

    pub embedding_model: Option<String>,
    /// Deployment-level fallback judge model for semantic policies
    /// (`BRUTOR_JUDGE_MODEL`). Mirrors `BRUTOR_EMBEDDING_MODEL`: the tenant's
    /// `default_judge_model_id` wins, this is the floor beneath it. When
    /// neither is set the policy has no judge and fails open — which is
    /// deliberate and loud, rather than silently grabbing an arbitrary
    /// chat model whose cost and suitability nobody chose.
    pub judge_model: Option<String>,

    // Operations diagnostics. The diagnostic pool is a
    // tiny dedicated `PgPool` used by the slow-request middleware
    // and the pool-saturation monitor for `pg_stat_activity`
    // captures. Reachable when the main pool is starved — the
    // entire reason it exists. Default-on with 2 connections.
    /// `false` to disable the request diagnostics (no slow-request
    /// captures, no pool gauges). Defaults to `true`.
    pub diagnostic_pool_enabled: bool,
    /// Connections in the diagnostic pool. Tiny by design — keep
    /// at 2 unless you have multiple slow requests overlapping
    /// regularly enough that captures back up.
    pub diagnostic_pool_size: u32,
    /// Seconds between background samples of `pool.size()` /
    /// `pool.num_idle()` pushed to Prometheus. Default 5 s.
    pub pool_sampler_interval_secs: u64,

    // Model metrics aggregator. Batched flush of
    // `total_requests` / `failed_requests` / `total_tokens_consumed`
    // increments so the per-request UPDATE no longer fights for the
    // `llm_model` row lock with admin reset-resilience.
    /// Flush interval. Trade-off: lower = fresher dashboard counters
    /// but more UPDATEs per minute; higher = larger crash-loss window.
    /// [`fixed::MODEL_METRICS_FLUSH_INTERVAL_SECS`] in a gateway; a test
    /// passes 0 (interpreted as 100 ms internally).
    pub model_metrics_flush_interval_secs: u64,

    // Saturation alerting.
    /// Sustained-window seconds. Saturation must hold for this long
    /// before the alert fires — prevents one-shot spikes from
    /// page-storming the on-call.
    pub pool_saturation_sustained_secs: u64,

    /// `BRUTOR_LIMITS_WITHOUT_REDIS`: refuse the calls whose limits must be
    /// admitted while Redis cannot be reached, or admit them against each
    /// replica's share (`usage_state::store`).
    pub limits_without_redis: crate::services::cache::usage_state::store::WithoutRedis,
    /// `BRUTOR_A2A_DEMO_HANDLERS_ENABLED`: an inbound A2A message may run a
    /// built-in demonstration handler (`multi_turn_demo`). Off by default.
    pub a2a_demo_handlers_enabled: bool,
    /// `BRUTOR_AUDIT_LOSS_POLICY`: refuse calls or discard records when the
    /// audit writer cannot keep a record (`services::audit_admission`).
    pub audit_loss_policy: crate::services::audit_admission::LossPolicy,
    /// `BRUTOR_AUDIT_WAL_DIR`: the audit spill's directory; `None`, no spill.
    pub audit_wal_dir: Option<std::path::PathBuf>,
    /// `BRUTOR_AUDIT_WAL_MAX_BYTES`: its size limit.
    pub audit_wal_max_bytes: u64,
    /// `BRUTOR_AUDIT_ADMISSION_WAIT_MS`: how long a governed call waits for
    /// room in the audit writer.
    pub audit_admission_wait: std::time::Duration,
    /// `BRUTOR_CLOUD_IP_RANGES_DIR` and `BRUTOR_IP_INTEL_MMDB_PATH`: the
    /// files the network classification loads (`services::source_network`).
    /// More than two databases refuse the start.
    pub network_classification: crate::services::source_network::Settings,
    /// `BRUTOR_CONTROL_PLANE_INTERNAL_URL` and `BRUTOR_GATEWAY_SERVICE_API_KEY`:
    /// where the mTLS listener forwards partner findings, and the key it
    /// presents there. `None`: no forward.
    pub integration_forward: Option<crate::services::integration_forward::ForwardSettings>,
    /// `BRUTOR_SPOOL_MAX_ITEMS`: the most items each Redis spool list holds.
    pub spool_max_items: u64,
    /// `BRUTOR_USAGE_DEAD_LETTER_TTL_SECS`: how long a refused usage row is
    /// retried before its terminal record.
    pub usage_dead_letter_ttl: std::time::Duration,
}

/// Placeholder fragments that appear in example configuration files. A
/// secret containing one of them is the value from a public repository,
/// not a secret; refusing to start is the only honest behaviour, because
/// every stored provider key is wrapped under `ENCRYPTION_KEY`.
pub const PLACEHOLDER_SECRET_MARKERS: &[&str] = &["your-", "change-this", "changeme", "example"];

/// Whether `value` is missing, blank, too short, or one of the published
/// example values.
pub fn is_placeholder_secret(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    v.len() < 32 || PLACEHOLDER_SECRET_MARKERS.iter().any(|m| v.contains(m))
}

/// A secret the gateway does not start without, and not with a publicly
/// known value either.
fn required_secret(env: &Env, var: &'static EnvVar) -> Result<String, EnvError> {
    let value = env.required_string(var)?;
    if is_placeholder_secret(&value) {
        return Err(env_vars::invalid(
            var,
            "at least 32 characters and not a placeholder from an example file: generate a \
             real value (openssl rand -hex 32); the gateway refuses to start with a publicly \
             known secret",
        ));
    }
    Ok(value)
}

/// `BRUTOR_EXTRA_CA_FILE`, read: a readable file that holds a certificate,
/// or the start is refused. The refusal names the variable, never the
/// file's content.
fn extra_ca_pem(env: &Env) -> Result<Option<Vec<u8>>, EnvError> {
    let Some(path) = env.path(&env_vars::BRUTOR_EXTRA_CA_FILE) else {
        return Ok(None);
    };
    let pem = std::fs::read(&path)
        .map_err(|_| env_vars::invalid(&env_vars::BRUTOR_EXTRA_CA_FILE, "a readable PEM file"))?;
    if !crate::services::extra_ca::holds_a_certificate(&pem) {
        return Err(env_vars::invalid(
            &env_vars::BRUTOR_EXTRA_CA_FILE,
            "a PEM file with at least one certificate",
        ));
    }
    Ok(Some(pem))
}

/// The values of a configuration being read, and what was wrong with them:
/// every problem is found, not only the first.
#[derive(Default)]
struct Reading {
    problems: Vec<Problem>,
}

impl Reading {
    /// The value, or a placeholder when it was refused (the configuration
    /// is not returned then).
    fn take<T: Default>(&mut self, value: Result<T, EnvError>) -> T {
        value.unwrap_or_else(|refusal| {
            self.problems.extend(refusal.0);
            T::default()
        })
    }
}

impl AppConfig {
    /// The gateway's configuration from `env`. A value that is out of range
    /// or not one of the accepted ones is refused, every one found, naming
    /// the variable and never the value: nothing falls back to a default.
    pub fn from_env(env: &Env) -> Result<Self, EnvError> {
        use env_vars::positive;

        let mut reading = Reading::default();
        let listen_addr = reading.take(env.required_string(&env_vars::BRUTOR_GATEWAY_LISTEN_ADDR));
        let public_url = env
            .string(&env_vars::BRUTOR_GATEWAY_PUBLIC_URL)
            .unwrap_or_else(|| format!("http://{}", listen_addr.replace("0.0.0.0", "localhost")));
        let media_storage_backend = reading.take(media_storage_backend(env));
        let trusted_proxies = reading.take(trusted_proxies(env));
        let tls = reading.take(tls::TlsSettings::from_env(env, &trusted_proxies));

        let config = Self {
            stop_grace_secs: reading.take(tls::bounded(
                env,
                &env_vars::BRUTOR_GATEWAY_STOP_GRACE_SECS,
                40,
                3_600,
            )),
            metrics_listen_addr: reading
                .take(env.required_string(&env_vars::BRUTOR_METRICS_LISTEN_ADDR)),
            cors_origins: reading.take(cors_origins(env)),
            trusted_proxies,
            listen_addr,
            public_url,
            tls,
            database_url: reading.take(env.required_string(&env_vars::DATABASE_URL)),
            db_pool_size: reading.take(positive(env, &env_vars::BRUTOR_GATEWAY_DB_POOL_SIZE)),
            tool_price_ceiling_usd: reading.take(env_vars::positive_at_most(
                env,
                &env_vars::BRUTOR_TOOL_PRICE_CEILING_USD,
                crate::services::tool_pricing::MAX_CEILING_USD,
            )),
            // Redis is required: `env_vars::load` refuses a start without
            // REDIS_URL, and the builder refuses one it cannot reach.
            redis_url: env.string(&env_vars::REDIS_URL),
            extra_ca_pem: reading.take(extra_ca_pem(env)),
            default_mcp_timeout_secs: reading
                .take(positive(env, &env_vars::BRUTOR_MCP_TIMEOUT_SECS)),
            guardrail_cache_ttl_secs: fixed::GUARDRAIL_CACHE_TTL_SECS,
            encryption_key: reading.take(required_secret(env, &env_vars::ENCRYPTION_KEY)),
            // At most the token lifetime the keyring's overlaps cover: a
            // longer one would let a key rotation end live tokens early.
            jwt_expires_in: reading.take(env_vars::positive_at_most(
                env,
                &env_vars::JWT_EXPIRES_IN_SECS,
                brutor_keyring::purpose::TOKEN_LIFETIME_MAX_SECS,
            )),
            oauth_refresh_token_lifetime_secs: reading.take(env_vars::positive_at_most(
                env,
                &env_vars::BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS,
                crate::services::mcp_access_token::MAX_REFRESH_LIFETIME_S,
            )),

            // Unset, the backend is "filesystem" when its directory is set
            // and "memory" otherwise, so an install from source starts
            // without a bucket or a volume.
            media_storage_backend,
            media_filesystem_dir: env.path(&env_vars::BRUTOR_MEDIA_FILESYSTEM_DIR),
            media_filesystem_max_bytes: reading
                .take(positive(env, &env_vars::BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES)),
            media_bucket: env.string(&env_vars::BRUTOR_MEDIA_BUCKET),
            media_s3_region: env
                .string(&env_vars::BRUTOR_MEDIA_S3_REGION)
                .or_else(|| env.string(&env_vars::AWS_REGION))
                .unwrap_or_else(|| "us-east-1".into()),
            media_s3_endpoint: env.string(&env_vars::BRUTOR_MEDIA_S3_ENDPOINT),
            media_s3_public_endpoint: env.string(&env_vars::BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT),
            media_s3_force_path_style: env
                .flag(&env_vars::BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED),
            media_s3_access_key_id: env.string(&env_vars::BRUTOR_MEDIA_S3_ACCESS_KEY_ID),
            media_s3_secret_access_key: env.string(&env_vars::BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY),
            // At least 1 and at most the lifetime the keyring's media-link
            // overlap covers (1 to 59 is used as 60, where links are signed).
            media_signed_url_ttl_secs: reading.take(env_vars::positive_at_most(
                env,
                &env_vars::BRUTOR_MEDIA_SIGNED_URL_TTL_SECS,
                brutor_keyring::purpose::TOKEN_LIFETIME_MAX_SECS as u64,
            )),
            media_gc_interval_secs: fixed::MEDIA_GC_INTERVAL_SECS,

            mcp_request_state_max_bytes: fixed::MCP_REQUEST_STATE_MAX_BYTES,

            embedding_model: env.string(&env_vars::BRUTOR_EMBEDDING_MODEL),
            judge_model: env.string(&env_vars::BRUTOR_JUDGE_MODEL),

            diagnostic_pool_enabled: fixed::DIAGNOSTIC_POOL_ENABLED,
            diagnostic_pool_size: fixed::DIAGNOSTIC_POOL_SIZE,
            pool_sampler_interval_secs: fixed::POOL_SAMPLER_INTERVAL_SECS,
            model_metrics_flush_interval_secs: fixed::MODEL_METRICS_FLUSH_INTERVAL_SECS,
            pool_saturation_sustained_secs: fixed::POOL_SATURATION_SUSTAINED_SECS,

            limits_without_redis: reading.take(limits_without_redis(env)),
            a2a_demo_handlers_enabled: env.flag(&env_vars::BRUTOR_A2A_DEMO_HANDLERS_ENABLED),
            audit_loss_policy: reading.take(audit_loss_policy(env)),
            audit_wal_dir: env.path(&env_vars::BRUTOR_AUDIT_WAL_DIR),
            audit_wal_max_bytes: reading.take(positive(env, &env_vars::BRUTOR_AUDIT_WAL_MAX_BYTES)),
            audit_admission_wait: std::time::Duration::from_millis(
                reading.take(positive(env, &env_vars::BRUTOR_AUDIT_ADMISSION_WAIT_MS)),
            ),
            network_classification: reading
                .take(crate::services::source_network::Settings::from_env(env)),
            integration_forward: reading
                .take(crate::services::integration_forward::ForwardSettings::from_env(env)),
            spool_max_items: reading.take(positive(env, &env_vars::BRUTOR_SPOOL_MAX_ITEMS)),
            usage_dead_letter_ttl: std::time::Duration::from_secs(
                reading.take(positive(env, &env_vars::BRUTOR_USAGE_DEAD_LETTER_TTL_SECS)),
            ),
        };
        if reading.problems.is_empty() {
            Ok(config)
        } else {
            Err(EnvError(reading.problems))
        }
    }

    /// The warning a start logs when `BRUTOR_TRUSTED_PROXIES` says the
    /// gateway is behind a proxy and `BRUTOR_GATEWAY_PUBLIC_URL` is a
    /// loopback address (or unset, which is one): every OAuth URL the gateway
    /// advertises is built from the public URL alone, so clients would be
    /// sent to localhost. The operator's setting to fix; never refused.
    pub fn loopback_public_url_warning(&self) -> Option<&'static str> {
        if self.trusted_proxies.is_empty() || !is_loopback_url(&self.public_url) {
            return None;
        }
        Some(
            "BRUTOR_GATEWAY_PUBLIC_URL is a loopback address (or unset) while \
             BRUTOR_TRUSTED_PROXIES is set: the OAuth issuer, metadata and redirect URIs \
             the gateway advertises are built from the public URL only and will point at \
             localhost. Set BRUTOR_GATEWAY_PUBLIC_URL to the URL clients reach the gateway at.",
        )
    }

    /// The warning a start logs when the mTLS listener is configured and its
    /// public URL (`BRUTOR_GATEWAY_MTLS_PUBLIC_URL`, or its localhost
    /// default) is a loopback address: agents elsewhere address their DPoP
    /// proofs to that URL, so it must be the one they reach. Never refused.
    pub fn loopback_mtls_public_url_warning(&self) -> Option<&'static str> {
        let mtls = self.tls.mtls.as_ref()?;
        if !is_loopback_url(&mtls.public_url) {
            return None;
        }
        Some(
            "BRUTOR_GATEWAY_MTLS_PUBLIC_URL is a loopback address (or unset): DPoP proofs sent              to the mTLS listener must name it as their htu, which only a client on this host              can. Set BRUTOR_GATEWAY_MTLS_PUBLIC_URL to the https URL agents reach the mTLS              listener at.",
        )
    }

    /// Construct a minimal `AppConfig` for integration tests.
    ///
    /// Caller supplies the database URL (typically from `sqlx::test`'s
    /// per-test ephemeral DB). Every other field is set to a safe default
    /// that keeps the test in-process: no Redis, in-memory media storage,
    /// diagnostics off, fast metrics flush.
    pub fn for_test(database_url: String) -> Self {
        Self {
            listen_addr: "127.0.0.1:0".to_string(),
            stop_grace_secs: 120,
            metrics_listen_addr: "127.0.0.1:0".to_string(),
            cors_origins: vec![
                "http://localhost:3001".to_string(),
                "http://localhost:3002".to_string(),
            ],
            trusted_proxies: Default::default(),
            public_url: "http://localhost:8100".to_string(),
            tls: tls::TlsSettings::default(),
            database_url,
            db_pool_size: 2,
            tool_price_ceiling_usd: 100_000,
            redis_url: None,
            extra_ca_pem: None,
            default_mcp_timeout_secs: 30,
            guardrail_cache_ttl_secs: 60,
            encryption_key: "test-encryption-key-32-chars-ok!".to_string(),
            jwt_expires_in: 3600,
            oauth_refresh_token_lifetime_secs: 30 * 24 * 3600,
            media_storage_backend: "memory".to_string(),
            media_filesystem_dir: None,
            media_filesystem_max_bytes: 10 * 1024 * 1024 * 1024,
            media_bucket: None,
            media_s3_region: "us-east-1".to_string(),
            media_s3_endpoint: None,
            media_s3_public_endpoint: None,
            media_s3_force_path_style: true,
            media_s3_access_key_id: None,
            media_s3_secret_access_key: None,
            media_signed_url_ttl_secs: 900,
            media_gc_interval_secs: 21600,
            mcp_request_state_max_bytes: 64 * 1024,
            embedding_model: None,
            judge_model: None,
            diagnostic_pool_enabled: false,
            diagnostic_pool_size: 2,
            pool_sampler_interval_secs: 5,
            model_metrics_flush_interval_secs: 0,
            pool_saturation_sustained_secs: 60,
            limits_without_redis: Default::default(),
            a2a_demo_handlers_enabled: false,
            audit_loss_policy: crate::services::audit_admission::LossPolicy::FailClosed,
            audit_wal_dir: None,
            audit_wal_max_bytes: 1024 * 1024 * 1024,
            audit_admission_wait: std::time::Duration::from_millis(1000),
            network_classification: Default::default(),
            integration_forward: None,
            spool_max_items: crate::services::usage_spool::DEFAULT_MAX_ITEMS,
            usage_dead_letter_ttl: std::time::Duration::from_secs(
                crate::services::usage_spool::DEFAULT_DEAD_LETTER_TTL_SECS,
            ),
        }
    }
}

/// Whether `url`'s host is a loopback address: `localhost` (or a name
/// under it), `127.0.0.0/8`, `::1`. A URL that does not parse counts as one
/// (it is no public address either).
fn is_loopback_url(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return true;
    };
    match parsed.host() {
        Some(url::Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => true,
    }
}

/// `BRUTOR_CORS_ORIGINS`: required, each entry an origin
/// (`middleware::cors::parse_origins`). The refusal says which entry and why,
/// never the value.
fn cors_origins(env: &Env) -> Result<Vec<String>, EnvError> {
    let var = &env_vars::BRUTOR_CORS_ORIGINS;
    let raw = env.required_string(var)?;
    crate::middleware::cors::parse_origins(&raw).map_err(|why| env_vars::invalid(var, &why))
}

/// `BRUTOR_TRUSTED_PROXIES`: addresses and CIDR ranges. An entry that is
/// neither refuses the start (the name, never the value). With
/// `BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED`, a forwarded header from any other peer is
/// refused.
fn trusted_proxies(
    env: &Env,
) -> Result<crate::services::trusted_proxies::TrustedProxies, EnvError> {
    let var = &env_vars::BRUTOR_TRUSTED_PROXIES;
    crate::services::trusted_proxies::TrustedProxies::parse(&env.string(var).unwrap_or_default())
        .map_err(|_| env_vars::invalid(var, var.accepted))
        .map(|list| list.with_strict(env.flag(&env_vars::BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED)))
}

/// `BRUTOR_MEDIA_STORAGE_BACKEND`: one of the three stores, in lower case.
/// Unset: `filesystem` when `BRUTOR_MEDIA_FILESYSTEM_DIR` is set (what the
/// packages do), `memory` otherwise. The filesystem store without a
/// directory is refused.
fn media_storage_backend(env: &Env) -> Result<String, EnvError> {
    let var = &env_vars::BRUTOR_MEDIA_STORAGE_BACKEND;
    let dir = &env_vars::BRUTOR_MEDIA_FILESYSTEM_DIR;
    let dir_set = env.string(dir).is_some_and(|d| !d.trim().is_empty());
    let backend = match env.string(var) {
        Some(raw) => raw.trim().to_ascii_lowercase(),
        None if dir_set => "filesystem".to_string(),
        None => "memory".to_string(),
    };
    match backend.as_str() {
        "filesystem" if !dir_set => Err(env_vars::invalid(
            dir,
            "a directory: BRUTOR_MEDIA_STORAGE_BACKEND is filesystem",
        )),
        "filesystem" | "memory" | "s3" => Ok(backend),
        _ => Err(env_vars::invalid(var, var.accepted)),
    }
}

/// `BRUTOR_LIMITS_WITHOUT_REDIS`: `refuse` or `divide_by_replicas`.
fn limits_without_redis(
    env: &Env,
) -> Result<crate::services::cache::usage_state::store::WithoutRedis, EnvError> {
    let var = &env_vars::BRUTOR_LIMITS_WITHOUT_REDIS;
    let raw = env.required_string(var)?;
    crate::services::cache::usage_state::store::WithoutRedis::parse(&raw)
        .ok_or_else(|| env_vars::invalid(var, var.accepted))
}

/// `BRUTOR_AUDIT_LOSS_POLICY`: `fail_closed` or `shed`, nothing else.
fn audit_loss_policy(env: &Env) -> Result<crate::services::audit_admission::LossPolicy, EnvError> {
    let var = &env_vars::BRUTOR_AUDIT_LOSS_POLICY;
    let raw = env.required_string(var)?;
    crate::services::audit_admission::LossPolicy::parse(&raw)
        .ok_or_else(|| env_vars::invalid(var, var.accepted))
}

/// What is wrong with the settings the services read where they use them
/// (the outbound policy, the autonomy floor, the audit and evidence keys,
/// the skill runner, the log filter): each is parsed here once, so that a
/// value none of them could use refuses the start instead of being replaced
/// by a default at its first use.
pub fn check(env: &Env) -> Result<(), EnvError> {
    use crate::services::{a2a_delegation, audit_chain, autonomy, evidence, skill_runner_client};
    env_vars::all_of([
        autonomy::fallback_floor_from(env).map(drop),
        a2a_delegation::max_age_from(env).map(drop),
        audit_chain::signing_key_from(env).map(drop),
        audit_chain::signing_key_ref_from(env).map(drop),
        audit_chain::check_required(env),
        audit_chain::trusted_keys_from(env).map(drop),
        evidence::key::signing_key_from(env).map(drop),
        evidence::key::signing_key_ref_from(env).map(drop),
        evidence::key::check_required(env),
        evidence::key::tenant_custody_from(env).map(drop),
        evidence::key::retired_kids_from(env).map(drop),
        evidence::heads::cadence_from(env).map(drop),
        skill_runner_client::check(env),
        crate::services::token_service::aws_sts::check(env),
        crate::services::outbound_policy::OutboundPolicy::try_from_env(env).map(drop),
        crate::services::outbound_policy::list_settings(env, &[]).map(drop),
        crate::services::outbound_policy::egress_from(env).map(drop),
        crate::services::telemetry::log_filter_from(env).map(drop),
    ])
}

/// What a distribution is called, where the gateway says so.
#[derive(Clone, Copy, Debug)]
pub struct Distribution {
    /// As the start-up log names it (`Community Edition`).
    pub edition: &'static str,
    /// The heading of what its registry generates (`.env.example`).
    pub registry_title: &'static str,
}

/// The Community gateway.
pub const COMMUNITY: Distribution = Distribution {
    edition: "Community Edition",
    registry_title: env_vars::REGISTRY.title,
};

/// Where the builder takes the gateway's configuration from.
pub enum Source {
    /// A configuration that is already made (a test's).
    Given(Box<AppConfig>),
    /// The process environment, which the builder reads once, first thing
    /// in `run`, through the registry of its composition (`load`). What a
    /// binary's `main` hands over.
    Environment(Distribution),
}

impl Source {
    /// The environment of this process, for the distribution `main` is.
    pub fn environment(distribution: Distribution) -> Self {
        Self::Environment(distribution)
    }
}

impl From<AppConfig> for Source {
    fn from(config: AppConfig) -> Self {
        Self::Given(Box::new(config))
    }
}

/// The environment and the configuration of a start, read through
/// `registry` (the composition's: `env_vars::assemble`). In this order:
///
/// 1. a retired or removed name that is set, a value that is not of its
///    variable's kind and a required variable that is missing are refused,
///    all of them, before any setting is used;
/// 2. a value that is out of range or not an accepted one is refused.
///
/// One line per name, never a value. On success the environment is what
/// [`env_vars::process`] returns from then on. `extensions` is the same
/// second step for the variables the composition's extensions declare
/// (`Extension::check_env`).
pub fn load(
    registry: &'static crate::env_registry::Registry,
    extensions: impl FnOnce(&Env) -> Result<(), EnvError>,
) -> Result<(Arc<Env>, AppConfig), EnvError> {
    let env = env_vars::load(registry)?;
    let config = AppConfig::from_env(&env);
    env_vars::all_of([
        check(&env),
        config.as_ref().map(drop).map_err(Clone::clone),
        extensions(&env),
    ])?;
    let config = config?;
    Ok((env, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AppConfig` from the required variables plus `vars`, read through the
    /// registry: no test touches the process environment.
    fn read(vars: &[(&str, &str)]) -> Result<AppConfig, EnvError> {
        let mut pairs = vec![
            ("DATABASE_URL", "postgres://test:test@localhost/test"),
            ("REDIS_URL", "redis://localhost:6379/0"),
            (
                "ENCRYPTION_KEY",
                "test-encryption-key-for-config-tests-32c!",
            ),
            ("BRUTOR_CORS_ORIGINS", "http://localhost:3001"),
        ];
        for (name, value) in vars {
            pairs.retain(|(known, _)| known != name);
            pairs.push((name, value));
        }
        let env = Env::from_pairs(&env_vars::REGISTRY, pairs)?;
        AppConfig::from_env(&env)
    }

    fn config(vars: &[(&str, &str)]) -> AppConfig {
        read(vars).unwrap_or_else(|refusal| panic!("{refusal}"))
    }

    fn refusal(vars: &[(&str, &str)]) -> String {
        match read(vars) {
            Ok(_) => panic!(
                "accepted: {:?}",
                vars.iter().map(|(n, _)| n).collect::<Vec<_>>()
            ),
            Err(refusal) => refusal.to_string(),
        }
    }

    #[test]
    fn test_default_listen_addr() {
        let config = config(&[]);

        assert_eq!(config.listen_addr, "0.0.0.0:8100");
        assert_eq!(config.public_url, "http://localhost:8100");
        assert_eq!(config.db_pool_size, 20);
        assert_eq!(
            config.redis_url,
            Some("redis://localhost:6379/0".to_string())
        );
        assert_eq!(config.default_mcp_timeout_secs, 30);
        assert_eq!(config.guardrail_cache_ttl_secs, 60);
        assert_eq!(config.jwt_expires_in, 3600);
    }

    #[test]
    fn strict_trusted_proxies_are_off_unless_asked_for() {
        assert!(!config(&[]).trusted_proxies.is_strict());
        assert!(
            config(&[("BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED", "true")])
                .trusted_proxies
                .is_strict()
        );
    }

    #[test]
    fn trusted_proxies_are_addresses_or_ranges_and_anything_else_refuses_the_start() {
        assert!(config(&[]).trusted_proxies.is_empty());
        assert!(
            config(&[("BRUTOR_TRUSTED_PROXIES", " , ")])
                .trusted_proxies
                .is_empty()
        );
        assert!(
            !config(&[(
                "BRUTOR_TRUSTED_PROXIES",
                "10.0.0.0/8, fd00::/8,192.168.1.10"
            )])
            .trusted_proxies
            .is_empty()
        );
        for bad in [
            "proxy.internal",
            "10.0.0.0/8,secret-host-name",
            "10.0.0.0/40",
        ] {
            let text = refusal(&[("BRUTOR_TRUSTED_PROXIES", bad)]);
            assert!(text.contains("BRUTOR_TRUSTED_PROXIES"), "{text}");
            assert!(!text.contains(bad), "the refusal printed the value: {text}");
        }
    }

    #[test]
    fn a_loopback_public_url_behind_a_trusted_proxy_is_warned_about() {
        let warned = |vars: &[(&str, &str)]| config(vars).loopback_public_url_warning().is_some();
        let proxied = ("BRUTOR_TRUSTED_PROXIES", "10.0.0.0/8");
        // no proxy configured: nothing to warn about
        assert!(!warned(&[]));
        assert!(!warned(&[(
            "BRUTOR_GATEWAY_PUBLIC_URL",
            "http://localhost:8100"
        )]));
        // behind a proxy: unset, localhost, 127.x, ::1 are warned about
        assert!(warned(&[proxied]));
        for url in [
            "http://localhost:8100",
            "http://LOCALHOST.:8100/",
            "http://gw.localhost",
            "http://127.0.0.1:8100",
            "http://127.9.9.9",
            "http://[::1]:8100",
        ] {
            assert!(
                warned(&[proxied, ("BRUTOR_GATEWAY_PUBLIC_URL", url)]),
                "{url}"
            );
        }
        // a public URL, even one that merely contains the word
        for url in [
            "https://gateway.example.com",
            "https://localhost.example.com",
            "http://10.0.0.5:8100",
        ] {
            assert!(
                !warned(&[proxied, ("BRUTOR_GATEWAY_PUBLIC_URL", url)]),
                "{url}"
            );
        }
    }

    #[test]
    fn test_custom_listen_addr_via_env() {
        let config = config(&[("BRUTOR_GATEWAY_LISTEN_ADDR", "127.0.0.1:9000")]);
        assert_eq!(config.listen_addr, "127.0.0.1:9000");
    }

    #[test]
    fn test_public_url_derived_from_listen_addr() {
        let config = config(&[("BRUTOR_GATEWAY_LISTEN_ADDR", "0.0.0.0:9999")]);
        // 0.0.0.0 is replaced with localhost in the derived URL
        assert_eq!(config.public_url, "http://localhost:9999");
    }

    #[test]
    fn test_explicit_public_url_overrides_derived() {
        let config = config(&[("BRUTOR_GATEWAY_PUBLIC_URL", "https://proxy.example.com")]);
        assert_eq!(config.public_url, "https://proxy.example.com");
    }

    #[test]
    fn test_db_pool_size_parsing() {
        assert_eq!(
            config(&[("BRUTOR_GATEWAY_DB_POOL_SIZE", "50")]).db_pool_size,
            50
        );
    }

    /// It used to fall back to 20.
    #[test]
    fn a_pool_size_that_is_not_a_number_refuses_the_start() {
        let text = refusal(&[("BRUTOR_GATEWAY_DB_POOL_SIZE", "not_a_number")]);
        assert!(
            text.contains("BRUTOR_GATEWAY_DB_POOL_SIZE is not valid"),
            "{text}"
        );
        assert!(!text.contains("not_a_number"), "{text}");
    }

    #[test]
    fn test_jwt_expires_in_custom_value() {
        assert_eq!(
            config(&[("JWT_EXPIRES_IN_SECS", "7200")]).jwt_expires_in,
            7200
        );
    }

    #[test]
    fn a_placeholder_secret_still_refuses_to_start() {
        let text = refusal(&[(
            "ENCRYPTION_KEY",
            "your-super-secret-encryption-key-change-this-in-production",
        )]);
        assert!(text.contains("ENCRYPTION_KEY is not valid"), "{text}");
        assert!(!text.contains("your-super-secret"), "{text}");
    }

    /// Every problem is reported, not only the first.
    #[test]
    fn every_refused_value_is_named_in_one_refusal() {
        let text = refusal(&[
            ("BRUTOR_GATEWAY_DB_POOL_SIZE", "0"),
            ("BRUTOR_MEDIA_STORAGE_BACKEND", "gcs"),
            ("JWT_EXPIRES_IN_SECS", "999999"),
            ("ENCRYPTION_KEY", "short"),
        ]);
        for name in [
            "BRUTOR_GATEWAY_DB_POOL_SIZE",
            "BRUTOR_MEDIA_STORAGE_BACKEND",
            "JWT_EXPIRES_IN_SECS",
            "ENCRYPTION_KEY",
        ] {
            assert!(text.contains(&format!("{name} is not valid")), "{text}");
        }
        assert!(!text.contains("gcs") && !text.contains("999999"), "{text}");
    }
}

#[cfg(test)]
mod placeholder_secret_tests {
    use super::is_placeholder_secret;

    #[test]
    fn placeholder_secrets_are_recognised() {
        // The exact values from the trial bundle's checked-in .env.
        assert!(is_placeholder_secret(
            "your-super-secret-jwt-key-change-this-in-production"
        ));
        assert!(is_placeholder_secret(
            "your-secure-encryption-key-here-at-least-32-characters-long"
        ));
        assert!(is_placeholder_secret("short"));
        assert!(is_placeholder_secret("   "));
    }

    #[test]
    fn real_secrets_pass() {
        assert!(!is_placeholder_secret(
            "0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_placeholder_secret(
            "test-jwt-secret-for-integration-tests-min32chars!!"
        ));
    }
}

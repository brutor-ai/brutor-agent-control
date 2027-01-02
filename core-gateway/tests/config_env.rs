// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every variable of the Community registry does what its definition says:
//! set under its registered name, it changes what the gateway is configured
//! with (liveness); set to a value the gateway cannot use, it is refused.
//!
//! Each variable is read here through the function the gateway reads it
//! with: `AppConfig::from_env` for the configuration the builder and the
//! routes use, and for the settings a service reads where it uses them, that
//! service's own reader (`config::check` runs each of those at start). No
//! test changes the process environment: every one passes its own pairs.
//!
//! The last test holds this file to the registry: a variable that is
//! registered and has no test here fails it.

use std::collections::BTreeSet;

use brutor_gateway_core::config::{self, AppConfig};
use brutor_gateway_core::env_registry::{Env, EnvError};
use brutor_gateway_core::env_vars::{self, REGISTRY};
use brutor_gateway_core::services::autonomy::Autonomy;
use brutor_gateway_core::services::evidence::{heads, key};
use brutor_gateway_core::services::outbound_policy::OutboundPolicy;
use brutor_gateway_core::services::{a2a_delegation, audit_chain, autonomy, telemetry};

const ENC: &str = "config-env-encryption-key-0123456789-0123456789";
const SEED: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
const OTHER: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
/// Audit public keys must be keys (a point on the curve), not merely hex:
/// two Ed25519 public keys (RFC 8032 test vectors 1 and 2).
const AUDIT_PK_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const AUDIT_PK_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

/// The three required variables, then `vars` (which replace them).
fn env(vars: &[(&str, &str)]) -> Result<Env, EnvError> {
    let mut pairs = vec![
        ("DATABASE_URL", "postgresql://u:p@db.test:5432/brutor_test"),
        ("REDIS_URL", "redis://redis.test:6379/0"),
        ("ENCRYPTION_KEY", ENC),
        (
            "BRUTOR_CORS_ORIGINS",
            "http://localhost:3001,http://localhost:3002",
        ),
    ];
    for (name, value) in vars {
        pairs.retain(|(known, _)| known != name);
        pairs.push((name, value));
    }
    Env::from_pairs(&REGISTRY, pairs)
}

fn accepted(vars: &[(&str, &str)]) -> Env {
    env(vars).unwrap_or_else(|refusal| panic!("{refusal}"))
}

fn config(vars: &[(&str, &str)]) -> AppConfig {
    AppConfig::from_env(&accepted(vars)).unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// The refusal of `vars`, from whichever step refuses them: the kind of the
/// variable, the configuration, or the services' settings.
fn refusal(vars: &[(&str, &str)]) -> String {
    let env = match env(vars) {
        Ok(env) => env,
        Err(refusal) => return refusal.to_string(),
    };
    let refused = env_vars::all_of([AppConfig::from_env(&env).map(drop), config::check(&env)]);
    match refused {
        Ok(()) => panic!(
            "accepted: {:?}",
            vars.iter().map(|(name, _)| name).collect::<Vec<_>>()
        ),
        Err(refusal) => refusal.to_string(),
    }
}

/// The variables this file has a test for. Each test names the ones it
/// covers through here, so that [`every_registered_variable_is_tested_here`]
/// knows.
const TESTED: &[&str] = &[
    "DATABASE_URL",
    "REDIS_URL",
    "BRUTOR_EXTRA_CA_FILE",
    "ENCRYPTION_KEY",
    "BRUTOR_KEYRING_RELOAD_SECS",
    // The keyring's key backends: read into `providers::Settings` by
    // `maintenance::backend_settings` (below, the refusals of each kind);
    // every rule of the reader is `brutor_keyring::providers`'s unit tests,
    // every backend the crate's emulator and contract tests.
    "BRUTOR_KEYRING_BACKEND",
    "BRUTOR_KEYRING_REQUIRE_HSM_ENABLED",
    "BRUTOR_KEYRING_BACKEND_HEALTH_SECS",
    "BRUTOR_KEYRING_AWS_KMS_KEY_ID",
    "BRUTOR_KEYRING_AWS_KMS_REGION",
    "BRUTOR_KEYRING_AWS_KMS_ENDPOINT",
    "BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS",
    "BRUTOR_KEYRING_GCP_KMS_KEY",
    "BRUTOR_KEYRING_GCP_KMS_ENDPOINT",
    "BRUTOR_KEYRING_GCP_CREDENTIALS_FILE",
    "BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS",
    "BRUTOR_KEYRING_AZURE_KEY_ID",
    "BRUTOR_KEYRING_AZURE_TENANT_ID",
    "BRUTOR_KEYRING_AZURE_CLIENT_ID",
    "BRUTOR_KEYRING_AZURE_CLIENT_SECRET",
    "BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE",
    "BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE",
    "BRUTOR_KEYRING_AZURE_AUTHORITY_HOST",
    "BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS",
    "BRUTOR_KEYRING_VAULT_ADDR",
    "BRUTOR_KEYRING_VAULT_NAMESPACE",
    "BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT",
    "BRUTOR_KEYRING_VAULT_TRANSIT_KEY",
    "BRUTOR_KEYRING_VAULT_TOKEN",
    "BRUTOR_KEYRING_VAULT_TOKEN_FILE",
    "BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID",
    "BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE",
    "BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE",
    "BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE",
    "BRUTOR_KEYRING_VAULT_AUTH_MOUNT",
    "BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS",
    "BRUTOR_KEYRING_PKCS11_MODULE",
    "BRUTOR_KEYRING_PKCS11_KEY",
    "BRUTOR_KEYRING_PKCS11_PIN",
    "BRUTOR_KEYRING_PKCS11_PIN_FILE",
    "BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS",
    "BRUTOR_KEYRING_REENCRYPT_SECS",
    "BRUTOR_GATEWAY_LISTEN_ADDR",
    "BRUTOR_GATEWAY_PUBLIC_URL",
    "BRUTOR_CORS_ORIGINS",
    "BRUTOR_TRUSTED_PROXIES",
    // `the_sts_settings_and_strict_trusted_proxies`, below.
    "BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED",
    "BRUTOR_AWS_STS_PARTITIONS",
    "BRUTOR_AWS_STS_FIPS_ENABLED",
    "BRUTOR_AWS_STS_MAX_IN_FLIGHT",
    "BRUTOR_AWS_STS_MAX_QUEUED",
    "BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS",
    "JWT_EXPIRES_IN_SECS",
    "BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS",
    "BRUTOR_GATEWAY_DB_POOL_SIZE",
    "BRUTOR_TOOL_PRICE_CEILING_USD",
    "BRUTOR_MCP_TIMEOUT_SECS",
    "BRUTOR_GATEWAY_STOP_GRACE_SECS",
    "BRUTOR_A2A_DELEGATION_MAX_AGE_SECS",
    "BRUTOR_EMBEDDING_MODEL",
    "BRUTOR_JUDGE_MODEL",
    "BRUTOR_MEDIA_STORAGE_BACKEND",
    "BRUTOR_MEDIA_BUCKET",
    "BRUTOR_MEDIA_S3_REGION",
    "AWS_REGION",
    "BRUTOR_MEDIA_S3_ENDPOINT",
    "BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT",
    "BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED",
    "BRUTOR_MEDIA_S3_ACCESS_KEY_ID",
    "BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY",
    "BRUTOR_MEDIA_SIGNED_URL_TTL_SECS",
    "BRUTOR_MEDIA_FILESYSTEM_DIR",
    "BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES",
    // What a replica does without Redis:
    // `the_limits_without_redis_setting_is_read_and_refused_under_its_name`.
    "BRUTOR_LIMITS_WITHOUT_REDIS",
    // The A2A demonstration handlers: `the_demonstration_handlers_are_off_unless_enabled`.
    "BRUTOR_A2A_DEMO_HANDLERS_ENABLED",
    // The audit writer: `the_audit_settings_are_read_and_refused_under_their_names`.
    "BRUTOR_AUDIT_LOSS_POLICY",
    "BRUTOR_AUDIT_WAL_DIR",
    "BRUTOR_AUDIT_WAL_MAX_BYTES",
    "BRUTOR_AUDIT_ADMISSION_WAIT_MS",
    // The spool: `the_spool_settings_are_read_and_refused_under_their_names`.
    "BRUTOR_SPOOL_MAX_ITEMS",
    "BRUTOR_USAGE_DEAD_LETTER_TTL_SECS",
    // `services::skill_runner_client` (its settings are private to it):
    // `the_runner_is_configured_by_the_new_names_and_its_secret_is_not_printed`
    // there, and the refusal below.
    "BRUTOR_SKILL_RUNNER_URL",
    "BRUTOR_SKILL_RUNNER_JWT_SECRET",
    "BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS",
    "BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS",
    "BRUTOR_OUTBOUND_ALLOW_HOSTS",
    // The installation's list (`outbound_policy::list_settings`, part of the
    // start's checks): refused below; their effect is
    // `tests/integration/allowed_addresses.rs`'s.
    "BRUTOR_OUTBOUND_LIST_LIMITS",
    "BRUTOR_OUTBOUND_OWN_SERVICES",
    // The egress proxy (`outbound_policy::egress_from`, part of the start's
    // checks): `the_egress_proxy_settings_are_read_and_refused_at_start`
    // below; their effect is `tests/egress_proxy.rs`'s.
    "BRUTOR_OUTBOUND_PROXY",
    "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE",
    "BRUTOR_OUTBOUND_NO_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "BRUTOR_AUTONOMY_FALLBACK_FLOOR",
    "BRUTOR_AUDIT_SIGNING_KEY",
    // The key on a key backend is installed at start, once the backends
    // answer (`audit_chain::install_configured_signer`; its unit tests);
    // here: refused together with a seed, and the requirement below.
    "BRUTOR_AUDIT_SIGNING_KEY_REF",
    "BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED",
    "BRUTOR_AUDIT_TRUSTED_KEYS",
    "BRUTOR_EVIDENCE_SIGNING_KEY",
    // Installed at start like the audit key
    // (`evidence::key::install_configured_signer`; its unit tests and
    // `tests/integration/evidence_key_backends.rs` against emulated
    // backends); here: refused together with a seed, and the requirement.
    "BRUTOR_EVIDENCE_SIGNING_KEY_REF",
    "BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY",
    "BRUTOR_EVIDENCE_RETIRED_KEYS",
    "BRUTOR_DEPLOYMENT_ID",
    "BRUTOR_EVIDENCE_ISSUER",
    "BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES",
    "BRUTOR_EVIDENCE_HEAD_CADENCE_SECS",
    // Read per call from the process environment (`witness::egress_enabled`,
    // `routes::evidence_aac::profile_enabled`): their effect is the
    // integration suite's (`evidence_witness.rs`:
    // `kill_switch_stops_all_egress`; `evidence_api.rs`: the AAC route's
    // 404 and 200). Here: the value is a boolean or the start is refused.
    "BRUTOR_EVIDENCE_WITNESS_ENABLED",
    "BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED",
    // Read by `telemetry::init`, which installs process-wide recorders and
    // cannot run twice in a test process: the recorder (and with it the
    // /metrics listener, `builder.rs`), the OTLP exporter and its
    // service.name. Here: the value is accepted or the start is refused;
    // `tests/env_registry.rs` starts the real binary with them.
    "BRUTOR_METRICS_ENABLED",
    "BRUTOR_METRICS_LISTEN_ADDR",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_SERVICE_NAME",
    "RUST_LOG",
    // The format, `telemetry::log_json_from`; the output of each format is
    // `services::telemetry`'s unit tests.
    "BRUTOR_LOG_JSON_ENABLED",
    // Read by `redis_policy::RedisPolicy::from_env` when the state is built:
    // its effect on readiness is `services::redis_policy`'s unit tests and
    // the integration suite's `redis_readiness.rs`.
    "BRUTOR_REDIS_MAXMEMORY_POLICY",
    // Read by `services::azure_entra` at each sign-in: its unit tests set them
    // in a child process (`a_managed_identity_row_asks_the_metadata_service`,
    // `a_workload_identity_row_exchanges_the_projected_token`,
    // `the_gateways_identity_is_refused_without_the_operators_grant`).
    "BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_CLIENT_ID",
    "AZURE_TENANT_ID",
    "AZURE_AUTHORITY_HOST",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
    // The TLS listeners (`the_tls_listeners_are_read_and_refused_under_their_names`
    // below; every bound and every coherence refusal is `config::tls`'s unit
    // tests, the start refusals `tests/env_registry.rs`).
    "BRUTOR_GATEWAY_MTLS_LISTEN_ADDR",
    "BRUTOR_GATEWAY_MTLS_CERT_FILE",
    "BRUTOR_GATEWAY_MTLS_KEY_FILE",
    "BRUTOR_GATEWAY_MTLS_PUBLIC_URL",
    "BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS",
    "BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT",
    "BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS",
    "BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES",
    "BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES",
    "BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES",
    "BRUTOR_GATEWAY_PROXY_LISTEN_ADDR",
    "BRUTOR_GATEWAY_PROXY_CERT_FILE",
    "BRUTOR_GATEWAY_PROXY_KEY_FILE",
    "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
    "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE",
    "BRUTOR_FORWARDED_CLIENT_CERT",
    "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL",
    "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE",
    "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE",
    "BRUTOR_CLOUD_IP_RANGES_DIR",
    "BRUTOR_IP_INTEL_MMDB_PATH",
    "BRUTOR_CONTROL_PLANE_INTERNAL_URL",
    "BRUTOR_GATEWAY_SERVICE_API_KEY",
];

#[test]
fn every_registered_variable_is_tested_here() {
    let registered: BTreeSet<&str> = REGISTRY.vars.iter().map(|var| var.name).collect();
    let tested: BTreeSet<&str> = TESTED.iter().copied().collect();
    assert_eq!(tested.len(), TESTED.len(), "a name is listed twice");
    assert_eq!(
        registered.difference(&tested).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "registered and not tested in tests/config_env.rs"
    );
    assert_eq!(
        tested.difference(&registered).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "tested here and no longer registered"
    );
}

#[test]
fn the_defaults_are_the_registered_ones() {
    let c = config(&[]);
    assert_eq!(c.listen_addr, "0.0.0.0:8100");
    assert_eq!(c.public_url, "http://localhost:8100");
    assert_eq!(c.metrics_listen_addr, "127.0.0.1:9464");
    assert_eq!(
        c.cors_origins,
        ["http://localhost:3001", "http://localhost:3002"]
    );
    assert_eq!(c.database_url, "postgresql://u:p@db.test:5432/brutor_test");
    assert_eq!(c.redis_url.as_deref(), Some("redis://redis.test:6379/0"));
    assert_eq!(c.encryption_key.as_str(), ENC);
    assert_eq!(c.jwt_expires_in, 3600);
    assert_eq!(c.oauth_refresh_token_lifetime_secs, 30 * 24 * 3600);
    assert_eq!(c.db_pool_size, 20);
    assert_eq!(c.tool_price_ceiling_usd, 100_000);
    // Fixed in code (the environment-variable audit), no longer variables.
    assert!(c.diagnostic_pool_enabled);
    assert_eq!(c.diagnostic_pool_size, 2);
    assert_eq!(c.pool_sampler_interval_secs, 5);
    assert_eq!(c.pool_saturation_sustained_secs, 60);
    assert_eq!(c.model_metrics_flush_interval_secs, 5);
    assert_eq!(c.default_mcp_timeout_secs, 30);
    assert_eq!(c.stop_grace_secs, 120);
    assert_eq!(c.mcp_request_state_max_bytes, 65536);
    assert_eq!(c.guardrail_cache_ttl_secs, 60);
    assert_eq!((c.embedding_model, c.judge_model), (None, None));
    assert_eq!(c.media_storage_backend, "memory");
    assert_eq!(c.media_bucket, None);
    assert_eq!(c.media_s3_region, "us-east-1");
    assert_eq!(
        (c.media_s3_endpoint, c.media_s3_public_endpoint),
        (None, None)
    );
    assert!(c.media_s3_force_path_style);
    assert_eq!(
        (c.media_s3_access_key_id, c.media_s3_secret_access_key),
        (None, None)
    );
    assert_eq!(c.media_signed_url_ttl_secs, 900);
    assert_eq!(c.media_gc_interval_secs, 21600);

    let e = accepted(&[]);
    assert_eq!(a2a_delegation::max_age_from(&e), Ok(600));
    assert!(matches!(
        autonomy::fallback_floor_from(&e),
        Ok(Autonomy::Restricted)
    ));
    let policy = OutboundPolicy::from_env(&e);
    // Private destinations are refused with nothing configured.
    assert!(policy.check_url("http://10.0.0.5:11434/v1").is_err());
    assert!(policy.check_url("http://127.0.0.1:8080/").is_err());
    assert!(audit_chain::signing_key_from(&e).unwrap().is_none());
    assert!(audit_chain::trusted_keys_from(&e).unwrap().is_empty());
    assert!(key::signing_key_from(&e).unwrap().is_none());
    assert!(key::retired_kids_from(&e).unwrap().is_empty());
    assert_eq!(key::deployment_id_from(&e), "default");
    assert_eq!(key::issuer_from(&e), "urn:brutor:deployment:default");
    assert_eq!(heads::cadence_from(&e), Ok((100, 900)));
    assert!(e.flag(&env_vars::BRUTOR_EVIDENCE_WITNESS_ENABLED));
    assert!(!e.flag(&env_vars::BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED));
    assert!(!e.flag(&env_vars::BRUTOR_METRICS_ENABLED));
    assert_eq!(
        telemetry::log_filter(&e).to_string(),
        "brutor_gateway_core=info,tower_http=info"
    );
    assert_eq!(e.string(&env_vars::OTEL_EXPORTER_OTLP_ENDPOINT), None);
    assert_eq!(
        e.string(&env_vars::OTEL_SERVICE_NAME).as_deref(),
        Some("brutor-gateway-core")
    );
    assert_eq!(config::check(&e), Ok(()));
}

#[test]
fn each_variable_changes_the_configuration_under_its_new_name() {
    let c = config(&[
        ("DATABASE_URL", "postgresql://a:b@other.test:5432/other"),
        ("REDIS_URL", "rediss://other.test:6380/3"),
        (
            "ENCRYPTION_KEY",
            "another-encryption-key-0123456789-0123456789",
        ),
        ("BRUTOR_GATEWAY_LISTEN_ADDR", "127.0.0.1:9000"),
        ("BRUTOR_METRICS_LISTEN_ADDR", "127.0.0.1:9465"),
        ("BRUTOR_CORS_ORIGINS", "https://a.test, https://b.test"),
        ("BRUTOR_TRUSTED_PROXIES", " 10.0.0.0/8, 192.168.1.10 ,"),
        ("JWT_EXPIRES_IN_SECS", "7200"),
        ("BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS", "1209600"),
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "50"),
        ("BRUTOR_TOOL_PRICE_CEILING_USD", "2500"),
        ("BRUTOR_MCP_TIMEOUT_SECS", "61"),
        ("BRUTOR_GATEWAY_STOP_GRACE_SECS", "300"),
        ("BRUTOR_EMBEDDING_MODEL", "embed-x"),
        ("BRUTOR_JUDGE_MODEL", "judge-x"),
        ("BRUTOR_MEDIA_STORAGE_BACKEND", "S3"),
        ("BRUTOR_MEDIA_BUCKET", "bucket-x"),
        ("BRUTOR_MEDIA_S3_REGION", "eu-north-1"),
        ("AWS_REGION", "us-west-2"),
        ("BRUTOR_MEDIA_S3_ENDPOINT", "http://minio.test:9000"),
        ("BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT", "http://localhost:9000"),
        ("BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED", "false"),
        ("BRUTOR_MEDIA_S3_ACCESS_KEY_ID", "key-id-x"),
        ("BRUTOR_MEDIA_S3_SECRET_ACCESS_KEY", "secret-x"),
        ("BRUTOR_MEDIA_SIGNED_URL_TTL_SECS", "301"),
    ]);
    assert_eq!(c.database_url, "postgresql://a:b@other.test:5432/other");
    assert_eq!(c.redis_url.as_deref(), Some("rediss://other.test:6380/3"));
    assert_eq!(
        c.encryption_key,
        "another-encryption-key-0123456789-0123456789"
    );
    assert_eq!(c.listen_addr, "127.0.0.1:9000");
    // Derived from the listen address when no public URL is given.
    assert_eq!(c.public_url, "http://127.0.0.1:9000");
    assert_eq!(c.metrics_listen_addr, "127.0.0.1:9465");
    assert_eq!(c.cors_origins, ["https://a.test", "https://b.test"]);
    assert_eq!(
        c.trusted_proxies,
        brutor_gateway_core::services::trusted_proxies::TrustedProxies::parse(
            "10.0.0.0/8,192.168.1.10"
        )
        .unwrap()
    );
    assert!(config(&[]).trusted_proxies.is_empty());
    assert_eq!(c.jwt_expires_in, 7200);
    assert_eq!(c.oauth_refresh_token_lifetime_secs, 1_209_600);
    assert_eq!(c.db_pool_size, 50);
    assert_eq!(c.tool_price_ceiling_usd, 2500);
    assert_eq!(c.default_mcp_timeout_secs, 61);
    assert_eq!(c.stop_grace_secs, 300);
    assert_eq!(c.embedding_model.as_deref(), Some("embed-x"));
    assert_eq!(c.judge_model.as_deref(), Some("judge-x"));
    assert_eq!(c.media_storage_backend, "s3");
    assert_eq!(c.media_bucket.as_deref(), Some("bucket-x"));
    assert_eq!(c.media_s3_region, "eu-north-1");
    assert_eq!(
        c.media_s3_endpoint.as_deref(),
        Some("http://minio.test:9000")
    );
    assert_eq!(
        c.media_s3_public_endpoint.as_deref(),
        Some("http://localhost:9000")
    );
    assert!(!c.media_s3_force_path_style);
    assert_eq!(c.media_s3_access_key_id.as_deref(), Some("key-id-x"));
    assert_eq!(c.media_s3_secret_access_key.as_deref(), Some("secret-x"));
    assert_eq!(c.media_signed_url_ttl_secs, 301);

    // The public URL, given.
    let c = config(&[("BRUTOR_GATEWAY_PUBLIC_URL", "https://gateway.test")]);
    assert_eq!(c.public_url, "https://gateway.test");
    // The media region falls back to the SDK's.
    let c = config(&[("AWS_REGION", "us-west-2")]);
    assert_eq!(c.media_s3_region, "us-west-2");
}

#[test]
fn the_demonstration_handlers_are_off_unless_enabled() {
    assert!(!config(&[]).a2a_demo_handlers_enabled);
    assert!(config(&[("BRUTOR_A2A_DEMO_HANDLERS_ENABLED", "true")]).a2a_demo_handlers_enabled);
    assert!(!config(&[("BRUTOR_A2A_DEMO_HANDLERS_ENABLED", "off")]).a2a_demo_handlers_enabled);
}

#[test]
fn the_limits_without_redis_setting_is_read_and_refused_under_its_name() {
    use brutor_gateway_core::services::cache::usage_state::store::WithoutRedis;
    assert_eq!(config(&[]).limits_without_redis, WithoutRedis::Refuse);
    assert_eq!(
        config(&[("BRUTOR_LIMITS_WITHOUT_REDIS", "divide_by_replicas")]).limits_without_redis,
        WithoutRedis::DivideByReplicas
    );
    assert_eq!(
        config(&[("BRUTOR_LIMITS_WITHOUT_REDIS", "refuse")]).limits_without_redis,
        WithoutRedis::Refuse
    );
    for bad in ["memory", "divide", "DIVIDE_BY_REPLICAS", "fail_open"] {
        let r = refusal(&[("BRUTOR_LIMITS_WITHOUT_REDIS", bad)]);
        assert!(r.contains("BRUTOR_LIMITS_WITHOUT_REDIS"), "{bad:?}: {r}");
    }
}

#[test]
fn the_audit_settings_are_read_and_refused_under_their_names() {
    use brutor_gateway_core::services::audit_admission::LossPolicy;
    // Defaults: fail_closed, no spill, 1 GiB, one second.
    let c = config(&[]);
    assert_eq!(c.audit_loss_policy, LossPolicy::FailClosed);
    assert_eq!(c.audit_wal_dir, None);
    assert_eq!(c.audit_wal_max_bytes, 1024 * 1024 * 1024);
    assert_eq!(
        c.audit_admission_wait,
        std::time::Duration::from_millis(1000)
    );
    let c = config(&[
        ("BRUTOR_AUDIT_LOSS_POLICY", "shed"),
        ("BRUTOR_AUDIT_WAL_DIR", "/var/lib/brutor/audit-wal"),
        ("BRUTOR_AUDIT_WAL_MAX_BYTES", "4096"),
        ("BRUTOR_AUDIT_ADMISSION_WAIT_MS", "250"),
    ]);
    assert_eq!(c.audit_loss_policy, LossPolicy::Shed);
    assert_eq!(
        c.audit_wal_dir.as_deref(),
        Some(std::path::Path::new("/var/lib/brutor/audit-wal"))
    );
    assert_eq!(c.audit_wal_max_bytes, 4096);
    assert_eq!(
        c.audit_admission_wait,
        std::time::Duration::from_millis(250)
    );
    // Anything but the two policies is refused, never read as one of them
    // (an empty value is an unset one: the default).
    assert_eq!(
        config(&[("BRUTOR_AUDIT_LOSS_POLICY", "")]).audit_loss_policy,
        LossPolicy::FailClosed
    );
    for bad in ["drop", "FAIL_CLOSED", "fail-closed", "Shed"] {
        let r = refusal(&[("BRUTOR_AUDIT_LOSS_POLICY", bad)]);
        assert!(r.contains("BRUTOR_AUDIT_LOSS_POLICY"), "{bad:?}: {r}");
    }
    for (name, bad) in [
        ("BRUTOR_AUDIT_WAL_MAX_BYTES", "0"),
        ("BRUTOR_AUDIT_WAL_MAX_BYTES", "1GiB"),
        ("BRUTOR_AUDIT_ADMISSION_WAIT_MS", "0"),
        ("BRUTOR_AUDIT_ADMISSION_WAIT_MS", "-1"),
    ] {
        let r = refusal(&[(name, bad)]);
        assert!(r.contains(name), "{name}={bad}: {r}");
    }
}

#[test]
fn the_spool_settings_are_read_and_refused_under_their_names() {
    // Defaults: a million items a list, a day of retries.
    let c = config(&[]);
    assert_eq!(c.spool_max_items, 1_000_000);
    assert_eq!(
        c.usage_dead_letter_ttl,
        std::time::Duration::from_secs(86_400)
    );
    let c = config(&[
        ("BRUTOR_SPOOL_MAX_ITEMS", "5000"),
        ("BRUTOR_USAGE_DEAD_LETTER_TTL_SECS", "600"),
    ]);
    assert_eq!(c.spool_max_items, 5000);
    assert_eq!(c.usage_dead_letter_ttl, std::time::Duration::from_secs(600));
    for (name, bad) in [
        ("BRUTOR_SPOOL_MAX_ITEMS", "0"),
        ("BRUTOR_SPOOL_MAX_ITEMS", "-5"),
        ("BRUTOR_SPOOL_MAX_ITEMS", "1M"),
        ("BRUTOR_USAGE_DEAD_LETTER_TTL_SECS", "0"),
        ("BRUTOR_USAGE_DEAD_LETTER_TTL_SECS", "1d"),
    ] {
        let r = refusal(&[(name, bad)]);
        assert!(r.contains(name), "{name}={bad}: {r}");
    }
}

#[test]
fn each_setting_a_service_reads_changes_under_its_new_name() {
    let e = accepted(&[
        ("BRUTOR_A2A_DELEGATION_MAX_AGE_SECS", "900"),
        ("BRUTOR_AUTONOMY_FALLBACK_FLOOR", "suspended"),
        (
            "BRUTOR_OUTBOUND_ALLOW_HOSTS",
            " MCP.Internal., *.corp.example ,10.20.0.0/16, 127.0.0.1",
        ),
        ("BRUTOR_AUDIT_SIGNING_KEY", SEED),
        (
            "BRUTOR_AUDIT_TRUSTED_KEYS",
            &format!("{AUDIT_PK_1}, {}", AUDIT_PK_2.to_uppercase()),
        ),
        ("BRUTOR_EVIDENCE_SIGNING_KEY", SEED),
        (
            "BRUTOR_EVIDENCE_RETIRED_KEYS",
            &format!("{OTHER}@2026-11-20T09:00:00Z"),
        ),
        ("BRUTOR_DEPLOYMENT_ID", "acme-prod"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES", "2"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_SECS", "30"),
        ("BRUTOR_EVIDENCE_WITNESS_ENABLED", "off"),
        ("BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED", "1"),
        ("BRUTOR_METRICS_ENABLED", "true"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4317"),
        ("OTEL_SERVICE_NAME", "gateway-eu"),
        ("RUST_LOG", "brutor_gateway_core=debug"),
        ("BRUTOR_SKILL_RUNNER_URL", "http://runner.test:8210"),
        (
            "BRUTOR_SKILL_RUNNER_JWT_SECRET",
            "runner-secret-0123456789-0123456789",
        ),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", "45"),
        ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "300"),
    ]);
    assert_eq!(config::check(&e), Ok(()));
    assert_eq!(a2a_delegation::max_age_from(&e), Ok(900));
    assert!(matches!(
        autonomy::fallback_floor_from(&e),
        Ok(Autonomy::Suspended)
    ));
    let policy = OutboundPolicy::from_env(&e);
    assert_eq!(policy.allow_hosts, ["mcp.internal", "*.corp.example"]);
    assert!(policy.check_url("http://127.0.0.1:9/").is_ok());
    assert!(policy.check_url("http://10.20.3.4:9/").is_ok());
    assert!(policy.check_url("http://127.0.0.2:9/").is_err());
    assert!(
        OutboundPolicy::from_env(&accepted(&[]))
            .check_url("http://127.0.0.1:9/")
            .is_err()
    );

    let seed: [u8; 32] = hex::decode(SEED).unwrap().try_into().unwrap();
    assert_eq!(
        audit_chain::signing_key_from(&e)
            .unwrap()
            .unwrap()
            .to_bytes(),
        seed
    );
    assert_eq!(
        audit_chain::trusted_keys_from(&e).unwrap(),
        [AUDIT_PK_1.to_string(), AUDIT_PK_2.to_string()]
    );
    assert_eq!(
        key::signing_key_from(&e).unwrap().unwrap().public_key(),
        brutor_cose::LocalKey::ed25519(&seed).public_key()
    );
    assert_eq!(key::retired_kids_from(&e).unwrap(), [OTHER.to_string()]);
    assert_eq!(key::deployment_id_from(&e), "acme-prod");
    assert_eq!(key::issuer_from(&e), "urn:brutor:deployment:acme-prod");
    assert_eq!(
        key::issuer_from(&accepted(&[("BRUTOR_EVIDENCE_ISSUER", "did:web:gw.test")])),
        "did:web:gw.test"
    );
    assert_eq!(heads::cadence_from(&e), Ok((2, 30)));
    assert!(!e.flag(&env_vars::BRUTOR_EVIDENCE_WITNESS_ENABLED));
    assert!(e.flag(&env_vars::BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED));
    assert!(e.flag(&env_vars::BRUTOR_METRICS_ENABLED));
    assert_eq!(
        e.string(&env_vars::OTEL_EXPORTER_OTLP_ENDPOINT).as_deref(),
        Some("http://collector.test:4317")
    );
    assert_eq!(
        e.string(&env_vars::OTEL_SERVICE_NAME).as_deref(),
        Some("gateway-eu")
    );
    assert_eq!(
        telemetry::log_filter(&e).to_string(),
        "brutor_gateway_core=debug"
    );
    // A filter that does not parse is refused, not replaced by the default.
    let refused = refusal(&[("RUST_LOG", "a=b=c-never-printed")]);
    assert!(refused.contains("RUST_LOG is not valid"), "{refused}");
    assert!(!refused.contains("never-printed"), "{refused}");
    // Unset, it is the default.
    assert_eq!(
        telemetry::log_filter(&accepted(&[])).to_string(),
        "brutor_gateway_core=info,tower_http=info"
    );
}

/// The media store: `BRUTOR_MEDIA_STORAGE_BACKEND` when it is set; unset,
/// the filesystem store when `BRUTOR_MEDIA_FILESYSTEM_DIR` is set and the
/// in-memory one otherwise. The filesystem store without a directory, and a
/// limit of 0, are refused.
#[test]
fn the_media_store_is_the_filesystem_one_when_its_directory_is_set() {
    let c = config(&[]);
    assert_eq!(c.media_storage_backend, "memory");
    assert_eq!(c.media_filesystem_dir, None);
    assert_eq!(c.media_filesystem_max_bytes, 10 * 1024 * 1024 * 1024);

    let c = config(&[("BRUTOR_MEDIA_FILESYSTEM_DIR", "/var/lib/brutor/media")]);
    assert_eq!(c.media_storage_backend, "filesystem");
    assert_eq!(
        c.media_filesystem_dir.as_deref(),
        Some(std::path::Path::new("/var/lib/brutor/media"))
    );

    let c = config(&[
        ("BRUTOR_MEDIA_FILESYSTEM_DIR", "/data/media"),
        ("BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES", "5000000"),
        ("BRUTOR_MEDIA_STORAGE_BACKEND", "filesystem"),
    ]);
    assert_eq!(c.media_storage_backend, "filesystem");
    assert_eq!(c.media_filesystem_max_bytes, 5_000_000);

    // Chosen explicitly, the backend wins over the directory.
    let c = config(&[
        ("BRUTOR_MEDIA_FILESYSTEM_DIR", "/data/media"),
        ("BRUTOR_MEDIA_STORAGE_BACKEND", "s3"),
    ]);
    assert_eq!(c.media_storage_backend, "s3");
    let c = config(&[
        ("BRUTOR_MEDIA_FILESYSTEM_DIR", "/data/media"),
        ("BRUTOR_MEDIA_STORAGE_BACKEND", "memory"),
    ]);
    assert_eq!(c.media_storage_backend, "memory");

    let text = refusal(&[("BRUTOR_MEDIA_STORAGE_BACKEND", "filesystem")]);
    assert!(text.contains("BRUTOR_MEDIA_FILESYSTEM_DIR"), "{text}");
    for bad in ["0", "10GB", "-1", ""] {
        let text = refusal(&[
            ("BRUTOR_MEDIA_FILESYSTEM_DIR", "/data/media"),
            ("BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES", bad),
        ]);
        assert!(
            text.contains("BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES is not valid"),
            "{bad:?}: {text}"
        );
    }
    // Set to nothing is unset, as for every variable of the registry.
    let c = config(&[("BRUTOR_MEDIA_FILESYSTEM_DIR", "")]);
    assert_eq!(c.media_storage_backend, "memory");
}

/// `BRUTOR_LOG_JSON_ENABLED`: off unless set; a value that is not a boolean
/// is refused.
#[test]
fn the_log_format_is_json_only_when_switched_on() {
    assert!(!telemetry::log_json_from(&accepted(&[])));
    assert!(telemetry::log_json_from(&accepted(&[(
        "BRUTOR_LOG_JSON_ENABLED",
        "true"
    )])));
    assert!(!telemetry::log_json_from(&accepted(&[(
        "BRUTOR_LOG_JSON_ENABLED",
        "off"
    )])));
    let text = refusal(&[("BRUTOR_LOG_JSON_ENABLED", "json")]);
    assert!(
        text.contains("BRUTOR_LOG_JSON_ENABLED is not valid"),
        "{text}"
    );
}

/// What the gateway did with each of these before: an unparsable number, 0
/// where 0 cannot work and an unknown word read as the default; a malformed
/// key read as "no key"; a malformed entry of a key list was dropped.
#[test]
fn a_value_the_gateway_cannot_use_is_refused_and_never_replaced_by_a_default() {
    for (name, bad) in [
        // Not numbers.
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "twenty"),
        ("BRUTOR_MCP_TIMEOUT_SECS", "30s"),
        ("BRUTOR_MEDIA_SIGNED_URL_TTL_SECS", "15m"),
        ("BRUTOR_A2A_DELEGATION_MAX_AGE_SECS", "ten"),
        ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "5m"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES", "hundred"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_SECS", "15m"),
        ("JWT_EXPIRES_IN_SECS", "1h"),
        ("BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS", "30d"),
        // Numbers set to nothing.
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", ""),
        // 0 where the gateway cannot work with 0, and out of range.
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "0"),
        ("BRUTOR_MCP_TIMEOUT_SECS", "0"),
        ("BRUTOR_GATEWAY_STOP_GRACE_SECS", "39"),
        ("BRUTOR_GATEWAY_STOP_GRACE_SECS", "3601"),
        ("BRUTOR_A2A_DELEGATION_MAX_AGE_SECS", "0"),
        ("BRUTOR_SKILL_RUNNER_SANDBOX_TIMEOUT_SECS", "0"),
        ("BRUTOR_SKILL_RUNNER_TRUSTED_TIMEOUT_SECS", "0"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_ENTRIES", "0"),
        ("BRUTOR_EVIDENCE_HEAD_CADENCE_SECS", "0"),
        ("JWT_EXPIRES_IN_SECS", "0"),
        ("BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS", "0"),
        ("BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS", "-1"),
        ("BRUTOR_MEDIA_SIGNED_URL_TTL_SECS", "0"),
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "4294967296"),
        ("BRUTOR_TOOL_PRICE_CEILING_USD", "0"),
        ("BRUTOR_TOOL_PRICE_CEILING_USD", "1000000001"),
        ("BRUTOR_TOOL_PRICE_CEILING_USD", "100000.5"),
        // Booleans: only the eight spellings; "set to nothing" is not "off".
        ("BRUTOR_MEDIA_S3_FORCE_PATH_STYLE_ENABLED", "path"),
        ("BRUTOR_EVIDENCE_WITNESS_ENABLED", "disabled"),
        ("BRUTOR_EVIDENCE_PROFILE_AAC_ENABLED", "2"),
        ("BRUTOR_METRICS_ENABLED", "prometheus"),
        // Addresses and URLs.
        ("BRUTOR_TRUSTED_PROXIES", "proxy.internal"),
        ("BRUTOR_TRUSTED_PROXIES", "10.0.0.0/8,*"),
        ("BRUTOR_GATEWAY_LISTEN_ADDR", "8100"),
        ("BRUTOR_METRICS_LISTEN_ADDR", "localhost"),
        ("BRUTOR_GATEWAY_PUBLIC_URL", "gateway.example.com"),
        ("BRUTOR_MEDIA_S3_ENDPOINT", "minio:9000"),
        ("BRUTOR_MEDIA_S3_PUBLIC_ENDPOINT", ""),
        ("BRUTOR_SKILL_RUNNER_URL", "skill-runner"),
        ("DATABASE_URL", "localhost/brutor"),
        ("REDIS_URL", "localhost:6379"),
        // One of a set.
        ("BRUTOR_MEDIA_STORAGE_BACKEND", "gcs"),
        // A token lifetime past what the keyring keeps a key verifying.
        ("JWT_EXPIRES_IN_SECS", "86401"),
        ("BRUTOR_MEDIA_SIGNED_URL_TTL_SECS", "86401"),
        ("BRUTOR_AUTONOMY_FALLBACK_FLOOR", "careful"),
        ("BRUTOR_AUTONOMY_FALLBACK_FLOOR", "Restricted"),
        // The outbound allow-list: a host, *.domain, an address or a range.
        ("BRUTOR_OUTBOUND_ALLOW_HOSTS", "mcp.internal:8080"),
        ("BRUTOR_OUTBOUND_ALLOW_HOSTS", "10.0.0.0/33"),
        ("BRUTOR_OUTBOUND_ALLOW_HOSTS", "http://mcp.internal"),
        ("BRUTOR_OUTBOUND_LIST_LIMITS", "10.0.0.0/33"),
        ("BRUTOR_OUTBOUND_LIST_LIMITS", "*.corp.example:443"),
        ("BRUTOR_OUTBOUND_OWN_SERVICES", "redis://redis:6379"),
        // Keys.
        ("BRUTOR_AUDIT_SIGNING_KEY", "not-a-key"),
        ("BRUTOR_AUDIT_SIGNING_KEY", &SEED[..62]),
        ("BRUTOR_EVIDENCE_SIGNING_KEY", "not-a-key"),
        ("BRUTOR_AUDIT_TRUSTED_KEYS", &format!("{AUDIT_PK_1},typo")),
        // 64 hexadecimal characters that are not a point on the curve (y = 2).
        (
            "BRUTOR_AUDIT_TRUSTED_KEYS",
            "0200000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "BRUTOR_EVIDENCE_RETIRED_KEYS",
            &format!("{}@2026-11-20T09:00:00Z", &OTHER[..60]),
        ),
        // A retired key without the instant it stopped signing would be
        // trusted for a signature dated any time.
        ("BRUTOR_EVIDENCE_RETIRED_KEYS", OTHER),
        (
            "BRUTOR_EVIDENCE_RETIRED_KEYS",
            &format!("{OTHER}@yesterday"),
        ),
        // The secret the gateway's keyring is rooted in.
        (
            "ENCRYPTION_KEY",
            "your-secure-encryption-key-here-at-least-32-characters",
        ),
    ] {
        let text = refusal(&[(name, bad)]);
        assert!(
            text.contains(&format!("{name} is not valid")),
            "{name}={bad:?}: {text}"
        );
        assert!(
            bad.len() < 4 || !text.contains(bad),
            "{name}: the value was printed: {text}"
        );
    }
}

#[test]
fn a_token_lifetime_the_keyring_overlaps_do_not_cover_is_refused() {
    // The keyring keeps a retired key decrypting for the longest lifetime
    // of what it keys, plus a minute: session tokens and signed media links
    // live at most `TOKEN_LIFETIME_MAX_SECS`. A longer setting would let a
    // rotation end live tokens and links early.
    let max = brutor_keyring::purpose::TOKEN_LIFETIME_MAX_SECS;
    let at_max = max.to_string();
    let above = (max + 1).to_string();
    for name in ["JWT_EXPIRES_IN_SECS", "BRUTOR_MEDIA_SIGNED_URL_TTL_SECS"] {
        let text = refusal(&[(name, above.as_str())]);
        assert!(
            text.contains(&format!("{name} is not valid")),
            "{name}={above}: {text}"
        );
        assert!(text.contains("86400"), "{name}: the bound is named: {text}");
    }
    let c = config(&[
        ("JWT_EXPIRES_IN_SECS", at_max.as_str()),
        ("BRUTOR_MEDIA_SIGNED_URL_TTL_SECS", at_max.as_str()),
    ]);
    assert_eq!(c.jwt_expires_in, max);
    assert_eq!(c.media_signed_url_ttl_secs, max as u64);
}

#[test]
fn the_oauth_refresh_token_lifetime_is_at_most_the_grant_maximum() {
    let max = brutor_gateway_core::services::mcp_access_token::MAX_REFRESH_LIFETIME_S;
    let name = "BRUTOR_OAUTH_REFRESH_TOKEN_LIFETIME_SECS";
    let above = (max + 1).to_string();
    let text = refusal(&[(name, above.as_str())]);
    assert!(
        text.contains(&format!("{name} is not valid")),
        "{name}={above}: {text}"
    );
    assert!(
        text.contains(&max.to_string()),
        "the bound is named: {text}"
    );
    let at_max = max.to_string();
    let c = config(&[(name, at_max.as_str())]);
    assert_eq!(c.oauth_refresh_token_lifetime_secs, max);
}

#[test]
fn the_cors_origins_are_required_and_each_entry_must_be_an_origin() {
    let text = refusal(&[("BRUTOR_CORS_ORIGINS", " , ")]);
    assert!(text.contains("BRUTOR_CORS_ORIGINS"), "{text}");
    for bad in [
        "*",
        "https://portal.secret-host.test/",
        "https://*.secret-host.test",
        "portal.secret-host.test",
    ] {
        let text = refusal(&[("BRUTOR_CORS_ORIGINS", bad)]);
        assert!(text.contains("BRUTOR_CORS_ORIGINS"), "{text}");
        assert!(
            !text.contains("secret-host"),
            "the value was printed: {text}"
        );
    }
}

#[test]
fn signed_evidence_is_required_when_the_packages_say_so() {
    // Off (the default): no key is a critical in /health, not a refusal.
    assert_eq!(config::check(&accepted(&[])), Ok(()));
    let text = refusal(&[("BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED", "true")]);
    assert!(
        text.contains("BRUTOR_AUDIT_SIGNING_KEY is not valid"),
        "{text}"
    );
    assert!(
        text.contains("BRUTOR_EVIDENCE_SIGNING_KEY is not valid"),
        "{text}"
    );
    // A seed or a key reference satisfies the audit chain.
    for audit in [
        ("BRUTOR_AUDIT_SIGNING_KEY", SEED),
        (
            "BRUTOR_AUDIT_SIGNING_KEY_REF",
            "arn:aws:kms:eu-west-1:111122223333:key/k",
        ),
    ] {
        let e = accepted(&[
            ("BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED", "true"),
            audit,
            ("BRUTOR_EVIDENCE_SIGNING_KEY", SEED),
        ]);
        assert_eq!(config::check(&e), Ok(()), "{audit:?}");
    }
    // One key signs the chain: a seed and a reference together are refused.
    let text = refusal(&[
        ("BRUTOR_AUDIT_SIGNING_KEY", SEED),
        (
            "BRUTOR_AUDIT_SIGNING_KEY_REF",
            "arn:aws:kms:eu-west-1:1:key/k",
        ),
    ]);
    assert!(
        text.contains("BRUTOR_AUDIT_SIGNING_KEY_REF is not valid"),
        "{text}"
    );
}

#[test]
fn tenant_key_custody_is_sealed_or_backend_or_the_start_is_refused() {
    for raw in ["sealed", "backend", " BACKEND "] {
        let e = accepted(&[("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY", raw)]);
        assert_eq!(config::check(&e), Ok(()), "{raw}");
    }
    assert_eq!(
        key::tenant_custody_from(&accepted(&[])).unwrap(),
        key::TenantCustody::Sealed
    );
    let text = refusal(&[("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY", "kms")]);
    assert!(
        text.contains("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY is not valid"),
        "{text}"
    );
}

#[test]
fn the_evidence_key_may_be_a_key_backend_key() {
    // A seed or a key reference satisfies the evidence requirement.
    for evidence in [
        ("BRUTOR_EVIDENCE_SIGNING_KEY", SEED),
        (
            "BRUTOR_EVIDENCE_SIGNING_KEY_REF",
            "arn:aws:kms:eu-west-1:111122223333:key/e",
        ),
    ] {
        let e = accepted(&[
            ("BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED", "true"),
            ("BRUTOR_AUDIT_SIGNING_KEY", SEED),
            evidence,
        ]);
        assert_eq!(config::check(&e), Ok(()), "{evidence:?}");
    }
    // One key signs the evidence: a seed and a reference together are refused.
    let text = refusal(&[
        ("BRUTOR_EVIDENCE_SIGNING_KEY", SEED),
        (
            "BRUTOR_EVIDENCE_SIGNING_KEY_REF",
            "arn:aws:kms:eu-west-1:1:key/e",
        ),
    ]);
    assert!(
        text.contains("BRUTOR_EVIDENCE_SIGNING_KEY_REF is not valid"),
        "{text}"
    );
    assert!(!text.contains(SEED), "the seed was printed: {text}");
}

#[test]
fn a_missing_required_variable_is_named() {
    // `Env::load` is what the binary calls (tests/env_registry.rs runs it);
    // the configuration asks for each required variable too.
    let empty = Env::from_pairs(&REGISTRY, [] as [(&str, &str); 0]).unwrap();
    let text = AppConfig::from_env(&empty).unwrap_err().to_string();
    for name in ["DATABASE_URL", "ENCRYPTION_KEY", "BRUTOR_CORS_ORIGINS"] {
        assert!(
            text.contains(&format!("{name} is required and is not set")),
            "{text}"
        );
    }
    let required: Vec<&str> = REGISTRY
        .vars
        .iter()
        .filter(|var| var.required)
        .map(|var| var.name)
        .collect();
    assert_eq!(
        required,
        [
            "DATABASE_URL",
            "REDIS_URL",
            "ENCRYPTION_KEY",
            "BRUTOR_CORS_ORIGINS"
        ]
    );
}

/// The token exchange's STS settings and strict trusted proxies: their
/// defaults, their effect, and what refuses the start.
#[test]
fn the_sts_settings_and_strict_trusted_proxies() {
    use brutor_gateway_core::services::token_service::aws_sts::{
        Partition, StsEndpoints, StsLimits,
    };
    let e = accepted(&[]);
    assert_eq!(
        StsEndpoints::from_env(&e).unwrap(),
        StsEndpoints::new(&[Partition::Aws], false)
    );
    assert_eq!(StsLimits::from_env(&e).unwrap(), StsLimits::default());
    assert!(!config(&[]).trusted_proxies.is_strict());

    let e = accepted(&[
        ("BRUTOR_AWS_STS_PARTITIONS", "aws-us-gov, aws"),
        ("BRUTOR_AWS_STS_FIPS_ENABLED", "true"),
        ("BRUTOR_AWS_STS_MAX_IN_FLIGHT", "4"),
        ("BRUTOR_AWS_STS_MAX_QUEUED", "0"),
        ("BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS", "250"),
    ]);
    assert_eq!(
        StsEndpoints::from_env(&e).unwrap(),
        StsEndpoints::new(&[Partition::Aws, Partition::AwsUsGov], true)
    );
    assert_eq!(
        StsLimits::from_env(&e).unwrap(),
        StsLimits {
            max_in_flight: 4,
            max_queued: 0,
            queue_timeout: std::time::Duration::from_millis(250),
        }
    );
    assert!(
        config(&[("BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED", "true")])
            .trusted_proxies
            .is_strict()
    );

    for (name, bad) in [
        ("BRUTOR_AWS_STS_PARTITIONS", "aws,aws-iso"),
        ("BRUTOR_AWS_STS_PARTITIONS", " , "),
        ("BRUTOR_AWS_STS_MAX_IN_FLIGHT", "0"),
        ("BRUTOR_AWS_STS_MAX_QUEUED", "-1"),
        ("BRUTOR_AWS_STS_QUEUE_TIMEOUT_MS", "0"),
        ("BRUTOR_AWS_STS_FIPS_ENABLED", "maybe"),
        ("BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED", "maybe"),
    ] {
        let text = refusal(&[(name, bad)]);
        assert!(text.contains(name), "{name}={bad}: {text}");
    }
    // China has no FIPS endpoint.
    let text = refusal(&[
        ("BRUTOR_AWS_STS_PARTITIONS", "aws-cn"),
        ("BRUTOR_AWS_STS_FIPS_ENABLED", "true"),
    ]);
    assert!(text.contains("BRUTOR_AWS_STS_FIPS_ENABLED"), "{text}");
}

#[test]
fn the_keyring_settings_read_and_an_interval_out_of_range_is_refused() {
    use brutor_gateway_core::services::encryption::maintenance::KeyringConfig;
    use std::time::Duration;
    let c = KeyringConfig::from_env(&accepted(&[])).unwrap();
    assert_eq!(c.reload_every, Duration::from_secs(30));
    assert_eq!(c.reencrypt_every, Duration::from_secs(300));
    let c = KeyringConfig::from_env(&accepted(&[
        ("BRUTOR_KEYRING_RELOAD_SECS", "120"),
        ("BRUTOR_KEYRING_REENCRYPT_SECS", "60"),
    ]))
    .unwrap();
    assert_eq!(c.reload_every, Duration::from_secs(120));
    assert_eq!(c.reencrypt_every, Duration::from_secs(60));
    // The reload interval is at most 120 s: a version is staged 300 s ahead
    // of its activation, which must cover two intervals.
    for (name, value) in [
        ("BRUTOR_KEYRING_RELOAD_SECS", "0"),
        ("BRUTOR_KEYRING_RELOAD_SECS", "121"),
        ("BRUTOR_KEYRING_REENCRYPT_SECS", "0"),
    ] {
        let refused = KeyringConfig::from_env(&accepted(&[(name, value)])).unwrap_err();
        assert!(refused.to_string().contains(name), "{refused}");
    }
}

#[test]
fn the_keyring_backends_are_read_through_the_registry_and_refused_by_rule() {
    use brutor_gateway_core::services::encryption::maintenance::KeyringConfig;
    let c = KeyringConfig::from_env(&accepted(&[])).unwrap();
    assert_eq!(c.backends.active, "local");
    assert!(c.backends.configured().is_empty());
    let c = KeyringConfig::from_env(&accepted(&[
        ("BRUTOR_KEYRING_BACKEND", "vault-transit"),
        ("BRUTOR_KEYRING_VAULT_ADDR", "https://vault.internal:8200"),
        ("BRUTOR_KEYRING_VAULT_TRANSIT_KEY", "brutor-keyring"),
        ("BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE", "brutor"),
        (
            "BRUTOR_KEYRING_AWS_KMS_KEY_ID",
            "arn:aws:kms:eu-west-1:123456789012:alias/brutor",
        ),
        ("BRUTOR_KEYRING_BACKEND_HEALTH_SECS", "30"),
    ]))
    .unwrap();
    assert_eq!(c.backends.active, "vault-transit");
    assert_eq!(c.backends.configured(), vec!["aws-kms", "vault-transit"]);
    // A default of the registry is not "set": the Transit mount's default
    // does not make an unconfigured backend look half-configured.
    assert_eq!(c.backends.vault_transit.unwrap().mount, "transit");
    for (pairs, names) in [
        (
            vec![("BRUTOR_KEYRING_BACKEND", "gcp-kms")],
            "BRUTOR_KEYRING_GCP_KMS_KEY",
        ),
        (
            vec![("BRUTOR_KEYRING_REQUIRE_HSM_ENABLED", "true")],
            "BRUTOR_KEYRING_REQUIRE_HSM_ENABLED",
        ),
        (
            vec![("BRUTOR_KEYRING_AZURE_TENANT_ID", "t")],
            "BRUTOR_KEYRING_AZURE_KEY_ID",
        ),
        (
            vec![("BRUTOR_KEYRING_PKCS11_KEY", "pkcs11:token=t;object=o")],
            "BRUTOR_KEYRING_PKCS11_MODULE",
        ),
    ] {
        let refused = KeyringConfig::from_env(&accepted(&pairs)).unwrap_err();
        assert!(refused.to_string().contains(names), "{refused}");
    }
}

/// BRUTOR_EXTRA_CA_FILE: certificate authorities trusted besides the
/// system's roots. A file that holds no certificate, or none at all, refuses
/// the start; the variable names itself, never the file's content.
#[test]
fn the_extra_ca_file_must_hold_a_certificate() {
    let dir = std::env::temp_dir().join(format!("brutor-extra-ca-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(
        &ca,
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "not a certificate\n").unwrap();
    let ca = ca.to_str().unwrap();

    // With a TLS Redis, and with a plain one: the CA is for every outbound
    // TLS connection, not Redis's only.
    for url in [
        "rediss://core:pw@redis.test:6379/0",
        "redis://redis.test:6379/0",
    ] {
        let c = config(&[("REDIS_URL", url), ("BRUTOR_EXTRA_CA_FILE", ca)]);
        assert!(
            c.extra_ca_pem
                .as_deref()
                .unwrap()
                .starts_with(b"-----BEGIN CERTIFICATE-----")
        );
    }
    assert!(config(&[]).extra_ca_pem.is_none());
    let no_cert = refusal(&[("BRUTOR_EXTRA_CA_FILE", empty.to_str().unwrap())]);
    assert!(
        no_cert.contains("BRUTOR_EXTRA_CA_FILE") && no_cert.contains("certificate"),
        "{no_cert}"
    );
    assert!(
        !no_cert.contains("not a certificate"),
        "the refusal shows the file's content: {no_cert}"
    );
    let missing = refusal(&[(
        "BRUTOR_EXTRA_CA_FILE",
        dir.join("nope.pem").to_str().unwrap(),
    )]);
    assert!(missing.contains("BRUTOR_EXTRA_CA_FILE"), "{missing}");
    std::fs::remove_dir_all(&dir).ok();
}

/// The egress proxy's settings are part of the start: a value none of them
/// could use, and an ambient proxy variable that disagrees with them, refuse
/// it, each by name and never by value; agreeing ones start.
#[test]
fn the_egress_proxy_settings_are_read_and_refused_at_start() {
    use brutor_gateway_core::services::outbound_policy::egress_from;

    let dir = std::env::temp_dir().join(format!("brutor-egress-env-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("credentials");
    std::fs::write(&file, "user:never-printed-password\n").unwrap();
    let file = file.to_str().unwrap();
    let settings = egress_from(&accepted(&[
        ("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp:3128"),
        ("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", file),
        ("BRUTOR_OUTBOUND_NO_PROXY", "models.corp"),
        ("HTTP_PROXY", "http://proxy.corp:3128"),
        ("HTTPS_PROXY", "proxy.corp:3128"),
        ("ALL_PROXY", "http://proxy.corp:3128/"),
        ("http_proxy", "http://PROXY.corp:3128"),
        ("https_proxy", "http://u:p@proxy.corp:3128"),
        ("all_proxy", "http://proxy.corp:3128"),
        ("NO_PROXY", "models.corp"),
        ("no_proxy", " models.corp "),
    ]))
    .unwrap()
    .expect("a proxy");
    assert_eq!(settings.proxy.authority(), "proxy.corp:3128");
    assert!(settings.credentials.is_some() && settings.no_proxy.matches("models.corp"));
    for (name, value) in [
        ("BRUTOR_OUTBOUND_PROXY", "ftp://proxy.corp"),
        ("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", file),
        ("BRUTOR_OUTBOUND_NO_PROXY", "models.corp"),
        ("HTTP_PROXY", "http://never-printed:3128"),
        ("HTTPS_PROXY", "http://never-printed:3128"),
        ("ALL_PROXY", "http://never-printed:3128"),
        ("NO_PROXY", "never-printed"),
        ("http_proxy", "http://never-printed:3128"),
        ("https_proxy", "http://never-printed:3128"),
        ("all_proxy", "http://never-printed:3128"),
        ("no_proxy", "never-printed"),
    ] {
        let refused = refusal(&[(name, value)]);
        assert!(
            refused.contains(&format!("{name} is not valid")),
            "{name}: {refused}"
        );
        assert!(!refused.contains("never-printed"), "{name}: {refused}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// The shared secret is retired: a start that still sets it, or its
/// algorithm, is refused under the name, never with the value.
#[test]
fn the_retired_shared_secret_refuses_the_start() {
    let refused = env_vars::refuse_retired([
        "JWT_SECRET".to_string(),
        "JWT_ALGORITHM".to_string(),
        "PATH".to_string(),
    ])
    .unwrap_err()
    .to_string();
    for name in ["JWT_SECRET", "JWT_ALGORITHM"] {
        assert!(
            refused.contains(&format!("{name} is not valid")),
            "{refused}"
        );
    }
    assert!(!refused.contains("PATH"), "{refused}");
    assert!(env_vars::refuse_retired(["ENCRYPTION_KEY".to_string()]).is_ok());
    for name in ["JWT_SECRET", "JWT_ALGORITHM"] {
        assert!(REGISTRY.find(name).is_none(), "{name} is no longer read");
    }
}

#[test]
fn the_tls_listeners_are_read_and_refused_under_their_names() {
    use brutor_gateway_core::config::tls::ForwardedClientCert;
    // Unset: no TLS listener, the default limits, forwarded certificates off.
    let plain = config(&[]);
    assert!(plain.tls.mtls.is_none() && plain.tls.proxy.is_none());
    assert_eq!(plain.tls.forwarded_client_cert, ForwardedClientCert::Off);
    assert_eq!(
        plain.tls.limits,
        brutor_gateway_core::mtls::HandshakeLimits::DEFAULT
    );

    // Each limit changes the configuration under its name.
    let tuned = config(&[
        ("BRUTOR_GATEWAY_MTLS_HANDSHAKE_TIMEOUT_MS", "15000"),
        ("BRUTOR_GATEWAY_MTLS_MAX_HANDSHAKES_IN_FLIGHT", "1024"),
        ("BRUTOR_GATEWAY_MTLS_MAX_CONNECTIONS", "20000"),
        ("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_CERTIFICATES", "4"),
        ("BRUTOR_GATEWAY_MTLS_MAX_CERTIFICATE_BYTES", "8192"),
        ("BRUTOR_GATEWAY_MTLS_MAX_CHAIN_BYTES", "32768"),
    ]);
    let limits = tuned.tls.limits;
    assert_eq!(
        limits.handshake_timeout,
        std::time::Duration::from_millis(15_000)
    );
    assert_eq!(
        (
            limits.max_handshakes_in_flight,
            limits.max_connections,
            limits.max_chain_certificates,
            limits.max_certificate_bytes,
            limits.max_chain_bytes
        ),
        (1024, 20_000, 4, 8192, 32_768)
    );

    // A listener's files without its address, a proxy variable without
    // its address, an ALB mode, a self-test variable with the mode off: each
    // refused under its name.
    for (name, value) in [
        ("BRUTOR_GATEWAY_MTLS_CERT_FILE", "/run/never-printed.pem"),
        ("BRUTOR_GATEWAY_MTLS_KEY_FILE", "/run/never-printed_key.pem"),
        (
            "BRUTOR_GATEWAY_MTLS_PUBLIC_URL",
            "https://never-printed.example:8443",
        ),
        ("BRUTOR_GATEWAY_PROXY_CERT_FILE", "/run/never-printed.pem"),
        (
            "BRUTOR_GATEWAY_PROXY_KEY_FILE",
            "/run/never-printed_key.pem",
        ),
        (
            "BRUTOR_GATEWAY_PROXY_CLIENT_CA_FILE",
            "/run/never-printed-ca.pem",
        ),
        (
            "BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE",
            "/run/never-printed-pins.txt",
        ),
        ("BRUTOR_FORWARDED_CLIENT_CERT", "aws_alb"),
        (
            "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL",
            "https://never-printed.example",
        ),
        (
            "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE",
            "/run/never-printed.pem",
        ),
        (
            "BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_KEY_FILE",
            "/run/never-printed_key.pem",
        ),
    ] {
        let text = refusal(&[(name, value)]);
        assert!(
            text.contains(&format!("{name} is not valid")),
            "{name}: {text}"
        );
        assert!(
            !text.contains("never-printed") && !text.contains("aws_alb"),
            "{name}: {text}"
        );
    }
    // The listen addresses without their files, and envoy without the proxy
    // listener.
    let text = refusal(&[("BRUTOR_GATEWAY_MTLS_LISTEN_ADDR", "127.0.0.1:8443")]);
    assert!(
        text.contains("BRUTOR_GATEWAY_MTLS_CERT_FILE is not valid"),
        "{text}"
    );
    let text = refusal(&[("BRUTOR_GATEWAY_PROXY_LISTEN_ADDR", "127.0.0.1:8445")]);
    assert!(
        text.contains("BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE is not valid"),
        "{text}"
    );
    let text = refusal(&[("BRUTOR_FORWARDED_CLIENT_CERT", "envoy")]);
    assert!(
        text.contains("BRUTOR_FORWARDED_CLIENT_CERT is not valid"),
        "{text}"
    );
    let text = refusal(&[("BRUTOR_GATEWAY_MTLS_LISTEN_ADDR", "not an address")]);
    assert!(text.contains("BRUTOR_GATEWAY_MTLS_LISTEN_ADDR"), "{text}");
}

/// The network classification's files are read, and more than two
/// databases refuse the start, under the name and never with a path.
#[test]
fn the_network_classification_files_are_read_and_more_than_two_databases_refuse_the_start() {
    use brutor_gateway_core::services::source_network::Settings;
    assert_eq!(config(&[]).network_classification, Settings::default());
    let read = config(&[
        (
            "BRUTOR_CLOUD_IP_RANGES_DIR",
            "/var/lib/brutor/cloud-ip-ranges",
        ),
        (
            "BRUTOR_IP_INTEL_MMDB_PATH",
            "/srv/GeoLite2-ASN.mmdb,/srv/GeoLite2-Country.mmdb",
        ),
    ])
    .network_classification;
    assert_eq!(
        read.ranges_dir.as_deref(),
        Some(std::path::Path::new("/var/lib/brutor/cloud-ip-ranges"))
    );
    assert_eq!(read.mmdb_paths.len(), 2);
    let refused = refusal(&[(
        "BRUTOR_IP_INTEL_MMDB_PATH",
        "/srv/a.mmdb,/srv/b.mmdb,/srv/c.mmdb",
    )]);
    assert!(refused.contains("BRUTOR_IP_INTEL_MMDB_PATH"), "{refused}");
    assert!(refused.contains("at most two"), "{refused}");
    assert!(
        !refused.contains("/srv/"),
        "a path in the refusal: {refused}"
    );
    // Found with every other problem, not instead of it.
    let both = refusal(&[
        ("BRUTOR_IP_INTEL_MMDB_PATH", "/a,/b,/c"),
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "0"),
    ]);
    assert!(
        both.contains("BRUTOR_IP_INTEL_MMDB_PATH") && both.contains("BRUTOR_GATEWAY_DB_POOL_SIZE"),
        "{both}"
    );
}

/// The mTLS listener's partner forward: unset, none; set, the URL and the
/// platform service key, each refused by name and never by value: a URL the
/// forward cannot use, a URL without the key, a placeholder key.
#[test]
fn the_partner_forward_is_read_and_refused_under_its_names() {
    use brutor_gateway_core::services::integration_forward::ForwardSettings;
    let key = "brutor_sk_never-printed-0123456789abcdef0123456789";
    assert_eq!(config(&[]).integration_forward, None);
    // The key alone configures nothing.
    assert_eq!(
        config(&[("BRUTOR_GATEWAY_SERVICE_API_KEY", key)]).integration_forward,
        None
    );
    let read = config(&[
        (
            "BRUTOR_CONTROL_PLANE_INTERNAL_URL",
            "http://control-plane:5050/",
        ),
        ("BRUTOR_GATEWAY_SERVICE_API_KEY", key),
    ])
    .integration_forward
    .expect("a forward");
    assert_eq!(
        read,
        ForwardSettings::new("http://control-plane:5050", key).unwrap()
    );
    assert_eq!(read.base_url, "http://control-plane:5050");
    assert!(!format!("{read:?}").contains(key), "the key was printed");

    let without_key = refusal(&[("BRUTOR_CONTROL_PLANE_INTERNAL_URL", "http://cp:5050")]);
    assert!(
        without_key.contains("BRUTOR_GATEWAY_SERVICE_API_KEY is not valid"),
        "{without_key}"
    );
    for (url, why) in [
        ("http://user:never-printed@cp:5050", "a user in the URL"),
        ("http://cp:5050/?never-printed=1", "a query"),
        ("ftp://cp.never-printed", "a scheme the forward cannot use"),
    ] {
        let refused = refusal(&[
            ("BRUTOR_CONTROL_PLANE_INTERNAL_URL", url),
            ("BRUTOR_GATEWAY_SERVICE_API_KEY", key),
        ]);
        assert!(
            refused.contains("BRUTOR_CONTROL_PLANE_INTERNAL_URL is not valid"),
            "{why}: {refused}"
        );
        assert!(!refused.contains("never-printed"), "{why}: {refused}");
    }
    for placeholder in [
        "short-never-printed",
        "change-this-never-printed-0123456789abcdef",
    ] {
        let refused = refusal(&[
            ("BRUTOR_CONTROL_PLANE_INTERNAL_URL", "http://cp:5050"),
            ("BRUTOR_GATEWAY_SERVICE_API_KEY", placeholder),
        ]);
        assert!(
            refused.contains("BRUTOR_GATEWAY_SERVICE_API_KEY is not valid"),
            "{refused}"
        );
        assert!(!refused.contains("never-printed"), "{refused}");
    }
    // Both wrong: both named, in one refusal.
    let both = refusal(&[
        ("BRUTOR_CONTROL_PLANE_INTERNAL_URL", "http://u:p@cp:5050"),
        (
            "BRUTOR_GATEWAY_SERVICE_API_KEY",
            "brutor_sk_never-printed-0123456789abcdef0123456789",
        ),
        ("BRUTOR_GATEWAY_DB_POOL_SIZE", "0"),
    ]);
    assert!(
        both.contains("BRUTOR_CONTROL_PLANE_INTERNAL_URL")
            && both.contains("BRUTOR_GATEWAY_DB_POOL_SIZE"),
        "{both}"
    );
}

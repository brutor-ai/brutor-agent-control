// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The keyring at run time: where it comes from, how a rotation reaches a
//! running gateway, and the background re-encryption of the columns the
//! gateway writes.
//!
//! * **Source.** The key table `keyring_versions`, which the Control Plane
//!   writes (its rotation API) and every component of the installation
//!   reads: one row per key version, its state and its root as a key
//!   backend wrapped it. No row: the bootstrap version derived from
//!   `ENCRYPTION_KEY`. Rows that do not load (a root that does not unwrap,
//!   rows that break a rule of the keyring) stop the start. Nothing falls
//!   back to the bootstrap version.
//! * **Rotation.** The rows are read again every `BRUTOR_KEYRING_RELOAD_SECS`
//!   (at most 120 s). Changed rows are loaded and installed only if they
//!   keep every version that may still protect data; otherwise the running
//!   keyring stays and the refusal is audited. A staged version becomes the
//!   encrypting one at its activation time, in every component at once;
//!   the Control Plane stages it at least 300 s ahead, more than two
//!   reload intervals.
//! * **Backends.** A version's root is wrapped by a key backend: the local
//!   one (derived from `ENCRYPTION_KEY`) or a provider backend the
//!   installation configured (`BRUTOR_KEYRING_BACKEND` and its variables:
//!   AWS KMS, Google Cloud KMS, Azure Key Vault, Vault Transit, PKCS#11;
//!   `brutor_keyring::providers`). A configuration that does not read, or a
//!   configured backend that does not answer at start (or whose key is not
//!   in an HSM under `BRUTOR_KEYRING_REQUIRE_HSM_ENABLED`), stops the start. Each
//!   backend is checked again every `BRUTOR_KEYRING_BACKEND_HEALTH_SECS`;
//!   the result is in `/health` and the `brutor_keyring_backend_healthy`
//!   gauge. A backend that is down stops a reload that needs it, never a
//!   request.
//! * **Re-encryption.** Every `BRUTOR_KEYRING_REENCRYPT_SECS`, one process
//!   of the installation at a time (a Postgres advisory lock the Control
//!   Plane's re-encryption job takes too), a pass moves every value of the
//!   gateway's own sealed columns that is not under the encrypting version
//!   to it, compare-and-set, and reports what is left per key id (the
//!   `brutor_keyring_values_remaining` gauge).

use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use brutor_keyring::BackendHealth;
use brutor_keyring::providers::{self, ConfiguredBackends};

use brutor_keyring::reencrypt::{
    self, CiphertextStore, PassReport, Rewrapper, StoreError, StoredValue,
};
use brutor_keyring::table::{self, TableRow};
use brutor_keyring::{
    Backends, KeyAuditSink, KeyEvent, Keyring, KeyringError, LocalBackend, TracingSink,
};
use sqlx::PgPool;

use super::{EncryptionError, EncryptionService, Purpose};
use crate::env_registry::{Env, EnvError};
use crate::env_vars;

/// The values of one pass page.
const PAGE_SIZE: usize = 200;
/// The advisory lock that keeps re-encryption passes on one process of the
/// installation at a time, the Control Plane's job included (the passes are
/// safe in parallel; this saves the duplicate work).
pub const REENCRYPT_LOCK: &str = "brutor.keyring.reencrypt";
/// The longest reload interval: the Control Plane stages a version at least
/// 300 s ahead of its activation, which must cover two intervals.
pub const MAX_RELOAD_SECS: u64 = 120;
/// Where the keyring is read from, in events.
pub const SOURCE: &str = "keyring_versions";

/// Key events of the gateway: the structured audit log (`brutor::key_audit`)
/// and a counter per event.
#[derive(Debug, Default, Clone, Copy)]
pub struct GatewayKeySink;

impl KeyAuditSink for GatewayKeySink {
    fn record(&self, event: &KeyEvent) {
        TracingSink.record(event);
        metrics::counter!("brutor_keyring_events_total", "event" => event.name()).increment(1);
    }
}

/// How often the keyring is maintained, and its key backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringConfig {
    /// How often the key table is read again.
    pub reload_every: Duration,
    /// How often a re-encryption pass runs.
    pub reencrypt_every: Duration,
    /// The key backends (`BRUTOR_KEYRING_BACKEND` and the provider
    /// variables).
    pub backends: providers::Settings,
}

/// Why the keyring's configuration is refused.
#[derive(Debug, thiserror::Error)]
pub enum KeyringConfigError {
    #[error("{0}")]
    Env(#[from] EnvError),
    #[error("the keyring's key backends: {0}")]
    Backends(#[from] providers::ConfigError),
}

impl KeyringConfig {
    /// The configuration from the environment.
    pub fn from_env(env: &Env) -> Result<Self, KeyringConfigError> {
        let reload: u64 = env_vars::positive_at_most(
            env,
            &env_vars::BRUTOR_KEYRING_RELOAD_SECS,
            MAX_RELOAD_SECS,
        )?;
        let reencrypt: u64 = env_vars::positive(env, &env_vars::BRUTOR_KEYRING_REENCRYPT_SECS)?;
        Ok(Self {
            reload_every: Duration::from_secs(reload),
            reencrypt_every: Duration::from_secs(reencrypt),
            backends: backend_settings(env)?,
        })
    }
}

/// The key backends' settings, through the registry: only a variable the
/// environment sets is handed over (the defaults are the crate's own).
pub fn backend_settings(env: &Env) -> Result<providers::Settings, providers::ConfigError> {
    providers::Settings::read(&|name: &str| {
        let var = BACKEND_VARS.iter().copied().find(|v| v.name == name)?;
        if env.is_set(var) {
            env.string(var)
        } else {
            None
        }
    })
}

/// The registry's definition of every variable the crate's reader reads
/// (`providers::ENV_NAMES`, in its order).
const BACKEND_VARS: &[&crate::env_registry::EnvVar] = &[
    &env_vars::BRUTOR_KEYRING_BACKEND,
    &env_vars::BRUTOR_KEYRING_REQUIRE_HSM_ENABLED,
    &env_vars::BRUTOR_KEYRING_BACKEND_HEALTH_SECS,
    &env_vars::BRUTOR_KEYRING_AWS_KMS_KEY_ID,
    &env_vars::BRUTOR_KEYRING_AWS_KMS_REGION,
    &env_vars::BRUTOR_KEYRING_AWS_KMS_ENDPOINT,
    &env_vars::BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS,
    &env_vars::BRUTOR_KEYRING_GCP_KMS_KEY,
    &env_vars::BRUTOR_KEYRING_GCP_KMS_ENDPOINT,
    &env_vars::BRUTOR_KEYRING_GCP_CREDENTIALS_FILE,
    &env_vars::BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS,
    &env_vars::BRUTOR_KEYRING_AZURE_KEY_ID,
    &env_vars::BRUTOR_KEYRING_AZURE_TENANT_ID,
    &env_vars::BRUTOR_KEYRING_AZURE_CLIENT_ID,
    &env_vars::BRUTOR_KEYRING_AZURE_CLIENT_SECRET,
    &env_vars::BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE,
    &env_vars::BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE,
    &env_vars::BRUTOR_KEYRING_AZURE_AUTHORITY_HOST,
    &env_vars::BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS,
    &env_vars::IDENTITY_ENDPOINT,
    &env_vars::IDENTITY_HEADER,
    &env_vars::BRUTOR_KEYRING_VAULT_ADDR,
    &env_vars::BRUTOR_KEYRING_VAULT_NAMESPACE,
    &env_vars::BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT,
    &env_vars::BRUTOR_KEYRING_VAULT_TRANSIT_KEY,
    &env_vars::BRUTOR_KEYRING_VAULT_TOKEN,
    &env_vars::BRUTOR_KEYRING_VAULT_TOKEN_FILE,
    &env_vars::BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID,
    &env_vars::BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE,
    &env_vars::BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE,
    &env_vars::BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE,
    &env_vars::BRUTOR_KEYRING_VAULT_AUTH_MOUNT,
    &env_vars::BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS,
    &env_vars::BRUTOR_KEYRING_PKCS11_MODULE,
    &env_vars::BRUTOR_KEYRING_PKCS11_KEY,
    &env_vars::BRUTOR_KEYRING_PKCS11_PIN,
    &env_vars::BRUTOR_KEYRING_PKCS11_PIN_FILE,
    &env_vars::BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS,
];

/// The provider backends of this process, connected and checked at start.
static CONFIGURED: OnceLock<ConfiguredBackends> = OnceLock::new();
/// Each provider backend's last health check.
static HEALTH: RwLock<Vec<BackendHealth>> = RwLock::new(Vec::new());

/// Connect the configured backends and check them: a backend that does not
/// answer, whose key is not fit, or (under `BRUTOR_KEYRING_REQUIRE_HSM_ENABLED`)
/// not in an HSM, is an error and the gateway does not start.
pub async fn connect_backends(settings: providers::Settings) -> Result<(), KeyringError> {
    if CONFIGURED.get().is_some() {
        return Ok(());
    }
    let connect = providers::Connect {
        extra_roots_pem: crate::services::extra_ca::pem().map(<[u8]>::to_vec),
    };
    let configured = ConfiguredBackends::connect(settings, &connect)
        .await
        .map_err(|e| KeyringError::Invalid(format!("the keyring's key backends: {e}")))?;
    let results = configured.check_at_start().await.map_err(|e| {
        KeyringError::Invalid(format!("the keyring's key backends refuse the start: {e}"))
    })?;
    for h in &results {
        tracing::info!(backend = %h.backend, protection = h.protection.as_str(), detail = %h.detail, "keyring: key backend checked");
    }
    publish_health(results);
    tracing::info!(
        active = configured.active(),
        "keyring: key backends connected"
    );
    let _ = CONFIGURED.set(configured);
    Ok(())
}

/// The provider backends' last health checks (none: the local backend only).
pub fn backend_health() -> Vec<BackendHealth> {
    match HEALTH.read() {
        Ok(h) => h.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

/// The active provider backend, which holds the signing keys components
/// name by reference. `None` with the local backend only: it holds no
/// signing keys.
pub fn signing_backend() -> Option<Arc<dyn brutor_keyring::KeyBackend>> {
    let configured = CONFIGURED.get()?;
    configured
        .providers()
        .iter()
        .find(|b| b.name() == configured.active())
        .cloned()
}

/// The active backend (`local` when none was configured).
pub fn active_backend() -> String {
    CONFIGURED
        .get()
        .map(|c| c.active().to_owned())
        .unwrap_or_else(|| providers::LOCAL.to_owned())
}

fn publish_health(results: Vec<BackendHealth>) {
    for h in &results {
        metrics::gauge!("brutor_keyring_backend_healthy", "backend" => h.backend.clone(), "protection" => h.protection.as_str())
            .set(if h.healthy { 1.0 } else { 0.0 });
        if !h.healthy {
            tracing::warn!(backend = %h.backend, detail = %h.detail, "keyring: a key backend is unhealthy");
        }
    }
    match HEALTH.write() {
        Ok(mut slot) => *slot = results,
        Err(p) => *p.into_inner() = results,
    }
}

/// The backends this gateway can unwrap a version's root with: the local
/// backend of `master` and every configured provider.
fn backends(master: &str) -> Result<Backends, KeyringError> {
    let local: Arc<dyn brutor_keyring::KeyBackend> =
        Arc::new(LocalBackend::new(master.as_bytes())?);
    Ok(match CONFIGURED.get() {
        Some(configured) => configured.backends(local),
        None => Backends::new().with(local),
    })
}

/// One row of the key table, as fetched.
type FetchedRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    Option<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    i64,
    Option<i64>,
    Option<i64>,
);

/// The rows of the key table, oldest first.
pub async fn read_rows(pool: &PgPool) -> Result<Vec<TableRow>, KeyringError> {
    let rows: Vec<FetchedRow> = sqlx::query_as(table::SELECT)
        .fetch_all(pool)
        .await
        .map_err(|e| KeyringError::Invalid(format!("the key table does not read: {e}")))?;
    Ok(rows
        .into_iter()
        .map(
            |(
                kid,
                state,
                origin,
                backend,
                key_ref,
                wrapped_root,
                salt,
                check_value,
                created_at,
                activate_at,
                retired_at,
            )| {
                TableRow {
                    kid,
                    state,
                    origin,
                    backend,
                    key_ref,
                    wrapped_root,
                    salt,
                    check_value,
                    created_at,
                    activate_at,
                    retired_at,
                }
            },
        )
        .collect())
}

/// Load the keyring of the key table: the bootstrap version for no rows.
pub async fn load_table(
    pool: &PgPool,
    master: &str,
    sink: &dyn KeyAuditSink,
) -> Result<(Keyring, [u8; 32]), KeyringError> {
    let loaded = async {
        let rows = read_rows(pool).await?;
        let ring = match table::document_of(&rows)? {
            None => Keyring::bootstrap(&LocalBackend::new(master.as_bytes())?)?,
            Some(doc) => Keyring::load(&doc, &backends(master)?, SOURCE, sink).await?,
        };
        Ok::<_, KeyringError>((ring, table::digest(&rows)))
    }
    .await;
    if let Err(e) = &loaded {
        sink.record(&KeyEvent::KeyringLoadFailed {
            source: SOURCE.into(),
            reason: e.to_string(),
        });
    }
    loaded
}

/// At startup: install the keyring of the key table into `encryption`.
/// Before anything was sealed with the service it replaces the bootstrap
/// keyring unchecked; after, only a change that keeps every key is
/// installed. Rows that do not load are an error: the gateway does not
/// start. Returns the digest of the rows installed.
pub async fn install_configured(
    encryption: &EncryptionService,
    master: &str,
    pool: &PgPool,
) -> Result<[u8; 32], KeyringError> {
    let settings = backend_settings(&env_vars::process())
        .map_err(|e| KeyringError::Invalid(format!("the keyring's key backends: {e}")))?;
    connect_backends(settings).await?;
    // A component's signing key on a backend (the audit chain's, the
    // evidence key) is checked here, once the backends answer: a key that
    // does not sign refuses the start.
    crate::services::audit_chain::install_configured_signer(signing_backend())
        .await
        .map_err(KeyringError::Invalid)?;
    crate::services::evidence::key::install_configured_signer(signing_backend())
        .await
        .map_err(KeyringError::Invalid)?;
    crate::services::evidence::key::check_distinct_from_audit().map_err(KeyringError::Invalid)?;
    // The tenants' own evidence keys: backend custody needs a backend that
    // creates keys (else the start is refused); every tenant's own active
    // key is resolved afresh (a backend key connected and probed), and
    // retired created keys not yet disabled are disabled. A tenant whose key
    // does not sign has its governed calls refused and its key retried in
    // the background; it never refuses the start.
    {
        use crate::services::evidence::key as evidence_key;
        let tenant_keys = evidence_key::TenantKeys::process()
            .map_err(|e| KeyringError::Invalid(e.to_string()))?;
        evidence_key::check_tenant_custody(tenant_keys.custody, tenant_keys.backend.as_ref())
            .map_err(KeyringError::Invalid)?;
        if evidence_key::is_enabled() {
            let probe = evidence_key::probe_tenant_keys(pool, tenant_keys.backend.clone())
                .await
                .map_err(|e| KeyringError::Invalid(format!("the tenant evidence keys: {e}")))?;
            tracing::info!(
                target = "brutor::evidence",
                usable = probe.usable,
                unusable = probe.unusable,
                disabled = probe.disabled,
                "evidence: the tenants' backend keys were probed",
            );
        }
    }
    let handle = encryption.keyring();
    let (ring, digest) = load_table(pool, master, handle.sink().as_ref()).await?;
    let now = brutor_keyring::now();
    if encryption.was_used() {
        handle.install(ring, now)?;
    } else {
        handle.replace_initial(ring, now);
    }
    tracing::info!(
        kid = %handle.current().encrypting_kid(now),
        "keyring: loaded from the key table"
    );
    Ok(digest)
}

/// [`reload`] when the rows changed since `last` (a digest the caller
/// keeps): unchanged rows are not loaded again, so a key backend is not
/// called on every interval.
pub async fn reload_if_changed(
    encryption: &EncryptionService,
    master: &str,
    pool: &PgPool,
    last: &mut Option<[u8; 32]>,
) -> Result<(), KeyringError> {
    let rows = read_rows(pool).await.inspect_err(|e| {
        encryption
            .keyring()
            .sink()
            .record(&KeyEvent::KeyringLoadFailed {
                source: SOURCE.into(),
                reason: e.to_string(),
            })
    })?;
    if *last == Some(table::digest(&rows)) {
        encryption.keyring().observe(brutor_keyring::now());
        return Ok(());
    }
    *last = Some(reload(encryption, master, pool).await?);
    Ok(())
}

/// One reload: read the key table again and install its keyring if it keeps
/// every key that may still protect data. Rows that do not load, or are
/// refused, leave the running keyring as it is.
pub async fn reload(
    encryption: &EncryptionService,
    master: &str,
    pool: &PgPool,
) -> Result<[u8; 32], KeyringError> {
    let handle = encryption.keyring();
    let (ring, digest) = load_table(pool, master, handle.sink().as_ref()).await?;
    let now = brutor_keyring::now();
    handle.install(ring, now)?;
    handle.observe(now);
    publish_status(encryption);
    Ok(digest)
}

fn publish_status(encryption: &EncryptionService) {
    let now = brutor_keyring::now();
    for v in encryption.keyring().current().status(now) {
        metrics::gauge!(
            "brutor_keyring_version_info",
            "kid" => v.kid.clone(),
            "state" => v.state.as_str(),
        )
        .set(if v.encrypting { 2.0 } else { 1.0 });
    }
}

// ── re-encryption ───────────────────────────────────────────────────────────

/// A sealed text column of a table, keyed by a text-castable id, each
/// value sealed for its row (table, column, id and, where the row has one,
/// tenant: [`brutor_keyring::row_context`]). Table and column names are this
/// module's constants, never input.
#[derive(Clone, Debug)]
pub struct PgColumn {
    pool: PgPool,
    table: &'static str,
    column: &'static str,
    name: String,
    page_sql: String,
    replace_sql: String,
}

impl PgColumn {
    /// The column `column` of `table`, keyed by `id`, its rows' tenant in
    /// `tenant` (`None` for a table without one; a NULL tenant is a row
    /// without one).
    pub fn new(
        pool: PgPool,
        table: &'static str,
        id: &'static str,
        column: &'static str,
        tenant: Option<&'static str>,
    ) -> Self {
        let tenant_sql = tenant.map_or_else(|| "NULL::text".to_string(), |t| format!("{t}::text"));
        Self {
            pool,
            table,
            column,
            name: format!("{table}.{column}"),
            page_sql: format!(
                "SELECT {id}::text, {column}, {tenant_sql} FROM {table} \
                  WHERE {column} IS NOT NULL AND {column} <> '' \
                    AND ($1::text IS NULL OR {id}::text > $1) \
                  ORDER BY {id}::text LIMIT $2"
            ),
            replace_sql: format!(
                "UPDATE {table} SET {column} = $3 WHERE {id}::text = $1 AND {column} = $2"
            ),
        }
    }

    fn error(&self, e: sqlx::Error) -> StoreError {
        StoreError {
            store: self.name.clone(),
            reason: e.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl CiphertextStore for PgColumn {
    fn name(&self) -> &str {
        &self.name
    }

    async fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredValue>, StoreError> {
        // The text is built from constants only; every value is bound.
        let rows: Vec<(String, String, Option<String>)> =
            sqlx::query_as(sqlx::AssertSqlSafe(&*self.page_sql))
                .bind(after)
                .bind(limit as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| self.error(e))?;
        Ok(rows
            .into_iter()
            .map(|(id, value, tenant)| StoredValue {
                context: brutor_keyring::row_context(
                    self.table,
                    self.column,
                    &id,
                    tenant.as_deref(),
                ),
                id,
                value,
            })
            .collect())
    }

    async fn replace(&self, id: &str, expected: &str, next: &str) -> Result<bool, StoreError> {
        // The text is built from constants only; every value is bound.
        let done = sqlx::query(sqlx::AssertSqlSafe(&*self.replace_sql))
            .bind(id)
            .bind(expected)
            .bind(next)
            .execute(&self.pool)
            .await
            .map_err(|e| self.error(e))?;
        Ok(done.rows_affected() == 1)
    }
}

/// The sealed columns the Community gateway writes (purpose `at-rest`, each
/// value bound to its row): the evidence signing seeds and the client secrets of the
/// client-ID-metadata bridge. An extension adds its own to the list it
/// hands [`spawn`].
pub fn community_columns(pool: &PgPool) -> Vec<Arc<dyn CiphertextStore>> {
    vec![
        Arc::new(PgColumn::new(
            pool.clone(),
            "evidence_signing_keys",
            "kid",
            "encrypted_seed",
            Some("tenant_id"),
        )),
        Arc::new(PgColumn::new(
            pool.clone(),
            "oauth_cimd_clients",
            "id",
            "idp_client_secret_encrypted",
            Some("tenant_id"),
        )),
        // The service token the gateway holds for an MCP server.
        Arc::new(PgColumn::new(
            pool.clone(),
            "mcp_service_tokens",
            "mcp_server_id",
            "encrypted_access_token",
            Some("tenant_id"),
        )),
    ]
}

/// Re-encrypts the gateway's `at-rest` values.
struct AtRest<'a>(&'a EncryptionService);

impl Rewrapper for AtRest<'_> {
    fn key_id(&self, value: &str) -> Option<String> {
        EncryptionService::key_id(value)
    }

    fn is_current(&self, value: &str) -> bool {
        self.0.is_current(value)
    }

    fn rewrap(&self, value: &str, context: &[u8]) -> Result<String, KeyringError> {
        self.0
            .rewrap(Purpose::AtRest, context, value)
            .map_err(|e| match e {
                EncryptionError::DecryptionFailed(why) | EncryptionError::EncryptionFailed(why) => {
                    KeyringError::Refused(why)
                }
                other => KeyringError::Refused(other.to_string()),
            })
    }
}

/// One pass over each of `stores`. Reports, per store, what it did and
/// what is left by key id.
pub async fn reencrypt_once(
    encryption: &EncryptionService,
    stores: &[Arc<dyn CiphertextStore>],
) -> Vec<Result<PassReport, StoreError>> {
    let mut reports = Vec::with_capacity(stores.len());
    let sink = encryption.keyring().sink().clone();
    for store in stores {
        let report = reencrypt::run_pass(
            store.as_ref(),
            &AtRest(encryption),
            PAGE_SIZE,
            sink.as_ref(),
        )
        .await;
        if let Ok(r) = &report {
            publish_remaining(r);
        }
        reports.push(report);
    }
    reports
}

/// Set the `brutor_keyring_values_remaining` gauge of a store: the counts
/// of this pass, and zero for every key id an earlier pass reported and
/// this one did not.
fn publish_remaining(report: &PassReport) {
    use std::collections::BTreeSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<BTreeSet<(String, String)>>> = OnceLock::new();
    let Ok(mut seen) = SEEN.get_or_init(Default::default).lock() else {
        return;
    };
    for (store, kid) in seen.iter().filter(|(s, _)| *s == report.store) {
        if !report.remaining.contains_key(kid) {
            metrics::gauge!("brutor_keyring_values_remaining", "store" => store.clone(), "kid" => kid.clone()).set(0.0);
        }
    }
    for (kid, n) in &report.remaining {
        metrics::gauge!("brutor_keyring_values_remaining", "store" => report.store.clone(), "kid" => kid.clone())
            .set(*n as f64);
        seen.insert((report.store.clone(), kid.clone()));
    }
}

/// One line for a run of the re-encryption passes over every store: at
/// `info`, at `warn` when a store's pass stopped (each also has its own
/// warning). A store's own line (`reencryption_pass` on
/// `brutor::key_audit`) is at `debug` unless it did or left something
/// ([`KeyEvent::level`]), so a run with nothing to do is this one line.
pub fn log_pass_summary(reports: &[Result<PassReport, StoreError>], elapsed: Duration) {
    let done: Vec<&PassReport> = reports.iter().filter_map(|r| r.as_ref().ok()).collect();
    let stores = reports.len();
    let stopped = stores - done.len();
    let scanned: u64 = done.iter().map(|r| r.scanned).sum();
    let rewrapped: u64 = done.iter().map(|r| r.rewrapped).sum();
    let failed: u64 = done.iter().map(|r| r.failed).sum();
    let conflicts: u64 = done.iter().map(|r| r.conflicts).sum();
    let remaining: u64 = done.iter().map(|r| r.remaining_total()).sum();
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    if stopped > 0 {
        tracing::warn!(
            target: "brutor::keyring",
            stores, scanned, rewrapped, failed, conflicts, remaining, stopped, duration_ms,
            "keyring: re-encryption pass"
        );
    } else {
        tracing::info!(
            target: "brutor::keyring",
            stores, scanned, rewrapped, failed, conflicts, remaining, stopped, duration_ms,
            "keyring: re-encryption pass"
        );
    }
}

/// [`reencrypt_once`] under the advisory lock: `None` when another replica
/// holds it.
pub async fn reencrypt_locked(
    pool: &PgPool,
    encryption: &EncryptionService,
    stores: &[Arc<dyn CiphertextStore>],
) -> Result<Option<Vec<Result<PassReport, StoreError>>>, sqlx::Error> {
    // A transaction-scoped lock: a pass that is cancelled or fails drops
    // the transaction and with it the lock.
    let mut lock = pool.begin().await?;
    let (held,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_xact_lock(hashtext($1))")
        .bind(REENCRYPT_LOCK)
        .fetch_one(&mut *lock)
        .await?;
    if !held {
        return Ok(None);
    }
    let reports = reencrypt_once(encryption, stores).await;
    lock.commit().await?;
    Ok(Some(reports))
}

/// The keyring's background tasks: the reload of the key table and the
/// re-encryption passes over `stores`. The first reload reads the rows the
/// start installed; it changes nothing unless they changed since.
pub fn spawn(
    encryption: EncryptionService,
    master: String,
    pool: PgPool,
    config: KeyringConfig,
    stores: Vec<Arc<dyn CiphertextStore>>,
) {
    publish_status(&encryption);
    {
        let encryption = encryption.clone();
        let pool = pool.clone();
        let every = config.reload_every;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last = None;
            tick.tick().await;
            loop {
                tick.tick().await;
                if let Err(e) = reload_if_changed(&encryption, &master, &pool, &mut last).await {
                    metrics::counter!("brutor_keyring_reload_failures_total").increment(1);
                    tracing::warn!(error = %e, "keyring: the key table was not installed; the running keyring stays");
                }
            }
        });
    }
    if let Some(configured) = CONFIGURED.get()
        && !configured.providers().is_empty()
    {
        let every = config.backends.health_every;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                publish_health(configured.check().await);
            }
        });
    }
    let every = config.reencrypt_every;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            encryption.keyring().observe(brutor_keyring::now());
            let started = std::time::Instant::now();
            match reencrypt_locked(&pool, &encryption, &stores).await {
                Ok(Some(reports)) => {
                    for report in &reports {
                        if let Err(e) = report {
                            tracing::warn!(error = %e, "keyring: a re-encryption pass stopped; the next one carries on");
                        }
                    }
                    log_pass_summary(&reports, started.elapsed());
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "keyring: the re-encryption lock could not be taken")
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `tracing` writes while `f` runs, at every level, one line each.
    fn logged(f: impl FnOnce()) -> Vec<String> {
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let text = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    fn report(store: &str, scanned: u64) -> PassReport {
        PassReport {
            store: store.into(),
            scanned,
            ..PassReport::default()
        }
    }

    /// The sink and the summary as a run writes them: each store's event,
    /// then the run's line.
    fn run(reports: &[Result<PassReport, StoreError>]) -> Vec<String> {
        logged(|| {
            for r in reports.iter().flatten() {
                GatewayKeySink.record(&KeyEvent::ReencryptionPass {
                    store: r.store.clone(),
                    scanned: r.scanned,
                    rewrapped: r.rewrapped,
                    conflicts: r.conflicts,
                    failed: r.failed,
                    remaining: r.remaining_total(),
                });
            }
            log_pass_summary(reports, Duration::from_millis(42));
        })
    }

    fn at<'a>(lines: &'a [String], level: &str) -> Vec<&'a String> {
        lines
            .iter()
            .filter(|l| l.split_whitespace().nth(1) == Some(level))
            .collect()
    }

    #[test]
    fn a_run_with_nothing_to_do_is_one_info_line_and_a_debug_line_per_store() {
        let reports = vec![
            Ok(report("evidence_signing_keys.encrypted_seed", 2)),
            Ok(report("oauth_cimd_clients.idp_client_secret_encrypted", 0)),
            Ok(report("mcp_service_tokens.encrypted_access_token", 1)),
        ];
        let lines = run(&reports);
        let info = at(&lines, "INFO");
        assert_eq!(info.len(), 1, "{lines:#?}");
        for part in [
            "keyring: re-encryption pass",
            "stores=3",
            "scanned=3",
            "rewrapped=0",
            "failed=0",
            "conflicts=0",
            "remaining=0",
            "stopped=0",
            "duration_ms=42",
        ] {
            assert!(info[0].contains(part), "{part}: {}", info[0]);
        }
        let debug = at(&lines, "DEBUG");
        assert_eq!(debug.len(), 3, "{lines:#?}");
        assert!(
            debug
                .iter()
                .all(|l| l.contains("brutor::key_audit") && l.contains("reencryption_pass"))
        );
        assert!(at(&lines, "WARN").is_empty(), "{lines:#?}");
    }

    #[test]
    fn a_busy_run_names_each_store_that_did_or_left_something() {
        let mut moved = report("evidence_signing_keys.encrypted_seed", 4);
        moved.rewrapped = 4;
        let mut broken = report("mcp_service_tokens.encrypted_access_token", 3);
        broken.failed = 1;
        broken.conflicts = 1;
        broken.remaining.insert("kr-a".into(), 2);
        let reports = vec![
            Ok(moved),
            Ok(report("oauth_cimd_clients.idp_client_secret_encrypted", 5)),
            Ok(broken),
        ];
        let lines = run(&reports);
        let info = at(&lines, "INFO");
        assert_eq!(info.len(), 2, "{lines:#?}");
        assert!(info[0].contains("evidence_signing_keys.encrypted_seed"));
        assert!(
            info[1].contains("stores=3")
                && info[1].contains("rewrapped=4")
                && info[1].contains("remaining=2")
        );
        let warn = at(&lines, "WARN");
        assert_eq!(warn.len(), 1, "{lines:#?}");
        assert!(warn[0].contains("mcp_service_tokens.encrypted_access_token"));
        assert_eq!(at(&lines, "DEBUG").len(), 1, "{lines:#?}");
    }

    #[test]
    fn a_run_where_a_store_stopped_is_a_warning() {
        let reports = vec![
            Ok(report("evidence_signing_keys.encrypted_seed", 1)),
            Err(StoreError {
                store: "mcp_service_tokens.encrypted_access_token".into(),
                reason: "the table does not read".into(),
            }),
        ];
        let lines = run(&reports);
        let warn = at(&lines, "WARN");
        assert_eq!(warn.len(), 1, "{lines:#?}");
        assert!(warn[0].contains("stopped=1") && warn[0].contains("stores=2"));
    }
}

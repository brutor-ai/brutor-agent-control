// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The evidence signing key and issuer.
//!
//! Separate from `BRUTOR_AUDIT_SIGNING_KEY` on purpose: each key is bound
//! to a closed set of shapes (the audit key to row-chain checkpoints and
//! manifests; this one to record statements and tree heads), so neither is
//! a signing oracle for the other's artefacts. Loaded once, like the audit
//! key; an absent key means no records are minted and the console says so
//! — an evidence-quality setting must never become an outage.
//!
//! # Where the deployment key lives
//!
//! Either a local Ed25519 seed (`BRUTOR_EVIDENCE_SIGNING_KEY`) or a key the
//! keyring's key backend holds (`BRUTOR_EVIDENCE_SIGNING_KEY_REF`): an AWS
//! KMS or Key Vault key (P-256, ES256), a Vault Transit or PKCS#11 key
//! (P-256 or Ed25519), a Cloud KMS key version. A backend key signs inside
//! the backend; its private half never reaches the process. It is probed at
//! start ([`install_configured_signer`]): a key that does not sign refuses
//! the start. Every signature, whichever key made it, is checked under the
//! key's public half before a statement carries it
//! (`brutor_cose::sign1::sign`).
//!
//! A `kid` is the key in its normal form (`brutor_cose::key`): an Ed25519
//! key's 32 raw bytes, a P-256 key's DER SubjectPublicKeyInfo.
//!
//! # Per-tenant keys
//!
//! The deployment key (`BRUTOR_EVIDENCE_SIGNING_KEY`) is the default and the
//! master switch: without it nothing is sealed. A tenant opts into its own
//! key with `evidence_settings.per_tenant_key`; the key itself is created by
//! the first rotation (`POST /v1/evidence/keys/{tenant}/rotate`) and stored
//! in `evidence_signing_keys` with its custody:
//!
//! * `sealed`: an Ed25519 seed or a P-256 scalar sealed with the
//!   installation keyring (`BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY=sealed`, the
//!   default);
//! * `created`: a key the gateway creates for the tenant on the keyring's key
//!   backend (`=backend`; ES256 unless EdDSA is asked for, Key Vault has no
//!   Ed25519). The private half stays in the KMS or HSM. When it is retired,
//!   the backend disables it: a retired key is trusted for verification
//!   forever, so it must sign nothing more;
//! * `referenced`: a backend key the rotation names (`key_ref`); the
//!   operator owns its life, so it is never disabled by the gateway.
//!
//! A backend key is probed when it is created or named, when it is first
//! connected, and at every start ([`probe_tenant_keys`]); every signature
//! it makes is checked under its public half. The kid rules: a tenant key
//! is no deployment key, current or retired, not the audit chain's key, and
//! no key any tenant has had.
//! [`signing_key_for`] resolves the key a tenant's records and
//! heads are signed with: the active tenant key when the setting is on and
//! a key exists, the deployment key otherwise. Resolution is cached for
//! [`TENANT_KEY_TTL_SECS`] and invalidated in-process on rotation, so
//! another replica may sign with the retired key for up to that long —
//! harmless, because retired kids stay trusted for verification forever.
//!
//! A tenant that has its own active key is never sealed under another one.
//! When that key cannot be used — the lookup
//! failed, the stored seed does not decrypt (another `ENCRYPTION_KEY`, a
//! damaged row) or does not match its kid — resolution is an error
//! ([`TenantKeyError`]), nothing is sealed for the tenant, and the answer is
//! not cached. This used to fall back to the deployment key with a warning:
//! the tenant's records and tree heads went on being signed, by a key the
//! tenant's verifier does not pin. While it cannot be used, the tenant's
//! governed calls are refused (503 `evidence_key_unavailable`) and the key
//! is retried in the background ([`super::key_availability`]); rows of calls
//! already in flight land without a record and `POST /v1/evidence/backfill`
//! seals them once the key signs; [`rotate`] is the way out when it never
//! will.

use crate::services::encryption::EncryptionService;
use brutor_cose::key::{CoseSigner, LocalKey, PublicKey};
use moka::future::Cache;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use crate::env_registry::{Env, EnvError};
use crate::env_vars;

pub const TENANT_KEY_TTL_SECS: u64 = 60;

#[cfg(feature = "db-tests")]
tokio::task_local! {
    /// Integration-test hook: inside `FORCE_DISABLED.scope(true, …)` the
    /// deployment key reads as absent for this task only, so a test can
    /// exercise the "evidence disabled" paths without mutating the
    /// process-wide environment other tests depend on.
    pub static FORCE_DISABLED: bool;
    /// Integration-test hook: inside `FORCE_SIGNER.scope(signer, …)` the
    /// deployment key is `signer` for this task only (a P-256 key, a key
    /// backend's key), without installing it for the whole process.
    pub static FORCE_SIGNER: Signer;
    /// Integration-test hook: inside `FORCE_BACKEND.scope(backend, …)` tenant
    /// backend keys are connected on `backend` for this task only.
    pub static FORCE_BACKEND: Arc<dyn brutor_keyring::KeyBackend>;
    /// Integration-test hook: inside `FORCE_RETIRE_FAILS.scope(true, …)` a
    /// retired created key is not disabled (as when its backend refuses).
    pub static FORCE_RETIRE_FAILS: bool;
}

/// A key evidence is signed with: the deployment's (a local seed or a
/// backend key) or a tenant's own.
pub type Signer = Arc<dyn CoseSigner>;

/// The deployment evidence seed `env` configures
/// (`BRUTOR_EVIDENCE_SIGNING_KEY`); `None` when it is unset. A value that is
/// not a 32-byte seed in hexadecimal is refused: the gateway does not start
/// with it (`config::check`). It used to read as "no key", and nothing was
/// sealed.
pub fn signing_key_from(env: &Env) -> Result<Option<LocalKey>, EnvError> {
    let var = &env_vars::BRUTOR_EVIDENCE_SIGNING_KEY;
    let Some(raw) = env.string(var) else {
        return Ok(None);
    };
    env_vars::hex_32(&raw)
        .map(|seed| Some(LocalKey::ed25519(&seed)))
        .ok_or_else(|| env_vars::invalid(var, var.accepted))
}

/// The backend key reference `env` configures
/// (`BRUTOR_EVIDENCE_SIGNING_KEY_REF`). Refused together with a seed: one
/// key is the deployment's evidence key.
pub fn signing_key_ref_from(env: &Env) -> Result<Option<String>, EnvError> {
    let var = &env_vars::BRUTOR_EVIDENCE_SIGNING_KEY_REF;
    let Some(raw) = env.string(var).filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    if env
        .string(&env_vars::BRUTOR_EVIDENCE_SIGNING_KEY)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(env_vars::invalid(
            var,
            "unset when BRUTOR_EVIDENCE_SIGNING_KEY is set (one key is the deployment's \
             evidence key)",
        ));
    }
    Ok(Some(raw.trim().to_owned()))
}

/// Under `BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED`, the deployment evidence
/// key must be configured, as a seed or a key reference: the start is
/// refused (`config::check`).
pub fn check_required(env: &Env) -> Result<(), EnvError> {
    let configured = signing_key_from(env)?.is_some() || signing_key_ref_from(env)?.is_some();
    if env.flag(&env_vars::BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED) && !configured {
        return Err(env_vars::invalid(
            &env_vars::BRUTOR_EVIDENCE_SIGNING_KEY,
            "set (or BRUTOR_EVIDENCE_SIGNING_KEY_REF) while \
             BRUTOR_REQUIRE_SIGNED_EVIDENCE_ENABLED is on",
        ));
    }
    Ok(())
}

/// The deployment key installed at start from a key backend
/// ([`install_configured_signer`]).
static BACKEND_SIGNER: OnceLock<Signer> = OnceLock::new();

/// At start, after the keyring's backends are connected: when
/// `BRUTOR_EVIDENCE_SIGNING_KEY_REF` names a key, connect it on the active
/// key backend and install it as the deployment key. The connection makes
/// a probe signature that must verify under the key's public half
/// (`brutor_keyring::cose::CoseKey::connect`). An error refuses the start:
/// a key reference that does not sign would leave every record unsealed
/// while the configuration says evidence is signed.
pub async fn install_configured_signer(
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<(), String> {
    if BACKEND_SIGNER.get().is_some() {
        return Ok(());
    }
    if let Some(key) = connect_configured(&env_vars::process(), backend).await? {
        let _ = install_signer(key);
    }
    Ok(())
}

/// The deployment key `env` names on `backend`, connected and probed
/// (`None`: no key reference is configured).
pub async fn connect_configured(
    env: &Env,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<Option<Signer>, String> {
    let Some(key_ref) = signing_key_ref_from(env).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let backend = backend.ok_or_else(|| {
        "BRUTOR_EVIDENCE_SIGNING_KEY_REF is set, and no key backend is configured \
         (BRUTOR_KEYRING_BACKEND): the local backend holds no signing keys"
            .to_owned()
    })?;
    let key = brutor_keyring::cose::CoseKey::connect(backend, &key_ref)
        .await
        .map_err(|e| format!("the evidence key: {e}"))?;
    tracing::info!(
        target = "brutor::evidence",
        backend = %key.custody(),
        algorithm = key.algorithm().as_str(),
        kid = %key.public_key().kid_hex(),
        "evidence: the deployment key is a key backend key",
    );
    Ok(Some(Arc::new(key)))
}

/// The evidence key and the audit key are two keys: each is bound to its
/// own shapes, so neither may sign as the other. Checked at start, after
/// both are installed: one key configured as both refuses the start.
pub fn check_distinct_from_audit() -> Result<(), String> {
    distinct(
        signing_key().map(|k| k.public_key().kid_hex()),
        crate::services::audit_chain::signer().map(|s| s.public_key()),
    )
}

fn distinct(evidence: Option<String>, audit: Option<String>) -> Result<(), String> {
    match (evidence, audit) {
        (Some(e), Some(a)) if e.eq_ignore_ascii_case(&a) => Err(format!(
            "the evidence key and the audit key are one key ({e}): give each its own \
             (BRUTOR_EVIDENCE_SIGNING_KEY[_REF], BRUTOR_AUDIT_SIGNING_KEY[_REF])"
        )),
        _ => Ok(()),
    }
}

/// Install `signer` as the deployment key, ahead of the seed. The first
/// install wins; a later one is handed back. Used at start
/// ([`install_configured_signer`]) and by tests that need a backend key.
pub fn install_signer(signer: Signer) -> Result<(), Signer> {
    BACKEND_SIGNER.set(signer)
}

/// The deployment key: the backend key installed at start, else the seed.
///
/// The seed is derived again when the configured value changes. Unlike the
/// audit key it is not a `OnceLock`: the writer asks for it once per batch
/// (not per row), and a cache that could only ever be filled once made the
/// integration tests order-dependent — whichever test flushed first fixed
/// the answer for the whole process.
pub fn signing_key() -> Option<Signer> {
    #[cfg(feature = "db-tests")]
    if FORCE_DISABLED.try_with(|v| *v).unwrap_or(false) {
        return None;
    }
    #[cfg(feature = "db-tests")]
    if let Ok(s) = FORCE_SIGNER.try_with(Clone::clone) {
        return Some(s);
    }
    if let Some(s) = BACKEND_SIGNER.get() {
        return Some(s.clone());
    }
    static CACHE: OnceLock<RwLock<Option<(String, Option<Signer>)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(None));
    let raw = env_vars::process()
        .string(&env_vars::BRUTOR_EVIDENCE_SIGNING_KEY)
        .unwrap_or_default();
    if let Ok(guard) = cache.read()
        && let Some((cached_raw, key)) = guard.as_ref()
        && *cached_raw == raw
    {
        return key.clone();
    }
    let parsed: Option<Signer> =
        env_vars::hex_32(&raw).map(|seed| Arc::new(LocalKey::ed25519(&seed)) as Signer);
    if let Ok(mut guard) = cache.write() {
        *guard = Some((raw, parsed.clone()));
    }
    parsed
}

pub fn is_enabled() -> bool {
    signing_key().is_some()
}

/// Where the deployment key lives, for the health report: `local`, the key
/// backend's name, or `None` when evidence is not signed.
pub fn custody() -> Option<String> {
    if BACKEND_SIGNER.get().is_some() {
        return Some(crate::services::encryption::maintenance::active_backend());
    }
    signing_key().map(|_| "local".to_owned())
}

/// What the health report shows of the deployment evidence key.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SigningStatus {
    /// `signed` or `unsigned`.
    pub state: &'static str,
    /// `critical` when unsigned, else `ok`.
    pub severity: &'static str,
    /// `local` or the key backend's name; absent when unsigned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custody: Option<String>,
    /// `EdDSA` or `ES256`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub detail: &'static str,
    /// The tenants' own keys.
    pub tenant_keys: TenantKeysStatus,
}

/// The tenants' own evidence keys, for the health report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TenantKeysStatus {
    /// Where a new tenant key is made: `sealed` or `backend`.
    pub custody: &'static str,
    /// Tenants whose own key does not sign: their governed calls are
    /// refused ([`super::key_availability::outages`]).
    pub unusable: usize,
}

fn tenant_keys_status(pool: &PgPool) -> TenantKeysStatus {
    TenantKeysStatus {
        custody: tenant_custody_from(&env_vars::process())
            .map(TenantCustody::as_str)
            .unwrap_or("invalid"),
        unusable: super::key_availability::outages(pool).len(),
    }
}

/// Whether, and with what, evidence is signed (the tenants' own keys of
/// `pool`'s database included).
pub fn signing_status(pool: &PgPool) -> SigningStatus {
    match signing_key() {
        Some(k) => SigningStatus {
            state: "signed",
            severity: "ok",
            custody: custody(),
            algorithm: Some(k.public_key().jose_alg()),
            kid: Some(k.public_key().kid_hex()),
            detail: "every governed decision is sealed as a signed action record, and the \
                     tenant logs' tree heads are signed",
            tenant_keys: tenant_keys_status(pool),
        },
        None => SigningStatus {
            state: "unsigned",
            severity: "critical",
            custody: None,
            algorithm: None,
            kid: None,
            detail: "no evidence signing key is configured: no action record is sealed and no \
                     tree head is signed. Set BRUTOR_EVIDENCE_SIGNING_KEY or \
                     BRUTOR_EVIDENCE_SIGNING_KEY_REF.",
            tenant_keys: tenant_keys_status(pool),
        },
    }
}

/// The deployment key's `kid` in hex — on every statement it signs and in
/// `/.well-known/brutor-evidence-keys.json`.
pub fn kid_hex() -> Option<String> {
    signing_key().map(|k| k.public_key().kid_hex())
}

/// The deployment's identity as `env` configures it
/// (`BRUTOR_DEPLOYMENT_ID`, `default` unless set).
pub fn deployment_id_from(env: &Env) -> String {
    env.string(&env_vars::BRUTOR_DEPLOYMENT_ID)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "default".to_string())
}

pub fn deployment_id() -> String {
    deployment_id_from(&env_vars::process())
}

/// CWT `iss` of every statement this deployment seals, as `env` configures
/// it (`BRUTOR_EVIDENCE_ISSUER`): a URN derived from the deployment id
/// unless set; a deployment that publishes a `did:web` sets it.
pub fn issuer_from(env: &Env) -> String {
    env.string(&env_vars::BRUTOR_EVIDENCE_ISSUER)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("urn:brutor:deployment:{}", deployment_id_from(env)))
}

pub fn issuer() -> String {
    issuer_from(&env_vars::process())
}

/// `log_id` a NEW tenant log is created with: SHA-256 over
/// `deployment ‖ 0 ‖ tenant`, never a name or a path.
///
/// Only for creation. Once a log exists its id is fixed — read it with
/// [`log_id_of`]. Recomputing it on every write made a changed
/// `BRUTOR_DEPLOYMENT_ID` (e.g. a fresh trial download over an old DB
/// volume) fail every seal: `evidence_logs.tenant_id` is unique, so the
/// "new" log could never be created and the old one was never found.
pub fn log_id_for(tenant_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(deployment_id().as_bytes());
    h.update([0u8]);
    h.update(tenant_id.as_bytes());
    hex::encode(h.finalize())
}

/// The tenant's log id: the stored one when the log exists, else the id it
/// will be created with ([`log_id_for`]).
pub async fn log_id_of<'e, E>(executor: E, tenant_id: &str) -> Result<String, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let stored: Option<String> =
        sqlx::query_scalar("SELECT log_id FROM evidence_logs WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(executor)
            .await?;
    Ok(stored.unwrap_or_else(|| log_id_for(tenant_id)))
}

/// Boot-time check: logs whose stored id no longer matches the configured
/// deployment id. Not an error — each log keeps its identity — but the
/// deployment id is part of how new logs are named and how an operator
/// reads the well-known document, so a silent change deserves a warning.
pub async fn warn_on_deployment_drift(pool: &PgPool) {
    let logs: Vec<(String, String)> =
        match sqlx::query_as("SELECT log_id, tenant_id FROM evidence_logs")
            .fetch_all(pool)
            .await
        {
            Ok(l) => l,
            Err(_) => return, // pre-a177 schema: nothing to check
        };
    let drifted = logs
        .iter()
        .filter(|(log_id, tenant)| *log_id != log_id_for(tenant))
        .count();
    if drifted > 0 {
        tracing::warn!(
            target = "brutor::evidence",
            drifted,
            total = logs.len(),
            deployment_id = %deployment_id(),
            "evidence logs were created under a different BRUTOR_DEPLOYMENT_ID; they keep their \
             original log ids and continue to append. Restore the original value if this was \
             unintended (e.g. a new trial download over an existing database volume).",
        );
    }
}

/// The JWK of an evidence key (OKP for Ed25519, RFC 8037; EC for P-256,
/// RFC 7518 §6.2), with its `kid`, `alg`, status and scope.
fn jwk(key: &PublicKey, status: &str, scope: &str, log_id: Option<&str>) -> serde_json::Value {
    let mut v = serde_json::json!({
        "use": "sig",
        "issuer": issuer(),
        "status": status,
        "scope": scope,
    });
    for (name, value) in key.jwk_members() {
        v[name] = serde_json::json!(value);
    }
    if let Some(l) = log_id {
        v["log_id"] = serde_json::json!(l);
    }
    v
}

/// A key's validity window on its JWK: `valid_until`, the instant from
/// which the key signs nothing (it was retired). A verifier accepts a
/// signature under a key only when what it signs is dated before that
/// instant. The window has no lower bound: a key may seal records of
/// actions dated before it was made (backfill, an action in flight across a
/// rotation). An active key has no `valid_until`.
fn with_window(
    mut v: serde_json::Value,
    valid_until: Option<brutor_time::UtcDateTime>,
) -> serde_json::Value {
    if let Some(t) = valid_until {
        v["valid_until"] =
            serde_json::json!(t.to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true));
    }
    v
}

/// When a stored key retired at `retired_at` signs nothing more: another
/// replica may resolve the retired key from its cache for up to
/// [`TENANT_KEY_TTL_SECS`] after the rotation.
pub fn stored_key_valid_until(retired_at: brutor_time::UtcDateTime) -> brutor_time::UtcDateTime {
    retired_at + brutor_time::SignedDuration::from_secs(TENANT_KEY_TTL_SECS as i64)
}

/// An earlier deployment evidence key: its kid (lower-case hex) and the
/// instant it stopped signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredKey {
    pub kid: String,
    pub retired_at: brutor_time::UtcDateTime,
}

/// The retired deployment keys `env` configures
/// (`BRUTOR_EVIDENCE_RETIRED_KEYS`: comma-separated `KID@RETIRED_AT`, the
/// kid in hex, Ed25519 or a P-256 SubjectPublicKeyInfo, and the RFC 3339
/// instant the key stopped signing). Verification keeps trusting each for
/// what it signed before that instant; nothing is signed with them. An
/// entry that is not of that form is refused: the gateway does not start
/// with it (`config::check`). A key without its retirement instant would be
/// trusted for a signature dated any time, which is what a stolen retired
/// key needs.
pub fn retired_keys_from(env: &Env) -> Result<Vec<RetiredKey>, EnvError> {
    let var = &env_vars::BRUTOR_EVIDENCE_RETIRED_KEYS;
    env.list(var)
        .into_iter()
        .map(|entry| {
            let bad = || env_vars::invalid(var, var.accepted);
            let (kid, at) = entry.split_once('@').ok_or_else(bad)?;
            let kid = PublicKey::from_kid_hex(&kid.trim().to_ascii_lowercase())
                .map(|k| k.kid_hex())
                .map_err(|_| bad())?;
            let retired_at =
                brutor_time::UtcDateTime::parse_rfc3339(at.trim()).map_err(|_| bad())?;
            Ok(RetiredKey { kid, retired_at })
        })
        .collect()
}

/// The retired deployment kids `env` configures (see [`retired_keys_from`]).
pub fn retired_kids_from(env: &Env) -> Result<Vec<String>, EnvError> {
    retired_keys_from(env).map(|keys| keys.into_iter().map(|k| k.kid).collect())
}

/// Retired deployment keys (`BRUTOR_EVIDENCE_RETIRED_KEYS`).
pub fn retired_deployment_keys() -> Vec<RetiredKey> {
    retired_keys_from(&env_vars::process()).unwrap_or_default()
}

/// Retired deployment public keys (`BRUTOR_EVIDENCE_RETIRED_KEYS`).
pub fn retired_deployment_kids() -> Vec<String> {
    retired_deployment_keys()
        .into_iter()
        .map(|k| k.kid)
        .collect()
}

/// Public-key document served at the well-known path: the deployment key
/// only (no database). See [`well_known_document_with_tenants`].
pub fn well_known_document() -> serde_json::Value {
    document(Vec::new())
}

fn document(extra: Vec<serde_json::Value>) -> serde_json::Value {
    let mut keys: Vec<serde_json::Value> = signing_key()
        .map(|k| vec![jwk(k.public_key(), "active", "deployment", None)])
        .unwrap_or_default();
    for retired in retired_deployment_keys() {
        if let Ok(key) = PublicKey::from_kid_hex(&retired.kid)
            && !keys.iter().any(|k| k["kid"] == retired.kid.as_str())
        {
            keys.push(with_window(
                jwk(&key, "retired", "deployment", None),
                Some(retired.retired_at),
            ));
        }
    }
    for e in extra {
        if !keys.iter().any(|k| k["kid"] == e["kid"]) {
            keys.push(e);
        }
    }
    serde_json::json!({
        "issuer": issuer(),
        "keys": keys,
        "statement_content_type": brutor_evidence::statement::RECORD_CONTENT_TYPE,
        "tree_head_content_type": brutor_ctlog::TREE_HEAD_CONTENT_TYPE,
        "record_schema": brutor_evidence::SCHEMA,
    })
}

/// The well-known document with every stored key and its status. Tenant
/// keys are listed by `log_id` (an opaque hash), never by tenant id — the
/// document is public.
///
/// A database error is returned: a document missing the tenant keys
/// is published, cached for five minutes, and makes their records fail
/// verification.
pub async fn well_known_document_with_tenants(
    pool: &PgPool,
) -> Result<serde_json::Value, sqlx::Error> {
    // At a tenant's own address the document names no other tenant's keys.
    let own = crate::services::address::tenant();
    let mut rows = stored_keys(pool).await?;
    rows.retain(|row| own.is_none() || row.tenant_id.is_none() || row.tenant_id == own);
    let log_ids: std::collections::HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT tenant_id, log_id FROM evidence_logs")
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    let extra = rows
        .iter()
        .filter_map(|r| {
            let key = PublicKey::from_kid_hex(&r.kid).ok()?;
            let log = r
                .tenant_id
                .as_deref()
                .map(|t| log_ids.get(t).cloned().unwrap_or_else(|| log_id_for(t)));
            Some(with_window(
                jwk(
                    &key,
                    &r.status,
                    if r.tenant_id.is_some() {
                        "tenant"
                    } else {
                        "deployment"
                    },
                    log.as_deref(),
                ),
                r.retired_at.map(stored_key_valid_until),
            ))
        })
        .collect();
    Ok(document(extra))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoredKey {
    pub kid: String,
    pub tenant_id: Option<String>,
    pub status: String,
    pub retired_at: Option<brutor_time::UtcDateTime>,
}

/// Every row of `evidence_signing_keys`. A database error is returned:
/// read as "no stored keys", every tenant-signed record would fail
/// verification as signed by an untrusted key.
pub async fn stored_keys(pool: &PgPool) -> Result<Vec<StoredKey>, sqlx::Error> {
    sqlx::query_as::<_, StoredKey>(
        "SELECT kid, tenant_id, status, retired_at FROM evidence_signing_keys \
         ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
}

/// Every kid this deployment will accept a signature under: the current
/// deployment key, retired deployment keys, and every stored key (active
/// or retired). A retired kid is still trusted — retiring stops signing,
/// never verification.
pub async fn trusted_kids(pool: &PgPool) -> Result<std::collections::HashSet<String>, sqlx::Error> {
    let mut out: std::collections::HashSet<String> =
        retired_deployment_kids().into_iter().collect();
    if let Some(k) = kid_hex() {
        out.insert(k);
    }
    for r in stored_keys(pool).await? {
        out.insert(r.kid.to_ascii_lowercase());
    }
    Ok(out)
}

/// The window of every retired kid: the instant from which it signs
/// nothing (a retired deployment key's configured retirement; a stored
/// key's retirement plus the cache a replica may still sign from). The
/// verifier refuses what such a kid signs dated at or after it.
pub async fn key_valid_until(
    pool: &PgPool,
) -> Result<BTreeMap<String, brutor_time::UtcDateTime>, sqlx::Error> {
    let mut out: BTreeMap<String, brutor_time::UtcDateTime> = retired_deployment_keys()
        .into_iter()
        .map(|k| (k.kid, k.retired_at))
        .collect();
    for r in stored_keys(pool).await? {
        if let Some(at) = r.retired_at {
            out.insert(r.kid.to_ascii_lowercase(), stored_key_valid_until(at));
        }
    }
    Ok(out)
}

/// Status of every kid, for the verify responses (`active|retired`).
pub async fn kid_statuses(pool: &PgPool) -> Result<BTreeMap<String, String>, sqlx::Error> {
    let mut out = BTreeMap::new();
    for k in retired_deployment_kids() {
        out.insert(k, "retired".to_string());
    }
    for r in stored_keys(pool).await? {
        out.insert(r.kid.to_ascii_lowercase(), r.status);
    }
    if let Some(k) = kid_hex() {
        out.insert(k, "active".to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Per-tenant keys
// ---------------------------------------------------------------------------

fn encryption_slot() -> &'static OnceLock<Option<EncryptionService>> {
    static ENC: OnceLock<Option<EncryptionService>> = OnceLock::new();
    &ENC
}

/// Install the process encryption service (from `AppState`). Called at
/// startup; idempotent. Without it the service is derived once from
/// `ENCRYPTION_KEY`.
pub fn install_encryption(enc: EncryptionService) {
    let _ = encryption_slot().set(Some(enc));
}

fn encryption() -> Option<&'static EncryptionService> {
    encryption_slot()
        .get_or_init(|| {
            env_vars::process()
                .string(&env_vars::ENCRYPTION_KEY)
                .filter(|k| !k.trim().is_empty())
                .map(|k| EncryptionService::new(&k))
        })
        .as_ref()
}

/// Where a tenant's new evidence key is made when its rotation names none
/// (`BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantCustody {
    /// A seed sealed with the installation keyring (`sealed`, the default).
    Sealed,
    /// A key the gateway creates on the keyring's key backend (`backend`):
    /// its private half never leaves the KMS or HSM.
    Backend,
}

impl TenantCustody {
    pub fn as_str(self) -> &'static str {
        match self {
            TenantCustody::Sealed => "sealed",
            TenantCustody::Backend => "backend",
        }
    }
}

/// The tenant key custody `env` configures. Another value refuses the
/// start (`config::check`).
pub fn tenant_custody_from(env: &Env) -> Result<TenantCustody, EnvError> {
    let var = &env_vars::BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY;
    match env
        .string(var)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("sealed") => Ok(TenantCustody::Sealed),
        Some("backend") => Ok(TenantCustody::Backend),
        Some(_) => Err(env_vars::invalid(var, var.accepted)),
    }
}

/// How tenant keys are made: the custody of a new key and the key backend
/// that holds backend keys. Passed to [`rotate_with`] and
/// [`probe_tenant_keys`] explicitly; the process's is
/// [`TenantKeys::process`].
#[derive(Clone)]
pub struct TenantKeys {
    pub custody: TenantCustody,
    pub backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
}

impl TenantKeys {
    /// The process's: `BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY` and the keyring's
    /// active key backend.
    pub fn process() -> Result<Self, EnvError> {
        Ok(Self {
            custody: tenant_custody_from(&env_vars::process())?,
            backend: tenant_backend(),
        })
    }
}

/// The key backend tenant keys are held by: the keyring's active backend.
pub(crate) fn tenant_backend() -> Option<Arc<dyn brutor_keyring::KeyBackend>> {
    #[cfg(feature = "db-tests")]
    if let Ok(b) = FORCE_BACKEND.try_with(Clone::clone) {
        return Some(b);
    }
    crate::services::encryption::maintenance::signing_backend()
}

/// At start: `backend` custody needs a key backend that creates signing
/// keys. Refuses the start otherwise: every rotation would fail.
pub fn check_tenant_custody(
    custody: TenantCustody,
    backend: Option<&Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<(), String> {
    if custody != TenantCustody::Backend {
        return Ok(());
    }
    match backend {
        None => Err(
            "BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY=backend, and no key backend is configured \
             (BRUTOR_KEYRING_BACKEND): the local backend holds no signing keys"
                .to_owned(),
        ),
        Some(b) if b.creator().is_none() => Err(format!(
            "BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY=backend, and the key backend {} does not \
             create signing keys",
            b.name()
        )),
        Some(_) => Ok(()),
    }
}

/// The algorithm of a tenant key, as a rotation asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "ES256")]
    Es256,
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlgorithm::EdDsa => "EdDSA",
            KeyAlgorithm::Es256 => "ES256",
        }
    }

    fn signing(self) -> brutor_keyring::signing::SigningAlgorithm {
        match self {
            KeyAlgorithm::EdDsa => brutor_keyring::signing::SigningAlgorithm::Ed25519,
            KeyAlgorithm::Es256 => brutor_keyring::signing::SigningAlgorithm::EcdsaP256Sha256,
        }
    }
}

/// The body of `POST /v1/evidence/keys/{tenant}/rotate`. Both fields are
/// optional: no `key_ref` makes a key of the configured custody
/// ([`TenantCustody`]); `algorithm` defaults to ES256 for a backend key
/// (every backend has it) and EdDSA for a sealed one.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    /// A key on the keyring's key backend, in the backend's spelling (a KMS
    /// key ARN, a Cloud KMS key version, a Key Vault key URL with its
    /// version, `<mount>/keys/<name>/<version>`, a PKCS#11 URI). The key
    /// is the operator's: rotating away from it never disables it.
    #[serde(default)]
    pub key_ref: Option<String>,
    #[serde(default)]
    pub algorithm: Option<KeyAlgorithm>,
}

type TenantKeyCacheKey = (String, String);

fn tenant_key_cache() -> &'static Cache<TenantKeyCacheKey, Option<Signer>> {
    static C: OnceLock<Cache<TenantKeyCacheKey, Option<Signer>>> = OnceLock::new();
    C.get_or_init(|| {
        Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(TENANT_KEY_TTL_SECS))
            .build()
    })
}

/// Backend keys connected (and probed) in this process, by kid. A key is
/// connected once; every signature it makes is still checked under its
/// public half (`brutor_cose::sign1::sign`).
fn connected() -> &'static Cache<String, Signer> {
    static C: OnceLock<Cache<String, Signer>> = OnceLock::new();
    C.get_or_init(|| {
        Cache::builder()
            .max_capacity(10_000)
            .time_to_idle(Duration::from_secs(24 * 3600))
            .build()
    })
}

/// Forget every connected backend key: the next use connects and probes
/// again (what a restart does).
pub async fn forget_connected() {
    connected().invalidate_all();
    connected().run_pending_tasks().await;
}

/// Forget `tenant`'s resolved key and the connection of `kid`: the next
/// resolution reads the key afresh, and a backend key is connected and
/// probed again.
pub(crate) async fn forget_tenant_key(pool: &PgPool, tenant: &str, kid: &str) {
    invalidate_tenant(pool, tenant).await;
    connected().invalidate(kid).await;
}

fn cache_key(pool: &PgPool, tenant: &str) -> TenantKeyCacheKey {
    (
        pool.connect_options()
            .get_database()
            .unwrap_or("")
            .to_string(),
        tenant.to_string(),
    )
}

/// Drop the cached resolution for `tenant` (after a rotation).
pub async fn invalidate_tenant(pool: &PgPool, tenant: &str) {
    tenant_key_cache()
        .invalidate(&cache_key(pool, tenant))
        .await;
}

/// The row a tenant's seed is sealed for: its key id and its tenant.
fn seed_row<'a>(kid: &'a str, tenant: &'a str) -> crate::services::encryption::Row<'a> {
    crate::services::encryption::Row::new(
        "evidence_signing_keys",
        "encrypted_seed",
        kid,
        Some(tenant),
    )
}

/// Seal a seed for storage in the row of `kid`, `tenant`.
pub fn encrypt_seed(seed: &[u8; 32], kid: &str, tenant: &str) -> Result<String, String> {
    let enc = encryption().ok_or("ENCRYPTION_KEY is not configured")?;
    enc.encrypt_row(seed_row(kid, tenant), &hex::encode(seed))
        .map_err(|e| e.to_string())
}

/// The key of a seed: an Ed25519 seed or a P-256 scalar, as its kid says
/// (an Ed25519 kid is 32 bytes, a P-256 kid an SPKI).
fn key_of_seed(seed: &[u8; 32], kid: &str) -> Option<LocalKey> {
    if kid.len() == 64 {
        Some(LocalKey::ed25519(seed))
    } else {
        LocalKey::p256(seed)
    }
}

/// The key of a stored seed; `None` when it does not open for its row (the
/// caller refuses the key as unusable).
fn decrypt_seed(ct: &str, kid: &str, tenant: &str) -> Option<LocalKey> {
    let plain = encryption()?.decrypt_row(seed_row(kid, tenant), ct).ok()?;
    let seed: [u8; 32] = hex::decode(plain.trim()).ok()?.try_into().ok()?;
    key_of_seed(&seed, kid)
}

/// Why a tenant's own key could not be resolved. Never carries the seed.
#[derive(Debug, thiserror::Error)]
pub enum TenantKeyError {
    #[error("the tenant's evidence signing key could not be looked up: {0}")]
    Lookup(#[from] sqlx::Error),
    #[error(
        "the tenant's evidence signing key {kid} cannot be decrypted or does not match its kid; \
         nothing is sealed for this tenant until it is rotated or ENCRYPTION_KEY is restored"
    )]
    Unusable { kid: String },
    #[error(
        "the tenant's evidence signing key {kid} on the key backend cannot be used: {reason}; \
         nothing is sealed for this tenant until the backend signs with it again or the key is \
         rotated"
    )]
    Backend { kid: String, reason: String },
}

/// The active key of a tenant, as stored.
#[derive(Debug, sqlx::FromRow)]
struct ActiveKey {
    per_tenant_key: bool,
    kid: Option<String>,
    custody: Option<String>,
    encrypted_seed: Option<String>,
    key_ref: Option<String>,
    backend: Option<String>,
}

/// Connect the backend key `kid` (`key_ref` on `backend_name`), probing it,
/// unless this process connected it already.
async fn connect_backend_key(
    kid: &str,
    key_ref: &str,
    backend_name: &str,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<Signer, TenantKeyError> {
    if let Some(k) = connected().get(kid).await {
        return Ok(k);
    }
    let fail = |reason: String| TenantKeyError::Backend {
        kid: kid.to_owned(),
        reason,
    };
    let backend = backend
        .ok_or_else(|| fail("no key backend is configured (BRUTOR_KEYRING_BACKEND)".to_owned()))?;
    if backend.name() != backend_name {
        return Err(fail(format!(
            "the key is held by {backend_name}, and the active key backend is {}",
            backend.name()
        )));
    }
    let key = brutor_keyring::cose::CoseKey::connect(backend, key_ref)
        .await
        .map_err(fail)?;
    if key.public_key().kid_hex() != kid.to_ascii_lowercase() {
        return Err(fail(
            "the reference names another key than the one stored (it was re-pointed)".to_owned(),
        ));
    }
    let signer: Signer = Arc::new(key);
    connected().insert(kid.to_owned(), signer.clone()).await;
    Ok(signer)
}

/// The tenant's own active key, when `per_tenant_key` is on and one exists.
/// `Ok(None)` = the tenant has no key of its own: use the deployment key.
/// `Err` = it has one and it cannot be used, or the lookup failed.
pub async fn load_tenant_key(
    pool: &PgPool,
    tenant: &str,
) -> Result<Option<Signer>, TenantKeyError> {
    load_tenant_key_on(pool, tenant, tenant_backend()).await
}

/// [`load_tenant_key`] with a backend key connected on `backend`.
pub async fn load_tenant_key_on(
    pool: &PgPool,
    tenant: &str,
    on: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<Option<Signer>, TenantKeyError> {
    let row: Option<ActiveKey> = sqlx::query_as(
        "SELECT s.per_tenant_key, k.kid, k.custody, k.encrypted_seed, k.key_ref, k.backend \
         FROM evidence_settings s \
         LEFT JOIN evidence_signing_keys k ON k.tenant_id = s.tenant_id AND k.status = 'active' \
         WHERE s.tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    let Some(ActiveKey {
        per_tenant_key: true,
        kid: Some(kid),
        custody: Some(custody),
        encrypted_seed,
        key_ref,
        backend,
    }) = row
    else {
        return Ok(None);
    };
    if custody != "sealed" {
        let (Some(key_ref), Some(backend_name)) = (key_ref, backend) else {
            return Err(TenantKeyError::Unusable { kid });
        };
        return connect_backend_key(&kid, &key_ref, &backend_name, on)
            .await
            .map(Some);
    }
    match encrypted_seed.and_then(|ct| decrypt_seed(&ct, &kid, tenant)) {
        Some(k) if k.public_key().kid_hex() == kid.to_ascii_lowercase() => {
            Ok(Some(Arc::new(k) as Signer))
        }
        _ => Err(TenantKeyError::Unusable { kid }),
    }
}

/// Whether the tenant opted into its own key (`evidence_settings`).
pub async fn per_tenant_key_enabled(pool: &PgPool, tenant: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(bool,)> =
        sqlx::query_as("SELECT per_tenant_key FROM evidence_settings WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(b,)| b).unwrap_or(false))
}

/// The key `tenant`'s records and heads are signed with. `Ok(None)` only
/// when evidence is disabled (no deployment key).
///
/// `Err` when the tenant has its own key and it cannot be used:
/// the caller seals nothing, and the tenant is out
/// ([`super::key_availability`]): its governed calls are refused, and
/// until the background retry has the key sign, every resolution answers
/// the same error without trying the key. An error is not cached.
///
/// The tenant's own key comes back watched: a signature it fails takes the
/// tenant out at once.
pub async fn signing_key_for(
    pool: &PgPool,
    tenant: &str,
) -> Result<Option<Signer>, TenantKeyError> {
    let Some(deployment) = signing_key() else {
        return Ok(None);
    };
    if let Some(e) = super::key_availability::outage_error(pool, tenant) {
        return Err(e);
    }
    let ck = cache_key(pool, tenant);
    if let Some(hit) = tenant_key_cache().get(&ck).await {
        return Ok(Some(hit.unwrap_or(deployment)));
    }
    let resolved = match load_tenant_key(pool, tenant).await {
        Ok(r) => r.map(|k| super::key_availability::Watched::wrap(k, pool, tenant)),
        Err(e) => {
            tracing::error!(
                target = "brutor::evidence",
                tenant_id = %tenant,
                error = %e,
                "per-tenant evidence key unavailable; nothing is sealed for this tenant",
            );
            super::key_availability::report(pool, tenant, &e, tenant_backend()).await;
            return Err(e);
        }
    };
    tenant_key_cache().insert(ck, resolved.clone()).await;
    Ok(Some(resolved.unwrap_or(deployment)))
}

/// A key's `kid` in lower-case hex.
pub fn kid_of(key: &dyn CoseSigner) -> String {
    key.public_key().kid_hex()
}

/// What the start probe found ([`probe_tenant_keys`]).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TenantKeyProbe {
    /// Tenants whose own active key resolved and (a backend key) signed.
    pub usable: usize,
    /// Tenants whose own key did not: their governed calls are refused and
    /// the key is retried in the background.
    pub unusable: usize,
    /// Retired created keys disabled on their backend by this pass.
    pub disabled: usize,
}

/// At start (and on demand): resolve the own active key of every tenant
/// that signs with one, afresh (a backend key is connected and probed with
/// a signature checked under its public half), and disable on the backend
/// every retired created key that is not disabled yet (its rotation could
/// not). A tenant whose key does not resolve is out
/// ([`super::key_availability`]): its governed calls are refused
/// (`evidence_key_unavailable`), `/health` counts it
/// (`evidence_tenant_key_unusable`), it has a critical Inbox item, and its
/// key is retried in the background. It does not refuse the start: one
/// tenant's key never stops the others' traffic or evidence. Items left by
/// an earlier process for tenants whose key signs now are resolved. A
/// database error is returned.
pub async fn probe_tenant_keys(
    pool: &PgPool,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
) -> Result<TenantKeyProbe, sqlx::Error> {
    use futures::StreamExt as _;
    let active: Vec<(String, String)> = sqlx::query_as(
        "SELECT s.tenant_id, k.kid FROM evidence_settings s \
         JOIN evidence_signing_keys k ON k.tenant_id = s.tenant_id AND k.status = 'active' \
         WHERE s.per_tenant_key",
    )
    .fetch_all(pool)
    .await?;
    let results: Vec<Result<bool, sqlx::Error>> = futures::stream::iter(active)
        .map(|(tenant, kid)| {
            let backend = backend.clone();
            async move {
                forget_tenant_key(pool, &tenant, &kid).await;
                match load_tenant_key_on(pool, &tenant, backend.clone()).await {
                    Ok(_) => {
                        super::key_availability::recovered(pool, &tenant).await;
                        Ok(true)
                    }
                    Err(TenantKeyError::Lookup(e)) => Err(e),
                    Err(e) => {
                        tracing::error!(
                            target = "brutor::evidence",
                            tenant_id = %tenant,
                            kid = %kid,
                            error = %e,
                            "a tenant's evidence key does not sign",
                        );
                        super::key_availability::report(pool, &tenant, &e, backend).await;
                        Ok(false)
                    }
                }
            }
        })
        .buffer_unordered(16)
        .collect()
        .await;
    let results: Vec<bool> = results.into_iter().collect::<Result<_, _>>()?;
    let mut probe = TenantKeyProbe {
        usable: results.iter().filter(|ok| **ok).count(),
        unusable: results.iter().filter(|ok| !**ok).count(),
        disabled: 0,
    };
    super::key_availability::resolve_stale(pool).await?;
    let pending: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kid, key_ref, backend FROM evidence_signing_keys \
         WHERE status = 'retired' AND custody = 'created' AND disabled_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for (kid, key_ref, backend_name) in pending {
        if retire_created(pool, &kid, &key_ref, &backend_name, backend.as_ref()).await {
            probe.disabled += 1;
        }
    }
    Ok(probe)
}

/// Disable the retired created key `kid` on its backend and record it
/// (`disabled_at`). `false` (logged) when it could not be: the next start
/// tries again.
async fn retire_created(
    pool: &PgPool,
    kid: &str,
    key_ref: &str,
    backend_name: &str,
    backend: Option<&Arc<dyn brutor_keyring::KeyBackend>>,
) -> bool {
    let warn = |why: String| {
        tracing::warn!(
            target = "brutor::evidence",
            kid = %kid,
            error = %why,
            "a retired tenant evidence key is not disabled on its key backend yet; the next \
             start tries again",
        );
        false
    };
    #[cfg(feature = "db-tests")]
    if FORCE_RETIRE_FAILS.try_with(|v| *v).unwrap_or(false) {
        return warn("forced by the test".to_owned());
    }
    let Some(backend) = backend.filter(|b| b.name() == backend_name) else {
        return warn(format!(
            "its key backend {backend_name} is not the active one"
        ));
    };
    let Some(creator) = backend.creator() else {
        return warn(format!(
            "the key backend {backend_name} does not create keys"
        ));
    };
    if let Err(e) = creator.retire_signing_key(key_ref).await {
        return warn(e.to_string());
    }
    connected().invalidate(kid).await;
    match sqlx::query(
        "UPDATE evidence_signing_keys SET disabled_at = now() \
         WHERE kid = $1 AND custody = 'created' AND status = 'retired'",
    )
    .bind(kid)
    .execute(pool)
    .await
    {
        Ok(_) => true,
        Err(e) => warn(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Rotation
// ---------------------------------------------------------------------------

pub const ROTATION_RECORD_TYPE: &str = "ai.brutor.key-rotation";

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error(
        "evidence signing key is not configured ({} or {})",
        env_vars::BRUTOR_EVIDENCE_SIGNING_KEY.name,
        env_vars::BRUTOR_EVIDENCE_SIGNING_KEY_REF.name
    )]
    Disabled,
    #[error(
        "per-tenant evidence keys are not enabled for this tenant (evidence_settings.per_tenant_key)"
    )]
    NotEnabled,
    /// The request cannot be met as asked (an algorithm the key does not
    /// have, a custody setting that does not parse).
    #[error("{0}")]
    Invalid(String),
    /// The new key's kid is a key this deployment uses already.
    #[error("the new key is {0}: a tenant key is a key of its own")]
    KeyInUse(String),
    /// The key backend could not create, connect or probe the new key.
    #[error("{0}")]
    Backend(String),
    #[error("{0}")]
    Encryption(String),
    #[error("{0}")]
    Record(String),
    #[error(transparent)]
    Seal(#[from] crate::services::evidence::store::SealError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    TenantKey(TenantKeyError),
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Rotation {
    pub tenant_id: String,
    pub kid: String,
    pub previous_kid: String,
    pub rotation_record_id: String,
    pub log_id: String,
    pub seq: i64,
    /// `sealed`, `created` or `referenced`.
    pub custody: &'static str,
    /// `EdDSA` or `ES256`.
    pub algorithm: &'static str,
    /// Whether the previous key, one the gateway created on the backend,
    /// was disabled there; absent when it was not a created key.
    pub previous_key_disabled: Option<bool>,
}

/// The `ai.brutor.key-rotation` record: `fyi`, both kids in clear (public
/// keys are clear-safe), and a SHA-256 reference to the new public key.
pub fn rotation_record(
    tenant: &str,
    old_kid: &str,
    new_key: &PublicKey,
    at: brutor_time::UtcDateTime,
) -> Result<crate::services::evidence::mint::Minted, brutor_evidence::RecordError> {
    use brutor_evidence::record::{
        Disposition, RecordBuilder, Reference, approver, decision, kind, verdict,
    };
    use sha2::{Digest, Sha256};
    let new_kid = new_key.kid_hex();
    let mut b = RecordBuilder::new(
        format!("{ROTATION_RECORD_TYPE}/{new_kid}"),
        tenant,
        at.to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
    );
    b.kind = kind::FYI.into();
    b.verdict = verdict::RECORDED.into();
    b.disposition = Some(Disposition {
        decision: decision::ACCEPT.into(),
        approver: approver::POLICY.into(),
        human_disposed: false,
        authority: None,
        reason_digest: None,
    });
    let mut ctx = serde_json::Map::new();
    ctx.insert(
        "record_type".into(),
        serde_json::json!(ROTATION_RECORD_TYPE),
    );
    ctx.insert("old_kid".into(), serde_json::json!(old_kid));
    ctx.insert("new_kid".into(), serde_json::json!(new_kid));
    b.context = ctx;
    b.references = Some(vec![Reference {
        kind: "ai.brutor.evidence-key".into(),
        digest_alg: "SHA-256".into(),
        digest: hex::encode(Sha256::digest(new_key.kid())),
        purpose: Some("new_key".into()),
    }]);
    let (record, record_id) = b.seal()?;
    Ok(crate::services::evidence::mint::Minted {
        row_index: 0,
        tenant_id: tenant.to_string(),
        record,
        record_id,
        ai_system_id: None,
        root_task_id: None,
        proxy_log_id: None,
        verdict: verdict::RECORDED.into(),
        kind: kind::FYI.into(),
        surface: "evidence".into(),
        epoch: None,
        timestamp: at,
        tags: None,
        approval_request_id: None,
        consumed_approval_request_id: None,
    })
}

/// A tenant's new key, before it is stored.
struct NewKey {
    signer: Signer,
    custody: &'static str,
    encrypted_seed: Option<String>,
    key_ref: Option<String>,
    backend: Option<Arc<dyn brutor_keyring::KeyBackend>>,
}

impl NewKey {
    /// A created key that will not be stored is disabled again on its
    /// backend (logged when it cannot be).
    async fn abandon(&self) {
        if self.custody != "created" {
            return;
        }
        let (Some(b), Some(r)) = (&self.backend, &self.key_ref) else {
            return;
        };
        if let Some(c) = b.creator()
            && let Err(e) = c.retire_signing_key(r).await
        {
            tracing::warn!(
                target = "brutor::evidence",
                key_ref = %r,
                error = %e,
                "a tenant evidence key created for a rotation that failed could not be \
                 disabled; disable it on the key backend",
            );
        }
    }
}

/// The name a tenant's created key gets on the backend: its log's (an
/// opaque hash, never the tenant id) and a random suffix.
fn created_key_name(log_id: &str) -> String {
    let suffix: [u8; 4] = rand::random();
    format!(
        "brutor-evidence-{}-{}",
        &log_id[..12.min(log_id.len())],
        hex::encode(suffix)
    )
}

/// Make the tenant's new key: the operator's backend key named by the
/// request, a key created on the backend, or a sealed seed.
async fn new_key(
    pool: &PgPool,
    tenant: &str,
    req: &RotateRequest,
    keys: &TenantKeys,
) -> Result<NewKey, RotateError> {
    let needs_backend = |why: &str| {
        keys.backend.clone().ok_or_else(|| {
            RotateError::Backend(format!(
                "{why}, and no key backend is configured (BRUTOR_KEYRING_BACKEND)"
            ))
        })
    };
    if let Some(key_ref) = req
        .key_ref
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        let backend = needs_backend("the rotation names a key reference")?;
        let key = brutor_keyring::cose::CoseKey::connect(backend.clone(), key_ref)
            .await
            .map_err(|e| RotateError::Backend(format!("the key {key_ref}: {e}")))?;
        if let Some(a) = req.algorithm
            && a.signing() != key.algorithm()
        {
            return Err(RotateError::Invalid(format!(
                "the key {key_ref} signs with {}, not {}",
                key.public_key().jose_alg(),
                a.as_str()
            )));
        }
        return Ok(NewKey {
            signer: Arc::new(key),
            custody: "referenced",
            encrypted_seed: None,
            key_ref: Some(key_ref.to_owned()),
            backend: Some(backend),
        });
    }
    if keys.custody == TenantCustody::Backend {
        let backend = needs_backend("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY=backend")?;
        let creator = backend.creator().ok_or_else(|| {
            RotateError::Backend(format!(
                "the key backend {} does not create signing keys",
                backend.name()
            ))
        })?;
        let algorithm = req.algorithm.unwrap_or(KeyAlgorithm::Es256);
        let log = log_id_of(pool, tenant).await?;
        let spec = brutor_keyring::signing::NewSigningKey {
            name: created_key_name(&log),
            algorithm: algorithm.signing(),
            description: format!("Brutor evidence key of the tenant log {log}"),
            labels: vec![
                ("brutor-purpose".into(), "evidence".into()),
                ("brutor-log".into(), log[..32.min(log.len())].to_owned()),
            ],
        };
        let public = creator
            .create_signing_key(&spec)
            .await
            .map_err(|e| RotateError::Backend(format!("creating the tenant key: {e}")))?;
        // The creation probe: the new key signs, under the public half the
        // backend gave.
        return match brutor_keyring::cose::CoseKey::connect(backend.clone(), &public.key_ref).await
        {
            Ok(key) => Ok(NewKey {
                signer: Arc::new(key),
                custody: "created",
                encrypted_seed: None,
                key_ref: Some(public.key_ref),
                backend: Some(backend),
            }),
            Err(e) => {
                if let Err(r) = creator.retire_signing_key(&public.key_ref).await {
                    tracing::warn!(
                        target = "brutor::evidence",
                        key_ref = %public.key_ref,
                        error = %r,
                        "a created tenant evidence key that does not sign could not be disabled",
                    );
                }
                Err(RotateError::Backend(format!(
                    "the created key {}: {e}",
                    public.key_ref
                )))
            }
        };
    }
    let algorithm = req.algorithm.unwrap_or(KeyAlgorithm::EdDsa);
    let (seed, key) = loop {
        let mut seed = [0u8; 32];
        rand::Rng::fill(&mut rand::rng(), &mut seed);
        let key = match algorithm {
            KeyAlgorithm::EdDsa => Some(LocalKey::ed25519(&seed)),
            // A scalar out of range is drawn again (probability ~2^-32).
            KeyAlgorithm::Es256 => LocalKey::p256(&seed),
        };
        if let Some(k) = key {
            break (seed, k);
        }
    };
    let kid = kid_of(&key);
    let ct = encrypt_seed(&seed, &kid, tenant).map_err(RotateError::Encryption)?;
    Ok(NewKey {
        signer: Arc::new(key),
        custody: "sealed",
        encrypted_seed: Some(ct),
        key_ref: None,
        backend: None,
    })
}

/// The kid rules for a new tenant key: it is none of the deployment's
/// evidence keys (current or retired), not the audit chain's key, and no
/// key any tenant has had (active or retired). One key signs for one
/// tenant, so a verifier that pins a tenant's keys pins that tenant alone.
async fn check_kid_free(pool: &PgPool, kid: &str) -> Result<(), RotateError> {
    let kid = kid.to_ascii_lowercase();
    if kid_hex().is_some_and(|k| k == kid) {
        return Err(RotateError::KeyInUse(
            "the deployment's evidence key".into(),
        ));
    }
    if crate::services::audit_chain::signer()
        .is_some_and(|s| s.public_key().eq_ignore_ascii_case(&kid))
    {
        return Err(RotateError::KeyInUse("the audit chain's key".into()));
    }
    if retired_deployment_kids().contains(&kid) {
        return Err(RotateError::KeyInUse(
            "a retired deployment evidence key".into(),
        ));
    }
    let taken: Option<(String,)> =
        sqlx::query_as("SELECT status FROM evidence_signing_keys WHERE lower(kid) = $1")
            .bind(&kid)
            .fetch_optional(pool)
            .await?;
    if let Some((status,)) = taken {
        return Err(RotateError::KeyInUse(format!(
            "a tenant evidence key already ({status})"
        )));
    }
    Ok(())
}

/// [`rotate_with`] the process's tenant keys ([`TenantKeys::process`]).
pub async fn rotate(
    pool: &PgPool,
    tenant: &str,
    req: &RotateRequest,
) -> Result<Rotation, RotateError> {
    let keys = TenantKeys::process().map_err(|e| RotateError::Invalid(e.to_string()))?;
    rotate_with(pool, tenant, req, &keys).await
}

/// Rotate `tenant`'s key (creating its first one if it has none): make the
/// new key (and probe it, for a backend key), check the kid rules, seal the
/// rotation record with the key in force *now* (the old key — so the
/// hand-over is signed by the key a relying party already trusts), then
/// retire the old tenant key and store the new one, in one transaction.
/// The old key, when the gateway created it on the backend, is disabled
/// there afterwards; a created key whose rotation fails is disabled again.
pub async fn rotate_with(
    pool: &PgPool,
    tenant: &str,
    req: &RotateRequest,
    keys: &TenantKeys,
) -> Result<Rotation, RotateError> {
    if signing_key().is_none() {
        return Err(RotateError::Disabled);
    }
    if !per_tenant_key_enabled(pool, tenant).await? {
        return Err(RotateError::NotEnabled);
    }
    // Resolve the key in force from the database, not the cache.
    invalidate_tenant(pool, tenant).await;
    let old = {
        #[cfg(feature = "db-tests")]
        let resolved = match keys.backend.clone() {
            Some(b) => FORCE_BACKEND.scope(b, signing_key_for(pool, tenant)).await,
            None => signing_key_for(pool, tenant).await,
        };
        #[cfg(not(feature = "db-tests"))]
        let resolved = signing_key_for(pool, tenant).await;
        match resolved {
            Ok(k) => k.ok_or(RotateError::Disabled)?,
            // The way out of an unusable tenant key: it cannot sign its own
            // hand-over, so the deployment key does — the key every relying
            // party of this deployment already trusts and the one that signed
            // the tenant's first hand-over. The rotation record names the
            // unusable key as `previous_kid`, so the log says what happened.
            // Nothing else is ever sealed for this tenant under the
            // deployment key.
            Err(TenantKeyError::Unusable { kid }) | Err(TenantKeyError::Backend { kid, .. }) => {
                tracing::warn!(
                    target = "brutor::evidence",
                    tenant_id = %tenant,
                    unusable_kid = %kid,
                    "rotating away from an unusable per-tenant evidence key; the hand-over is \
                     signed by the deployment key",
                );
                signing_key().ok_or(RotateError::Disabled)?
            }
            Err(e) => return Err(RotateError::TenantKey(e)),
        }
    };
    let previous: Option<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT kid, custody, key_ref, backend FROM evidence_signing_keys \
         WHERE tenant_id = $1 AND status = 'active'",
    )
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    let old_kid = kid_of(old.as_ref());
    let new = new_key(pool, tenant, req, keys).await?;
    let stored = store_new(pool, tenant, &old, &old_kid, &new).await;
    let s = match stored {
        Ok(s) => s,
        Err(e) => {
            new.abandon().await;
            return Err(e);
        }
    };
    let new_kid = kid_of(new.signer.as_ref());
    if new.custody != "sealed" {
        connected()
            .insert(new_kid.clone(), new.signer.clone())
            .await;
    }
    invalidate_tenant(pool, tenant).await;
    let previous_key_disabled = match previous {
        Some((kid, custody, Some(key_ref), Some(backend))) if custody == "created" => {
            Some(retire_created(pool, &kid, &key_ref, &backend, keys.backend.as_ref()).await)
        }
        _ => None,
    };
    // The tenant signs with its new key: it is served again.
    super::key_availability::recovered(pool, tenant).await;
    Ok(Rotation {
        tenant_id: tenant.to_string(),
        kid: new_kid,
        previous_kid: old_kid,
        rotation_record_id: s.record_id,
        log_id: s.log_id,
        seq: s.seq,
        custody: new.custody,
        algorithm: new.signer.public_key().jose_alg(),
        previous_key_disabled,
    })
}

/// The kid rules, the hand-over record and the key swap of [`rotate_with`].
async fn store_new(
    pool: &PgPool,
    tenant: &str,
    old: &Signer,
    old_kid: &str,
    new: &NewKey,
) -> Result<crate::services::evidence::store::Sealed, RotateError> {
    let new_kid = kid_of(new.signer.as_ref());
    check_kid_free(pool, &new_kid).await?;
    let m = rotation_record(
        tenant,
        old_kid,
        new.signer.public_key(),
        brutor_time::UtcDateTime::now(),
    )
    .map_err(|e| RotateError::Record(e.to_string()))?;
    let sealed = crate::services::evidence::store::seal_items(
        pool,
        tenant,
        &[crate::services::evidence::store::Item::record(&m)],
        old.as_ref(),
    )
    .await?;
    let s = sealed
        .into_iter()
        .next()
        .ok_or_else(|| RotateError::Record("rotation record not sealed".into()))?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE evidence_signing_keys SET status = 'retired', retired_at = now(), \
         rotation_record_id = $2 WHERE tenant_id = $1 AND status = 'active'",
    )
    .bind(tenant)
    .bind(&s.record_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO evidence_signing_keys \
         (kid, tenant_id, encrypted_seed, status, rotation_record_id, custody, key_ref, backend) \
         VALUES ($1, $2, $3, 'active', $4, $5, $6, $7)",
    )
    .bind(&new_kid)
    .bind(tenant)
    .bind(&new.encrypted_seed)
    .bind(&s.record_id)
    .bind(new.custody)
    .bind(&new.key_ref)
    .bind(new.backend.as_ref().map(|b| b.name().to_owned()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brutor_keyring::backend::{BackendError, BackendHealth, Protection, WrappedKey};
    use brutor_keyring::signing::{KeySigner, PublicKey as BackendPublicKey, SigningAlgorithm};

    /// A backend holding one P-256 signing key; `broken` answers with the
    /// signatures of another key (a reference re-pointed behind the
    /// gateway's back).
    struct Backend {
        key: LocalKey,
        answers: LocalKey,
    }

    #[async_trait::async_trait]
    impl brutor_keyring::KeyBackend for Backend {
        fn name(&self) -> &str {
            "fake_kms"
        }
        fn default_key_ref(&self) -> Option<String> {
            None
        }
        async fn wrap(&self, k: &str, _: &[u8], _: &[u8]) -> Result<WrappedKey, BackendError> {
            Err(BackendError::NotConfigured(k.into()))
        }
        async fn unwrap(
            &self,
            w: &WrappedKey,
            _: &[u8],
        ) -> Result<brutor_keyring::SecretBytes, BackendError> {
            Err(BackendError::NotConfigured(w.key_ref.clone()))
        }
        async fn health(&self) -> BackendHealth {
            BackendHealth::healthy("fake_kms", None, Protection::Hsm, "fake")
        }
        fn signer(&self) -> Option<&dyn KeySigner> {
            Some(self)
        }
    }

    #[async_trait::async_trait]
    impl KeySigner for Backend {
        async fn public_key(&self, key_ref: &str) -> Result<BackendPublicKey, BackendError> {
            Ok(BackendPublicKey {
                key_ref: key_ref.to_owned(),
                algorithm: SigningAlgorithm::EcdsaP256Sha256,
                spki_der: self.key.public_key().kid(),
            })
        }
        async fn sign(
            &self,
            _: &str,
            _: SigningAlgorithm,
            message: &[u8],
        ) -> Result<Vec<u8>, BackendError> {
            Ok(self.answers.sign_now(message).unwrap())
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Env {
        Env::from_pairs(&env_vars::REGISTRY, pairs.iter().copied()).unwrap()
    }

    fn backend(answers: u8) -> Arc<dyn brutor_keyring::KeyBackend> {
        Arc::new(Backend {
            key: LocalKey::p256(&[1u8; 32]).unwrap(),
            answers: LocalKey::p256(&[answers; 32]).unwrap(),
        })
    }

    const REF: (&str, &str) = (
        "BRUTOR_EVIDENCE_SIGNING_KEY_REF",
        "arn:aws:kms:eu-west-1:1:key/e",
    );

    #[tokio::test]
    async fn a_key_reference_connects_to_an_es256_deployment_key() {
        let k = connect_configured(&env(&[REF]), Some(backend(1)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(k.public_key().jose_alg(), "ES256");
        assert_eq!(
            k.public_key().kid_hex(),
            LocalKey::p256(&[1u8; 32]).unwrap().public_key().kid_hex()
        );
        assert!(
            connect_configured(&env(&[]), Some(backend(1)))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_key_that_does_not_sign_stops_the_start() {
        // Its signatures do not verify under the public half it names.
        let err = connect_configured(&env(&[REF]), Some(backend(2)))
            .await
            .err()
            .unwrap();
        assert!(err.contains("does not sign"), "{err}");
        // No key backend to hold it.
        let err = connect_configured(&env(&[REF]), None).await.err().unwrap();
        assert!(err.contains("no key backend is configured"), "{err}");
    }

    #[test]
    fn tenant_custody_is_sealed_or_backend() {
        assert_eq!(
            tenant_custody_from(&env(&[])).unwrap(),
            TenantCustody::Sealed
        );
        for (raw, want) in [
            ("sealed", TenantCustody::Sealed),
            (" Backend ", TenantCustody::Backend),
        ] {
            let e = env(&[("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY", raw)]);
            assert_eq!(tenant_custody_from(&e).unwrap(), want, "{raw}");
        }
        let e = env(&[("BRUTOR_EVIDENCE_TENANT_KEY_CUSTODY", "kms")]);
        assert!(tenant_custody_from(&e).is_err());
    }

    #[test]
    fn backend_custody_needs_a_backend_that_creates() {
        assert!(check_tenant_custody(TenantCustody::Sealed, None).is_ok());
        let err = check_tenant_custody(TenantCustody::Backend, None).unwrap_err();
        assert!(err.contains("no key backend"), "{err}");
        // The test backend signs and creates nothing.
        let b = backend(1);
        let err = check_tenant_custody(TenantCustody::Backend, Some(&b)).unwrap_err();
        assert!(err.contains("does not create signing keys"), "{err}");
    }

    #[test]
    fn created_key_names_suit_every_backend_and_name_no_tenant() {
        let log = log_id_for("acme-corp");
        let a = created_key_name(&log);
        assert!(
            brutor_keyring::signing::NewSigningKey::valid_name(&a),
            "{a}"
        );
        assert!(a.starts_with(&format!("brutor-evidence-{}-", &log[..12])));
        assert!(!a.contains("acme"));
        assert_ne!(a, created_key_name(&log), "a random suffix");
    }

    #[test]
    fn a_rotation_request_names_a_key_and_an_algorithm_or_nothing() {
        let r: RotateRequest = serde_json::from_str("{}").unwrap();
        assert!(r.key_ref.is_none() && r.algorithm.is_none());
        let r: RotateRequest =
            serde_json::from_str(r#"{"key_ref": "arn:x", "algorithm": "EdDSA"}"#).unwrap();
        assert_eq!(r.algorithm, Some(KeyAlgorithm::EdDsa));
        assert_eq!(r.key_ref.as_deref(), Some("arn:x"));
        assert!(serde_json::from_str::<RotateRequest>(r#"{"algorithm": "RS256"}"#).is_err());
        assert!(serde_json::from_str::<RotateRequest>(r#"{"seed": "00"}"#).is_err());
    }

    #[test]
    fn a_seed_is_the_key_its_kid_says() {
        let seed = [7u8; 32];
        let ed = LocalKey::ed25519(&seed);
        let p = LocalKey::p256(&seed).unwrap();
        assert_eq!(
            key_of_seed(&seed, &ed.public_key().kid_hex())
                .unwrap()
                .public_key()
                .kid_hex(),
            ed.public_key().kid_hex()
        );
        assert_eq!(
            key_of_seed(&seed, &p.public_key().kid_hex())
                .unwrap()
                .public_key()
                .kid_hex(),
            p.public_key().kid_hex()
        );
    }

    #[test]
    fn one_key_is_never_both_the_audit_and_the_evidence_key() {
        let a = LocalKey::p256(&[1u8; 32]).unwrap().public_key().kid_hex();
        let b = LocalKey::p256(&[2u8; 32]).unwrap().public_key().kid_hex();
        assert!(distinct(Some(a.clone()), Some(b)).is_ok());
        assert!(distinct(Some(a.clone()), None).is_ok());
        let err = distinct(Some(a.clone()), Some(a.to_uppercase())).unwrap_err();
        assert!(err.contains("are one key"), "{err}");
    }

    #[test]
    fn retired_keys_and_documents_cover_p256_keys() {
        let p = LocalKey::p256(&[1u8; 32]).unwrap();
        let spki = p.public_key().kid_hex();
        let ed = LocalKey::ed25519(&[2u8; 32]).public_key().kid_hex();
        let e = env(&[(
            "BRUTOR_EVIDENCE_RETIRED_KEYS",
            &format!(
                "{}@2026-11-01T00:00:00Z, {ed}@2026-11-20T09:30:00+01:00",
                spki.to_uppercase()
            ),
        )]);
        assert_eq!(
            retired_kids_from(&e).unwrap(),
            vec![spki.clone(), ed.clone()]
        );
        let keys = retired_keys_from(&e).unwrap();
        assert_eq!(
            keys[1]
                .retired_at
                .to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
            "2026-11-20T08:30:00.000Z"
        );
        // A retired key without the instant it stopped signing, or with one
        // that is not an instant, is refused: it would be trusted for a
        // signature dated any time.
        for bad in [ed.clone(), format!("{ed}@"), format!("{ed}@2026-11-20")] {
            let e = env(&[("BRUTOR_EVIDENCE_RETIRED_KEYS", &bad)]);
            assert!(retired_kids_from(&e).is_err(), "{bad}");
        }
        // The document carries the window: valid_until on a retired key.
        let w = with_window(
            jwk(
                &PublicKey::from_kid_hex(&ed).unwrap(),
                "retired",
                "deployment",
                None,
            ),
            Some(keys[1].retired_at),
        );
        assert_eq!(w["valid_until"], "2026-11-20T08:30:00.000Z");
        // A stored key's window covers a replica's cached resolution.
        assert_eq!(
            stored_key_valid_until(keys[1].retired_at)
                .to_rfc3339_opts(brutor_time::SecondsFormat::Millis, true),
            "2026-11-20T08:31:00.000Z"
        );
        // A compressed point is no kid.
        let PublicKey::P256(vk) = p.public_key() else {
            unreachable!()
        };
        let compressed = hex::encode(vk.to_sec1_point(true).as_bytes());
        let e = env(&[(
            "BRUTOR_EVIDENCE_RETIRED_KEYS",
            &format!("{compressed}@2026-11-01T00:00:00Z"),
        )]);
        assert!(retired_kids_from(&e).is_err());
        // The JWK of a P-256 key is an EC key with its kid and ES256.
        let j = jwk(p.public_key(), "active", "deployment", None);
        assert_eq!(j["kty"], "EC");
        assert_eq!(j["crv"], "P-256");
        assert_eq!(j["alg"], "ES256");
        assert_eq!(j["kid"], spki.as_str());
        let mut t = brutor_verify::keys::TrustedKeys::unpinned();
        t.add_well_known(&serde_json::json!({"keys": [j]})).unwrap();
        assert_eq!(
            t.status(&spki),
            brutor_verify::keys::KidStatus::Trusted { retired: false }
        );
    }
}

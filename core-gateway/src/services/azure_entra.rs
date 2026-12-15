// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Microsoft Entra ID access tokens for Azure OpenAI and Azure AI Foundry
//! model rows (`auth_type = azure_ad`).
//!
//! A row names how the gateway signs in (`azure_auth_method` in its
//! `provider_config`):
//!
//! * `client_secret`: an Entra application (`azure_tenant_id`,
//!   `azure_client_id`) and its client secret (`azure_client_secret`), the
//!   OAuth 2.0 client-credentials grant.
//! * `client_certificate`: the same grant, the application proving itself
//!   with a certificate (`azure_client_certificate`, PEM certificate and
//!   private key): a client assertion signed PS256, `x5t#S256` the
//!   certificate's thumbprint.
//! * `managed_identity`: the managed identity of the Azure resource the
//!   gateway runs on, from the App Service / Container Apps identity endpoint
//!   (`IDENTITY_ENDPOINT`, `IDENTITY_HEADER`) or else the instance metadata
//!   service. `azure_client_id` picks a user-assigned identity.
//! * `workload_identity`: workload identity federation. The token the
//!   platform projects into the gateway's pod (`AZURE_FEDERATED_TOKEN_FILE`)
//!   is the client assertion of the Entra application (`azure_client_id`,
//!   else `AZURE_CLIENT_ID`) in its tenant (`azure_tenant_id`, else
//!   `AZURE_TENANT_ID`).
//!
//! The last two are the gateway's own identity, not the row's: a tenant may
//! use them only when the operator says so
//! (`BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS`). Otherwise any tenant
//! administrator could reach whatever the gateway's identity may reach.
//!
//! Tokens are cached per credential and refreshed before they expire: five
//! minutes before, or at half their lifetime for a shorter one. One caller
//! refreshes while the others keep using the token that is still valid; a
//! failed refresh never replaces a valid token and is never cached. A token
//! and a secret are never logged and never part of an error.

use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::env_vars;
use crate::models::db::LlmModel;

/// The `auth_type` of a row that signs in with Entra ID.
pub const AUTH_TYPE: &str = "azure_ad";

/// The scope a token is asked for when the row names none: Azure OpenAI and
/// the Azure AI Foundry model inference endpoints.
pub const DEFAULT_SCOPE: &str = "https://cognitiveservices.azure.com/.default";

/// The Entra authority hosts a row may name: the global cloud, Azure
/// Government and Azure operated by 21Vianet.
pub const AUTHORITY_HOSTS: [&str; 3] = [
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.partner.microsoftonline.cn",
];

/// The error type of a row whose Entra configuration cannot be used.
pub const MISCONFIGURED: &str = "provider_credential_missing";

/// The error type of a sign-in Entra (or the identity endpoint) refused or
/// did not answer.
pub const SIGN_IN_FAILED: &str = "provider_auth_failed";

/// The four ways a row signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    ClientSecret,
    ClientCertificate,
    ManagedIdentity,
    WorkloadIdentity,
}

impl Method {
    pub const ALL: [&'static str; 4] = [
        "client_secret",
        "client_certificate",
        "managed_identity",
        "workload_identity",
    ];

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "client_secret" => Self::ClientSecret,
            "client_certificate" => Self::ClientCertificate,
            "managed_identity" => Self::ManagedIdentity,
            "workload_identity" => Self::WorkloadIdentity,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecret => "client_secret",
            Self::ClientCertificate => "client_certificate",
            Self::ManagedIdentity => "managed_identity",
            Self::WorkloadIdentity => "workload_identity",
        }
    }

    /// The gateway's own identity rather than the row's.
    fn is_ambient(self) -> bool {
        matches!(self, Self::ManagedIdentity | Self::WorkloadIdentity)
    }
}

/// A row's Entra configuration, checked. Its `Debug` names no secret.
#[derive(Clone)]
pub struct Config {
    pub method: Method,
    /// The Entra tenant (directory) id or domain; `None` for a managed
    /// identity.
    pub tenant: Option<String>,
    /// The application (client) id; for a managed identity, the
    /// user-assigned identity's, or `None` for the system-assigned one.
    pub client_id: Option<String>,
    /// `https://<authority host>`.
    pub authority: String,
    /// The scope asked for (`<resource>/.default`).
    pub scope: String,
    secret: Option<String>,
    certificate: Option<Certificate>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("method", &self.method)
            .field("tenant", &self.tenant)
            .field("client_id", &self.client_id)
            .field("authority", &self.authority)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// A client certificate: its private key and the base64url SHA-256
/// thumbprint of its DER encoding.
#[derive(Clone)]
struct Certificate {
    key_pem: String,
    thumbprint_s256: String,
}

/// Whether the row signs in with Entra ID: an Azure OpenAI or Azure AI
/// Foundry row whose `auth_type` is `azure_ad`.
pub fn applies(model: &LlmModel) -> bool {
    model.auth_type.as_deref() == Some(AUTH_TYPE) && is_azure_provider(&model.provider)
}

/// The providers whose rows may sign in with Entra ID.
pub fn is_azure_provider(provider: &str) -> bool {
    matches!(provider, "azure" | "azure_ai")
}

/// A refusal of the row's configuration: the field and why, never a value.
fn refuse(model: &LlmModel, what: impl std::fmt::Display) -> String {
    format!(
        "{MISCONFIGURED}: model '{}' (provider '{}') signs in with Microsoft Entra ID, and {what}. \
         Nothing was sent.",
        model.model_name, model.provider
    )
}

fn nonempty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// An Entra tenant id (a GUID) or a verified domain name: what may stand in
/// the token endpoint's path.
fn is_tenant(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !value.starts_with(['-', '.'])
        && !value.ends_with(['-', '.'])
}

/// A GUID in its 8-4-4-4-12 form: an application (client) id.
fn is_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `https://<host>/.default`, or `https://<host>/<path>/.default`.
fn is_scope(value: &str) -> bool {
    let Some(resource) = value.strip_suffix("/.default") else {
        return false;
    };
    url::Url::parse(resource).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
    })
}

/// The row's Entra configuration, checked; `Err` says which field is wrong
/// and why. Asked at dispatch (`providers::dispatch_refusal`) and where the
/// token is made.
pub fn config(model: &LlmModel) -> Result<Config, String> {
    let Some(stored) = model.provider_config.as_deref() else {
        return Err(refuse(
            model,
            "it has no provider configuration (azure_auth_method and the fields it needs)",
        ));
    };
    let creds: crate::services::cloud_auth::ProviderCredentials = serde_json::from_str(stored)
        .map_err(|_| refuse(model, "its provider configuration is not readable"))?;
    let env = env_vars::process();
    let method_name = nonempty(creds.azure_auth_method.clone()).ok_or_else(|| {
        refuse(
            model,
            format!(
                "it names no azure_auth_method (one of {})",
                Method::ALL.join(", ")
            ),
        )
    })?;
    let method = Method::parse(&method_name).ok_or_else(|| {
        refuse(
            model,
            format!(
                "its azure_auth_method is not one of {}",
                Method::ALL.join(", ")
            ),
        )
    })?;

    let mut tenant = nonempty(creds.azure_tenant_id.clone());
    let mut client_id = nonempty(creds.azure_client_id.clone());
    let mut authority_host = nonempty(creds.azure_authority_host.clone());
    if method == Method::WorkloadIdentity {
        tenant = tenant.or_else(|| nonempty(env.string(&env_vars::AZURE_TENANT_ID)));
        client_id = client_id.or_else(|| nonempty(env.string(&env_vars::AZURE_CLIENT_ID)));
        authority_host = authority_host.or_else(|| {
            nonempty(env.string(&env_vars::AZURE_AUTHORITY_HOST)).map(|h| {
                h.trim_start_matches("https://")
                    .trim_end_matches('/')
                    .to_string()
            })
        });
    }

    let needs_tenant = method != Method::ManagedIdentity;
    match (&tenant, needs_tenant) {
        (None, true) => {
            return Err(refuse(
                model,
                if method == Method::WorkloadIdentity {
                    "it names no Entra tenant (azure_tenant_id, or AZURE_TENANT_ID in the \
                     gateway's environment)"
                } else {
                    "it names no Entra tenant (azure_tenant_id)"
                },
            ));
        }
        (Some(t), _) if !is_tenant(t) => {
            return Err(refuse(
                model,
                "its azure_tenant_id is not a tenant id (a GUID) or a domain name",
            ));
        }
        (Some(_), false) => {
            return Err(refuse(
                model,
                "a managed identity takes no azure_tenant_id (the identity's own tenant is used)",
            ));
        }
        _ => {}
    }
    if client_id.is_none() && matches!(method, Method::ClientSecret | Method::ClientCertificate) {
        return Err(refuse(model, "it names no application (azure_client_id)"));
    }
    if client_id.is_none() && method == Method::WorkloadIdentity {
        return Err(refuse(
            model,
            "it names no application (azure_client_id, or AZURE_CLIENT_ID in the gateway's \
             environment)",
        ));
    }
    if let Some(id) = &client_id
        && !is_guid(id)
    {
        return Err(refuse(
            model,
            "its azure_client_id is not an application (client) id: a GUID",
        ));
    }

    let authority_host = authority_host.unwrap_or_else(|| AUTHORITY_HOSTS[0].to_string());
    if !AUTHORITY_HOSTS.contains(&authority_host.as_str()) {
        return Err(refuse(
            model,
            format!(
                "its azure_authority_host is not an Entra authority host ({})",
                AUTHORITY_HOSTS.join(", ")
            ),
        ));
    }
    let scope = nonempty(creds.azure_scope.clone()).unwrap_or_else(|| DEFAULT_SCOPE.to_string());
    if !is_scope(&scope) {
        return Err(refuse(
            model,
            "its azure_scope is not a scope of the form https://<resource>/.default",
        ));
    }

    let secret = nonempty(creds.azure_client_secret.clone());
    let certificate_pem = nonempty(creds.azure_client_certificate.clone());
    let (secret, certificate) = match method {
        Method::ClientSecret => {
            if certificate_pem.is_some() {
                return Err(refuse(
                    model,
                    "it has an azure_client_certificate besides its client secret (choose \
                     client_certificate to sign in with the certificate)",
                ));
            }
            let Some(secret) = secret else {
                return Err(refuse(
                    model,
                    "it has no client secret (azure_client_secret)",
                ));
            };
            (Some(secret), None)
        }
        Method::ClientCertificate => {
            if secret.is_some() {
                return Err(refuse(
                    model,
                    "it has an azure_client_secret besides its certificate (choose \
                     client_secret to sign in with the secret)",
                ));
            }
            let Some(pem) = certificate_pem else {
                return Err(refuse(
                    model,
                    "it has no client certificate (azure_client_certificate: the PEM \
                     certificate and its private key)",
                ));
            };
            (
                None,
                Some(parse_certificate(&pem).map_err(|why| refuse(model, why))?),
            )
        }
        Method::ManagedIdentity | Method::WorkloadIdentity => {
            if secret.is_some() || certificate_pem.is_some() {
                return Err(refuse(
                    model,
                    format!(
                        "{} uses the gateway's own identity and takes no client secret or \
                         certificate",
                        method.as_str()
                    ),
                ));
            }
            (None, None)
        }
    };

    let config = Config {
        method,
        tenant: if needs_tenant { tenant } else { None },
        client_id,
        authority: format!("https://{authority_host}"),
        scope,
        secret,
        certificate,
    };
    if method.is_ambient() {
        ambient_permitted(model, &config)?;
    }
    if method == Method::WorkloadIdentity
        && nonempty(env.string(&env_vars::AZURE_FEDERATED_TOKEN_FILE)).is_none()
    {
        return Err(refuse(
            model,
            "the gateway has no federated token (AZURE_FEDERATED_TOKEN_FILE is not set: the \
             pod is not enabled for workload identity)",
        ));
    }
    Ok(config)
}

/// Whether the operator lets the row's tenant use the gateway's own Azure
/// identity (`BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS`): `<tenant>` for any
/// identity, `<tenant>:<client id>` for that one.
fn ambient_permitted(model: &LlmModel, config: &Config) -> Result<(), String> {
    let allowed = env_vars::process().list(&env_vars::BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS);
    let tenant = model.tenant_id.as_str();
    let client = config.client_id.as_deref().map(str::to_ascii_lowercase);
    let permitted = allowed.iter().any(|entry| match entry.split_once(':') {
        None => entry == tenant,
        Some((t, id)) => t == tenant && client.as_deref() == Some(id.to_ascii_lowercase().as_str()),
    });
    if permitted {
        Ok(())
    } else {
        Err(refuse(
            model,
            format!(
                "{} signs in as the gateway's own Azure identity, which this gateway's \
                 operator has not granted to tenant '{tenant}' \
                 (BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS)",
                config.method.as_str()
            ),
        ))
    }
}

/// The private key and the thumbprint of a PEM that holds one certificate
/// (the first is the client's) and one RSA private key.
fn parse_certificate(pem: &str) -> Result<Certificate, &'static str> {
    use base64::Engine;
    let section = |label: &str| -> Option<(usize, usize)> {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let start = pem.find(&begin)?;
        let stop = pem[start..].find(&end)? + start + end.len();
        Some((start, stop))
    };
    let (cert_start, cert_stop) = section("CERTIFICATE").ok_or(
        "its azure_client_certificate has no PEM certificate (-----BEGIN CERTIFICATE-----)",
    )?;
    let body: String = pem[cert_start..cert_stop]
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|_| "the certificate in its azure_client_certificate is not base64")?;
    let thumbprint_s256 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&der));
    let key = section("PRIVATE KEY")
        .or_else(|| section("RSA PRIVATE KEY"))
        .ok_or(
            "its azure_client_certificate has no private key (a PEM PRIVATE KEY or RSA PRIVATE \
             KEY section)",
        )?;
    let key_pem = pem[key.0..key.1].to_string();
    jsonwebtoken::EncodingKey::from_rsa_pem(key_pem.as_bytes())
        .map_err(|_| "the private key in its azure_client_certificate is not an RSA key")?;
    Ok(Certificate {
        key_pem,
        thumbprint_s256,
    })
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// A token in the cache.
#[derive(Clone)]
struct Token {
    value: String,
    expires_at: Instant,
    refresh_after: Instant,
}

impl Token {
    fn new(value: String, lifetime: Duration) -> Self {
        let now = Instant::now();
        // Five minutes before it expires, or at half its life for a token
        // that lives less than ten minutes.
        let ahead = Duration::from_secs(300).min(lifetime / 2);
        Self {
            value,
            expires_at: now + lifetime,
            refresh_after: now + lifetime.saturating_sub(ahead),
        }
    }

    /// Still accepted by the provider for a request sent now (with a margin
    /// for the time the request takes to arrive).
    fn usable(&self) -> bool {
        Instant::now() + Duration::from_secs(30) < self.expires_at
    }
}

/// One credential's place in the cache.
#[derive(Default)]
struct Slot {
    current: RwLock<Option<Token>>,
    /// Held while one caller signs in; the others wait or use `current`.
    refreshing: tokio::sync::Mutex<()>,
    /// No new sign-in before this, after one failed while `current` was
    /// still usable.
    retry_after: RwLock<Option<Instant>>,
}

static CACHE: LazyLock<moka::sync::Cache<[u8; 32], Arc<Slot>>> = LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(10_000)
        .time_to_idle(Duration::from_secs(24 * 3600))
        .build()
});

/// The cache key of a configuration: everything that decides which token
/// Entra issues, the secret included (hashed), so a changed credential is a
/// new entry.
fn cache_key(config: &Config) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [
        config.method.as_str(),
        config.tenant.as_deref().unwrap_or(""),
        config.client_id.as_deref().unwrap_or(""),
        config.authority.as_str(),
        config.scope.as_str(),
        config.secret.as_deref().unwrap_or(""),
        config
            .certificate
            .as_ref()
            .map_or("", |c| c.key_pem.as_str()),
    ] {
        h.update(part.len().to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

/// The cached token of the row, when one is usable now: what the Azure
/// adapter puts in the `Authorization` header. [`ensure_token`] is called
/// before, at every send site (`providers::authorize`).
pub fn cached_token(model: &LlmModel) -> Option<String> {
    let config = config(model).ok()?;
    let slot = CACHE.get(&cache_key(&config))?;
    let current = slot.current.read().unwrap_or_else(|e| e.into_inner());
    current
        .as_ref()
        .filter(|t| t.usable())
        .map(|t| t.value.clone())
}

/// Make sure the row has a usable token in the cache, signing in when it has
/// none or its token is due for refresh. `Err` is the refusal: the row's
/// configuration is wrong (`provider_credential_missing`) or the sign-in
/// failed (`provider_auth_failed`); the request is not sent.
pub async fn ensure_token(
    http: &reqwest::Client,
    model: &LlmModel,
) -> Result<(), (&'static str, String)> {
    let config = config(model).map_err(|reason| (MISCONFIGURED, reason))?;
    let slot = CACHE.get_with(cache_key(&config), || Arc::new(Slot::default()));
    let snapshot = || {
        slot.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    if snapshot().is_some_and(|t| Instant::now() < t.refresh_after) {
        return Ok(());
    }
    // A refresh failed a moment ago and the token still works: use it.
    let backing_off = slot
        .retry_after
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|at| Instant::now() < at);
    if backing_off && snapshot().is_some_and(|t| t.usable()) {
        return Ok(());
    }
    // A token that is still usable is used while another caller refreshes.
    let _guard = match slot.refreshing.try_lock() {
        Ok(guard) => guard,
        Err(_) if snapshot().is_some_and(|t| t.usable()) => return Ok(()),
        Err(_) => slot.refreshing.lock().await,
    };
    // Someone else may have refreshed while this caller waited.
    if snapshot().is_some_and(|t| Instant::now() < t.refresh_after) {
        return Ok(());
    }
    match sign_in(http, &config).await {
        Ok(token) => {
            *slot.current.write().unwrap_or_else(|e| e.into_inner()) = Some(token);
            *slot.retry_after.write().unwrap_or_else(|e| e.into_inner()) = None;
            Ok(())
        }
        Err(why) => {
            tracing::warn!(
                model = %model.model_name,
                method = config.method.as_str(),
                "Microsoft Entra ID sign-in failed: {why}"
            );
            if snapshot().is_some_and(|t| t.usable()) {
                *slot.retry_after.write().unwrap_or_else(|e| e.into_inner()) =
                    Some(Instant::now() + Duration::from_secs(10));
                return Ok(());
            }
            Err((
                SIGN_IN_FAILED,
                format!(
                    "{SIGN_IN_FAILED}: model '{}' (provider '{}') could not sign in with \
                     Microsoft Entra ID ({}): {why}. Nothing was sent.",
                    model.model_name,
                    model.provider,
                    config.method.as_str()
                ),
            ))
        }
    }
}

/// Endpoints the tests point at a mock server.
#[derive(Clone, Default)]
struct Endpoints {
    /// Replaces `https://<authority host>`.
    authority: Option<String>,
    /// Replaces the instance metadata service's token URL.
    imds: Option<String>,
}

static TEST_ENDPOINTS: LazyLock<RwLock<Endpoints>> =
    LazyLock::new(|| RwLock::new(Endpoints::default()));

/// Point the token endpoint (`authority`, in place of
/// `https://<authority host>`) and the instance metadata service (`imds`)
/// at a mock server. Tests only.
#[cfg(any(test, feature = "db-tests"))]
pub fn set_endpoints_for_tests(authority: Option<String>, imds: Option<String>) {
    *TEST_ENDPOINTS.write().unwrap_or_else(|e| e.into_inner()) = Endpoints { authority, imds };
    CACHE.invalidate_all();
}

fn endpoints() -> Endpoints {
    TEST_ENDPOINTS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The instance metadata service's token endpoint. Plain HTTP by design:
/// Azure serves IMDS only over HTTP, on the link-local address, from inside the
/// host (the request never leaves it); it has no HTTPS endpoint.
const IMDS_TOKEN_URL: &str = "http://169.254.169.254/metadata/identity/oauth2/token";

/// The client for the managed-identity endpoints: never through a proxy
/// (the instance metadata service answers only to a direct request from the
/// machine; the egress route connects this machine's own addresses
/// directly, `egress_proxy::Settings::routes`), and quick to give up. Built
/// through the outbound policy like
/// every other client, which also lets it reach the local identity endpoint
/// App Service and Container Apps run (`IDENTITY_ENDPOINT`, on loopback): its
/// only destinations are those two, set by the platform, never by a tenant.
/// `Err` when it cannot be built, and the sign-in fails.
static IDENTITY_CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    let policy = crate::services::outbound_policy::OutboundPolicy::with_allowed(&[
        "localhost",
        "127.0.0.0/8",
        "::1",
    ])
    .map_err(|e| format!("the managed identity client's policy is not one ({e})"))?
    // The instance metadata service: a platform endpoint, never allowed to
    // any other client (`OutboundPolicy::with_platform_endpoint`).
    .with_platform_endpoint(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        169, 254, 169, 254,
    )));
    crate::services::outbound_policy::client_builder_with(policy)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("the managed identity client could not be built ({e})"))
});

/// Sign in once. `Err` says why, with no secret and no token in it.
async fn sign_in(http: &reqwest::Client, config: &Config) -> Result<Token, String> {
    match config.method {
        Method::ManagedIdentity => managed_identity_token(config).await,
        Method::ClientSecret => {
            let secret = config.secret.as_deref().unwrap_or_default();
            client_credentials(http, config, &[("client_secret", secret)]).await
        }
        Method::ClientCertificate => {
            let assertion = client_assertion(config)?;
            client_credentials(
                http,
                config,
                &[
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", &assertion),
                ],
            )
            .await
        }
        Method::WorkloadIdentity => {
            // Read on every sign-in: the platform rotates the file.
            let path = env_vars::process()
                .path(&env_vars::AZURE_FEDERATED_TOKEN_FILE)
                .ok_or("AZURE_FEDERATED_TOKEN_FILE is not set")?;
            let assertion = tokio::fs::read_to_string(&path).await.map_err(|e| {
                format!("the federated token file could not be read ({})", e.kind())
            })?;
            let assertion = assertion.trim();
            if assertion.is_empty() {
                return Err("the federated token file is empty".to_string());
            }
            client_credentials(
                http,
                config,
                &[
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", assertion),
                ],
            )
            .await
        }
    }
}

/// The token endpoint of the configuration's tenant.
fn token_endpoint(config: &Config) -> String {
    let base = endpoints()
        .authority
        .unwrap_or_else(|| config.authority.clone());
    format!(
        "{}/{}/oauth2/v2.0/token",
        base.trim_end_matches('/'),
        config.tenant.as_deref().unwrap_or_default()
    )
}

/// The client assertion of a certificate credential: a JWT signed PS256 with
/// the certificate's key, naming the certificate by its SHA-256 thumbprint.
fn client_assertion(config: &Config) -> Result<String, String> {
    let certificate = config
        .certificate
        .as_ref()
        .ok_or("no certificate is configured")?;
    let client_id = config.client_id.as_deref().unwrap_or_default();
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::PS256);
    header.x5t_s256 = Some(certificate.thumbprint_s256.clone());
    let claims = serde_json::json!({
        "aud": format!(
            "{}/{}/oauth2/v2.0/token",
            config.authority,
            config.tenant.as_deref().unwrap_or_default()
        ),
        "iss": client_id,
        "sub": client_id,
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": now,
        "iat": now,
        "exp": now + 600,
    });
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(certificate.key_pem.as_bytes())
        .map_err(|_| "the certificate's private key cannot sign".to_string())?;
    jsonwebtoken::encode(&header, &claims, &key)
        .map_err(|_| "the client assertion could not be signed".to_string())
}

/// The OAuth 2.0 client-credentials grant at the tenant's token endpoint,
/// with `proof` (the client secret, or a client assertion).
async fn client_credentials(
    http: &reqwest::Client,
    config: &Config,
    proof: &[(&str, &str)],
) -> Result<Token, String> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "client_credentials"),
        ("client_id", config.client_id.as_deref().unwrap_or_default()),
        ("scope", config.scope.as_str()),
    ];
    form.extend_from_slice(proof);
    let response = http
        .post(token_endpoint(config))
        .form(&form)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("the token endpoint did not answer ({})", e.without_url()))?;
    read_token(response).await
}

/// A token from a managed-identity endpoint: the App Service / Container
/// Apps one when the platform provides it, else the instance metadata
/// service.
async fn managed_identity_token(config: &Config) -> Result<Token, String> {
    let env = env_vars::process();
    let client = IDENTITY_CLIENT.as_ref().map_err(Clone::clone)?;
    let resource = config.scope.trim_end_matches("/.default").to_string();
    let mut query: Vec<(&str, String)> = vec![("resource", resource)];
    if let Some(id) = &config.client_id {
        query.push(("client_id", id.clone()));
    }
    let request = match (
        nonempty(env.string(&env_vars::IDENTITY_ENDPOINT)),
        nonempty(env.string(&env_vars::IDENTITY_HEADER)),
    ) {
        (Some(endpoint), Some(header)) => {
            query.push(("api-version", "2019-08-01".to_string()));
            client
                .get(endpoint)
                .header("X-IDENTITY-HEADER", header)
                .query(&query)
        }
        _ => {
            query.push(("api-version", "2018-02-01".to_string()));
            let url = endpoints()
                .imds
                .unwrap_or_else(|| IMDS_TOKEN_URL.to_string());
            client.get(url).header("Metadata", "true").query(&query)
        }
    };
    let response = request.send().await.map_err(|e| {
        format!(
            "the managed identity endpoint did not answer ({}): the gateway may not run on an \
             Azure resource with a managed identity",
            e.without_url()
        )
    })?;
    read_token(response).await
}

/// The token in an Entra or managed-identity answer: `access_token` and its
/// lifetime (`expires_in`, else `expires_on`; a number or a string of one).
async fn read_token(response: reqwest::Response) -> Result<Token, String> {
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .map_err(|_| format!("the token endpoint answered {status} with no JSON body"))?;
    if !status.is_success() {
        let code = body.get("error").and_then(Value::as_str).unwrap_or("error");
        let description: String = body
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(400)
            .collect();
        return Err(format!(
            "the token endpoint answered {status}: {code}{}{description}",
            if description.is_empty() { "" } else { ": " }
        ));
    }
    let token = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or("the token endpoint's answer has no access_token")?;
    let number = |field: &str| -> Option<i64> {
        match body.get(field)? {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    };
    let lifetime = match (number("expires_in"), number("expires_on")) {
        (Some(secs), _) => secs,
        (None, Some(at)) => at - brutor_time::UtcDateTime::now().unix_seconds(),
        (None, None) => return Err("the token endpoint's answer says no lifetime".to_string()),
    };
    if lifetime <= 60 {
        return Err("the token endpoint answered with a token that expires within a minute".into());
    }
    Ok(Token::new(
        token.to_string(),
        Duration::from_secs(lifetime as u64),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::llm_adapter::make_test_model;
    use serde_json::json;
    use wiremock::matchers::{body_string_contains, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The tests here share the process's endpoint override and cache.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn row(config: Value) -> LlmModel {
        let mut m = make_test_model("azure", "azure/gpt-5.2");
        m.auth_type = Some(AUTH_TYPE.into());
        m.api_key = None;
        m.provider_config = Some(config.to_string());
        m
    }

    fn secret_row() -> LlmModel {
        row(json!({
            "azure_auth_method": "client_secret",
            "azure_tenant_id": TENANT,
            "azure_client_id": CLIENT,
            "azure_client_secret": "s3cret-value"
        }))
    }

    #[test]
    fn a_row_names_its_method_and_the_fields_it_needs() {
        let reason = config(&row(json!({"azure_tenant_id": TENANT}))).unwrap_err();
        assert!(reason.contains("azure_auth_method"), "{reason}");
        let reason = config(&row(json!({"azure_auth_method": "password"}))).unwrap_err();
        assert!(reason.contains("not one of"), "{reason}");
        let reason = config(&row(json!({
            "azure_auth_method": "client_secret", "azure_tenant_id": TENANT, "azure_client_id": CLIENT
        })))
        .unwrap_err();
        assert!(reason.contains("azure_client_secret"), "{reason}");
        let reason = config(&row(json!({
            "azure_auth_method": "client_secret", "azure_tenant_id": "a/b", "azure_client_id": CLIENT,
            "azure_client_secret": "x"
        })))
        .unwrap_err();
        assert!(reason.contains("azure_tenant_id"), "{reason}");
        let reason = config(&row(json!({
            "azure_auth_method": "client_secret", "azure_tenant_id": TENANT, "azure_client_id": "app",
            "azure_client_secret": "x"
        })))
        .unwrap_err();
        assert!(reason.contains("GUID"), "{reason}");
        let reason = config(&row(json!({
            "azure_auth_method": "client_secret", "azure_tenant_id": TENANT, "azure_client_id": CLIENT,
            "azure_client_secret": "x", "azure_authority_host": "login.evil.example"
        })))
        .unwrap_err();
        assert!(reason.contains("authority"), "{reason}");
        let reason = config(&row(json!({
            "azure_auth_method": "client_secret", "azure_tenant_id": TENANT, "azure_client_id": CLIENT,
            "azure_client_secret": "x", "azure_scope": "http://plain/.default"
        })))
        .unwrap_err();
        assert!(reason.contains("azure_scope"), "{reason}");
        // No refusal quotes a secret.
        assert!(!reason.contains("\"x\""));
        let ok = config(&secret_row()).unwrap();
        assert_eq!(ok.scope, DEFAULT_SCOPE);
        assert_eq!(ok.authority, "https://login.microsoftonline.com");
        assert!(!format!("{ok:?}").contains("s3cret"));
    }

    /// The gateway's own identity is refused to a tenant the operator has
    /// not granted it to.
    #[test]
    fn the_gateways_identity_is_refused_without_the_operators_grant() {
        let reason = config(&row(json!({"azure_auth_method": "managed_identity"}))).unwrap_err();
        assert!(
            reason.contains("BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS"),
            "{reason}"
        );
        let reason = config(&row(json!({
            "azure_auth_method": "managed_identity", "azure_client_secret": "x"
        })))
        .unwrap_err();
        assert!(reason.contains("takes no client secret"), "{reason}");
    }

    #[tokio::test]
    async fn a_client_secret_row_gets_a_token_and_reuses_it() {
        let _serial = SERIAL.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/{TENANT}/oauth2/v2.0/token")))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains(format!("client_id={CLIENT}")))
            .and(body_string_contains("client_secret=s3cret-value"))
            .and(body_string_contains(
                "scope=https%3A%2F%2Fcognitiveservices.azure.com%2F.default",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "token_type": "Bearer", "expires_in": 3599, "access_token": "tok-1"
            })))
            .expect(1)
            .mount(&server)
            .await;
        set_endpoints_for_tests(Some(server.uri()), None);
        let model = secret_row();
        let http = reqwest::Client::new();
        assert_eq!(cached_token(&model), None);
        ensure_token(&http, &model).await.unwrap();
        ensure_token(&http, &model).await.unwrap();
        assert_eq!(cached_token(&model).as_deref(), Some("tok-1"));
        set_endpoints_for_tests(None, None);
    }

    /// A token close to its expiry is refreshed; a refresh that fails while
    /// it is still usable keeps it; once it is not usable the call is
    /// refused with Entra's own error, never with the secret.
    #[tokio::test]
    async fn a_token_is_refreshed_before_it_expires_and_a_failure_is_never_cached() {
        let _serial = SERIAL.lock().await;
        let server = MockServer::start().await;
        set_endpoints_for_tests(Some(server.uri()), None);
        let model = secret_row();
        let http = reqwest::Client::new();
        // A token that lives 100 s is refreshed after 50 s; seed one that is
        // already past that point.
        let config = config(&model).unwrap();
        let slot = CACHE.get_with(cache_key(&config), || Arc::new(Slot::default()));
        let mut old = Token::new("tok-old".into(), Duration::from_secs(100));
        old.refresh_after = Instant::now() - Duration::from_secs(1);
        *slot.current.write().unwrap() = Some(old);

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": "invalid_client",
                "error_description": "AADSTS7000215: Invalid client secret provided."
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        // The refresh fails; the old token is still usable and kept.
        ensure_token(&http, &model).await.unwrap();
        assert_eq!(cached_token(&model).as_deref(), Some("tok-old"));

        // Expired: the next failure is the caller's refusal.
        *slot.current.write().unwrap() = None;
        *slot.retry_after.write().unwrap() = None;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": "invalid_client", "error_description": "AADSTS7000215: bad secret"
            })))
            .mount(&server)
            .await;
        let (kind, reason) = ensure_token(&http, &model).await.unwrap_err();
        assert_eq!(kind, SIGN_IN_FAILED);
        assert!(reason.contains("invalid_client"), "{reason}");
        assert!(!reason.contains("s3cret"), "{reason}");
        assert_eq!(cached_token(&model), None, "a failure is not cached");
        set_endpoints_for_tests(None, None);
    }

    /// A test certificate and key (RSA 2048), made for this test only.
    fn test_certificate() -> String {
        include_str!("../../tests/fixtures/azure_entra_test_certificate.pem").to_string()
    }

    #[tokio::test]
    async fn a_certificate_row_sends_a_ps256_assertion_naming_its_thumbprint() {
        let _serial = SERIAL.lock().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/{TENANT}/oauth2/v2.0/token")))
            .and(body_string_contains(
                "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "expires_in": "3599", "access_token": "tok-cert"
            })))
            .mount(&server)
            .await;
        set_endpoints_for_tests(Some(server.uri()), None);
        let model = row(json!({
            "azure_auth_method": "client_certificate",
            "azure_tenant_id": TENANT,
            "azure_client_id": CLIENT,
            "azure_client_certificate": test_certificate()
        }));
        ensure_token(&reqwest::Client::new(), &model).await.unwrap();
        assert_eq!(cached_token(&model).as_deref(), Some("tok-cert"));
        let request = &server.received_requests().await.unwrap()[0];
        let form: std::collections::HashMap<String, String> =
            serde_urlencoded::from_bytes(&request.body).unwrap();
        let header = jsonwebtoken::decode_header(&form["client_assertion"]).unwrap();
        assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
        let thumbprint = header.x5t_s256.expect("x5t#S256");
        assert_eq!(thumbprint.len(), 43, "base64url of 32 bytes");
        assert!(!form.contains_key("client_secret"));
        set_endpoints_for_tests(None, None);
    }

    #[test]
    fn a_certificate_without_its_key_is_refused() {
        let pem = test_certificate();
        let cert_only: String = pem
            .split(concat!("-----BEGIN ", "PRIVATE KEY-----"))
            .next()
            .unwrap()
            .to_string();
        let reason = config(&row(json!({
            "azure_auth_method": "client_certificate", "azure_tenant_id": TENANT,
            "azure_client_id": CLIENT, "azure_client_certificate": cert_only
        })))
        .unwrap_err();
        assert!(reason.contains("private key"), "{reason}");
    }

    /// The instance metadata service: `Metadata: true`, the resource of the
    /// scope, the user-assigned identity's client id, `expires_on` as a
    /// string of seconds.
    #[test]
    fn a_managed_identity_row_asks_the_metadata_service() {
        crate::services::cloud_auth::ambient_test::in_child(
            module_path!(),
            "a_managed_identity_row_asks_the_metadata_service",
            &[(
                "BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS",
                "other, tenant-1:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            )],
            || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let server = MockServer::start().await;
                    let expires_on = (brutor_time::UtcDateTime::now().unix_seconds() + 3600).to_string();
                    Mock::given(method("GET"))
                        .and(path("/metadata/identity/oauth2/token"))
                        .and(header("Metadata", "true"))
                        .and(query_param("resource", "https://cognitiveservices.azure.com"))
                        .and(query_param("client_id", CLIENT))
                        .and(query_param("api-version", "2018-02-01"))
                        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                            "access_token": "tok-mi", "expires_on": expires_on,
                            "resource": "https://cognitiveservices.azure.com", "token_type": "Bearer"
                        })))
                        .mount(&server)
                        .await;
                    set_endpoints_for_tests(
                        None,
                        Some(format!("{}/metadata/identity/oauth2/token", server.uri())),
                    );
                    let mut model = row(json!({
                        "azure_auth_method": "managed_identity", "azure_client_id": CLIENT
                    }));
                    model.tenant_id = "tenant-1".into();
                    ensure_token(&reqwest::Client::new(), &model).await.unwrap();
                    assert_eq!(cached_token(&model).as_deref(), Some("tok-mi"));
                    // Another identity is not granted to the tenant.
                    let other = row(json!({
                        "azure_auth_method": "managed_identity",
                        "azure_client_id": "99999999-bbbb-cccc-dddd-eeeeeeeeeeee"
                    }));
                    let mut other = other;
                    other.tenant_id = "tenant-1".into();
                    assert!(config(&other).is_err());
                });
            },
        );
    }

    /// Workload identity: the projected token is the client assertion, read
    /// from the file on every sign-in.
    #[test]
    fn a_workload_identity_row_exchanges_the_projected_token() {
        let dir = std::env::temp_dir().join(format!("brutor-wif-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "projected.jwt.value\n").unwrap();
        let file_name = file.to_string_lossy().to_string();
        crate::services::cloud_auth::ambient_test::in_child(
            module_path!(),
            "a_workload_identity_row_exchanges_the_projected_token",
            &[
                ("BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS", "tenant-1"),
                ("AZURE_FEDERATED_TOKEN_FILE", file_name.as_str()),
                ("AZURE_TENANT_ID", TENANT),
                ("AZURE_CLIENT_ID", CLIENT),
            ],
            || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let server = MockServer::start().await;
                    Mock::given(method("POST"))
                        .and(path(format!("/{TENANT}/oauth2/v2.0/token")))
                        .and(body_string_contains("client_assertion=projected.jwt.value"))
                        .and(body_string_contains(format!("client_id={CLIENT}")))
                        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                            "expires_in": 3599, "access_token": "tok-wif"
                        })))
                        .mount(&server)
                        .await;
                    set_endpoints_for_tests(Some(server.uri()), None);
                    let mut model = row(json!({"azure_auth_method": "workload_identity"}));
                    model.tenant_id = "tenant-1".into();
                    ensure_token(&reqwest::Client::new(), &model).await.unwrap();
                    assert_eq!(cached_token(&model).as_deref(), Some("tok-wif"));
                });
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

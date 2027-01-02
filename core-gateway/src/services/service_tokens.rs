// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The service token the gateway holds for one MCP server
//!
//! An MCP server registered with `auth_type = "oauth_client_credentials"`
//! takes a machine token, not a person's. The gateway itself is the OAuth
//! client: it obtains the token from the server's identity provider with the
//! client credentials grant (RFC 6749 §4.4), using the server's own OAuth App
//! Client (`mcp_servers.service_oauth_client_id`), and sends it as the bearer
//! of every call to that server.
//!
//! - **One token per server.** It is kept sealed on the keyring in
//!   `mcp_service_tokens` (shared by every replica, kept across restarts) and
//!   opened into a process cache. A token obtained with another client
//!   configuration (client id, secret, scopes, audience, token endpoint) is
//!   stale: [`fingerprint`] changes and the next call obtains a new one.
//! - **Single flight.** Within the process one caller per server obtains
//!   the token while the others wait for it; across replicas a transaction
//!   advisory lock per server does the same, and a replica that waited reads
//!   the token the other one stored.
//! - **Renewed before expiry**, at [`renew_at`]: 80 % of the lifetime, at
//!   most 60 s early. A renewal that fails while the held token is still
//!   valid serves that token (and is audited); with no valid token the call
//!   is refused with `502 service_token_unavailable` and never forwarded.
//!   An IdP answer of `invalid_client` drops the stored token.
//! - **Audited.** Every acquisition and every failure is a `proxy_logs` row
//!   of type `oauth`, flow `client_credentials`, carrying the caller (agent,
//!   API key) whose call needed it. The token is never logged, answered or
//!   written to Redis.
//!
//! The upstream sees one identity, the server's service account; who made
//! each call is recorded by the gateway's own audit of that call.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::Response;
use brutor_time::{SignedDuration, UtcDateTime};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::models::auth::AuthContext;
use crate::models::db::{IdpServer, McpServer};
use crate::services::SharedState;
use crate::services::encryption::Row;
use crate::services::tenant_limits::Places;

/// The `auth_type` of a server called with the gateway's service token.
pub const AUTH_TYPE: &str = "oauth_client_credentials";

/// The `oauth_flow_type` of the audit rows of this module (and the
/// `proxy_subtype` of its grant rows: a credential exchange).
pub const FLOW_TYPE: &str = crate::constants::proxy_subtype::CLIENT_CREDENTIALS;

/// The refusal code of a call that cannot be given its service token.
pub const UNAVAILABLE_CODE: &str = "service_token_unavailable";

/// How long the IdP may take to answer the grant.
pub const GRANT_TIMEOUT: Duration = Duration::from_secs(10);

/// The lifetime assumed when the IdP answers no `expires_in`.
pub const DEFAULT_LIFETIME_SECS: i64 = 300;

/// The longest lifetime believed, whatever the IdP answers.
pub const MAX_LIFETIME_SECS: i64 = 24 * 3600;

/// Renewal starts at most this long before expiry.
pub const MAX_RENEW_EARLY_SECS: i64 = 60;

/// The largest token response read.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Whether calls of `server` carry the gateway's service token.
pub fn is_service_token_server(server: &McpServer) -> bool {
    server.auth_type.as_deref() == Some(AUTH_TYPE)
}

/// The facade's answer to a caller's own `grant_type=client_credentials`.
///
/// The one place this choice sits. The facade does not issue service tokens
/// to callers: a token minted for the service identity would act as that
/// identity for whoever holds it, outside the per-call governance and
/// attribution of the gateway. A server that needs a machine token uses
/// [`AUTH_TYPE`], and the gateway holds the token itself.
pub fn caller_client_credentials_refusal() -> (StatusCode, &'static str, String) {
    (
        StatusCode::BAD_REQUEST,
        "unsupported_grant_type",
        format!(
            "client_credentials is not issued to callers: register the MCP server with the auth \
             type {AUTH_TYPE}, and the gateway obtains and holds the service token itself"
        ),
    )
}

/// A service token. Its `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceToken(String);

impl ServiceToken {
    /// The bearer value. Only for the `Authorization` header of the call.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ServiceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceToken(<redacted>)")
    }
}

/// What the caller is given for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bearer {
    pub token: ServiceToken,
    /// The `oauth_app_clients.id` the token was obtained with.
    pub oauth_client_id: String,
    pub idp_id: String,
}

/// Why a call cannot be given its service token.
#[derive(Debug)]
pub enum Refusal {
    /// The server, its client or its IdP cannot obtain a token (an operator
    /// must fix the configuration).
    NotConfigured(String),
    /// The IdP did not issue a token.
    Unavailable(String),
    /// The configuration or the stored token could not be read or written.
    Store(sqlx::Error),
}

impl Refusal {
    /// The answer to the caller.
    pub fn response(&self) -> Response {
        match self {
            Refusal::NotConfigured(why) | Refusal::Unavailable(why) => {
                crate::services::error_envelope::canonical_error_response(
                    StatusCode::BAD_GATEWAY,
                    &json!({"error": {
                        "code": UNAVAILABLE_CODE,
                        "type": "upstream_credential",
                        "message": format!(
                            "The gateway holds no service token for this MCP server, so the call \
                             was not sent: {why}"
                        ),
                    }})
                    .to_string(),
                )
            }
            Refusal::Store(e) => {
                crate::services::db_errors::unavailable("the MCP server's service token", e)
            }
        }
    }

    pub(crate) fn reason(&self) -> String {
        match self {
            Refusal::NotConfigured(w) | Refusal::Unavailable(w) => w.clone(),
            Refusal::Store(e) => format!("store: {e}"),
        }
    }
}

/// The configuration a token is obtained with.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClientConfig {
    pub oauth_client_id: String,
    pub tenant_id: String,
    pub client_id: String,
    pub encrypted_client_secret: Option<String>,
    pub client_type: Option<String>,
    pub scopes: Option<serde_json::Value>,
    pub allowed_grant_types: Option<serde_json::Value>,
    pub token_audience: Option<String>,
    pub client_active: bool,
    pub idp_id: String,
}

/// The hex SHA-256 over everything a token was obtained with. A stored token
/// with another fingerprint is not used.
pub fn fingerprint(c: &ClientConfig, idp: &IdpServer) -> String {
    let mut h = Sha256::new();
    for part in [
        c.oauth_client_id.as_str(),
        c.client_id.as_str(),
        c.encrypted_client_secret.as_deref().unwrap_or(""),
        &scope_param(c).unwrap_or_default(),
        c.token_audience.as_deref().unwrap_or(""),
        idp.id.as_str(),
        idp.token_endpoint.as_deref().unwrap_or(""),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

/// The client's scopes as the `scope` parameter, or none.
pub fn scope_param(c: &ClientConfig) -> Option<String> {
    let scopes: Vec<&str> = c
        .scopes
        .as_ref()
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str()).map(str::trim).collect())
        .unwrap_or_default();
    let joined = scopes
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!joined.is_empty()).then_some(joined)
}

/// When a token obtained at `obtained` and expiring at `expires` is renewed:
/// 80 % of its lifetime, at most [`MAX_RENEW_EARLY_SECS`] before expiry.
pub fn renew_at(obtained: UtcDateTime, expires: UtcDateTime) -> UtcDateTime {
    let lifetime = (expires - obtained).as_secs().max(0);
    let early = (lifetime / 5).min(MAX_RENEW_EARLY_SECS);
    expires - SignedDuration::from_secs(early)
}

/// A token the IdP answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Issued {
    pub token: ServiceToken,
    pub lifetime_secs: i64,
    pub scope: Option<String>,
}

/// The grant's failure, as the IdP put it.
#[derive(Debug, PartialEq, Eq)]
pub enum GrantError {
    /// `invalid_client` / `unauthorized_client`: the credentials are refused.
    ClientRefused(String),
    /// Any other refusal, or an answer that is not a usable token.
    Failed(String),
}

impl GrantError {
    fn message(&self) -> &str {
        match self {
            GrantError::ClientRefused(m) | GrantError::Failed(m) => m,
        }
    }
}

/// Read the IdP's answer to the grant (RFC 6749, sections 5.1 and 5.2).
pub fn parse_token_response(status: u16, body: &[u8]) -> Result<Issued, GrantError> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| GrantError::Failed(format!("the IdP answered {status} with no JSON body")))?;
    if !(200..300).contains(&status) {
        let code = v.get("error").and_then(|e| e.as_str()).unwrap_or("");
        let msg = format!(
            "the IdP refused the client credentials grant ({status}{})",
            if code.is_empty() {
                String::new()
            } else {
                format!(", {}", code.chars().take(64).collect::<String>())
            }
        );
        return Err(match code {
            "invalid_client" | "unauthorized_client" => GrantError::ClientRefused(msg),
            _ => GrantError::Failed(msg),
        });
    }
    let token = v
        .get("access_token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| GrantError::Failed("the IdP answered no access_token".into()))?;
    if token.chars().any(|c| c.is_control() || c == ' ') {
        return Err(GrantError::Failed(
            "the IdP's access_token is not a bearer value".into(),
        ));
    }
    match v.get("token_type").and_then(|t| t.as_str()) {
        Some(t) if t.eq_ignore_ascii_case("bearer") => {}
        Some(_) => {
            return Err(GrantError::Failed(
                "the IdP issued a token that is not a bearer token".into(),
            ));
        }
        None => {
            return Err(GrantError::Failed("the IdP answered no token_type".into()));
        }
    }
    let lifetime_secs = match v.get("expires_in") {
        None | Some(serde_json::Value::Null) => DEFAULT_LIFETIME_SECS,
        Some(e) => {
            let secs = e
                .as_i64()
                .or_else(|| e.as_str().and_then(|s| s.trim().parse().ok()))
                .ok_or_else(|| GrantError::Failed("the IdP's expires_in is not a number".into()))?;
            if secs <= 0 {
                return Err(GrantError::Failed(
                    "the IdP issued a token that has already expired".into(),
                ));
            }
            secs.min(MAX_LIFETIME_SECS)
        }
    };
    Ok(Issued {
        token: ServiceToken(token.to_string()),
        lifetime_secs,
        scope: v.get("scope").and_then(|s| s.as_str()).map(String::from),
    })
}

/// A token held in the process.
#[derive(Clone)]
struct Held {
    token: ServiceToken,
    fingerprint: String,
    expires_at: UtcDateTime,
    renew_at: UtcDateTime,
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    client_fingerprint: String,
    encrypted_access_token: String,
    expires_at: UtcDateTime,
    obtained_at: UtcDateTime,
}

/// The process's service tokens, one slot per (tenant, server).
#[derive(Default)]
pub struct ServiceTokens {
    slots: Mutex<HashMap<(String, String), Arc<tokio::sync::Mutex<Option<Held>>>>>,
}

/// The sealed column of a stored token.
pub fn token_row<'a>(server_id: &'a str, tenant_id: &'a str) -> Row<'a> {
    Row::new(
        "mcp_service_tokens",
        "encrypted_access_token",
        server_id,
        Some(tenant_id),
    )
}

impl ServiceTokens {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self, tenant_id: &str, server_id: &str) -> Arc<tokio::sync::Mutex<Option<Held>>> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots
            .entry((tenant_id.to_string(), server_id.to_string()))
            .or_default()
            .clone()
    }

    /// Drop what the process holds for a server.
    pub async fn forget(&self, tenant_id: &str, server_id: &str) {
        *self.slot(tenant_id, server_id).lock().await = None;
    }
}

/// How long a token whose renewal failed is served before the next attempt.
pub const RENEWAL_RETRY_SECS: i64 = 5;

/// The call a token is needed for: who made it, and for which server.
struct Need<'a> {
    state: &'a SharedState,
    auth_ctx: &'a AuthContext,
    tenant_id: &'a str,
    server: &'a McpServer,
    started: std::time::Instant,
}

/// The service token for a call of `server` made by `auth_ctx`.
pub async fn bearer(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    server: &McpServer,
) -> Result<Bearer, Refusal> {
    let need = Need {
        state,
        auth_ctx,
        tenant_id,
        server,
        started: std::time::Instant::now(),
    };
    let Some(client_row) = server
        .service_oauth_client_id
        .as_deref()
        .filter(|c| !c.is_empty())
    else {
        return Err(Refusal::NotConfigured(
            "the server names no OAuth App Client for its service token".into(),
        ));
    };
    let (config, idp) = load_config(state, tenant_id, client_row).await?;
    if let Err(why) = usable(&config, &idp) {
        let refusal = Refusal::NotConfigured(why);
        audit(&need, &idp, None, Some(&refusal));
        return Err(refusal);
    }
    let fp = fingerprint(&config, &idp);
    let held_for = |h: &Held| Bearer {
        token: h.token.clone(),
        oauth_client_id: config.oauth_client_id.clone(),
        idp_id: idp.id.clone(),
    };

    let slot = state.service_tokens.slot(tenant_id, &server.id);
    let mut held = slot.lock().await;
    let now = UtcDateTime::now();
    if let Some(h) = held
        .as_ref()
        .filter(|h| h.fingerprint == fp && now < h.renew_at)
    {
        return Ok(held_for(h));
    }
    let in_process = held
        .as_ref()
        .filter(|h| h.fingerprint == fp && now < h.expires_at)
        .cloned();

    // A client-credentials grant from here on: dropped with the call before
    // its row is written, the guard writes the grant's row as interrupted,
    // with the grant's subtype (`proxy_logger::ExchangeInFlight`).
    let in_flight = crate::services::proxy_logger::ExchangeInFlight::begin(
        state,
        crate::services::proxy_logger::CredentialGrant::ClientCredentials,
        AuthContext {
            tenant_id: if auth_ctx.tenant_id.is_empty() {
                tenant_id.to_owned()
            } else {
                auth_ctx.tenant_id.clone()
            },
            ..auth_ctx.clone()
        },
        format!("/{}/{}/client_credentials", server.id, idp.id),
        uuid::Uuid::new_v4().to_string(),
    )
    .for_server(&server.id, &idp.id);
    let outcome = obtain(&need, &config, &idp, &fp).await;
    in_flight.finish();
    let (h, refusal) = match outcome {
        Ok(Obtained::Stored(h)) => (h, None),
        Ok(Obtained::Issued(h, issued)) => {
            audit(&need, &idp, Some(&issued), None);
            (h, None)
        }
        Ok(Obtained::RenewalFailed(h, refusal)) => (h, Some(refusal)),
        Err(refusal) => match (refusal, in_process) {
            // Not even the stored token could be read: the one this process
            // holds still serves while it is valid.
            (r @ (Refusal::Store(_) | Refusal::Unavailable(_)), Some(h)) => (h, Some(r)),
            (r, _) => {
                audit(&need, &idp, None, Some(&r));
                *held = None;
                return Err(r);
            }
        },
    };
    let h = match refusal {
        None => h,
        Some(refusal) => {
            // A valid token whose renewal failed: served, the failure
            // audited, the next attempt in a few seconds rather than on
            // every call.
            audit(&need, &idp, None, Some(&refusal));
            let retry = UtcDateTime::now() + SignedDuration::from_secs(RENEWAL_RETRY_SECS);
            Held {
                renew_at: retry.min(h.expires_at),
                ..h
            }
        }
    };
    let out = held_for(&h);
    *held = Some(h);
    Ok(out)
}

/// What [`obtain`] found or got.
enum Obtained {
    /// The stored token is current.
    Stored(Held),
    /// The IdP issued a new one (stored).
    Issued(Held, Issued),
    /// The IdP did not renew the stored token, which is still valid.
    RenewalFailed(Held, Refusal),
}

/// Whether `config` and `idp` can obtain a token, or why not.
pub fn usable(config: &ClientConfig, idp: &IdpServer) -> Result<(), String> {
    if !config.client_active {
        return Err("its OAuth App Client is disabled".into());
    }
    if !idp.enabled {
        return Err("its identity provider is disabled".into());
    }
    if idp.supports_client_credentials != Some(true) {
        return Err("its identity provider does not allow the client credentials grant".into());
    }
    let grants = config
        .allowed_grant_types
        .as_ref()
        .and_then(|g| g.as_array())
        .map(|a| a.iter().any(|g| g.as_str() == Some(FLOW_TYPE)))
        .unwrap_or(false);
    if !grants {
        return Err("its OAuth App Client does not allow the client credentials grant".into());
    }
    if config.client_type.as_deref() != Some("confidential")
        || config
            .encrypted_client_secret
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err("its OAuth App Client is not a confidential client with a secret".into());
    }
    if idp
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        return Err("its identity provider has no token endpoint".into());
    }
    crate::services::oauth_token_manager::check_idp_destinations(idp).map_err(|d| {
        format!(
            "its identity provider's endpoint is refused by the outbound policy ({})",
            d.reason
        )
    })
}

async fn load_config(
    state: &SharedState,
    tenant_id: &str,
    client_row: &str,
) -> Result<(ClientConfig, IdpServer), Refusal> {
    let config: Option<ClientConfig> = sqlx::query_as(
        "SELECT id AS oauth_client_id, tenant_id, client_id, encrypted_client_secret, client_type, \
                scopes, allowed_grant_types, token_audience, is_active AS client_active, idp_id \
           FROM oauth_app_clients WHERE id = $1 AND tenant_id = $2",
    )
    .bind(client_row)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(Refusal::Store)?;
    let Some(config) = config else {
        return Err(Refusal::NotConfigured(
            "its OAuth App Client does not exist in this tenant".into(),
        ));
    };
    let idp: Option<IdpServer> = sqlx::query_as(
        "SELECT * FROM idp_servers WHERE id = $1 AND tenant_id = $2 AND protocol = 'oidc'",
    )
    .bind(&config.idp_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(Refusal::Store)?;
    let Some(idp) = idp else {
        return Err(Refusal::NotConfigured(
            "its OAuth App Client's identity provider does not exist in this tenant".into(),
        ));
    };
    Ok((config, idp))
}

/// The stored token when it is current, else a new one from the IdP (stored
/// before it is returned). Runs under the server's advisory lock, so of the
/// replicas that need a token at once, one asks the IdP and the others read
/// what it stored.
async fn obtain(
    need: &Need<'_>,
    config: &ClientConfig,
    idp: &IdpServer,
    fp: &str,
) -> Result<Obtained, Refusal> {
    let (state, tenant_id, server) = (need.state, need.tenant_id, need.server);
    // A connection is held while the identity provider is asked: where tenants
    // are strangers to each other, one tenant's have a few of them and no more.
    static HOLDING: std::sync::LazyLock<Places> = std::sync::LazyLock::new(|| Places::new(2));
    let _place = match state.tenant_limits.on() {
        false => None,
        true => Some(
            HOLDING
                .enter(tenant_id, GRANT_TIMEOUT)
                .await
                .ok_or_else(|| {
                    Refusal::Unavailable(
                "other identity providers of this account are slow to answer; try again shortly"
                    .into(),
            )
                })?,
        ),
    };
    let mut tx = state.db.begin().await.map_err(Refusal::Store)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("mcp_service_token:{tenant_id}:{}", server.id))
        .execute(&mut *tx)
        .await
        .map_err(Refusal::Store)?;
    let stored: Option<StoredRow> = sqlx::query_as(
        "SELECT client_fingerprint, encrypted_access_token, expires_at, obtained_at \
           FROM mcp_service_tokens WHERE mcp_server_id = $1 AND tenant_id = $2",
    )
    .bind(&server.id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(Refusal::Store)?;
    let now = UtcDateTime::now();
    // The stored token, when it was obtained with this configuration, is
    // unexpired and this gateway can open it.
    let usable_stored = stored
        .filter(|r| r.client_fingerprint == fp && now < r.expires_at)
        .and_then(|r| {
            match state.encryption.decrypt_row(
                token_row(&server.id, tenant_id),
                &r.encrypted_access_token,
            ) {
                Ok(token) => Some(Held {
                    token: ServiceToken(token),
                    fingerprint: fp.to_string(),
                    expires_at: r.expires_at,
                    renew_at: renew_at(r.obtained_at, r.expires_at),
                }),
                Err(_) => {
                    tracing::warn!(server_id = %server.id, "service token: the stored token cannot be opened; obtaining a new one");
                    None
                }
            }
        });
    if let Some(h) = usable_stored.as_ref().filter(|h| now < h.renew_at) {
        tx.commit().await.map_err(Refusal::Store)?;
        return Ok(Obtained::Stored(h.clone()));
    }

    let issued = match grant(state, config, idp).await {
        Ok(issued) => issued,
        Err(GrantError::ClientRefused(m)) => {
            // The credentials are refused: the stored token goes with them.
            sqlx::query(
                "DELETE FROM mcp_service_tokens WHERE mcp_server_id = $1 AND tenant_id = $2",
            )
            .bind(&server.id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(Refusal::Store)?;
            tx.commit().await.map_err(Refusal::Store)?;
            return Err(Refusal::NotConfigured(m));
        }
        Err(e) => {
            let refusal = Refusal::Unavailable(e.message().to_string());
            tx.commit().await.map_err(Refusal::Store)?;
            return match usable_stored {
                Some(h) => Ok(Obtained::RenewalFailed(h, refusal)),
                None => Err(refusal),
            };
        }
    };
    let obtained = UtcDateTime::now();
    let expires = obtained + SignedDuration::from_secs(issued.lifetime_secs);
    let sealed = state
        .encryption
        .encrypt_row(token_row(&server.id, tenant_id), issued.token.expose())
        .map_err(|e| Refusal::Unavailable(format!("the token could not be sealed: {e}")))?;
    sqlx::query(
        "INSERT INTO mcp_service_tokens (mcp_server_id, tenant_id, oauth_client_id, \
             client_fingerprint, encrypted_access_token, token_type, scope, expires_at, obtained_at) \
         VALUES ($1, $2, $3, $4, $5, 'Bearer', $6, $7, $8) \
         ON CONFLICT (mcp_server_id) DO UPDATE SET \
             tenant_id = EXCLUDED.tenant_id, oauth_client_id = EXCLUDED.oauth_client_id, \
             client_fingerprint = EXCLUDED.client_fingerprint, \
             encrypted_access_token = EXCLUDED.encrypted_access_token, \
             token_type = EXCLUDED.token_type, scope = EXCLUDED.scope, \
             expires_at = EXCLUDED.expires_at, obtained_at = EXCLUDED.obtained_at",
    )
    .bind(&server.id)
    .bind(tenant_id)
    .bind(&config.oauth_client_id)
    .bind(fp)
    .bind(&sealed)
    .bind(&issued.scope)
    .bind(expires)
    .bind(obtained)
    .execute(&mut *tx)
    .await
    .map_err(Refusal::Store)?;
    tx.commit().await.map_err(Refusal::Store)?;
    Ok(Obtained::Issued(
        Held {
            token: issued.token.clone(),
            fingerprint: fp.to_string(),
            expires_at: expires,
            renew_at: renew_at(obtained, expires),
        },
        issued,
    ))
}

/// The client credentials grant at the IdP's token endpoint. The client
/// authenticates in the form body, as the gateway's other exchanges do.
async fn grant(
    state: &SharedState,
    config: &ClientConfig,
    idp: &IdpServer,
) -> Result<Issued, GrantError> {
    let endpoint = idp
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let Some(sealed) = config.encrypted_client_secret.as_deref() else {
        return Err(GrantError::ClientRefused(
            "the OAuth App Client has no secret".into(),
        ));
    };
    let secret = state
        .encryption
        .decrypt_row(
            Row::new(
                "oauth_app_clients",
                "encrypted_client_secret",
                &config.oauth_client_id,
                Some(&config.tenant_id),
            ),
            sealed,
        )
        .map_err(|_| {
            GrantError::ClientRefused("the OAuth App Client's secret cannot be opened".into())
        })?;
    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", FLOW_TYPE.into()),
        ("client_id", config.client_id.clone()),
        ("client_secret", secret),
    ];
    if let Some(scope) = scope_param(config) {
        form.push(("scope", scope));
    }
    if let Some(aud) = config
        .token_audience
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        form.push(("resource", aud.to_string()));
    }
    let resp = state
        .http_client(crate::services::tenant_networks::Purpose::Identity)
        .post(endpoint)
        .header(axum::http::header::ACCEPT, "application/json")
        .timeout(GRANT_TIMEOUT)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            GrantError::Failed(if e.is_timeout() {
                format!(
                    "the IdP did not answer within {} s",
                    GRANT_TIMEOUT.as_secs()
                )
            } else {
                "the IdP could not be reached".into()
            })
        })?;
    let status = resp.status().as_u16();
    let body = read_capped(resp).await?;
    parse_token_response(status, &body)
}

async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, GrantError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| GrantError::Failed("the IdP's answer was cut off".into()))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(GrantError::Failed("the IdP's answer is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// One audit row per acquisition or failure, for the caller whose call
/// needed it. Never the token.
fn audit(need: &Need<'_>, idp: &IdpServer, issued: Option<&Issued>, refusal: Option<&Refusal>) {
    let (status, error) = match refusal {
        None => (200, None),
        Some(r) => (502, Some(r.reason())),
    };
    let mut log = crate::services::proxy_logger::build_proxy_log(
        "oauth",
        need.auth_ctx,
        "POST",
        &format!("/{}/{}/client_credentials", need.server.id, idp.id),
        idp.token_endpoint.as_deref(),
        Some(&need.server.id),
        status,
        need.started.elapsed().as_millis() as f64,
        refusal.is_none(),
        error.as_deref(),
        &uuid::Uuid::new_v4().to_string(),
    );
    crate::services::proxy_logger::mark_credential_grant(
        &mut log,
        crate::services::proxy_logger::CredentialGrant::ClientCredentials,
    );
    log.idp_server_id = Some(idp.id.clone());
    log.oauth_scope = issued.and_then(|i| i.scope.clone());
    if log.tenant_id.is_empty() {
        log.tenant_id = need.tenant_id.to_string();
    }
    need.state
        .background_writer
        .write_proxy_log(need.state.db.clone(), log);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_idp(token_endpoint: &str) -> IdpServer {
        IdpServer {
            id: "idp".into(),
            tenant_id: "t".into(),
            name: "idp".into(),
            issuer: "https://idp.example".into(),
            idp_type: None,
            well_known_url: None,
            authorization_endpoint: None,
            token_endpoint: Some(token_endpoint.into()),
            revocation_endpoint: None,
            introspection_endpoint: None,
            jwks_uri: None,
            userinfo_endpoint: None,
            registration_endpoint: None,
            dcr_mode: None,
            supports_pkce: None,
            supports_refresh_tokens: None,
            supports_client_credentials: Some(true),
            token_endpoint_auth_methods: None,
            scopes_supported: None,
            response_types_supported: None,
            grant_types_supported: None,
            cached_config: None,
            last_discovered: None,
            discovery_cache_ttl: None,
            enabled: true,
            verified: None,
            description: None,
            logo_url: None,
            created_at: None,
            updated_at: None,
        }
    }

    fn cfg() -> ClientConfig {
        ClientConfig {
            oauth_client_id: "oac-1".into(),
            tenant_id: "t".into(),
            client_id: "svc".into(),
            encrypted_client_secret: Some("sealed".into()),
            client_type: Some("confidential".into()),
            scopes: Some(json!(["read", " write ", ""])),
            allowed_grant_types: Some(json!(["client_credentials"])),
            token_audience: None,
            client_active: true,
            idp_id: "idp".into(),
        }
    }

    #[test]
    fn renewal_starts_at_four_fifths_of_a_short_lifetime_and_a_minute_before_a_long_one() {
        let t0 = UtcDateTime::now();
        let s = SignedDuration::from_secs;
        assert_eq!(renew_at(t0, t0 + s(100)), t0 + s(80));
        assert_eq!(renew_at(t0, t0 + s(300)), t0 + s(240));
        assert_eq!(renew_at(t0, t0 + s(3600)), t0 + s(3540));
        assert_eq!(renew_at(t0, t0), t0);
    }

    #[test]
    fn a_token_answer_is_read_strictly() {
        let ok = parse_token_response(
            200,
            br#"{"access_token":"abc","token_type":"bearer","expires_in":"120"}"#,
        )
        .unwrap();
        assert_eq!(ok.lifetime_secs, 120);
        assert_eq!(ok.token.expose(), "abc");
        let default = parse_token_response(200, br#"{"access_token":"a","token_type":"Bearer"}"#);
        assert_eq!(default.unwrap().lifetime_secs, DEFAULT_LIFETIME_SECS);
        let capped = parse_token_response(
            200,
            br#"{"access_token":"a","token_type":"Bearer","expires_in":999999999}"#,
        );
        assert_eq!(capped.unwrap().lifetime_secs, MAX_LIFETIME_SECS);
        for bad in [
            &br#"{"token_type":"Bearer"}"#[..],
            br#"{"access_token":"","token_type":"Bearer"}"#,
            br#"{"access_token":"a b","token_type":"Bearer"}"#,
            br#"{"access_token":"a"}"#,
            br#"{"access_token":"a","token_type":"DPoP"}"#,
            br#"{"access_token":"a","token_type":"Bearer","expires_in":0}"#,
            br#"{"access_token":"a","token_type":"Bearer","expires_in":"soon"}"#,
            b"not json",
        ] {
            assert!(
                matches!(parse_token_response(200, bad), Err(GrantError::Failed(_))),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_refused_client_is_told_apart_from_other_failures() {
        assert!(matches!(
            parse_token_response(401, br#"{"error":"invalid_client"}"#),
            Err(GrantError::ClientRefused(_))
        ));
        assert!(matches!(
            parse_token_response(400, br#"{"error":"unauthorized_client"}"#),
            Err(GrantError::ClientRefused(_))
        ));
        assert!(matches!(
            parse_token_response(400, br#"{"error":"invalid_scope"}"#),
            Err(GrantError::Failed(_))
        ));
        assert!(matches!(
            parse_token_response(503, b"<html>"),
            Err(GrantError::Failed(_))
        ));
    }

    #[test]
    fn the_token_never_shows_in_debug() {
        let t = ServiceToken("super-secret-token".into());
        assert!(!format!("{t:?}").contains("super-secret"));
        let b = Bearer {
            token: t,
            oauth_client_id: "c".into(),
            idp_id: "i".into(),
        };
        assert!(!format!("{b:?}").contains("super-secret"));
    }

    #[test]
    fn scopes_are_trimmed_and_joined() {
        assert_eq!(scope_param(&cfg()).as_deref(), Some("read write"));
        let mut c = cfg();
        c.scopes = Some(json!([]));
        assert_eq!(scope_param(&c), None);
    }

    #[test]
    fn the_fingerprint_follows_every_part_of_the_configuration() {
        let idp = test_idp("https://idp.example/token");
        let base = fingerprint(&cfg(), &idp);
        assert_eq!(base, fingerprint(&cfg(), &idp));
        let mut changed = Vec::new();
        let mut c = cfg();
        c.client_id = "other".into();
        changed.push(fingerprint(&c, &idp));
        let mut c = cfg();
        c.encrypted_client_secret = Some("resealed".into());
        changed.push(fingerprint(&c, &idp));
        let mut c = cfg();
        c.scopes = Some(json!(["read"]));
        changed.push(fingerprint(&c, &idp));
        let mut c = cfg();
        c.token_audience = Some("https://api.example".into());
        changed.push(fingerprint(&c, &idp));
        changed.push(fingerprint(
            &cfg(),
            &test_idp("https://other.example/token"),
        ));
        for fp in changed {
            assert_ne!(fp, base);
        }
    }

    #[test]
    fn usable_names_each_missing_piece() {
        let mut idp = test_idp("https://idp.example/token");
        idp.supports_client_credentials = Some(true);
        assert_eq!(usable(&cfg(), &idp), Ok(()));
        let mut c = cfg();
        c.client_active = false;
        assert!(usable(&c, &idp).unwrap_err().contains("disabled"));
        let mut c = cfg();
        c.allowed_grant_types = Some(json!(["authorization_code"]));
        assert!(
            usable(&c, &idp)
                .unwrap_err()
                .contains("App Client does not allow")
        );
        let mut c = cfg();
        c.client_type = Some("public".into());
        assert!(usable(&c, &idp).unwrap_err().contains("confidential"));
        let mut c = cfg();
        c.encrypted_client_secret = None;
        assert!(usable(&c, &idp).unwrap_err().contains("confidential"));
        let mut i = idp.clone();
        i.supports_client_credentials = Some(false);
        assert!(
            usable(&cfg(), &i)
                .unwrap_err()
                .contains("identity provider does not")
        );
        let mut i = idp.clone();
        i.token_endpoint = None;
        assert!(usable(&cfg(), &i).unwrap_err().contains("token endpoint"));
        let mut i = idp.clone();
        i.enabled = false;
        assert!(usable(&cfg(), &i).unwrap_err().contains("disabled"));
        let i = {
            let mut i = idp.clone();
            i.token_endpoint = Some("http://169.254.169.254/token".into());
            i
        };
        assert!(usable(&cfg(), &i).unwrap_err().contains("outbound policy"));
    }

    #[test]
    fn the_refusal_is_coded_and_the_caller_grant_names_the_auth_type() {
        let r = Refusal::Unavailable("x".into()).response();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        let (s, e, d) = caller_client_credentials_refusal();
        assert_eq!((s, e), (StatusCode::BAD_REQUEST, "unsupported_grant_type"));
        assert!(d.contains(AUTH_TYPE));
    }
}

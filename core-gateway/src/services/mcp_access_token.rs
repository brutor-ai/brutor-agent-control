// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The OAuth facade's MCP access and refresh tokens
//!
//! The gateway's OAuth facade (`routes::oauth`) is the authorization server of
//! every governed MCP route whose server uses per-user OAuth. When a person
//! authorizes a client there, the facade keeps the identity provider's tokens
//! (`oauth_tokens`) and answers the client with two tokens of its own, made
//! here:
//!
//! - an **access token** (JOSE `typ` [`ACCESS_TYP`]): a credential on exactly
//!   one governed route, its audience (`aud`): the MCP route of the server it
//!   was issued for, or the route of a virtual MCP server that server is a
//!   member of (RFC 8707 `resource`). It lives `JWT_EXPIRES_IN_SECS`;
//! - a **refresh token** (`typ` [`REFRESH_TYP`]): accepted only by the
//!   facade's refresh grant, never on a route. It names its grant (`fam`,
//!   `services::facade_grants`), expires at the grant's absolute end (at most
//!   [`MAX_REFRESH_LIFETIME_S`] after the code's redemption, however often
//!   it is rotated), is bound to the client it was issued to, and works once:
//!   each refresh answers a new one, and the reuse of an old one revokes the
//!   grant and the stored credential.
//!
//! Both are signed ES256 by the tenant's active token signing key
//! (`brutor_token_keys`: the keys the control plane creates and rotates per
//! tenant, which also sign Brutor tokens), named by its key id (`kid`). The
//! tenant's JWK Set at `/.well-known/brutor-token-keys/{tenant_id}` publishes
//! the public half of every key that verifies. Each token type has a `typ`
//! no other token of the platform has, so a Brutor token never verifies as
//! one of these, nor one of these as a Brutor token.
//!
//! Verification ([`verify`]) reads the header first and refuses, before any
//! key is read, a header that is not exactly `{alg: ES256, typ, kid}`: an
//! HMAC algorithm (whatever its key), `none`, any other algorithm, a missing
//! or malformed `kid`, a key carried in or pointed to by the header (`jwk`,
//! `jku`, `x5u`, `x5c`), a critical extension. The `kid` is then looked up
//! among the token's tenant's own keys only (`token_service::signing_keys`):
//! the active key, or a retiring one before its `retire_after`. A token
//! therefore stands no longer than its key verifies: after a rotation, the
//! refresh grant re-issues both tokens under the new active key while the
//! old key is retiring; once it has ended, its tokens are refused and the
//! client authorizes again. The keys could not be read: refused as
//! unavailable, never accepted.
//!
//! A token stands for one stored credential: the row of `oauth_tokens` of its
//! tenant, subject, server and identity provider. It carries that row's
//! `credential_generation` (`cred`), which the database replaces whenever the
//! row is revoked (by the person, an administrator, the facade's revocation
//! endpoint, or the identity provider refusing the token): every token issued
//! before a revocation is refused for good, even after the person authorizes
//! again ([`credential_stands`]).
//!
//! What a route does with an accepted access token (the person it maps to,
//! and every grant and policy applied as for any credential) is
//! `services::auth::authenticate_mcp_request`.

use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;

use crate::services::encryption::EncryptionService;
use crate::services::token_service::signing_keys::{self, SigningKeyError};

type HmacSha256 = Hmac<Sha256>;

/// The JOSE `typ` of an access token.
pub const ACCESS_TYP: &str = "brutor-mcp-at+jwt";
/// The JOSE `typ` of a refresh token.
pub const REFRESH_TYP: &str = "brutor-mcp-rt+jwt";
/// The one algorithm either token is signed with.
const ALGORITHM: Algorithm = Algorithm::ES256;
/// The members of the header the facade writes, and the only ones accepted.
const HEADER_MEMBERS: [&str; 3] = ["alg", "typ", "kid"];
/// The longest key id that is looked up (a key's id is its JWK thumbprint,
/// 43 characters).
const MAX_KID_LEN: usize = 128;
/// Clock skew allowed on `iat` and `exp`.
pub const LEEWAY_S: i64 = 60;
/// The longest an access token may live, whatever it says.
pub const MAX_ACCESS_LIFETIME_S: i64 = 24 * 3600;
/// The longest a refresh token (its grant) may live, whatever it says.
pub const MAX_REFRESH_LIFETIME_S: i64 = 90 * 24 * 3600;

/// The header a virtual MCP server sends on its internal call to a member
/// server's route, proving that the call is its own delegation of an access
/// token issued for it ([`delegation_proof`]). Never accepted from outside
/// the gateway's own loopback in any other role, and stripped before
/// anything leaves the gateway.
pub const DELEGATION_HEADER: &str = "x-brutor-vmcp-delegation";
/// How long a delegation proof is good for.
const DELEGATION_TTL_S: i64 = 60;
const DELEGATION_LABEL: &[u8] = b"brutor-vmcp-delegation-v1\0";

/// Which of the two tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Access,
    Refresh,
}

impl Use {
    const fn typ(self) -> &'static str {
        match self {
            Use::Access => ACCESS_TYP,
            Use::Refresh => REFRESH_TYP,
        }
    }

    const fn kind(self) -> &'static str {
        match self {
            Use::Access => "access",
            Use::Refresh => "refresh",
        }
    }
}

/// Where MCP tokens are signed and verified: the tenants' token signing keys
/// (`brutor_token_keys`), read through `token_service::signing_keys`.
#[derive(Clone)]
pub struct McpTokenKeys {
    db: PgPool,
    encryption: EncryptionService,
}

impl McpTokenKeys {
    pub fn new(db: PgPool, encryption: EncryptionService) -> Self {
        Self { db, encryption }
    }
}

impl std::fmt::Debug for McpTokenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpTokenKeys")
            .field("keys", &"brutor_token_keys")
            .finish()
    }
}

/// The claims of an MCP access or refresh token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpTokenClaims {
    /// The facade that issued it: `{public_url}/v1/proxy/oauth/{server}/{idp}`.
    pub iss: String,
    /// The person's subject at the identity provider.
    pub sub: String,
    /// The one governed route the token is a credential on.
    pub aud: String,
    pub iat: i64,
    /// The token's expiry: an access token's own, a refresh token's grant's
    /// absolute end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    pub jti: String,
    pub tenant_id: String,
    /// The server whose facade issued it (whose stored credential it stands for).
    pub mcp_server_id: String,
    /// The identity provider whose subject `sub` is.
    pub idp_id: String,
    /// The `credential_generation` of the stored credential when it was issued.
    pub cred: String,
    /// The OAuth client it was issued to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// A refresh token's grant (`services::facade_grants`); an access token
    /// has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fam: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What a token is issued for.
#[derive(Debug, Clone)]
pub struct Grant<'a> {
    pub tenant_id: &'a str,
    pub subject: &'a str,
    pub mcp_server_id: &'a str,
    pub idp_id: &'a str,
    /// The governed route (resource) the access token is for.
    pub audience: &'a str,
    pub credential_generation: &'a str,
    pub client_id: Option<&'a str>,
    pub username: Option<&'a str>,
    pub email: Option<&'a str>,
    pub name: Option<&'a str>,
    /// The refresh token to issue with the access token, if any.
    pub refresh: Option<RefreshGrant<'a>>,
}

/// The refresh token of a grant: its grant, its id and its end.
#[derive(Debug, Clone, Copy)]
pub struct RefreshGrant<'a> {
    /// The grant (`services::facade_grants`) it belongs to.
    pub family: &'a str,
    /// Its `jti`: the grant's current refresh token from now on.
    pub jti: &'a str,
    /// The grant's absolute end (Unix seconds).
    pub expires_at: i64,
}

/// What was issued: an access token, and the refresh token when one was
/// asked for.
#[derive(Debug, Clone)]
pub struct Issued {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: i64,
}

/// Why a token is not accepted. The message never echoes the token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    #[error("the token is not an MCP {0} token of this gateway")]
    NotThisKind(&'static str),
    #[error("the token's signature, algorithm, key id or form is not valid")]
    Signature,
    #[error("the token has expired")]
    Expired,
    #[error("the token's claims are not valid: {0}")]
    Claims(&'static str),
    /// The tenant's token keys could not be read: nothing is accepted
    /// (the caller answers 503).
    #[error("the token signing keys could not be read")]
    Unavailable,
}

/// Why no token was issued. Either way the client gets none (503).
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The tenant has no usable active token signing key, or it could not
    /// be read.
    #[error("{0}")]
    Keys(SigningKeyError),
    #[error("the token could not be signed: {0}")]
    Sign(jsonwebtoken::errors::Error),
}

/// The facade of `server_id` and `idp_id` at `public_url`: the issuer of
/// its tokens and the authorization server its routes name.
pub fn issuer(public_url: &str, server_id: &str, idp_id: &str) -> String {
    format!(
        "{}/v1/proxy/oauth/{server_id}/{idp_id}",
        public_url.trim_end_matches('/')
    )
}

/// The governed route `kind` (`mcp`, `vmcp`) of `id` at `public_url`: the
/// resource an access token for it names as its audience.
pub fn resource(public_url: &str, kind: &str, id: &str) -> String {
    format!("{}/v1/proxy/{kind}/{id}", public_url.trim_end_matches('/'))
}

/// A token's JOSE header as JSON, read without verifying anything.
fn raw_header(token: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let header = token.split('.').next()?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Which of the two tokens `token` says it is, from its header `typ` alone.
/// `None` for every other token (it is then some other credential's to
/// judge).
pub fn kind_of(token: &str) -> Option<Use> {
    match raw_header(token)?.get("typ")?.as_str()? {
        ACCESS_TYP => Some(Use::Access),
        REFRESH_TYP => Some(Use::Refresh),
        _ => None,
    }
}

/// Whether a token's header `typ` names it one of the facade's tokens, read
/// without verifying anything, even when the header names an algorithm the
/// library does not know (`none`). Used to refuse such a token as an MCP
/// token rather than as something else.
pub fn says_mcp_token(token: &str) -> bool {
    kind_of(token).is_some()
}

/// The key id of `token`, when its header is exactly the header of a
/// `usage` token of the facade: `typ` that usage's, `alg` ES256, a `kid` of
/// the form of a key id (base64url, at most [`MAX_KID_LEN`] characters), and
/// no other member. Reads the header only; nothing is verified yet.
pub fn signed_kid(token: &str, usage: Use) -> Result<String, Invalid> {
    let not_this = Invalid::NotThisKind(usage.kind());
    let header = raw_header(token).ok_or(not_this.clone())?;
    if header.get("typ").and_then(|t| t.as_str()) != Some(usage.typ()) {
        return Err(not_this);
    }
    if header
        .keys()
        .any(|member| !HEADER_MEMBERS.contains(&member.as_str()))
        || header.get("alg").and_then(|a| a.as_str()) != Some("ES256")
    {
        return Err(Invalid::Signature);
    }
    header
        .get("kid")
        .and_then(|k| k.as_str())
        .filter(|kid| {
            !kid.is_empty()
                && kid.len() <= MAX_KID_LEN
                && kid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .map(String::from)
        .ok_or(Invalid::Signature)
}

/// The tenant of an access token that verifies under that tenant's own
/// token keys ([`verify`]) at `now`: the tenant it names, now authenticated.
/// `Ok(None)` for every other token, and for a tenant that does not exist
/// (no key is looked up for it). `Err` ([`Invalid::Unavailable`]): the store
/// could not be read. What the tenant layer resolves a request's tenant
/// from, as it does from a verified session token.
pub async fn verified_tenant(
    keys: &McpTokenKeys,
    public_url: &str,
    token: &str,
    now: i64,
) -> Result<Option<String>, Invalid> {
    if signed_kid(token, Use::Access).is_err() {
        return Ok(None);
    }
    let Some(tenant_id) = unverified_claim(token, "tenant_id") else {
        return Ok(None);
    };
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM tenants WHERE id = $1")
        .bind(&tenant_id)
        .fetch_optional(&keys.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "the tenant of an MCP access token could not be read");
            Invalid::Unavailable
        })?;
    if exists.is_none() {
        return Ok(None);
    }
    match verify(keys, public_url, &tenant_id, token, Use::Access, now).await {
        Ok(claims) => Ok(Some(claims.tenant_id)),
        Err(Invalid::Unavailable) => Err(Invalid::Unavailable),
        Err(_) => Ok(None),
    }
}

/// Issue an access token for `grant` living `lifetime_s` seconds from `now`,
/// and its refresh token, both signed by the tenant's active token key.
pub async fn issue(
    keys: &McpTokenKeys,
    public_url: &str,
    grant: &Grant<'_>,
    now: i64,
    lifetime_s: i64,
) -> Result<Issued, IssueError> {
    let key = signing_keys::signing_key(&keys.db, &keys.encryption, grant.tenant_id)
        .await
        .map_err(IssueError::Keys)?;
    sign_pair(&key.kid, &key.key, public_url, grant, now, lifetime_s).map_err(IssueError::Sign)
}

/// The pair [`issue`] makes, signed by `key`, whose id is `kid`.
pub fn sign_pair(
    kid: &str,
    key: &EncodingKey,
    public_url: &str,
    grant: &Grant<'_>,
    now: i64,
    lifetime_s: i64,
) -> Result<Issued, jsonwebtoken::errors::Error> {
    let lifetime_s = lifetime_s.clamp(1, MAX_ACCESS_LIFETIME_S);
    let claims = |exp: Option<i64>, jti: String, fam: Option<&str>| McpTokenClaims {
        iss: issuer(public_url, grant.mcp_server_id, grant.idp_id),
        sub: grant.subject.to_string(),
        aud: grant.audience.to_string(),
        iat: now,
        exp,
        jti,
        tenant_id: grant.tenant_id.to_string(),
        mcp_server_id: grant.mcp_server_id.to_string(),
        idp_id: grant.idp_id.to_string(),
        cred: grant.credential_generation.to_string(),
        client_id: grant.client_id.map(String::from),
        fam: fam.map(String::from),
        username: grant.username.map(String::from),
        email: grant.email.map(String::from),
        name: grant.name.map(String::from),
    };
    let sign = |usage: Use, claims: &McpTokenClaims| {
        let mut header = Header::new(ALGORITHM);
        header.typ = Some(usage.typ().to_string());
        header.kid = Some(kid.to_string());
        jsonwebtoken::encode(&header, claims, key)
    };
    let access = claims(
        Some(now + lifetime_s),
        uuid::Uuid::new_v4().to_string(),
        None,
    );
    let refresh_token = match grant.refresh {
        Some(refresh) => Some(sign(
            Use::Refresh,
            &claims(
                Some(refresh.expires_at),
                refresh.jti.to_string(),
                Some(refresh.family),
            ),
        )?),
        None => None,
    };
    Ok(Issued {
        access_token: sign(Use::Access, &access)?,
        refresh_token,
        expires_in: lifetime_s,
    })
}

/// Verify `token` as a `usage` token of `tenant_id` at `now`: its header
/// ([`signed_kid`]), its signature by the tenant's token key of that `kid`
/// (the active key, or a retiring one before its end; no other tenant's key
/// is ever read), then its claims ([`verify_with`]). Whether the stored
/// credential still stands, and where the token may be used, are the
/// caller's questions ([`credential_stands`], [`RouteBinding`]).
pub async fn verify(
    keys: &McpTokenKeys,
    public_url: &str,
    tenant_id: &str,
    token: &str,
    usage: Use,
    now: i64,
) -> Result<McpTokenClaims, Invalid> {
    let kid = signed_kid(token, usage)?;
    let key = signing_keys::verifying_key(&keys.db, tenant_id, &kid, now)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, %tenant_id, "the token signing keys could not be read");
            Invalid::Unavailable
        })?
        .ok_or(Invalid::Signature)?;
    verify_with(&key, public_url, tenant_id, token, usage, now)
}

/// Verify `token` with `key` as a `usage` token of `tenant_id` at `now`: its
/// header ([`signed_kid`]), the ES256 signature, its issuer (the facade of
/// the server and identity provider it names), its tenant and its times.
pub fn verify_with(
    key: &DecodingKey,
    public_url: &str,
    tenant_id: &str,
    token: &str,
    usage: Use,
    now: i64,
) -> Result<McpTokenClaims, Invalid> {
    signed_kid(token, usage)?;
    let mut validation = Validation::new(ALGORITHM);
    validation.algorithms = vec![ALGORITHM];
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<McpTokenClaims>(token, key, &validation)
        .map_err(|_| Invalid::Signature)?
        .claims;

    if claims.tenant_id != tenant_id {
        return Err(Invalid::Claims("tenant"));
    }
    if claims.iss != issuer(public_url, &claims.mcp_server_id, &claims.idp_id) {
        return Err(Invalid::Claims("issuer"));
    }
    if claims.sub.is_empty() || claims.jti.is_empty() || claims.cred.is_empty() {
        return Err(Invalid::Claims("subject, id or credential"));
    }
    if claims.iat > now.saturating_add(LEEWAY_S) {
        return Err(Invalid::Claims("issued in the future"));
    }
    match (usage, claims.exp) {
        (Use::Access, Some(exp)) => {
            if exp <= claims.iat || exp - claims.iat > MAX_ACCESS_LIFETIME_S {
                return Err(Invalid::Claims("lifetime"));
            }
            if now >= exp.saturating_add(LEEWAY_S) {
                return Err(Invalid::Expired);
            }
        }
        (Use::Access, None) => return Err(Invalid::Claims("an access token has an expiry")),
        (Use::Refresh, Some(exp)) => {
            if exp <= claims.iat || exp - claims.iat > MAX_REFRESH_LIFETIME_S {
                return Err(Invalid::Claims("lifetime"));
            }
            if now >= exp.saturating_add(LEEWAY_S) {
                return Err(Invalid::Expired);
            }
        }
        (Use::Refresh, None) => return Err(Invalid::Claims("a refresh token has an expiry")),
    }
    match (usage, claims.fam.as_deref()) {
        (Use::Access, None) => {}
        (Use::Access, Some(_)) => return Err(Invalid::Claims("an access token names no grant")),
        (Use::Refresh, Some(fam)) if !fam.is_empty() => {}
        (Use::Refresh, _) => return Err(Invalid::Claims("a refresh token names its grant")),
    }
    Ok(claims)
}

/// A string claim of a token, read without verifying it: only to know which
/// tenant's keys or which delegation proof to check, before the token itself
/// is verified.
pub(crate) fn unverified_claim(token: &str, name: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get(name)?.as_str().map(String::from)
}

/// Whether the stored credential `claims` stands for still stands as it did
/// when the token was issued: its row exists, is not revoked, and has the
/// generation the token carries (a row revoked since, even if authorized
/// again, has another one).
pub async fn credential_stands(db: &PgPool, claims: &McpTokenClaims) -> Result<bool, sqlx::Error> {
    let Ok(generation) = uuid::Uuid::parse_str(&claims.cred) else {
        return Ok(false);
    };
    let row: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM oauth_tokens \
          WHERE tenant_id = $1 AND idp_user_id = $2 AND mcp_server_id = $3 AND idp_id = $4 \
            AND revoked IS NOT TRUE AND credential_generation = $5 \
          LIMIT 1",
    )
    .bind(&claims.tenant_id)
    .bind(&claims.sub)
    .bind(&claims.mcp_server_id)
    .bind(&claims.idp_id)
    .bind(generation)
    .fetch_optional(db)
    .await?;
    Ok(row.is_some())
}

/// The current generation of a stored credential, the one a token issued
/// for it now carries. `None`: there is no such live row.
pub async fn current_generation(
    db: &PgPool,
    tenant_id: &str,
    subject: &str,
    mcp_server_id: &str,
    idp_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let generation: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT credential_generation FROM oauth_tokens \
          WHERE tenant_id = $1 AND idp_user_id = $2 AND mcp_server_id = $3 AND idp_id = $4 \
            AND revoked IS NOT TRUE",
    )
    .bind(tenant_id)
    .bind(subject)
    .bind(mcp_server_id)
    .bind(idp_id)
    .fetch_optional(db)
    .await?;
    Ok(generation.map(|g| g.to_string()))
}

/// The end user a subject of an identity provider is federated as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedUser {
    pub id: i32,
    pub username: String,
    pub email: Option<String>,
}

/// Whom `subject` of identity provider `idp_id` is in `tenant_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Federation {
    /// Exactly one active end user federated from that identity provider
    /// with that subject (a federation link, `end_user_idp_links`).
    User(FederatedUser),
    /// None: the subject is no end user of the tenant.
    Unmapped,
    /// Several: which person it is is never guessed.
    Ambiguous,
}

/// The end user `subject` of `idp_id` is federated as in `tenant_id`.
pub async fn federated_user(
    db: &PgPool,
    tenant_id: &str,
    idp_id: &str,
    subject: &str,
) -> Result<Federation, sqlx::Error> {
    let rows: Vec<(i32, String, Option<String>)> = sqlx::query_as(
        "SELECT u.id, u.username, u.email FROM end_user_idp_links l \
           JOIN end_users u ON u.id = l.end_user_id AND u.tenant_id = l.tenant_id \
          WHERE l.tenant_id = $1 AND l.idp_server_id = $2 AND l.idp_subject = $3 \
            AND u.is_active = true \
          ORDER BY u.id LIMIT 2",
    )
    .bind(tenant_id)
    .bind(idp_id)
    .bind(subject)
    .fetch_all(db)
    .await?;
    Ok(match rows.as_slice() {
        [] => Federation::Unmapped,
        [(id, username, email)] => Federation::User(FederatedUser {
            id: *id,
            username: username.clone(),
            email: email.clone(),
        }),
        _ => Federation::Ambiguous,
    })
}

/// The governed route a call is on, as the token's audience must name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Mcp,
    Vmcp,
}

impl RouteKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            RouteKind::Mcp => "mcp",
            RouteKind::Vmcp => "vmcp",
        }
    }
}

/// Where a token may be used: the route a call is on, and, on a member
/// server's route, the virtual server whose delegation the call proved.
#[derive(Debug, Clone, Copy)]
pub struct RouteBinding<'a> {
    pub kind: RouteKind,
    pub id: &'a str,
    /// On an MCP route: the virtual server that delegated this call to it
    /// (a verified [`DELEGATION_HEADER`]), if any.
    pub delegated_by: Option<&'a str>,
}

impl RouteBinding<'_> {
    /// Whether `claims` (verified) is a credential on this route: its
    /// audience names it (and, on an MCP route, its server is this one), or
    /// the call is the delegation of a virtual server the audience names.
    pub fn admits(&self, public_url: &str, claims: &McpTokenClaims) -> bool {
        let own = claims.aud == resource(public_url, self.kind.as_str(), self.id)
            && (self.kind == RouteKind::Vmcp || claims.mcp_server_id == self.id);
        let delegated = self.kind == RouteKind::Mcp
            && self
                .delegated_by
                .is_some_and(|vs| claims.aud == resource(public_url, "vmcp", vs));
        own || delegated
    }
}

fn delegation_mac(
    master_key: &[u8],
    tenant_id: &str,
    virtual_server_id: &str,
    member_server_id: &str,
    jti: &str,
    exp: i64,
) -> HmacSha256 {
    let mut mac =
        HmacSha256::new_from_slice(master_key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(DELEGATION_LABEL);
    for part in [
        tenant_id,
        virtual_server_id,
        member_server_id,
        jti,
        &exp.to_string(),
    ] {
        mac.update(part.as_bytes());
        mac.update(b"\0");
    }
    mac
}

/// The proof a virtual server sends to member `member_server_id` that it
/// delegates the call of the access token `jti` it accepted: `{vs}.{exp}.{mac}`
/// under the tenant's delegation-proof key ([`delegation_signing_key`]), bound to the tenant, both
/// servers and the token, good for [`DELEGATION_TTL_S`].
pub fn delegation_proof(
    master_key: &[u8],
    tenant_id: &str,
    virtual_server_id: &str,
    member_server_id: &str,
    jti: &str,
    now: i64,
) -> String {
    let exp = now + DELEGATION_TTL_S;
    let mac = delegation_mac(
        master_key,
        tenant_id,
        virtual_server_id,
        member_server_id,
        jti,
        exp,
    )
    .finalize()
    .into_bytes();
    format!(
        "{virtual_server_id}.{exp}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac)
    )
}

/// The virtual server a [`delegation_proof`] names, when it verifies for this
/// tenant, member server and token at `now`.
pub fn verify_delegation(
    master_key: &[u8],
    tenant_id: &str,
    member_server_id: &str,
    jti: &str,
    proof: &str,
    now: i64,
) -> Option<String> {
    let mut parts = proof.rsplitn(3, '.');
    let mac = parts.next()?;
    let exp: i64 = parts.next()?.parse().ok()?;
    let virtual_server_id = parts.next()?;
    if virtual_server_id.is_empty() || now >= exp || exp - now > DELEGATION_TTL_S {
        return None;
    }
    let mac = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(mac)
        .ok()?;
    delegation_mac(
        master_key,
        tenant_id,
        virtual_server_id,
        member_server_id,
        jti,
        exp,
    )
    .verify_slice(&mac)
    .ok()?;
    Some(virtual_server_id.to_string())
}

/// A virtual server's delegation of an access token it accepted, sent to
/// each member it calls ([`delegation_proof`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    pub tenant_id: String,
    pub virtual_server_id: String,
    pub jti: String,
}

/// The virtual server that delegated a call of `token` to member
/// `member_server_id`, when `proof` proves it. The token is verified
/// afterwards, as on every call: the proof only widens the audience the
/// route accepts to that virtual server, for that token alone.
pub fn delegated_by(
    master_key: &[u8],
    tenant_id: &str,
    member_server_id: &str,
    token: &str,
    proof: &str,
    now: i64,
) -> Option<String> {
    let jti = unverified_claim(token, "jti")?;
    verify_delegation(master_key, tenant_id, member_server_id, &jti, proof, now)
}

/// The keyring context of a tenant's delegation-proof key: the call-chain
/// purpose's key (a virtual server's proof to its member is a link of the
/// call chain), kept apart from every other use of that purpose by its
/// label and bound to the tenant.
fn delegation_key_context(tenant_id: &str) -> Vec<u8> {
    format!("vmcp-delegation/{}:{tenant_id}", tenant_id.len()).into_bytes()
}

/// The key a virtual server makes its delegation proofs for `tenant_id`
/// with now: the keyring's encrypting version. `None` when the keyring
/// gives none: no proof is sent, and the member refuses the token (fail
/// closed).
pub fn delegation_signing_key(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Option<brutor_keyring::DerivedKey> {
    encryption
        .derive(
            brutor_keyring::Purpose::CallChain,
            &delegation_key_context(tenant_id),
        )
        .map_err(|e| tracing::error!(error = %e, "no key for a virtual server's delegation proof"))
        .ok()
}

/// [`delegated_by`] under the tenant's delegation-proof keys of every
/// keyring version that still decrypts (the encrypting one first), so a key
/// rotation within a proof's minute refuses nothing. `None` when no key
/// proves it, or when the keyring gives none (fail closed: the route then
/// accepts no delegated audience).
pub fn delegated_by_keyring(
    encryption: &EncryptionService,
    tenant_id: &str,
    member_server_id: &str,
    token: &str,
    proof: &str,
    now: i64,
) -> Option<String> {
    let keys = encryption
        .derive_all(
            brutor_keyring::Purpose::CallChain,
            &delegation_key_context(tenant_id),
        )
        .map_err(|e| tracing::error!(error = %e, "no key to verify a delegation proof"))
        .ok()?;
    keys.iter().find_map(|k| {
        delegated_by(
            &k.key.expose()[..],
            tenant_id,
            member_server_id,
            token,
            proof,
            now,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://gw.example";
    const T: &str = "t-1";

    /// Fixed P-256 key pairs for these tests only (the integration suite's
    /// first two): `(PKCS#8 PEM, x, y)`.
    const KEYS: [(&str, &str, &str); 2] = [
        (
            "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJ7yIbiUjxwbF0sXs
oDBB577Ezo3Jvn7PD+pS7pwVnyihRANCAARV+svUK2rjtrNAmbat13kE3usWCgFk
nvD/XhLpokValrjGdVCIjKfEHwpQ/NqKkvYoJzKG1XEIokzq8/4RKQI6
-----END PRIVATE KEY-----
",
            "VfrL1Ctq47azQJm2rdd5BN7rFgoBZJ7w_14S6aJFWpY",
            "uMZ1UIiMp8QfClD82oqS9ignMobVcQiiTOrz_hEpAjo",
        ),
        (
            "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGiVMS9QZTxEpsdqQ
sOVqz7RVkU9T/qt6wyqmI9FIXn2hRANCAAR1X1eOkHBN2XFhc2GST/5vp3IRMrSA
b2pVWIMBuA/S5iGdxAWwNoOu4JnqO3idBGr3ynfzUOW0TCrlzuxrghYJ
-----END PRIVATE KEY-----
",
            "dV9XjpBwTdlxYXNhkk_-b6dyETK0gG9qVViDAbgP0uY",
            "IZ3EBbA2g67gmeo7eJ0EavfKd_NQ5bRMKuXO7GuCFgk",
        ),
    ];
    const KID: &str = "kid-0";

    fn signing(n: usize) -> EncodingKey {
        EncodingKey::from_ec_pem(KEYS[n].0.as_bytes()).unwrap()
    }

    fn verifying(n: usize) -> DecodingKey {
        DecodingKey::from_ec_components(KEYS[n].1, KEYS[n].2).unwrap()
    }

    fn grant() -> Grant<'static> {
        Grant {
            tenant_id: T,
            subject: "sub-1",
            mcp_server_id: "srv-1",
            idp_id: "idp-1",
            audience: "https://gw.example/v1/proxy/mcp/srv-1",
            credential_generation: "00000000-0000-4000-8000-000000000001",
            client_id: Some("client-1"),
            username: None,
            email: None,
            name: None,
            refresh: Some(RefreshGrant {
                family: "grant-1",
                jti: "refresh-1",
                expires_at: REFRESH_END,
            }),
        }
    }

    /// The end of [`grant`]'s grant: thirty days after 1 000.
    const REFRESH_END: i64 = 1_000 + 30 * 24 * 3600;

    fn issued(now: i64, lifetime: i64) -> Issued {
        sign_pair(KID, &signing(0), URL, &grant(), now, lifetime).unwrap()
    }

    fn b64(v: &serde_json::Value) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
    }

    /// `header` and `claims` signed `alg` with `key`, the header as given.
    fn raw(header: &serde_json::Value, claims: &serde_json::Value, key: &EncodingKey) -> String {
        let alg: Algorithm = header["alg"].as_str().unwrap().parse().unwrap();
        let message = format!("{}.{}", b64(header), b64(claims));
        let sig = jsonwebtoken::crypto::sign(message.as_bytes(), key, alg).unwrap();
        format!("{message}.{sig}")
    }

    /// `header` and `claims` with an HMAC-SHA256 tag under a test key, the
    /// header as given (whatever `alg` it names): a token an HMAC verifier
    /// would accept.
    fn hmac_raw(header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let message = format!("{}.{}", b64(header), b64(claims));
        let mut mac = HmacSha256::new_from_slice(b"any-key-at-all-long-enough-for-hmac").unwrap();
        mac.update(message.as_bytes());
        let tag =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{message}.{tag}")
    }

    fn access_header() -> serde_json::Value {
        serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID})
    }

    fn claims_json() -> serde_json::Value {
        serde_json::to_value(McpTokenClaims {
            iss: issuer(URL, "srv-1", "idp-1"),
            sub: "sub-1".into(),
            aud: resource(URL, "mcp", "srv-1"),
            iat: 1_000,
            exp: Some(1_600),
            jti: "j".into(),
            tenant_id: T.into(),
            mcp_server_id: "srv-1".into(),
            idp_id: "idp-1".into(),
            cred: "00000000-0000-4000-8000-000000000001".into(),
            client_id: None,
            fam: None,
            username: None,
            email: None,
            name: None,
        })
        .unwrap()
    }

    #[test]
    fn an_issued_pair_is_es256_under_its_key_id_and_verifies_each_as_itself_only() {
        let issued = issued(1_000, 600);
        for (token, typ) in [
            (&issued.access_token, ACCESS_TYP),
            (issued.refresh_token.as_ref().unwrap(), REFRESH_TYP),
        ] {
            assert_eq!(
                raw_header(token).map(serde_json::Value::Object),
                Some(serde_json::json!({"alg": "ES256", "typ": typ, "kid": KID})),
                "exactly alg, typ and kid"
            );
        }
        let access = verify_with(
            &verifying(0),
            URL,
            T,
            &issued.access_token,
            Use::Access,
            1_100,
        )
        .unwrap();
        assert_eq!(access.sub, "sub-1");
        assert_eq!(access.exp, Some(1_600));
        assert_eq!(access.iss, "https://gw.example/v1/proxy/oauth/srv-1/idp-1");
        let refresh_token = issued.refresh_token.as_deref().unwrap();
        let refresh =
            verify_with(&verifying(0), URL, T, refresh_token, Use::Refresh, 1_100).unwrap();
        // A refresh token expires at its grant's end, names its grant and has
        // its own id (it once had no expiry).
        assert_eq!(refresh.exp, Some(REFRESH_END));
        assert_eq!(refresh.fam.as_deref(), Some("grant-1"));
        assert_eq!(refresh.jti, "refresh-1");
        assert_eq!(access.fam, None);
        assert_eq!(
            verify_with(
                &verifying(0),
                URL,
                T,
                refresh_token,
                Use::Refresh,
                REFRESH_END + LEEWAY_S
            ),
            Err(Invalid::Expired)
        );
        assert_eq!(
            verify_with(&verifying(0), URL, T, refresh_token, Use::Access, 1_100),
            Err(Invalid::NotThisKind("access"))
        );
        assert_eq!(
            verify_with(
                &verifying(0),
                URL,
                T,
                &issued.access_token,
                Use::Refresh,
                1_100
            ),
            Err(Invalid::NotThisKind("refresh"))
        );
    }

    #[test]
    fn another_key_never_verifies() {
        let issued = issued(1_000, 600);
        assert_eq!(
            verify_with(
                &verifying(1),
                URL,
                T,
                &issued.access_token,
                Use::Access,
                1_100
            ),
            Err(Invalid::Signature)
        );
    }

    #[test]
    fn an_access_token_expires() {
        let issued = issued(1_000, 600);
        assert_eq!(
            verify_with(
                &verifying(0),
                URL,
                T,
                &issued.access_token,
                Use::Access,
                1_600 + LEEWAY_S
            ),
            Err(Invalid::Expired)
        );
    }

    #[test]
    fn a_token_of_another_tenant_or_gateway_does_not_verify() {
        let issued = issued(1_000, 600);
        assert_eq!(
            verify_with(
                &verifying(0),
                URL,
                "t-2",
                &issued.access_token,
                Use::Access,
                1_100
            ),
            Err(Invalid::Claims("tenant"))
        );
        assert_eq!(
            verify_with(
                &verifying(0),
                "https://other.example",
                T,
                &issued.access_token,
                Use::Access,
                1_100
            ),
            Err(Invalid::Claims("issuer"))
        );
    }

    /// The header is judged before any key is read: only `{alg: ES256, typ,
    /// kid}` names a key to look up.
    #[test]
    fn only_the_facades_own_header_names_a_key() {
        let claims = claims_json();
        let es = signing(0);
        let hmac_headers = [
            serde_json::json!({"alg": "HS256", "typ": ACCESS_TYP, "kid": KID}),
            serde_json::json!({"alg": "HS256", "typ": ACCESS_TYP}),
            serde_json::json!({"alg": "HS384", "typ": ACCESS_TYP, "kid": KID}),
            serde_json::json!({"alg": "HS512", "typ": ACCESS_TYP, "kid": KID}),
        ];
        let es_headers = [
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": ""}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": 7}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": "../k"}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": "k".repeat(129)}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "jku": "https://x"}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "x5u": "https://x"}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "x5c": []}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "jwk": {}}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "crit": ["exp"]}),
            serde_json::json!({"alg": "ES256", "typ": ACCESS_TYP, "kid": KID, "cty": "JWT"}),
        ];
        let refused = hmac_headers
            .iter()
            .map(|h| (h.clone(), hmac_raw(h, &claims)))
            .chain(es_headers.iter().map(|h| (h.clone(), raw(h, &claims, &es))));
        for (header, token) in refused {
            assert!(says_mcp_token(&token), "{header}");
            assert_eq!(
                signed_kid(&token, Use::Access),
                Err(Invalid::Signature),
                "{header}"
            );
            assert!(
                verify_with(&verifying(0), URL, T, &token, Use::Access, 1_100).is_err(),
                "{header}"
            );
        }
        // `alg: none`, unsigned.
        let none = format!(
            "{}.{}.",
            b64(&serde_json::json!({"alg": "none", "typ": ACCESS_TYP, "kid": KID})),
            b64(&claims)
        );
        assert!(says_mcp_token(&none));
        assert_eq!(signed_kid(&none, Use::Access), Err(Invalid::Signature));
        // ES256 under the facade's header is the one shape that names a key.
        let good = raw(&access_header(), &claims, &es);
        assert_eq!(signed_kid(&good, Use::Access).as_deref(), Ok(KID));
        assert!(verify_with(&verifying(0), URL, T, &good, Use::Access, 1_100).is_ok());
    }

    /// Every `typ` but the token's own is another kind of token, the Brutor
    /// token's (signed by the same keys) included.
    #[test]
    fn a_token_of_another_type_is_not_this_kind() {
        let claims = claims_json();
        for typ in [
            Some("brutor-at+jwt"),
            Some("JWT"),
            Some("at+jwt"),
            Some("BRUTOR-MCP-AT+JWT"),
            Some(REFRESH_TYP),
            None,
        ] {
            let mut header = serde_json::json!({"alg": "ES256", "kid": KID});
            if let Some(typ) = typ {
                header["typ"] = serde_json::json!(typ);
            }
            let token = raw(&header, &claims, &signing(0));
            assert_eq!(
                verify_with(&verifying(0), URL, T, &token, Use::Access, 1_100),
                Err(Invalid::NotThisKind("access")),
                "{typ:?}"
            );
        }
        assert!(!crate::services::token_service::is_brutor_token(
            &issued(1_000, 600).access_token
        ));
    }

    #[test]
    fn claims_out_of_shape_are_refused() {
        let key = signing(0);
        let mut long = claims_json();
        long["exp"] = serde_json::json!(1_000 + MAX_ACCESS_LIFETIME_S + 1);
        let check = |claims: &serde_json::Value| {
            verify_with(
                &verifying(0),
                URL,
                T,
                &raw(&access_header(), claims, &key),
                Use::Access,
                1_100,
            )
        };
        assert_eq!(check(&long), Err(Invalid::Claims("lifetime")));
        let mut extra = claims_json();
        extra["type"] = serde_json::json!("mcp_auth");
        assert_eq!(check(&extra), Err(Invalid::Signature), "an unknown claim");
        let mut no_exp = claims_json();
        no_exp.as_object_mut().unwrap().remove("exp");
        assert!(check(&no_exp).is_err());
        let mut tenant = claims_json();
        tenant["tenant_id"] = serde_json::json!("t-2");
        assert_eq!(check(&tenant), Err(Invalid::Claims("tenant")));
    }

    /// A key store that cannot be read accepts nothing, and nothing that
    /// fails the header is ever looked up.
    #[tokio::test]
    async fn an_unreadable_key_store_is_unavailable_and_a_bad_header_never_reaches_it() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("a lazy pool");
        let keys = McpTokenKeys::new(db, EncryptionService::new("mcp-access-token-test-key"));
        let good = issued(1_000, 600).access_token;
        assert_eq!(
            verify(&keys, URL, T, &good, Use::Access, 1_100).await,
            Err(Invalid::Unavailable)
        );
        assert_eq!(
            verified_tenant(&keys, URL, &good, 1_100).await,
            Err(Invalid::Unavailable)
        );
        let hs = hmac_raw(
            &serde_json::json!({"alg": "HS256", "typ": ACCESS_TYP, "kid": KID}),
            &claims_json(),
        );
        assert_eq!(
            verify(&keys, URL, T, &hs, Use::Access, 1_100).await,
            Err(Invalid::Signature),
            "refused from its header, the store untouched"
        );
        assert_eq!(verified_tenant(&keys, URL, &hs, 1_100).await, Ok(None));
    }

    #[test]
    fn a_binding_admits_its_own_route_and_a_proved_delegation_only() {
        let c: McpTokenClaims = serde_json::from_value(claims_json()).unwrap();
        let mcp = |id, delegated_by| RouteBinding {
            kind: RouteKind::Mcp,
            id,
            delegated_by,
        };
        assert!(mcp("srv-1", None).admits(URL, &c));
        assert!(!mcp("srv-2", None).admits(URL, &c));
        let vmcp = RouteBinding {
            kind: RouteKind::Vmcp,
            id: "srv-1",
            delegated_by: None,
        };
        assert!(
            !vmcp.admits(URL, &c),
            "an MCP route's token on a vMCP route of the same id"
        );
        let mut v = c.clone();
        v.aud = resource(URL, "vmcp", "vs-1");
        let vs = RouteBinding {
            kind: RouteKind::Vmcp,
            id: "vs-1",
            delegated_by: None,
        };
        assert!(vs.admits(URL, &v));
        assert!(!mcp("srv-1", None).admits(URL, &v));
        assert!(mcp("srv-9", Some("vs-1")).admits(URL, &v));
        assert!(!mcp("srv-9", Some("vs-2")).admits(URL, &v));
    }

    /// The proof is keyed by the keyring (the call-chain purpose, per
    /// tenant), never by the master secret itself: what the virtual server
    /// signs, the member accepts; a proof keyed with the raw master, or with
    /// another tenant's key, delegates nothing.
    #[test]
    fn a_delegation_proof_is_keyed_by_the_keyring_per_tenant() {
        let master = "delegation-test-master-key-32-ch";
        let encryption = EncryptionService::new(master);
        let token = format!(
            "x.{}.y",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"jti":"jti-1"}"#)
        );
        let key = delegation_signing_key(&encryption, T).expect("a key");
        let p = delegation_proof(&key.key.expose()[..], T, "vs-1", "srv-9", "jti-1", 1_000);
        assert_eq!(
            delegated_by_keyring(&encryption, T, "srv-9", &token, &p, 1_010).as_deref(),
            Some("vs-1")
        );
        let raw = delegation_proof(master.as_bytes(), T, "vs-1", "srv-9", "jti-1", 1_000);
        assert_eq!(
            delegated_by_keyring(&encryption, T, "srv-9", &token, &raw, 1_010),
            None
        );
        let other = delegation_signing_key(&encryption, "t-2").expect("a key");
        let p2 = delegation_proof(&other.key.expose()[..], T, "vs-1", "srv-9", "jti-1", 1_000);
        assert_eq!(
            delegated_by_keyring(&encryption, T, "srv-9", &token, &p2, 1_010),
            None
        );
    }

    #[test]
    fn a_delegation_proof_verifies_for_its_own_call_only() {
        let k = b"master-key";
        let p = delegation_proof(k, T, "vs-1", "srv-9", "jti-1", 1_000);
        assert_eq!(
            verify_delegation(k, T, "srv-9", "jti-1", &p, 1_010).as_deref(),
            Some("vs-1")
        );
        assert_eq!(verify_delegation(k, T, "srv-8", "jti-1", &p, 1_010), None);
        assert_eq!(verify_delegation(k, T, "srv-9", "jti-2", &p, 1_010), None);
        assert_eq!(
            verify_delegation(k, "t-2", "srv-9", "jti-1", &p, 1_010),
            None
        );
        assert_eq!(
            verify_delegation(b"other", T, "srv-9", "jti-1", &p, 1_010),
            None
        );
        assert_eq!(
            verify_delegation(k, T, "srv-9", "jti-1", &p, 1_000 + DELEGATION_TTL_S),
            None,
            "expired"
        );
        let forged = p.replacen("vs-1", "vs-2", 1);
        assert_eq!(
            verify_delegation(k, T, "srv-9", "jti-1", &forged, 1_010),
            None
        );
    }
}

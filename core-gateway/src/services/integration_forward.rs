// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Partner findings over mTLS: the credential and the forward
//!
//! The Control Plane has no TLS listener. A partner that authenticates with
//! its X.509-SVID posts its findings to the gateway's mTLS listener
//! (`routes::integrations`, mounted there alone), which verified the
//! certificate's chain in the handshake. This module holds what that route
//! needs beyond the certificate:
//!
//! * the tenant's `mtls` integration credential naming the certificate's
//!   SPIFFE ID and the identity provider whose bundle verified it
//!   ([`IntegrationForward::credential`]): read-only SQL, kept 30 s, dropped
//!   by the Control Plane's `integration_credential` change notification. A
//!   read that fails is never kept: the next request reads again;
//! * the forward to the Control Plane's internal route
//!   ([`IntegrationForward::forward`]): the body unchanged, with the platform
//!   service key (`BRUTOR_GATEWAY_SERVICE_API_KEY`), `X-Tenant-ID` and the
//!   credential the gateway found (`X-Brutor-Integration-Credential`). No
//!   header of the partner's is copied but its `Content-Type`, so a header a
//!   partner forges never reaches the Control Plane; the Control Plane
//!   re-checks the named credential (method, revocation, expiry, suspension,
//!   scope) before it runs the one ingest handler.
//!
//! * the refusal notice ([`IntegrationForward::notify_too_large`]): a body
//!   over [`BODY_CAP_BYTES`] is never forwarded; the Control Plane gets a
//!   fixed-shape notice instead ([`TooLargeNotice`]: the cap and the declared
//!   or observed size, integers only, nothing the partner sent), with the
//!   same key, tenant and credential headers, so that its abuse controls
//!   (the burst limit, `rejected_abuse`, suspension) count the refusal as
//!   they count the public route's.
//!
//! The key presented is `BRUTOR_GATEWAY_SERVICE_API_KEY`, the value the
//! Control Plane holds and registered as the platform service key; the
//! Control Plane's internal routes accept no other.
//!
//! Unset `BRUTOR_CONTROL_PLANE_INTERNAL_URL` means no forward: the route
//! answers 503 `integration_mtls_unavailable`.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use brutor_time::UtcDateTime;
use bytes::Bytes;
use sqlx::PgPool;

use crate::env_registry::{Env, EnvError};
use crate::env_vars;

/// Where partners post: on the mTLS listener only.
pub const FINDINGS_PATH: &str = "/v1/integrations/findings";

/// The Control Plane's internal route the finding is forwarded to.
pub const FORWARD_PATH: &str = "/v1/internal/integrations/findings";

/// The Control Plane's internal route a refusal notice is posted to.
pub const NOTICE_PATH: &str = "/v1/internal/integrations/findings/refused";

/// The header naming the credential the gateway found for the certificate.
/// The gateway sets it; a partner's own is never forwarded.
pub const CREDENTIAL_HEADER: &str = "x-brutor-integration-credential";

/// The largest finding body, as the Control Plane's public route caps it.
pub const BODY_CAP_BYTES: usize = 64 * 1024;

/// How long a credential lookup (found or not) is kept.
pub const CACHE_TTL: Duration = Duration::from_secs(30);

/// The most lookups kept at once.
const CACHE_CAPACITY: u64 = 10_000;

/// The largest Control Plane answer relayed (its answers are a few hundred
/// bytes; anything larger is not one of them).
const ANSWER_CAP_BYTES: usize = 256 * 1024;

/// Connecting to the Control Plane may take this long.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The whole forward, the Control Plane's ingest included, may take this
/// long.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

/// The headers of the Control Plane's answer that are relayed with it.
const RELAYED_HEADERS: [HeaderName; 3] = [
    axum::http::header::CONTENT_TYPE,
    axum::http::header::RETRY_AFTER,
    axum::http::header::WWW_AUTHENTICATE,
];

// ── settings ───────────────────────────────────────────────────────────────

/// The platform service key: never printed (`Debug` says so, and no
/// `Display` exists).
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceKey(String);

impl ServiceKey {
    fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ServiceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceKey(<redacted>)")
    }
}

/// `BRUTOR_CONTROL_PLANE_INTERNAL_URL` and `BRUTOR_GATEWAY_SERVICE_API_KEY`,
/// read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardSettings {
    /// The internal base URL, without a trailing `/`.
    pub base_url: String,
    pub service_key: ServiceKey,
}

impl ForwardSettings {
    /// Settings from values a test or a tool holds, checked as the
    /// environment's are.
    pub fn new(base_url: &str, service_key: &str) -> Result<Self, String> {
        let base_url = base_url_of(base_url).ok_or_else(|| {
            format!(
                "{} must be {}",
                env_vars::BRUTOR_CONTROL_PLANE_INTERNAL_URL.name,
                env_vars::BRUTOR_CONTROL_PLANE_INTERNAL_URL.accepted
            )
        })?;
        if crate::config::is_placeholder_secret(service_key) {
            return Err(format!(
                "{} must be {}",
                env_vars::BRUTOR_GATEWAY_SERVICE_API_KEY.name,
                env_vars::BRUTOR_GATEWAY_SERVICE_API_KEY.accepted
            ));
        }
        Ok(Self {
            base_url,
            service_key: ServiceKey(service_key.trim().to_string()),
        })
    }

    /// The forward's settings, `None` when the URL is unset. A URL the
    /// forward cannot use, or a URL without the key (or with one that is a
    /// placeholder), refuses the start under the variable's name, never with
    /// its value.
    pub fn from_env(env: &Env) -> Result<Option<Self>, EnvError> {
        let url_var = &env_vars::BRUTOR_CONTROL_PLANE_INTERNAL_URL;
        let key_var = &env_vars::BRUTOR_GATEWAY_SERVICE_API_KEY;
        let Some(url) = env.string(url_var) else {
            return Ok(None);
        };
        let base_url =
            base_url_of(&url).ok_or_else(|| env_vars::invalid(url_var, url_var.accepted));
        let key = match env.string(key_var) {
            None => Err(env_vars::invalid(
                key_var,
                "set: BRUTOR_CONTROL_PLANE_INTERNAL_URL is set, and the forward presents this key",
            )),
            Some(key) if crate::config::is_placeholder_secret(&key) => {
                Err(env_vars::invalid(key_var, key_var.accepted))
            }
            Some(key) => Ok(ServiceKey(key.trim().to_string())),
        };
        env_vars::all_of([
            base_url.as_ref().map(drop).map_err(Clone::clone),
            key.as_ref().map(drop).map_err(Clone::clone),
        ])?;
        Ok(Some(Self {
            base_url: base_url?,
            service_key: key?,
        }))
    }
}

/// `url` as the forward's base: http or https, a host, no user or password,
/// no query or fragment; its path kept (a Control Plane behind a path
/// prefix), without the trailing `/`.
fn base_url_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    let usable = matches!(parsed.scheme(), "http" | "https")
        && parsed.host_str().is_some_and(|h| !h.is_empty())
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none();
    usable.then(|| parsed.as_str().trim_end_matches('/').to_string())
}

// ── the credential ─────────────────────────────────────────────────────────

/// The tenant's `mtls` integration credential for a certificate, as read.
/// Its suspension and scope are the Control Plane's to judge (it re-checks
/// every forwarded credential); what the gateway decides on is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtlsCredential {
    pub id: String,
    pub expires_at: UtcDateTime,
    pub revoked: bool,
}

impl MtlsCredential {
    /// Not revoked and not expired at `now`.
    pub fn stands(&self, now: UtcDateTime) -> bool {
        !self.revoked && self.expires_at > now
    }
}

/// What a lookup is keyed by: the tenant, the certificate's SPIFFE ID and
/// the identity provider whose bundle verified it.
type CredentialKey = (String, String, String);

// ── the refusal notice ─────────────────────────────────────────────────────

/// The notice of a body refused as over [`BODY_CAP_BYTES`]: the size the
/// partner declared (`Content-Length`, the body unread) or the size read
/// when it passed the cap (a body without a length). Integers only, so it
/// can carry nothing the partner chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLargeNotice {
    declared_bytes: Option<u64>,
    observed_bytes: Option<u64>,
}

impl TooLargeNotice {
    /// A body whose declared length is `bytes`, over the cap.
    pub fn declared(bytes: u64) -> Self {
        Self {
            declared_bytes: Some(bytes),
            observed_bytes: None,
        }
    }

    /// A body without a declared length, `bytes` read when it passed the cap.
    pub fn observed(bytes: u64) -> Self {
        Self {
            declared_bytes: None,
            observed_bytes: Some(bytes),
        }
    }

    /// The notice as the Control Plane reads it:
    /// `{"refused": "too_large", "cap_bytes", "declared_bytes", "observed_bytes"}`.
    pub fn body(&self) -> Bytes {
        Bytes::from(
            serde_json::json!({
                "refused": "too_large",
                "cap_bytes": BODY_CAP_BYTES,
                "declared_bytes": self.declared_bytes,
                "observed_bytes": self.observed_bytes,
            })
            .to_string(),
        )
    }
}

/// Whether the Control Plane's answer to a notice is one the public route
/// gives an oversize body, and so the partner's answer: its refusal of the
/// credential (401 `integration_credential_invalid`, 403), its rate limit
/// (429) or the counted 413. Anything else is no answer of that route.
pub fn notice_answer_relayed(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::TOO_MANY_REQUESTS
    )
}

// ── the forward ────────────────────────────────────────────────────────────

/// What the forward is aimed at.
struct Target {
    /// The full URL of the internal route.
    url: String,
    /// The full URL of the notice route.
    notice_url: String,
    /// `Bearer <platform service key>`, marked sensitive.
    authorization: HeaderValue,
    client: reqwest::Client,
}

/// The Control Plane's answer, to relay.
#[derive(Debug)]
pub struct Relayed {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Why a forward has no answer to relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    /// `BRUTOR_CONTROL_PLANE_INTERNAL_URL` is unset.
    Unconfigured,
    /// The Control Plane could not be reached, or did not answer in time,
    /// or answered with something that is not one of its answers.
    Unreachable(String),
    /// The Control Plane refused the gateway itself (its service key, or a
    /// URL that is not the internal route): an installation fault, never
    /// the partner's.
    RefusedTheGateway(StatusCode),
}

/// The credential lookups and the forward. One per gateway, in the state.
pub struct IntegrationForward {
    target: Option<Target>,
    credentials: moka::future::Cache<CredentialKey, Option<MtlsCredential>>,
}

impl std::fmt::Debug for IntegrationForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntegrationForward")
            .field("configured", &self.target.is_some())
            .field("url", &self.target.as_ref().map(|t| t.url.as_str()))
            .finish_non_exhaustive()
    }
}

impl IntegrationForward {
    /// No forward: what a state is before the builder configures it, and
    /// what an installation without `BRUTOR_CONTROL_PLANE_INTERNAL_URL` has.
    pub fn unconfigured() -> Self {
        Self {
            target: None,
            credentials: cache(),
        }
    }

    /// The forward `settings` configure (`None`: none). A client that cannot
    /// be built refuses the start.
    pub fn new(settings: Option<&ForwardSettings>) -> Result<Self, String> {
        let Some(settings) = settings else {
            return Ok(Self::unconfigured());
        };
        let host = url::Url::parse(&settings.base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .ok_or_else(|| "the Control Plane's internal URL names no host".to_string())?;
        // The outbound policy with the Control Plane's host allowed (an
        // internal address, as the operator configured it): nothing else
        // private is reached, and no redirect is followed, so the service
        // key goes to the configured host alone.
        let policy = crate::services::outbound_policy::OutboundPolicy::with_allowed(&[host])
            .map_err(|_| "the Control Plane's internal URL's host cannot be allowed".to_string())?;
        let client = crate::services::extra_ca::apply(
            crate::services::outbound_policy::client_builder_with(policy)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(FORWARD_TIMEOUT),
        )
        .build()
        .map_err(|_| "the Control Plane forward's client cannot be built".to_string())?;
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", settings.service_key.expose())).map_err(
                |_| {
                    format!(
                        "{} is not a valid header value",
                        env_vars::BRUTOR_GATEWAY_SERVICE_API_KEY.name
                    )
                },
            )?;
        authorization.set_sensitive(true);
        Ok(Self {
            target: Some(Target {
                url: format!("{}{FORWARD_PATH}", settings.base_url),
                notice_url: format!("{}{NOTICE_PATH}", settings.base_url),
                authorization,
                client,
            }),
            credentials: cache(),
        })
    }

    /// Whether findings are forwarded at all.
    pub fn is_configured(&self) -> bool {
        self.target.is_some()
    }

    /// The tenant's `mtls` credential naming `spiffe_id` under the identity
    /// provider `idp_server_id`, if any. Kept [`CACHE_TTL`]; an error is
    /// returned and never kept.
    pub async fn credential(
        &self,
        db: &PgPool,
        tenant_id: &str,
        spiffe_id: &str,
        idp_server_id: &str,
    ) -> Result<Option<MtlsCredential>, Arc<sqlx::Error>> {
        let key = (
            tenant_id.to_string(),
            spiffe_id.to_string(),
            idp_server_id.to_string(),
        );
        self.credentials
            .try_get_with(
                key,
                read_credential(db, tenant_id, spiffe_id, idp_server_id),
            )
            .await
    }

    /// Drop every lookup of `tenant_id` (a credential of it changed).
    pub fn forget_tenant(&self, tenant_id: &str) {
        let tenant = tenant_id.to_string();
        // Never fails: the predicate is only ever registered here.
        let _ = self
            .credentials
            .invalidate_entries_if(move |(t, _, _), _| *t == tenant);
    }

    /// Drop every lookup (the change notifications were missed).
    pub fn forget_all(&self) {
        self.credentials.invalidate_all();
    }

    /// Forward `body` for `credential_id` of `tenant_id`, with the partner's
    /// `content_type` (the Control Plane judges it), and return the Control
    /// Plane's answer.
    pub async fn forward(
        &self,
        tenant_id: &str,
        credential_id: &str,
        content_type: Option<&HeaderValue>,
        body: Bytes,
    ) -> Result<Relayed, ForwardError> {
        let Some(target) = &self.target else {
            return Err(ForwardError::Unconfigured);
        };
        send(
            target,
            &target.url,
            tenant_id,
            credential_id,
            content_type,
            body,
        )
        .await
    }

    /// Post the notice that a body of `credential_id` of `tenant_id` was
    /// refused as too large, and return the Control Plane's answer (the
    /// partner's, when [`notice_answer_relayed`]).
    pub async fn notify_too_large(
        &self,
        tenant_id: &str,
        credential_id: &str,
        notice: TooLargeNotice,
    ) -> Result<Relayed, ForwardError> {
        let Some(target) = &self.target else {
            return Err(ForwardError::Unconfigured);
        };
        let json = HeaderValue::from_static("application/json");
        send(
            target,
            &target.notice_url,
            tenant_id,
            credential_id,
            Some(&json),
            notice.body(),
        )
        .await
    }
}

/// One post to the Control Plane's internal `url`, with the gateway's key,
/// the tenant and the credential; its answer.
async fn send(
    target: &Target,
    url: &str,
    tenant_id: &str,
    credential_id: &str,
    content_type: Option<&HeaderValue>,
    body: Bytes,
) -> Result<Relayed, ForwardError> {
    let tenant = HeaderValue::from_str(tenant_id)
        .map_err(|_| ForwardError::Unreachable("the tenant id is no header value".into()))?;
    let credential = HeaderValue::from_str(credential_id)
        .map_err(|_| ForwardError::Unreachable("the credential id is no header value".into()))?;
    let mut request = target
        .client
        .post(url)
        .header(
            axum::http::header::AUTHORIZATION,
            target.authorization.clone(),
        )
        .header("x-tenant-id", tenant)
        .header(CREDENTIAL_HEADER, credential)
        .body(body);
    if let Some(content_type) = content_type {
        request = request.header(axum::http::header::CONTENT_TYPE, content_type.clone());
    }
    let response = request.send().await.map_err(|e| {
        ForwardError::Unreachable(format!("the Control Plane was not reached: {}", kind(&e)))
    })?;
    let status = response.status();
    let mut headers = HeaderMap::new();
    for name in &RELAYED_HEADERS {
        for value in response.headers().get_all(name) {
            headers.append(name.clone(), value.clone());
        }
    }
    let body = capped(response).await?;
    if refuses_the_gateway(status, &body) {
        return Err(ForwardError::RefusedTheGateway(status));
    }
    Ok(Relayed {
        status,
        headers,
        body,
    })
}

fn cache() -> moka::future::Cache<CredentialKey, Option<MtlsCredential>> {
    moka::future::Cache::builder()
        .max_capacity(CACHE_CAPACITY)
        .time_to_live(CACHE_TTL)
        .support_invalidation_closures()
        .build()
}

async fn read_credential(
    db: &PgPool,
    tenant_id: &str,
    spiffe_id: &str,
    idp_server_id: &str,
) -> Result<Option<MtlsCredential>, sqlx::Error> {
    // `uq_integration_credentials_mtls` holds one row per (tenant, SPIFFE
    // ID); the identity provider must be the one that verified it.
    let row: Option<(String, UtcDateTime, bool)> = sqlx::query_as(
        "SELECT id, expires_at, revoked_at IS NOT NULL \
           FROM integration_credentials \
          WHERE tenant_id = $1 AND auth_method = 'mtls' \
            AND mtls_spiffe_id = $2 AND mtls_idp_server_id = $3",
    )
    .bind(tenant_id)
    .bind(spiffe_id)
    .bind(idp_server_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(id, expires_at, revoked)| MtlsCredential {
        id,
        expires_at,
        revoked,
    }))
}

/// What a client error was, without its URL (which names the internal
/// address) or anything it carried.
fn kind(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "connection failed"
    } else if error.is_redirect() {
        "a redirect, not followed"
    } else {
        "the request failed"
    }
}

/// The answer's body, at most [`ANSWER_CAP_BYTES`].
async fn capped(mut response: reqwest::Response) -> Result<Bytes, ForwardError> {
    let too_large = || ForwardError::Unreachable("the Control Plane's answer is too large".into());
    if response
        .content_length()
        .is_some_and(|n| n > ANSWER_CAP_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        ForwardError::Unreachable(format!("the Control Plane's answer was cut: {}", kind(&e)))
    })? {
        if body.len() + chunk.len() > ANSWER_CAP_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// Whether the Control Plane's answer refuses the gateway rather than the
/// partner: a 401 that is not the coded refusal of a partner credential
/// (the internal route's answer to a key that is not the platform service
/// key), or the route not being there (a URL that does not lead to it).
/// Relaying those would tell a partner about the installation and blame its
/// credential; they are the operator's to fix.
fn refuses_the_gateway(status: StatusCode, body: &[u8]) -> bool {
    match status {
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => true,
        StatusCode::UNAUTHORIZED => {
            let code = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v["detail"]["code"].as_str().map(str::to_string));
            code.as_deref() != Some("integration_credential_invalid")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base_url_is_http_or_https_with_a_host_and_nothing_secret() {
        assert_eq!(
            base_url_of("http://control-plane:5050/").as_deref(),
            Some("http://control-plane:5050")
        );
        assert_eq!(
            base_url_of(" https://cp.internal/brutor/ ").as_deref(),
            Some("https://cp.internal/brutor")
        );
        for refused in [
            "control-plane:5050",
            "ftp://control-plane",
            "http://user:pw@control-plane:5050",
            "http://control-plane:5050/?a=1",
            "http://control-plane:5050/#f",
            "http://",
            "",
        ] {
            assert!(base_url_of(refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn the_settings_refuse_a_placeholder_key_and_never_print_it() {
        let key = "k".repeat(40);
        let settings = ForwardSettings::new("http://cp:5050", &key).unwrap();
        assert!(!format!("{settings:?}").contains(&key));
        assert!(ForwardSettings::new("http://cp:5050", "short").is_err());
        assert!(ForwardSettings::new("http://cp:5050", &format!("change-this-{key}")).is_err());
        assert!(ForwardSettings::new("cp:5050", &key).is_err());
        let forward = IntegrationForward::new(Some(&settings)).unwrap();
        assert!(forward.is_configured());
        assert!(!format!("{forward:?}").contains(&key));
    }

    #[test]
    fn only_a_refusal_of_the_gateway_itself_is_withheld_from_the_partner() {
        let coded = br#"{"detail":{"code":"integration_credential_invalid","message":"m"}}"#;
        assert!(!refuses_the_gateway(StatusCode::UNAUTHORIZED, coded));
        let platform = br#"{"detail":"The platform service key is required for this route."}"#;
        assert!(refuses_the_gateway(StatusCode::UNAUTHORIZED, platform));
        assert!(refuses_the_gateway(StatusCode::UNAUTHORIZED, b"not json"));
        assert!(refuses_the_gateway(StatusCode::NOT_FOUND, b""));
        assert!(refuses_the_gateway(StatusCode::METHOD_NOT_ALLOWED, b""));
        for relayed in [
            StatusCode::CREATED,
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::PAYLOAD_TOO_LARGE,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!refuses_the_gateway(relayed, b"{}"), "{relayed}");
        }
    }

    #[test]
    fn a_notice_is_the_fixed_shape_and_integers_only() {
        let declared: serde_json::Value =
            serde_json::from_slice(&TooLargeNotice::declared(70_000).body()).unwrap();
        assert_eq!(
            declared,
            serde_json::json!({
                "refused": "too_large",
                "cap_bytes": 65536,
                "declared_bytes": 70000,
                "observed_bytes": null,
            })
        );
        let observed: serde_json::Value =
            serde_json::from_slice(&TooLargeNotice::observed(u64::MAX).body()).unwrap();
        assert_eq!(observed["observed_bytes"], u64::MAX);
        assert!(observed["declared_bytes"].is_null());
        // Under the Control Plane's notice cap whatever the sizes.
        assert!(TooLargeNotice::declared(u64::MAX).body().len() < 1024);
    }

    #[test]
    fn only_the_public_routes_answers_to_an_oversize_body_are_relayed() {
        for relayed in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::PAYLOAD_TOO_LARGE,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            assert!(notice_answer_relayed(relayed), "{relayed}");
        }
        for own in [
            StatusCode::OK,
            StatusCode::CREATED,
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!notice_answer_relayed(own), "{own}");
        }
    }

    #[test]
    fn a_credential_stands_until_revoked_or_expired() {
        let now = UtcDateTime::now();
        let live = MtlsCredential {
            id: "ic".into(),
            expires_at: now + brutor_time::days(1),
            revoked: false,
        };
        assert!(live.stands(now));
        assert!(!live.stands(now + brutor_time::days(2)));
        assert!(
            !MtlsCredential {
                revoked: true,
                ..live
            }
            .stands(now)
        );
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A browser session's cookie as the credential of a request that carries
//! no credential header.
//!
//! An extension that keeps its sessions in an HttpOnly cookie registers the
//! cookie here ([`SessionCookie`], through
//! [`CredentialVerifiers::set_session_cookie`](crate::services::credential_verifier::CredentialVerifiers::set_session_cookie)).
//! A gateway that registers none reads no cookie: a cookie is never a
//! credential of it.
//!
//! The rules, which `auth::authenticate_request` applies:
//!
//! * A credential header always wins. The cookie is read only when the
//!   request carries no `X-API-Key`, no `X-Gateway-Authorization`, no
//!   client certificate and, outside the MCP routes (where `Authorization`
//!   is the MCP server's own token), no `Authorization`. A page cannot make a
//!   browser send a header it does not hold, so a request with a credential
//!   header needs no CSRF token.
//! * The cookie carries a session token of the registered type only; any
//!   other type is refused, and an API key or a service token is never read
//!   from it.
//! * A request authenticated by the cookie whose method is not `GET`, `HEAD`
//!   or `OPTIONS` must carry an `Origin` equal to an entry of
//!   `BRUTOR_CORS_ORIGINS` (exact string compare) and [`CSRF_HEADER`] equal
//!   to the session's CSRF token ([`csrf_token`]); otherwise it is refused
//!   `403 csrf_failed` and the cookie is kept.
//! * A cookie whose session does not verify (expired, revoked, ended,
//!   garbage, two cookies of the name) is refused `401 session_ended`, and
//!   the answer drops the cookie ([`SessionCookie::clearing`]).
//!
//! The cookie's mechanics, apart from the credential, are a [`HostCookie`]:
//! find it once in a request, issue it ([`HostCookie::setting`]), drop it
//! ([`HostCookie::clearing`]), always with the same attributes (`Path=/;
//! Secure; HttpOnly; SameSite=Strict`, no `Domain`: a `__Host-` cookie). An
//! extension's cookie that is not a credential (the Portal's second sign-in
//! step) is a `HostCookie` alone, never registered.
//!
//! Two rules keep a browser from dropping the cookie without a word, which
//! would make a sign-in "succeed" into no session:
//!
//! * **The size.** A browser keeps a cookie only when its name and value
//!   together are at most [`COOKIE_NAME_AND_VALUE_LIMIT`] (4096) bytes
//!   (RFC 6265bis section 5.6). A larger one is never issued:
//!   [`HostCookie::setting`] refuses it ([`CookieTooLarge`], answered
//!   `500 session_cookie_too_large`).
//! * **Plain-HTTP loopback.** Safari before 27 keeps no `Secure` cookie from
//!   an `http://` address, loopback included, and so no `__Host-` cookie. A
//!   page on plain-HTTP loopback (`http://` and the host `localhost`, a name
//!   under `.localhost`, an address of `127.0.0.0/8` or `[::1]`:
//!   [`is_loopback_http`]) whose `Origin` is listed in `BRUTOR_CORS_ORIGINS`
//!   gets the same cookie without `Secure`, under the name without the
//!   `__Host-` prefix ([`CookieKind::Loopback`]): still `HttpOnly`,
//!   `SameSite=Strict`, `Path=/`, no `Domain`. The traffic never leaves the
//!   machine, so `Secure` protects nothing there. That name is read only
//!   from a request whose `Origin` is a listed plain-HTTP loopback origin;
//!   anywhere else only the `__Host-` cookie exists. A request that carries
//!   the `__Host-` cookie is read by it, whatever else it carries. A refusal
//!   drops the cookie the request presented, with that cookie's attributes.
//!
//! A CSRF token is `<kid>.<base64url-nopad(HMAC-SHA256(K, jti))>`, where `K`
//! is the keyring's `session-csrf` key of version `kid` for the cookie's
//! context and `jti` is the session token's id: bound to the session, never
//! stored. It is checked under the version it names while that version
//! still derives, in constant time; an unknown version is refused.

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, Method, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::services::encryption::{EncryptionError, EncryptionService, Purpose};

type HmacSha256 = Hmac<Sha256>;

/// The header a cookie-authenticated write carries its CSRF token in.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// The refusal code of a cookie-authenticated write without its CSRF token
/// or from an unlisted origin.
pub const CSRF_FAILED: &str = "csrf_failed";

/// The sentence of [`CSRF_FAILED`].
pub const CSRF_FAILED_SENTENCE: &str =
    "This request was not sent by the Portal: sign in again if it keeps happening.";

/// The keyring purpose of every browser session's CSRF key.
const CSRF_PURPOSE: Purpose = Purpose::SessionCsrf;

/// The attributes of every `__Host-` cookie this module issues or drops.
const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Strict";

/// The attributes of every plain-HTTP loopback cookie: [`ATTRIBUTES`]
/// without `Secure`.
const LOOPBACK_ATTRIBUTES: &str = "Path=/; HttpOnly; SameSite=Strict";

/// The prefix of every [`HostCookie`] name.
const HOST_PREFIX: &str = "__Host-";

/// The largest cookie a browser keeps: its name and value together, in
/// bytes (RFC 6265bis section 5.6). A browser drops a larger one without a
/// word.
pub const COOKIE_NAME_AND_VALUE_LIMIT: usize = 4096;

/// The refusal code of a sign-in whose session would not fit in a cookie.
pub const SESSION_COOKIE_TOO_LARGE: &str = "session_cookie_too_large";

/// The sentence of [`SESSION_COOKIE_TOO_LARGE`].
pub const SESSION_COOKIE_TOO_LARGE_SENTENCE: &str = "The session does not fit in a browser cookie, so this sign-in cannot complete. Report it: the session token outgrew 4096 bytes.";

/// A cookie that was not issued because a browser would drop it: its name
/// and value outgrow [`COOKIE_NAME_AND_VALUE_LIMIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the cookie {name} would be {bytes} bytes, over the {COOKIE_NAME_AND_VALUE_LIMIT} a browser keeps"
)]
pub struct CookieTooLarge {
    pub name: &'static str,
    pub bytes: usize,
}

/// Which of a cookie's two forms a request is answered and read with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieKind {
    /// The `__Host-` cookie: `Secure`. Every request but a listed
    /// plain-HTTP loopback origin's.
    Host,
    /// The cookie without the prefix and without `Secure`, for a page on a
    /// listed plain-HTTP loopback origin.
    Loopback,
}

impl CookieKind {
    /// The kind a request with `headers` is answered and read with:
    /// [`Loopback`](Self::Loopback) when its `Origin` is an entry of
    /// `origins` (`BRUTOR_CORS_ORIGINS`, exact string compare) and is
    /// plain-HTTP loopback ([`is_loopback_http`]); [`Host`](Self::Host)
    /// otherwise, a request without `Origin` included.
    pub fn of(origins: &[String], headers: &HeaderMap) -> Self {
        let loopback = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|origin| {
                origins.iter().any(|listed| listed == origin) && is_loopback_http(origin)
            });
        if loopback { Self::Loopback } else { Self::Host }
    }
}

/// `origin` is plain HTTP on a loopback host: `localhost` or a name under
/// it, an address of `127.0.0.0/8`, or `[::1]`. `https://` is not, and
/// neither is a name that merely begins with `localhost`.
pub fn is_loopback_http(origin: &str) -> bool {
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(host)) => {
            let host = host.to_ascii_lowercase();
            host == "localhost" || host.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// The cookie a request presents, and the form it came in.
#[derive(Debug, PartialEq, Eq)]
pub struct Found<'a> {
    pub cookie: Presented<'a>,
    /// The form the cookie came in, or the request is answered with when it
    /// carries none: a refusal drops this one.
    pub kind: CookieKind,
}

/// A `__Host-` cookie's mechanics: find it once in a request, issue it,
/// drop it, each in the form the request is answered with ([`CookieKind`]).
/// Not a credential: nothing reads it as one unless it is the cookie of a
/// registered [`SessionCookie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCookie {
    name: &'static str,
}

impl HostCookie {
    /// The cookie `name`, which begins with `__Host-` (a browser then holds
    /// it to this host, `Secure` and `Path=/`, and refuses a `Domain`): a
    /// name without the prefix panics, at compile time in a `const`. Its
    /// plain-HTTP loopback form is the name without the prefix.
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_host_prefixed(name),
            "a HostCookie's name begins with __Host- and has more after it"
        );
        Self { name }
    }

    /// The `__Host-` name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The name of the cookie of `kind`.
    pub fn name_of(&self, kind: CookieKind) -> &'static str {
        match kind {
            CookieKind::Host => self.name,
            CookieKind::Loopback => &self.name[HOST_PREFIX.len()..],
        }
    }

    /// The cookie of a request with `headers`, from every `Cookie` header it
    /// carries: the `__Host-` cookie when there is one; else, for a request
    /// of a listed plain-HTTP loopback origin (`origins`, [`CookieKind::of`]),
    /// the loopback cookie; else none.
    pub fn presented<'a>(&self, headers: &'a HeaderMap, origins: &[String]) -> Found<'a> {
        let host = named(headers, self.name);
        if host != Presented::None {
            return Found {
                cookie: host,
                kind: CookieKind::Host,
            };
        }
        let kind = CookieKind::of(origins, headers);
        let cookie = match kind {
            CookieKind::Host => Presented::None,
            CookieKind::Loopback => named(headers, self.name_of(kind)),
        };
        Found { cookie, kind }
    }

    /// The `Set-Cookie` value that issues the cookie of `kind` with `value`
    /// for `max_age_secs`, with the attributes of
    /// [`clearing`](Self::clearing). A `value` that is not a cookie value
    /// (the cookie standard's `cookie-octet`s: no control character, space,
    /// `"`, `,`, `;` or a backslash) would end the header or add an
    /// attribute of its own: it issues nothing, and the answer drops the
    /// cookie instead. A cookie whose name and value outgrow
    /// [`COOKIE_NAME_AND_VALUE_LIMIT`] would be dropped by the browser
    /// without a word: it is refused ([`CookieTooLarge`]).
    pub fn setting(
        &self,
        value: &str,
        max_age_secs: u64,
        kind: CookieKind,
    ) -> Result<HeaderValue, CookieTooLarge> {
        let name = self.name_of(kind);
        let bytes = name.len() + value.len();
        if bytes > COOKIE_NAME_AND_VALUE_LIMIT {
            tracing::error!(
                cookie = name,
                bytes,
                "a cookie a browser would drop is not issued"
            );
            return Err(CookieTooLarge { name, bytes });
        }
        if !value.bytes().all(is_cookie_octet) {
            tracing::error!(
                cookie = name,
                "a cookie value that is not a cookie value is not issued"
            );
            return Ok(self.clearing(kind));
        }
        Ok(self.header(value, max_age_secs, kind))
    }

    /// The `Set-Cookie` value that makes the browser drop the cookie of
    /// `kind`.
    pub fn clearing(&self, kind: CookieKind) -> HeaderValue {
        self.header("", 0, kind)
    }

    fn header(&self, value: &str, max_age_secs: u64, kind: CookieKind) -> HeaderValue {
        let attributes = match kind {
            CookieKind::Host => ATTRIBUTES,
            CookieKind::Loopback => LOOPBACK_ATTRIBUTES,
        };
        HeaderValue::from_str(&format!(
            "{}={value}; Max-Age={max_age_secs}; {attributes}",
            self.name_of(kind)
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("invalid=; Max-Age=0"))
    }
}

/// The cookie `name` of the request, from every `Cookie` header it carries.
fn named<'a>(headers: &'a HeaderMap, name: &str) -> Presented<'a> {
    let mut found = Presented::None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            let Some((n, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if n != name {
                continue;
            }
            found = match found {
                Presented::None => Presented::One(value),
                _ => return Presented::Several,
            };
        }
    }
    found
}

const fn is_host_prefixed(name: &str) -> bool {
    let prefix = HOST_PREFIX.as_bytes();
    let name = name.as_bytes();
    if name.len() <= prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if name[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The cookie standard's `cookie-octet`.
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// A session cookie an extension registered: a [`HostCookie`] that is a
/// credential.
#[derive(Clone)]
pub struct SessionCookie {
    cookie: HostCookie,
    token_type: &'static str,
    csrf_context: &'static [u8],
    encryption: EncryptionService,
    origins: Arc<[String]>,
}

impl std::fmt::Debug for SessionCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCookie")
            .field("name", &self.cookie.name)
            .field("token_type", &self.token_type)
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

/// What the cookie of a request is.
#[derive(Debug, PartialEq, Eq)]
pub enum Presented<'a> {
    /// No cookie of the name.
    None,
    /// Exactly one, with this value.
    One(&'a str),
    /// More than one of the name: which one the browser meant is never
    /// guessed.
    Several,
}

impl SessionCookie {
    /// The cookie `name` carrying a session token whose payload `typ` is
    /// `token_type`, its CSRF tokens keyed for `csrf_context` under
    /// `encryption`, its writes accepted from `origins` (the installation's
    /// `BRUTOR_CORS_ORIGINS`).
    pub fn new(
        name: &'static str,
        token_type: &'static str,
        csrf_context: &'static [u8],
        encryption: EncryptionService,
        origins: &[String],
    ) -> Self {
        Self {
            cookie: HostCookie::new(name),
            token_type,
            csrf_context,
            encryption,
            origins: origins.into(),
        }
    }

    pub fn name(&self) -> &'static str {
        self.cookie.name()
    }

    /// The payload `typ` a session token in the cookie must carry.
    pub fn token_type(&self) -> &'static str {
        self.token_type
    }

    /// The installation's listed origins (`BRUTOR_CORS_ORIGINS`), or the
    /// ones of the tenant whose address this is (`services::address`).
    pub fn origins(&self) -> std::borrow::Cow<'_, [String]> {
        crate::services::address::origins(&self.origins)
    }

    /// The form a request with `headers` is answered and read with
    /// ([`CookieKind::of`] over the listed origins).
    pub fn kind_of(&self, headers: &HeaderMap) -> CookieKind {
        CookieKind::of(&self.origins(), headers)
    }

    /// The cookie of the request ([`HostCookie::presented`]).
    pub fn presented<'a>(&self, headers: &'a HeaderMap) -> Found<'a> {
        self.cookie.presented(headers, &self.origins())
    }

    /// The `Set-Cookie` value that issues the cookie of `kind` with the
    /// session token `value` for `max_age_secs` ([`HostCookie::setting`]).
    pub fn setting(
        &self,
        value: &str,
        max_age_secs: u64,
        kind: CookieKind,
    ) -> Result<HeaderValue, CookieTooLarge> {
        self.cookie.setting(value, max_age_secs, kind)
    }

    /// The `Set-Cookie` value that makes the browser drop the cookie of
    /// `kind`.
    pub fn clearing(&self, kind: CookieKind) -> HeaderValue {
        self.cookie.clearing(kind)
    }

    /// Whether a request of `method` with `headers`, authenticated by the
    /// cookie of the session `jti`, passes the Origin and CSRF rule.
    pub fn write_allowed(&self, method: &Method, headers: &HeaderMap, jti: Option<&str>) -> bool {
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return true;
        }
        let origin_listed = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|origin| self.origins().iter().any(|listed| listed == origin));
        let sent = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok());
        match (origin_listed, sent, jti) {
            (true, Some(sent), Some(jti)) => {
                csrf_token_holds(&self.encryption, self.csrf_context, sent, jti)
            }
            _ => false,
        }
    }
}

fn mac(key: &[u8], session_id: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(session_id.as_bytes());
    mac
}

/// The CSRF token of the session `session_id` (its token's `jti`) for
/// `context`, under the encrypting version of the `session-csrf` key.
pub fn csrf_token(
    encryption: &EncryptionService,
    context: &[u8],
    session_id: &str,
) -> Result<String, EncryptionError> {
    if session_id.is_empty() {
        return Err(EncryptionError::EmptyInput);
    }
    let key = encryption.derive(CSRF_PURPOSE, context)?;
    let tag = mac(key.key.expose(), session_id).finalize().into_bytes();
    Ok(format!("{}.{}", key.kid, URL_SAFE_NO_PAD.encode(tag)))
}

/// Whether `sent` is the CSRF token of `session_id` for `context` under the
/// version it names, while that version still derives. Constant time in the
/// tag.
pub fn csrf_token_holds(
    encryption: &EncryptionService,
    context: &[u8],
    sent: &str,
    session_id: &str,
) -> bool {
    let Some((kid, tag)) = sent.split_once('.') else {
        return false;
    };
    if kid.is_empty() || session_id.is_empty() {
        return false;
    }
    let Ok(tag) = URL_SAFE_NO_PAD.decode(tag) else {
        return false;
    };
    let Ok(key) = encryption.derive_with(kid, CSRF_PURPOSE, context) else {
        return false;
    };
    mac(key.key.expose(), session_id).verify_slice(&tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: CookieKind = CookieKind::Host;
    const LOOPBACK: CookieKind = CookieKind::Loopback;
    const LOCAL: &str = "http://localhost:3001";
    const SECURE_SITE: &str = "https://portal.example";

    fn cookie(origins: &[&str]) -> SessionCookie {
        let origins: Vec<String> = origins.iter().map(|o| o.to_string()).collect();
        SessionCookie::new(
            "__Host-test_session",
            "test",
            b"test",
            EncryptionService::new("test-encryption-key-32-chars-ok!"),
            &origins,
        )
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        h
    }

    fn found(cookie: Presented<'_>, kind: CookieKind) -> Found<'_> {
        Found { cookie, kind }
    }

    #[test]
    fn the_cookie_is_found_once_or_refused_as_ambiguous() {
        let c = cookie(&[]);
        assert_eq!(c.presented(&headers(&[])), found(Presented::None, HOST));
        assert_eq!(
            c.presented(&headers(&[("cookie", "a=1; __Host-test_session=tok; b=2")])),
            found(Presented::One("tok"), HOST)
        );
        assert_eq!(
            c.presented(&headers(&[("cookie", "__Host-test_session_x=tok")])),
            found(Presented::None, HOST)
        );
        assert_eq!(
            c.presented(&headers(&[
                ("cookie", "__Host-test_session=one"),
                ("cookie", "__Host-test_session=two"),
            ])),
            found(Presented::Several, HOST)
        );
    }

    #[test]
    fn a_csrf_token_holds_for_its_session_and_context_only() {
        let enc = EncryptionService::new("test-encryption-key-32-chars-ok!");
        let token = csrf_token(&enc, b"test", "jti-1").unwrap();
        assert!(csrf_token_holds(&enc, b"test", &token, "jti-1"));
        assert!(!csrf_token_holds(&enc, b"test", &token, "jti-2"));
        assert!(!csrf_token_holds(&enc, b"other", &token, "jti-1"));
        let (kid, tag) = token.split_once('.').unwrap();
        assert!(!csrf_token_holds(
            &enc,
            b"test",
            &format!("kr-unknown.{tag}"),
            "jti-1"
        ));
        assert!(!csrf_token_holds(&enc, b"test", kid, "jti-1"));
        assert!(!csrf_token_holds(
            &enc,
            b"test",
            &format!("{kid}.{tag}A"),
            "jti-1"
        ));
        assert!(!csrf_token_holds(&enc, b"test", "", "jti-1"));
        assert!(csrf_token(&enc, b"test", "").is_err());
        // Another installation's keyring makes another token.
        let other = EncryptionService::new("another-encryption-key-32-chars!");
        assert!(!csrf_token_holds(&other, b"test", &token, "jti-1"));
    }

    #[test]
    fn a_write_needs_a_listed_origin_and_the_sessions_token() {
        let c = cookie(&["https://portal.example"]);
        let token = csrf_token(&c.encryption, b"test", "jti-1").unwrap();
        let jti = Some("jti-1");
        for read in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(c.write_allowed(&read, &headers(&[]), jti));
        }
        let good = headers(&[("origin", "https://portal.example"), (CSRF_HEADER, &token)]);
        assert!(c.write_allowed(&Method::POST, &good, jti));
        assert!(c.write_allowed(&Method::DELETE, &good, jti));
        assert!(!c.write_allowed(&Method::POST, &good, None));
        assert!(!c.write_allowed(&Method::POST, &good, Some("jti-2")));
        let no_token = headers(&[("origin", "https://portal.example")]);
        assert!(!c.write_allowed(&Method::POST, &no_token, jti));
        for origin in [
            "https://evil.example",
            "https://portal.example/",
            "https://portal.example.evil",
            "null",
        ] {
            let cross = headers(&[("origin", origin), (CSRF_HEADER, &token)]);
            assert!(!c.write_allowed(&Method::POST, &cross, jti), "{origin}");
        }
        let no_origin = headers(&[(CSRF_HEADER, &token)]);
        assert!(!c.write_allowed(&Method::PUT, &no_origin, jti));
    }

    #[test]
    fn a_loopback_write_has_the_same_origin_and_csrf_rule() {
        let c = cookie(&[LOCAL]);
        let token = csrf_token(&c.encryption, b"test", "jti-1").unwrap();
        let good = headers(&[("origin", LOCAL), (CSRF_HEADER, &token)]);
        assert!(c.write_allowed(&Method::POST, &good, Some("jti-1")));
        let no_token = headers(&[("origin", LOCAL)]);
        assert!(!c.write_allowed(&Method::POST, &no_token, Some("jti-1")));
        let other = headers(&[("origin", "http://localhost:9999"), (CSRF_HEADER, &token)]);
        assert!(!c.write_allowed(&Method::POST, &other, Some("jti-1")));
    }

    #[test]
    fn the_setting_header_issues_the_cookie_with_the_clearing_attributes() {
        let c = cookie(&[]);
        assert_eq!(c.setting("", 0, HOST).unwrap(), c.clearing(HOST));
        assert_eq!(
            c.setting("tok", 3600, HOST).unwrap(),
            "__Host-test_session=tok; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        let text = c.setting("tok", 1, HOST).unwrap();
        let text = text.to_str().unwrap();
        assert!(!text.contains("Domain"), "{text}");
        assert!(!text.contains("Expires"), "{text}");
    }

    #[test]
    fn a_value_that_cannot_be_a_header_issues_no_cookie() {
        // A value with a control character or a `;` would end the header or
        // add an attribute of its own: it never reaches the browser.
        let c = cookie(&[]);
        for bad in [
            "a\r\nSet-Cookie: x=y",
            "a; Domain=evil.example",
            "a b",
            "a,b",
        ] {
            for (kind, start) in [
                (HOST, "__Host-test_session=; Max-Age=0;"),
                (LOOPBACK, "test_session=; Max-Age=0;"),
            ] {
                let v = c.setting(bad, 60, kind).unwrap();
                let v = v.to_str().unwrap();
                assert!(v.starts_with(start), "{bad}: {v}");
            }
        }
    }

    #[test]
    fn a_cookie_a_browser_would_drop_is_never_issued() {
        // RFC 6265bis 5.6: a browser keeps a cookie whose name and value
        // together are at most 4096 bytes, and drops a larger one silently.
        let c = cookie(&[]);
        for kind in [HOST, LOOPBACK] {
            let name = c.cookie.name_of(kind);
            let fits = "a".repeat(COOKIE_NAME_AND_VALUE_LIMIT - name.len());
            assert!(c.setting(&fits, 60, kind).is_ok(), "{name}");
            let over = format!("{fits}a");
            assert_eq!(
                c.setting(&over, 60, kind),
                Err(CookieTooLarge {
                    name,
                    bytes: COOKIE_NAME_AND_VALUE_LIMIT + 1
                })
            );
        }
        const CHALLENGE: HostCookie = HostCookie::new("__Host-test_challenge");
        assert!(CHALLENGE.setting(&"a".repeat(5000), 60, HOST).is_err());
    }

    #[test]
    fn a_host_cookie_has_the_mechanics_and_no_credential() {
        const CHALLENGE: HostCookie = HostCookie::new("__Host-test_challenge");
        assert_eq!(CHALLENGE.name(), "__Host-test_challenge");
        assert_eq!(CHALLENGE.name_of(LOOPBACK), "test_challenge");
        assert_eq!(
            CHALLENGE.presented(
                &headers(&[("cookie", "__Host-test_session=s; __Host-test_challenge=c")]),
                &[]
            ),
            found(Presented::One("c"), HOST)
        );
        assert_eq!(
            CHALLENGE.presented(
                &headers(&[("cookie", "__Host-test_challenge=1; __Host-test_challenge=2")]),
                &[]
            ),
            found(Presented::Several, HOST)
        );
        assert_eq!(
            CHALLENGE.presented(&headers(&[]), &[]),
            found(Presented::None, HOST)
        );
        assert_eq!(
            CHALLENGE.clearing(HOST),
            "__Host-test_challenge=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            CHALLENGE.setting("c", 300, HOST).unwrap(),
            "__Host-test_challenge=c; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            CHALLENGE.setting("", 0, HOST).unwrap(),
            CHALLENGE.clearing(HOST)
        );
        assert_eq!(
            CHALLENGE.clearing(LOOPBACK),
            "test_challenge=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            CHALLENGE.setting("c", 300, LOOPBACK).unwrap(),
            "test_challenge=c; Max-Age=300; Path=/; HttpOnly; SameSite=Strict"
        );
    }

    #[test]
    fn a_host_cookie_name_has_the_host_prefix() {
        for bad in ["brutor_session", "__Host-", "__host-x", "__Secure-x", ""] {
            assert!(
                std::panic::catch_unwind(|| HostCookie::new(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(HostCookie::new("__Host-x").name(), "__Host-x");
        assert_eq!(HostCookie::new("__Host-x").name_of(LOOPBACK), "x");
    }

    #[test]
    fn a_session_cookie_is_its_host_cookie_and_a_credential() {
        let c = cookie(&[LOCAL]);
        let host = HostCookie::new("__Host-test_session");
        assert_eq!(c.name(), host.name());
        for kind in [HOST, LOOPBACK] {
            assert_eq!(c.clearing(kind), host.clearing(kind));
            assert_eq!(c.setting("t", 9, kind), host.setting("t", 9, kind));
        }
        let origins = [LOCAL.to_string()];
        for h in [
            headers(&[("cookie", "__Host-test_session=tok")]),
            headers(&[("origin", LOCAL), ("cookie", "test_session=tok")]),
        ] {
            assert_eq!(c.presented(&h), host.presented(&h, &origins));
        }
    }

    #[test]
    fn the_clearing_header_drops_the_cookie() {
        assert_eq!(
            cookie(&[]).clearing(HOST),
            "__Host-test_session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            cookie(&[]).clearing(LOOPBACK),
            "test_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"
        );
    }

    // ── Plain-HTTP loopback ─────────────────────────────────────────────

    #[test]
    fn which_origins_are_plain_http_loopback() {
        for loopback in [
            "http://localhost",
            "http://localhost:3001",
            "http://LOCALHOST:3001",
            "http://portal.localhost:3001",
            "http://127.0.0.1:3001",
            "http://127.0.0.2",
            "http://127.255.255.254:80",
            "http://[::1]:3001",
        ] {
            assert!(is_loopback_http(loopback), "{loopback}");
        }
        for not in [
            "https://localhost",
            "https://localhost:3001",
            "https://127.0.0.1:3001",
            "http://localhost.example.com",
            "http://localhostx:3001",
            "http://notlocalhost",
            "http://128.0.0.1",
            "http://10.0.0.1:3001",
            "http://[::2]",
            "http://portal.example",
            "ws://localhost:3001",
            "null",
            "",
            "localhost:3001",
        ] {
            assert!(!is_loopback_http(not), "{not}");
        }
    }

    #[test]
    fn the_kind_is_loopback_only_for_a_listed_plain_http_loopback_origin() {
        let origins: Vec<String> = [LOCAL, SECURE_SITE, "http://portal.example"]
            .iter()
            .map(|o| o.to_string())
            .collect();
        assert_eq!(
            CookieKind::of(&origins, &headers(&[("origin", LOCAL)])),
            LOOPBACK
        );
        for h in [
            headers(&[]),
            headers(&[("origin", SECURE_SITE)]),
            headers(&[("origin", "http://portal.example")]),
            // Loopback, but not listed.
            headers(&[("origin", "http://localhost:9999")]),
            headers(&[("origin", "http://127.0.0.1:3001")]),
        ] {
            assert_eq!(CookieKind::of(&origins, &h), HOST, "{h:?}");
        }
    }

    #[test]
    fn the_loopback_cookie_is_read_from_a_listed_loopback_origin_only() {
        let c = cookie(&[LOCAL, SECURE_SITE, "https://localhost"]);
        let loopback = "test_session=tok";
        assert_eq!(
            c.presented(&headers(&[("origin", LOCAL), ("cookie", loopback)])),
            found(Presented::One("tok"), LOOPBACK)
        );
        // An https origin, an unlisted origin, no Origin: the name is ignored.
        for origin in [
            Some(SECURE_SITE),
            Some("https://localhost"),
            Some("http://localhost:9999"),
            None,
        ] {
            let mut pairs = vec![("cookie", loopback)];
            if let Some(o) = origin {
                pairs.push(("origin", o));
            }
            assert_eq!(
                c.presented(&headers(&pairs)),
                found(Presented::None, HOST),
                "{origin:?}"
            );
        }
        // Two of the loopback name are ambiguous, as two of the other.
        assert_eq!(
            c.presented(&headers(&[
                ("origin", LOCAL),
                ("cookie", "test_session=a; test_session=b")
            ])),
            found(Presented::Several, LOOPBACK)
        );
        // The `__Host-` cookie counts everywhere, and wins over the other.
        assert_eq!(
            c.presented(&headers(&[
                ("origin", LOCAL),
                ("cookie", "test_session=a; __Host-test_session=h")
            ])),
            found(Presented::One("h"), HOST)
        );
        // No cookie at all from a loopback origin: answered in its form.
        assert_eq!(
            c.presented(&headers(&[("origin", LOCAL)])),
            found(Presented::None, LOOPBACK)
        );
    }

    #[test]
    fn a_loopback_cookie_has_no_secure_and_no_prefix() {
        let c = cookie(&[LOCAL]);
        let kind = c.kind_of(&headers(&[("origin", LOCAL)]));
        assert_eq!(kind, LOOPBACK);
        let v = c.setting("tok", 60, kind).unwrap();
        assert_eq!(
            v,
            "test_session=tok; Max-Age=60; Path=/; HttpOnly; SameSite=Strict"
        );
        let text = v.to_str().unwrap();
        assert!(
            !text.contains("Secure") && !text.contains("Domain"),
            "{text}"
        );
    }
}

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

/// The attributes of every cookie this module issues or drops.
const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Strict";

/// A `__Host-` cookie's mechanics: find it once in a request, issue it,
/// drop it. Not a credential: nothing reads it as one unless it is the
/// cookie of a registered [`SessionCookie`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCookie {
    name: &'static str,
}

impl HostCookie {
    /// The cookie `name`, which begins with `__Host-` (a browser then holds
    /// it to this host, `Secure` and `Path=/`, and refuses a `Domain`): a
    /// name without the prefix panics, at compile time in a `const`.
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_host_prefixed(name),
            "a HostCookie's name begins with __Host- and has more after it"
        );
        Self { name }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The cookie of the request, from every `Cookie` header it carries.
    pub fn presented<'a>(&self, headers: &'a HeaderMap) -> Presented<'a> {
        let mut found = Presented::None;
        for value in headers.get_all(header::COOKIE) {
            let Ok(text) = value.to_str() else { continue };
            for pair in text.split(';') {
                let Some((name, value)) = pair.trim().split_once('=') else {
                    continue;
                };
                if name != self.name {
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

    /// The `Set-Cookie` value that issues the cookie with `value` for
    /// `max_age_secs`, with the attributes of [`clearing`](Self::clearing).
    /// A `value` that is not a cookie value (the cookie standard's `cookie-octet`s: no
    /// control character, space, `"`, `,`, `;` or a backslash) would end the
    /// header or add an attribute of its own: it issues nothing, and the
    /// answer drops the cookie instead.
    pub fn setting(&self, value: &str, max_age_secs: u64) -> HeaderValue {
        if !value.bytes().all(is_cookie_octet) {
            tracing::error!(
                cookie = self.name,
                "a cookie value that is not a cookie value is not issued"
            );
            return self.clearing();
        }
        self.header(value, max_age_secs)
    }

    /// The `Set-Cookie` value that makes the browser drop the cookie.
    pub fn clearing(&self) -> HeaderValue {
        self.header("", 0)
    }

    fn header(&self, value: &str, max_age_secs: u64) -> HeaderValue {
        HeaderValue::from_str(&format!(
            "{}={value}; Max-Age={max_age_secs}; {ATTRIBUTES}",
            self.name
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("invalid=; Max-Age=0"))
    }
}

const fn is_host_prefixed(name: &str) -> bool {
    const PREFIX: &[u8] = b"__Host-";
    let name = name.as_bytes();
    if name.len() <= PREFIX.len() {
        return false;
    }
    let mut i = 0;
    while i < PREFIX.len() {
        if name[i] != PREFIX[i] {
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

    /// The cookie of the request ([`HostCookie::presented`]).
    pub fn presented<'a>(&self, headers: &'a HeaderMap) -> Presented<'a> {
        self.cookie.presented(headers)
    }

    /// The `Set-Cookie` value that issues the cookie with the session token
    /// `value` for `max_age_secs` ([`HostCookie::setting`]).
    pub fn setting(&self, value: &str, max_age_secs: u64) -> HeaderValue {
        self.cookie.setting(value, max_age_secs)
    }

    /// The `Set-Cookie` value that makes the browser drop the cookie.
    pub fn clearing(&self) -> HeaderValue {
        self.cookie.clearing()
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
            .is_some_and(|origin| self.origins.iter().any(|listed| listed == origin));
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

    #[test]
    fn the_cookie_is_found_once_or_refused_as_ambiguous() {
        let c = cookie(&[]);
        assert_eq!(c.presented(&headers(&[])), Presented::None);
        assert_eq!(
            c.presented(&headers(&[("cookie", "a=1; __Host-test_session=tok; b=2")])),
            Presented::One("tok")
        );
        assert_eq!(
            c.presented(&headers(&[("cookie", "__Host-test_session_x=tok")])),
            Presented::None
        );
        assert_eq!(
            c.presented(&headers(&[
                ("cookie", "__Host-test_session=one"),
                ("cookie", "__Host-test_session=two"),
            ])),
            Presented::Several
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
    fn the_setting_header_issues_the_cookie_with_the_clearing_attributes() {
        let c = cookie(&[]);
        assert_eq!(c.setting("", 0), c.clearing());
        assert_eq!(
            c.setting("tok", 3600),
            "__Host-test_session=tok; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        let text = c.setting("tok", 1);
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
            let v = c.setting(bad, 60);
            let v = v.to_str().unwrap();
            assert!(
                v.starts_with("__Host-test_session=; Max-Age=0;"),
                "{bad}: {v}"
            );
        }
    }

    #[test]
    fn a_host_cookie_has_the_mechanics_and_no_credential() {
        const CHALLENGE: HostCookie = HostCookie::new("__Host-test_challenge");
        assert_eq!(CHALLENGE.name(), "__Host-test_challenge");
        assert_eq!(
            CHALLENGE.presented(&headers(&[(
                "cookie",
                "__Host-test_session=s; __Host-test_challenge=c"
            )])),
            Presented::One("c")
        );
        assert_eq!(
            CHALLENGE.presented(&headers(&[(
                "cookie",
                "__Host-test_challenge=1; __Host-test_challenge=2"
            )])),
            Presented::Several
        );
        assert_eq!(CHALLENGE.presented(&headers(&[])), Presented::None);
        assert_eq!(
            CHALLENGE.clearing(),
            "__Host-test_challenge=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            CHALLENGE.setting("c", 300),
            "__Host-test_challenge=c; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(CHALLENGE.setting("", 0), CHALLENGE.clearing());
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
    }

    #[test]
    fn a_session_cookie_is_its_host_cookie_and_a_credential() {
        let c = cookie(&[]);
        let host = HostCookie::new("__Host-test_session");
        assert_eq!(c.name(), host.name());
        assert_eq!(c.clearing(), host.clearing());
        assert_eq!(c.setting("t", 9), host.setting("t", 9));
        let h = headers(&[("cookie", "__Host-test_session=tok")]);
        assert_eq!(c.presented(&h), host.presented(&h));
    }

    #[test]
    fn the_clearing_header_drops_the_cookie() {
        assert_eq!(
            cookie(&[]).clearing(),
            "__Host-test_session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"
        );
    }
}

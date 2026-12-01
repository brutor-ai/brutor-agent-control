// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Brutor token: its header, its claims, its lifetime, and how it is
//! signed and verified.
//!
//! Header `{"alg": "ES256", "typ": "brutor-at+jwt", "kid": <the tenant key's thumbprint>}`.
//! The lifetime is the shortest of 900 s, the acting group's effective
//! `max_token_lifetime_s` and what is left of the parent credential: the
//! exchange never extends a credential. Under 30 s nothing is issued.

use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use super::exchange::Refusal;
use super::{TOKEN_TYPE, VerifiedBrutorToken};

/// The longest a Brutor token lives.
pub const MAX_LIFETIME_S: i64 = 900;
/// The shortest lifetime issued; a shorter one refuses the exchange.
pub const MIN_LIFETIME_S: i64 = 30;
/// Clock skew allowed on `exp` and `nbf` when a token is used.
pub const LEEWAY_S: i64 = 60;

/// What a Brutor token is issued for.
#[derive(Debug, Clone)]
pub struct Grant<'a> {
    pub tenant_id: &'a str,
    pub agent_id: &'a str,
    pub acting_group_id: &'a str,
    pub idp_server_id: &'a str,
    pub parent_subject: &'a str,
    /// The parent credential's own expiry, when it has one.
    pub parent_exp: Option<i64>,
    /// The acting group's effective `max_token_lifetime_s`.
    pub policy_max_token_lifetime_s: i64,
}

/// The claims of a Brutor token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tid: String,
    pub rg: String,
    pub src: String,
    pub idp: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    /// The key the token is bound to (RFC 9449 §6: `{"jkt": "<RFC 7638
    /// thumbprint>"}`), when the exchange was made with a DPoP proof. A bound
    /// token is presented with the `DPoP` scheme and a proof on every use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

/// A token's confirmation claim (RFC 7800 `cnf`, RFC 9449 `jkt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    pub jkt: String,
}

/// The issuer (and audience): the public URL without a trailing `/`.
pub fn issuer(public_url: &str) -> String {
    public_url.trim_end_matches('/').to_owned()
}

/// The lifetime of a token issued at `now`.
pub fn lifetime(now: i64, policy_max_s: i64, parent_exp: Option<i64>) -> Result<i64, Refusal> {
    let mut lifetime = MAX_LIFETIME_S.min(policy_max_s);
    if let Some(parent_exp) = parent_exp {
        lifetime = lifetime.min(parent_exp.saturating_sub(now));
    }
    if lifetime < MIN_LIFETIME_S {
        return Err(Refusal::SubjectTokenExpiring);
    }
    Ok(lifetime)
}

/// The claims of the token `grant` is issued, at `now`, with `jti`, and the
/// credential reference each use of it records.
pub fn claims(
    public_url: &str,
    grant: &Grant<'_>,
    now: i64,
    jti: &str,
) -> Result<(Claims, String), Refusal> {
    let lifetime = lifetime(now, grant.policy_max_token_lifetime_s, grant.parent_exp)?;
    let src = format!("token:{}:{}", grant.idp_server_id, grant.parent_subject);
    let reference = format!("brutor_token:{jti}\u{2190}{src}");
    // The reference is stored whole on every use, or the token is not issued.
    if reference.len() > crate::models::auth::CREDENTIAL_REF_MAX {
        return Err(Refusal::CredentialRefTooLong);
    }
    let iss = issuer(public_url);
    Ok((
        Claims {
            aud: iss.clone(),
            iss,
            sub: grant.agent_id.to_owned(),
            tid: grant.tenant_id.to_owned(),
            rg: grant.acting_group_id.to_owned(),
            src,
            idp: grant.idp_server_id.to_owned(),
            jti: jti.to_owned(),
            iat: now,
            nbf: now,
            exp: now + lifetime,
            cnf: None,
        },
        reference,
    ))
}

/// A token id: 128 random bits, base64url without padding (22 characters).
pub fn new_jti() -> String {
    let bytes: [u8; 16] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The JOSE header of a token signed with the key `kid`.
pub fn header(kid: &str) -> Header {
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some(TOKEN_TYPE.to_owned());
    header.kid = Some(kid.to_owned());
    header
}

/// Sign `claims` with the tenant's key `kid`.
pub fn sign(kid: &str, key: &EncodingKey, claims: &Claims) -> Result<String, Refusal> {
    jsonwebtoken::encode(&header(kid), claims, key).map_err(|e| {
        tracing::error!(error = %e, "a Brutor token could not be signed");
        Refusal::Unavailable
    })
}

/// The `kid` of a token whose header names it a Brutor token signed ES256.
/// Reads the header only.
pub fn signed_kid(token: &str) -> Option<String> {
    let header = jsonwebtoken::decode_header(token).ok()?;
    (header.alg == Algorithm::ES256 && header.typ.as_deref() == Some(TOKEN_TYPE))
        .then_some(header.kid)
        .flatten()
}

/// Verify `token` with `key` as a Brutor token of `tenant_id` for the
/// gateway at `public_url`, at `now`. `None`: not a valid token.
///
/// The signature (ES256 only), `typ`, `iss` and `aud` (the public URL),
/// `nbf` and `exp` (with [`LEEWAY_S`]) and `tid`. Whether the agent still
/// stands and is still a member of `rg` is the caller's check.
pub fn verify(
    token: &str,
    key: &DecodingKey,
    tenant_id: &str,
    public_url: &str,
    now: i64,
) -> Option<VerifiedBrutorToken> {
    signed_kid(token)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.algorithms = vec![Algorithm::ES256];
    // The times and the audience are checked below against `now`, with the
    // stated leeway; the library checks the signature and the algorithm.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<Claims>(token, key, &validation)
        .ok()?
        .claims;
    let iss = issuer(public_url);
    let valid = claims.iss == iss
        && claims.aud == iss
        && claims.tid == tenant_id
        && claims.nbf <= now.saturating_add(LEEWAY_S)
        && claims.iat <= now.saturating_add(LEEWAY_S)
        && now < claims.exp.saturating_add(LEEWAY_S)
        && claims.exp > claims.iat
        && claims.exp - claims.iat <= MAX_LIFETIME_S
        && !claims.sub.is_empty()
        && !claims.rg.is_empty()
        && claims.src == format!("token:{}:{}", claims.idp, src_subject(&claims)?)
        // A `cnf` is a key thumbprint or nothing (an empty or foreign one is
        // no binding this gateway made).
        && claims.cnf.as_ref().is_none_or(|c| is_thumbprint(&c.jkt));
    valid.then_some(VerifiedBrutorToken {
        agent_id: claims.sub,
        tenant_id: claims.tid,
        acting_group_id: claims.rg,
        parent_ref: claims.src,
        idp_server_id: claims.idp,
        jti: claims.jti,
        issued_at: claims.iat,
        expires_at: claims.exp,
        cnf_jkt: claims.cnf.map(|c| c.jkt),
    })
}

/// Whether `jkt` has the shape of an RFC 7638 SHA-256 thumbprint: 43
/// base64url characters.
fn is_thumbprint(jkt: &str) -> bool {
    jkt.len() == 43
        && jkt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The subject part of `src` (`token:<idp>:<subject>`), when `src` names the
/// token's own `idp`.
fn src_subject(claims: &Claims) -> Option<&str> {
    claims
        .src
        .strip_prefix("token:")?
        .strip_prefix(claims.idp.as_str())?
        .strip_prefix(':')
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lifetime_is_the_shortest_bound() {
        assert_eq!(lifetime(1000, 3600, None), Ok(900));
        assert_eq!(lifetime(1000, 600, None), Ok(600));
        assert_eq!(lifetime(1000, 3600, Some(1300)), Ok(300));
        assert_eq!(lifetime(1000, 3600, Some(1030)), Ok(30));
        assert_eq!(
            lifetime(1000, 3600, Some(1029)),
            Err(Refusal::SubjectTokenExpiring)
        );
        // A parent already expired.
        assert_eq!(
            lifetime(1000, 3600, Some(10)),
            Err(Refusal::SubjectTokenExpiring)
        );
    }

    #[test]
    fn a_jti_is_22_characters_and_never_repeats() {
        let a = new_jti();
        assert_eq!(a.len(), 22);
        assert!(!a.contains('='));
        assert_ne!(a, new_jti());
    }

    #[test]
    fn the_header_is_read_only_for_an_es256_brutor_token() {
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let token = |h: &str| format!("{}.{}.c2ln", b64(h), b64("{}"));
        assert_eq!(
            signed_kid(&token(r#"{"alg":"ES256","typ":"brutor-at+jwt","kid":"k"}"#)).as_deref(),
            Some("k")
        );
        assert_eq!(
            signed_kid(&token(r#"{"alg":"HS256","typ":"brutor-at+jwt","kid":"k"}"#)),
            None
        );
        assert_eq!(
            signed_kid(&token(r#"{"alg":"ES256","typ":"brutor-at+jwt"}"#)),
            None
        );
        assert_eq!(
            signed_kid(&token(r#"{"alg":"ES256","typ":"JWT","kid":"k"}"#)),
            None
        );
    }
}

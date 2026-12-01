// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The token service: the token exchange (RFC 8693) at `POST /v1/auth/token`
//! issues short-lived Brutor tokens for verified workload subjects, signed
//! with the tenant's own key; authentication verifies them on every use.
//!
//! The one entry point authentication calls is [`verify_brutor_token`]. A
//! bearer whose unverified JOSE header has `typ` [`TOKEN_TYPE`] is verified
//! only as a Brutor token and never falls through to another credential.

pub mod arn;
pub mod aws_sts;
pub mod brutor_token;
pub mod exchange;
pub mod jwks;
pub mod signing_keys;

use base64::Engine as _;
use sqlx::PgPool;

/// The JOSE `typ` of a Brutor token.
pub const TOKEN_TYPE: &str = "brutor-at+jwt";

/// A Brutor token whose signature, issuer, audience, times and tenant
/// verified. Whether its agent still stands and is still a member of
/// `acting_group_id` is the caller's check, on every use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBrutorToken {
    /// `sub`: the agent identity id.
    pub agent_id: String,
    /// `tid`.
    pub tenant_id: String,
    /// `rg`: the acting group the token was issued for.
    pub acting_group_id: String,
    /// `src`: the parent credential reference (`token:<idp_server_id>:<subject>`).
    pub parent_ref: String,
    /// `idp`: the parent's identity provider.
    pub idp_server_id: String,
    /// `jti`.
    pub jti: String,
    /// `iat` (epoch seconds).
    pub issued_at: i64,
    /// `exp` (epoch seconds).
    pub expires_at: i64,
    /// `cnf.jkt`: the thumbprint of the key the token is bound to (RFC 9449),
    /// when it was issued against a DPoP proof.
    pub cnf_jkt: Option<String>,
}

impl VerifiedBrutorToken {
    /// The credential reference recorded for each use: the token's id, then
    /// the parent it was exchanged for.
    pub fn credential_ref(&self) -> String {
        format!("brutor_token:{}\u{2190}{}", self.jti, self.parent_ref)
    }

    /// `exp - iat`, the lifetime the identity policy judges.
    pub fn lifetime_s(&self) -> i64 {
        self.expires_at - self.issued_at
    }
}

/// Whether `token`'s unverified JOSE header names it a Brutor token. Reads
/// the header only; says nothing about whether the token is valid.
pub fn is_brutor_token(token: &str) -> bool {
    let Some(header) = token.split('.').next() else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| {
            v.get("typ")
                .and_then(|t| t.as_str())
                .map(|t| t == TOKEN_TYPE)
        })
        .unwrap_or(false)
}

/// Verify `token` as a Brutor token of `tenant_id` for the gateway at
/// `public_url` (`BRUTOR_GATEWAY_PUBLIC_URL`; a trailing `/` is ignored).
/// `Ok(None)`: not a valid Brutor token of this tenant (the caller answers
/// 401 `invalid_token`). `Err`: the keys could not be read (the caller fails
/// closed).
///
/// Checked here: `typ`, `alg` exactly ES256, the signature by the tenant's
/// `active` key or a `retiring` one before its `retire_after` with the
/// token's `kid`, `iss` and `aud` equal to the public URL, `nbf` and `exp`
/// with 60 s of leeway, and `tid`. Whether the agent still stands and is
/// still a member of `rg` is the caller's check, on every use.
pub async fn verify_brutor_token(
    db: &PgPool,
    tenant_id: &str,
    public_url: &str,
    token: &str,
) -> Result<Option<VerifiedBrutorToken>, sqlx::Error> {
    let Some(kid) = brutor_token::signed_kid(token) else {
        return Ok(None);
    };
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let Some(key) = signing_keys::verifying_key(db, tenant_id, &kid, now).await? else {
        return Ok(None);
    };
    Ok(brutor_token::verify(
        token, &key, tenant_id, public_url, now,
    ))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    fn jwt(header: &str) -> String {
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.c2ln", b64(header), b64("{}"))
    }

    #[test]
    fn a_brutor_token_is_recognised_by_its_header_type() {
        assert!(super::is_brutor_token(&jwt(
            r#"{"alg":"ES256","typ":"brutor-at+jwt","kid":"k"}"#
        )));
        assert!(!super::is_brutor_token(&jwt(
            r#"{"alg":"ES256","typ":"JWT"}"#
        )));
        assert!(!super::is_brutor_token(&jwt(r#"{"alg":"ES256"}"#)));
        assert!(!super::is_brutor_token("brutor_sk_not_a_jwt"));
        assert!(!super::is_brutor_token(""));
    }

    #[test]
    fn the_reference_names_the_token_then_its_parent() {
        let token = super::VerifiedBrutorToken {
            agent_id: "agent-1".into(),
            tenant_id: "default".into(),
            acting_group_id: "rg-1".into(),
            parent_ref: "token:idp-1:spiffe://example.org/a".into(),
            idp_server_id: "idp-1".into(),
            jti: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            issued_at: 100,
            expires_at: 1000,
            cnf_jkt: None,
        };
        assert_eq!(
            token.credential_ref(),
            "brutor_token:AAAAAAAAAAAAAAAAAAAAAA\u{2190}token:idp-1:spiffe://example.org/a"
        );
        assert_eq!(token.lifetime_s(), 900);
    }

    #[tokio::test]
    async fn a_token_that_is_not_an_es256_brutor_token_never_reaches_the_store() {
        // The pool points nowhere: a store read would be an error.
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("a lazy pool");
        for header in [
            r#"{"alg":"HS256","typ":"brutor-at+jwt","kid":"k"}"#,
            r#"{"alg":"none","typ":"brutor-at+jwt","kid":"k"}"#,
            r#"{"alg":"ES256","typ":"brutor-at+jwt"}"#,
            r#"{"alg":"ES256","typ":"JWT","kid":"k"}"#,
        ] {
            assert_eq!(
                super::verify_brutor_token(&db, "default", "https://gw.example.com", &jwt(header))
                    .await
                    .expect("no database is touched"),
                None,
                "{header}"
            );
        }
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The issuer of an authorization response
//!
//! An OAuth client that talks to more than one authorization server can be
//! sent, by one of them, an authorization response that another one issued
//! (a mix-up attack), and redeem the code at the wrong token endpoint. The
//! defence is the `iss` parameter of the authorization response: the
//! authorization server names itself, and the client compares that name with
//! the issuer of the server it sent the user to.
//!
//! The gateway is on both sides of this:
//!
//! - **As the authorization server** (the OAuth facade of an MCP server), every
//!   authorization response it sends a client, success or error, carries
//!   `iss` = the facade's issuer, the `issuer` of its discovery document, and
//!   the document says so (`authorization_response_iss_parameter_supported`).
//! - **As the client** of an identity provider (the facade's upstream leg), it
//!   checks the provider's `iss` with [`check`] before it does anything with
//!   the response.
//!
//! [`check`]'s rules: the received value (already form-decoded) is compared
//! with the expected issuer by simple string comparison. A value that differs
//! is refused. No value is refused when the provider's metadata says it sends
//! one, and accepted when it does not. A matching value from a provider whose
//! metadata does not say it sends one is accepted: the comparison is the
//! defence, and an exact match carries no risk.

use serde_json::Value;

/// The metadata member that says an authorization server sends `iss`.
pub const ISS_SUPPORTED: &str = "authorization_response_iss_parameter_supported";

/// Why an authorization response is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssRefusal {
    /// The response names another issuer.
    Mismatch { received: String },
    /// The provider sends `iss` and this response has none.
    Missing,
}

impl std::fmt::Display for IssRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssRefusal::Mismatch { .. } => {
                f.write_str("the authorization response was issued by another authorization server")
            }
            IssRefusal::Missing => f.write_str(
                "the authorization response does not name its issuer, and this authorization \
                 server always does",
            ),
        }
    }
}

/// Whether the metadata document `metadata` says its server sends `iss`
/// (absent or anything but `true` is false).
pub fn advertised(metadata: Option<&Value>) -> bool {
    metadata
        .and_then(|m| m.get(ISS_SUPPORTED))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Check the `iss` of an authorization response against the issuer the
/// request was sent to.
pub fn check(
    received: Option<&str>,
    expected_issuer: &str,
    advertised: bool,
) -> Result<(), IssRefusal> {
    match received {
        Some(iss) if iss == expected_issuer => Ok(()),
        Some(iss) => Err(IssRefusal::Mismatch {
            received: iss.to_string(),
        }),
        None if advertised => Err(IssRefusal::Missing),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AS: &str = "https://idp.example/realms/acme";

    #[test]
    fn the_expected_issuer_is_accepted_whether_or_not_it_is_advertised() {
        assert_eq!(check(Some(AS), AS, true), Ok(()));
        assert_eq!(check(Some(AS), AS, false), Ok(()));
    }

    #[test]
    fn another_issuer_is_refused_whether_or_not_it_is_advertised() {
        for advertised in [true, false] {
            assert_eq!(
                check(Some("https://attacker.example"), AS, advertised),
                Err(IssRefusal::Mismatch {
                    received: "https://attacker.example".into()
                })
            );
        }
    }

    #[test]
    fn the_comparison_is_exact() {
        for near in [
            "https://idp.example/realms/acme/",
            "https://IDP.example/realms/acme",
            "https://idp.example/realms/acme ",
            "https://idp.example/realms/Acme",
            "",
        ] {
            assert!(check(Some(near), AS, true).is_err(), "{near:?}");
        }
    }

    #[test]
    fn no_iss_is_refused_only_where_the_server_sends_one() {
        assert_eq!(check(None, AS, true), Err(IssRefusal::Missing));
        assert_eq!(check(None, AS, false), Ok(()));
    }

    #[test]
    fn support_is_read_from_the_metadata() {
        assert!(advertised(Some(&json!({ISS_SUPPORTED: true}))));
        assert!(!advertised(Some(&json!({ISS_SUPPORTED: false}))));
        assert!(!advertised(Some(&json!({ISS_SUPPORTED: "true"}))));
        assert!(!advertised(Some(&json!({}))));
        assert!(!advertised(None));
    }

    #[test]
    fn a_refusal_names_no_received_value() {
        let refusal = check(Some("https://attacker.example"), AS, true).unwrap_err();
        assert!(!refusal.to_string().contains("attacker"));
    }
}

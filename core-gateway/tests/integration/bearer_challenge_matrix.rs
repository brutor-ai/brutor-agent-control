// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every bearer refusal says why in its `WWW-Authenticate` challenge
//! (RFC 6750 §3), on every route and for every credential of the credential
//! × surface matrix.
//!
//! A 401 carried one fixed challenge, `Bearer realm="brutor",
//! error="invalid_token"`, whatever was refused, and the refusal's sentence
//! only in the body: a client that reads the challenge (as RFC 6750 says it
//! should) learned nothing. Now each 401 answers:
//!
//! * to a request that carried no credential: `Bearer realm="…"` and no
//!   error (RFC 6750 §3.1: "the resource server SHOULD NOT include an error
//!   code or other error information");
//! * to one that carried a credential: `Bearer realm="…",
//!   error="invalid_token", error_description="…"`, the description being the
//!   body's sentence, reduced to the characters RFC 6750 allows in it
//!   (`%x20-21 / %x23-5B / %x5D-7E`: no `"`, no `\`, nothing outside
//!   printable ASCII).
//!
//! The body is unchanged.
//!
//! The Portal's browser session (its HttpOnly cookie, with or without the
//! session's CSRF token) is an Enterprise credential: a Community gateway
//! serves no `/v1/portal/*` route and reads no cookie, so to it such a
//! request carries no credential, and its 401 is exactly the challenge the
//! same route gives a request with nothing at all.

use axum::http::header::WWW_AUTHENTICATE;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use super::credential_surface_matrix::{
    CREDENTIALS, ROUTES, SHARDS, credential, request, seed_world,
};
use crate::common;

/// The auth-params of a Bearer challenge, or why it is not one.
fn params(challenge: &str) -> Result<Vec<(String, String)>, String> {
    let rest = challenge
        .strip_prefix("Bearer ")
        .ok_or_else(|| format!("not a Bearer challenge: {challenge:?}"))?;
    let mut out = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let (name, after) = s
            .split_once("=\"")
            .ok_or_else(|| format!("an auth-param that is not name=\"value\": {s:?}"))?;
        let (value, after) = after
            .split_once('"')
            .ok_or_else(|| format!("an unterminated quoted value: {after:?}"))?;
        out.push((name.trim().to_string(), value.to_string()));
        s = after.trim_start();
        if let Some(next) = s.strip_prefix(',') {
            s = next.trim_start();
        } else if !s.is_empty() {
            return Err(format!("auth-params not separated by commas: {s:?}"));
        }
    }
    Ok(out)
}

/// RFC 6750 §3: `error_description` is `1*( %x20-21 / %x23-5B / %x5D-7E )`.
fn is_nqschar(c: char) -> bool {
    matches!(c as u32, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

/// The sentence a refusal body states.
fn sentence(body: &Value) -> Option<String> {
    body.pointer("/error/message")
        .or_else(|| body.get("error_description"))
        .or_else(|| body.get("message"))
        .or_else(|| body.get("error").filter(|e| e.is_string()))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The kinds of the matrix that carry no credential a Community gateway
/// reads: nothing at all, and every session cookie (the Enterprise Portal's,
/// with or without its CSRF token or origin, expired, and an administrator's
/// session in the cookie).
const NO_CREDENTIAL: &[&str] = &[
    "none",
    "portal_cookie",
    "portal_cookie_csrf",
    "cookie_portal",
    "cookie_portal_no_csrf",
    "cookie_portal_unlisted_origin",
    "cookie_portal_expired",
    "cookie_admin",
];

/// What is wrong with the 401 `challenge` (its auth-`params`) a Community
/// gateway gave a request of a [`NO_CREDENTIAL`] kind, `none` being the
/// route's challenge to a request with nothing at all.
fn no_credential_problems(
    cell: &str,
    kind: &str,
    challenge: &str,
    params: &[(String, String)],
    none: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    if params
        .iter()
        .any(|(k, _)| k == "error" || k == "error_description")
    {
        out.push(format!(
            "{cell}: a request with no credential gets no error (RFC 6750 §3.1): {challenge}"
        ));
    }
    if kind != "none" && none != Some(challenge) {
        out.push(format!(
            "{cell}: not the challenge of a request with no credential ({none:?}): {challenge}"
        ));
    }
    out
}

/// What is wrong with the 401 `challenge` (its auth-`params`) given a request
/// of a kind that carries a credential, whose refusal `body` says why.
fn credential_problems(
    cell: &str,
    challenge: &str,
    params: &[(String, String)],
    body: &Value,
) -> Vec<String> {
    let mut out = Vec::new();
    let get = |n: &str| params.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    if get("error") != Some("invalid_token") {
        out.push(format!("{cell}: error is not invalid_token: {challenge}"));
    }
    let Some(description) = get("error_description") else {
        out.push(format!("{cell}: no error_description: {challenge}"));
        return out;
    };
    if description.is_empty() || !description.chars().all(is_nqschar) {
        out.push(format!(
            "{cell}: error_description has characters RFC 6750 does not allow: {challenge}"
        ));
    }
    match sentence(body) {
        Some(said) => {
            let want = brutor_gateway_core::services::error_envelope::bearer_description(&said);
            if description != want {
                out.push(format!(
                    "{cell}: error_description {description:?} is not the body's sentence \
                     {said:?}"
                ));
            }
        }
        None => out.push(format!("{cell}: the body states no sentence: {body}")),
    }
    out
}

/// What is wrong with the 401s of this shard of the matrix.
async fn problems(pool: PgPool, shard: usize) -> Vec<String> {
    let world = seed_world(&pool).await;
    let mut out = Vec::new();
    for (_, route) in ROUTES
        .iter()
        .enumerate()
        .filter(|(i, _)| i % SHARDS == shard)
    {
        let app = common::community_app(pool.clone());
        // `none` comes first in the matrix: its challenge is the one every
        // other no-credential kind of the route must get.
        let mut none_challenge: Option<String> = None;
        for kind in CREDENTIALS {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                app.clone()
                    .oneshot(request(route, credential(kind, &world))),
            )
            .await
            .unwrap_or_else(|_| panic!("{} with {kind} did not answer", route.name()))
            .expect("router");
            if response.status() != 401 {
                continue;
            }
            let cell = format!("{} with {kind}", route.name());
            let challenges: Vec<String> = response
                .headers()
                .get_all(WWW_AUTHENTICATE)
                .iter()
                .map(|v| v.to_str().unwrap_or("<not text>").to_string())
                .collect();
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let [challenge] = challenges.as_slice() else {
                out.push(format!(
                    "{cell}: {} WWW-Authenticate challenges",
                    challenges.len()
                ));
                continue;
            };
            let params = match params(challenge) {
                Ok(p) => p,
                Err(e) => {
                    out.push(format!("{cell}: {e}"));
                    continue;
                }
            };
            let get = |n: &str| params.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
            if get("realm").is_none_or(str::is_empty) {
                out.push(format!("{cell}: no realm: {challenge}"));
            }
            if NO_CREDENTIAL.contains(kind) {
                if *kind == "none" {
                    none_challenge = Some(challenge.clone());
                }
                out.extend(no_credential_problems(
                    &cell,
                    kind,
                    challenge,
                    &params,
                    none_challenge.as_deref(),
                ));
                continue;
            }
            out.extend(credential_problems(&cell, challenge, &params, &body));
        }
    }
    out
}

/// The no-credential rule itself, without a database: the cookie kinds are
/// held to it, and it refuses an error and any challenge but `none`'s.
#[test]
fn a_portal_cookie_is_no_credential_to_a_community_gateway() {
    for kind in NO_CREDENTIAL {
        assert!(CREDENTIALS.contains(kind), "{kind} is not in the matrix");
    }
    // Every cookie kind of the matrix is held to the rule, and nothing else
    // is: a kind that carries a credential the gateway reads (a token, an
    // API key, a certificate) is never excused its error.
    for kind in CREDENTIALS.iter().filter(|k| k.contains("cookie")) {
        assert!(
            NO_CREDENTIAL.contains(kind),
            "{kind} is not held to the rule"
        );
    }
    for kind in NO_CREDENTIAL {
        assert!(
            *kind == "none" || kind.contains("cookie"),
            "{kind} carries a credential and is excused its error"
        );
    }
    assert!(
        CREDENTIALS.iter().any(|k| !NO_CREDENTIAL.contains(k)),
        "no kind of the matrix carries a credential"
    );
    let none = r#"Bearer realm="brutor""#;
    let check = |kind: &str, challenge: &str| {
        let p = params(challenge).expect("a Bearer challenge");
        no_credential_problems("cell", kind, challenge, &p, Some(none))
    };
    for kind in NO_CREDENTIAL {
        assert_eq!(check(kind, none), Vec::<String>::new(), "{kind}");
        let with_error = r#"Bearer realm="brutor", error="invalid_token", error_description="x""#;
        assert!(
            !check(kind, with_error).is_empty(),
            "{kind} passes an error"
        );
    }
    for kind in NO_CREDENTIAL.iter().filter(|k| **k != "none") {
        for other in [
            r#"Bearer realm="brutor-mcp""#,
            r#"Bearer realm="brutor", scope="x""#,
            r#"Bearer realm="brutor", error="invalid_token""#,
        ] {
            assert!(!check(kind, other).is_empty(), "{kind} passes {other}");
        }
        let p = params(none).expect("a Bearer challenge");
        assert!(
            !no_credential_problems("cell", kind, none, &p, None).is_empty(),
            "{kind} passes where the route gave no credential no 401"
        );
    }
    // The other direction: a credential refused with the no-credential
    // challenge (no error, as a cookie's) is caught, and one refused with
    // its reason passes.
    let body = serde_json::json!({"error": {"message": "the token has expired"}});
    let p = params(none).expect("a Bearer challenge");
    assert!(
        credential_problems("cell", none, &p, &body)
            .iter()
            .any(|f| f.contains("not invalid_token")),
        "a credential passes with no error"
    );
    let want =
        brutor_gateway_core::services::error_envelope::bearer_description("the token has expired");
    let refused =
        format!(r#"Bearer realm="brutor", error="invalid_token", error_description="{want}""#);
    let p = params(&refused).expect("a Bearer challenge");
    assert_eq!(
        credential_problems("cell", &refused, &p, &body),
        Vec::<String>::new()
    );
    let other = r#"Bearer realm="brutor", error="invalid_token", error_description="another""#;
    let p = params(other).expect("a Bearer challenge");
    assert!(!credential_problems("cell", other, &p, &body).is_empty());
}

macro_rules! shards {
    ($($name:ident = $shard:expr),+ $(,)?) => {$(
        #[sqlx::test(migrations = "./tests/migrations")]
        async fn $name(pool: PgPool) {
            let p = problems(pool, $shard).await;
            assert!(p.is_empty(), "{} refusals:\n{}", p.len(), p.join("\n"));
        }
    )+};
}

shards!(
    every_bearer_refusal_says_why_in_its_challenge_0 = 0,
    every_bearer_refusal_says_why_in_its_challenge_1 = 1,
    every_bearer_refusal_says_why_in_its_challenge_2 = 2,
    every_bearer_refusal_says_why_in_its_challenge_3 = 3,
    every_bearer_refusal_says_why_in_its_challenge_4 = 4,
    every_bearer_refusal_says_why_in_its_challenge_5 = 5,
    every_bearer_refusal_says_why_in_its_challenge_6 = 6,
    every_bearer_refusal_says_why_in_its_challenge_7 = 7,
);

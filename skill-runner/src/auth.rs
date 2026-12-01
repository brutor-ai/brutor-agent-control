// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! JWT verification for the runner's two execution routes and its scan
//! route ([`verify_bearer_for`]: the scan audience, at this instance).
//!
//! The Core Gateway mints a short-lived HS256 token for every request, with
//! its one runner credential (`BRUTOR_SKILL_RUNNER_JWT_SECRET`): its skill
//! runs and the skill scans its scan worker runs for the Control Plane's
//! queue. Nothing else holds the key; the Control Plane never reaches the
//! runner. The
//! runner verifies the signature with the shared secret and that the token
//! is bound to exactly the request it arrived with:
//!
//! * `bdy` is the SHA-256 of the request body's bytes, so nothing of the
//!   request (tenant, skill, session, arguments, files) can be rewritten
//!   without the signing key;
//! * `exec`, `tnt`, `skl` and `ses` must equal the body's execution id,
//!   tenant, skill and session (`ses` only on `run_script`, never on
//!   `execute`), so the token says in its own claims what it authorises;
//! * `exp` is at most [`MAX_TOKEN_LIFETIME_SECS`] ahead, and a token is
//!   used once: its `exec` is remembered until it expires ([`ReplayGuard`]),
//!   and a second request with it is refused (`token_replayed`);
//! * `aud` is this runner process's own instance id ([`RunnerInstance`]),
//!   random at every start, so the record of spent tokens is complete for
//!   every token the runner accepts: one minted for another replica, or for
//!   this runner before it restarted, is refused (`421
//!   token_wrong_instance`, naming the instance that answered) before
//!   anything is looked at or spent. A token captured on the network
//!   therefore replays nowhere: not here (spent), not at another replica,
//!   not after a restart. The Core Gateway learns the instance from that
//!   refusal and mints again for it.
//!
//! The runner only ever VERIFIES tokens; it never mints them. The signing
//! key is held by the proxy only; if the runner is compromised, the attacker
//! cannot mint new tokens because nothing in the runner is authorised to
//! sign anything.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{DecodingKey, Validation, decode};
use serde::Deserialize;

/// The longest a token may be valid for, from now, in seconds. The Core
/// Gateway mints 60-second tokens; one that claims longer is refused, so the
/// replay record of [`ReplayGuard`] is bounded in time.
pub const MAX_TOKEN_LIFETIME_SECS: u64 = 120;

/// The most single-use records kept at once. Expired records are dropped
/// first; a request that finds the record full of live ones is refused
/// (`503`), never let through unrecorded.
pub const MAX_REPLAY_RECORDS: usize = 200_000;

#[derive(Debug, Deserialize)]
pub struct Claims {
    /// Execution ID: the token's nonce. MUST match the body's `execution_id`.
    pub exec: String,
    /// Tenant ID. MUST match the body's `tenant_id`.
    pub tnt: String,
    /// Skill ID. MUST match the body's `skill_id`.
    pub skl: String,
    /// Session (the workspace key the Core Gateway derived). Present on
    /// `run_script` tokens, where it MUST match the body's `session_id`;
    /// absent on `execute` tokens.
    #[serde(default)]
    pub ses: Option<String>,
    /// The version's content hash: the SHA-256 of its content manifest. The
    /// request's manifest must hash to it and every file must match the
    /// manifest. A token without it is refused (`content_hash_missing`).
    #[serde(default)]
    pub sha: Option<String>,
    /// SHA-256 (lowercase hex) of the request body's bytes.
    #[serde(default)]
    pub bdy: Option<String>,
    /// Who the token is for: an execution token's runner instance
    /// ([`RunnerInstance`]; a token without one is good at no instance), or
    /// a scan token's audience ([`crate::scan::SCAN_AUDIENCE`]).
    #[serde(default)]
    pub aud: Option<String>,
    /// A scan token's runner instance: held to this runner's, as an
    /// execution token's `aud` is.
    #[serde(default)]
    pub ins: Option<String>,
    /// Expiry — standard JWT field, enforced by jsonwebtoken with
    /// configured leeway.
    pub exp: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing Authorization header")]
    MissingHeader,
    #[error("authorization header is not Bearer")]
    NotBearer,
    #[error("invalid token: {0}")]
    Invalid(String),
    #[error("the token is valid for longer than {MAX_TOKEN_LIFETIME_SECS} s")]
    TooLong,
    #[error("the token carries no body hash (claim bdy)")]
    BodyHashMissing,
    #[error("the request body is not the one the token was signed for")]
    BodyMismatch,
    #[error("the token's {0} is not the request's")]
    Mismatch(&'static str),
    #[error("the token was already used")]
    Replayed,
    #[error(
        "the token was minted for another runner instance (another replica, or this runner before it restarted)"
    )]
    WrongInstance,
    #[error("too many execution tokens in flight; retry shortly")]
    ReplayRecordFull,
}

impl AuthError {
    /// The error code of the refusal's envelope.
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::Replayed => "token_replayed",
            AuthError::WrongInstance => "token_wrong_instance",
            AuthError::ReplayRecordFull => "runner_busy",
            _ => "unauthorized",
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// This runner process: an id drawn at random (128 bits) when it starts,
/// `ri-` and 32 lowercase hex digits. It is no secret (`/health` shows it,
/// and so does every `token_wrong_instance` refusal): only the signing key
/// makes a token, and the id only says where a token is good.
#[derive(Debug, Clone)]
pub struct RunnerInstance(String);

impl RunnerInstance {
    pub fn new() -> Self {
        use aws_lc_rs::rand::SecureRandom as _;
        let mut bytes = [0u8; 16];
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut bytes)
            .expect("the system's random source answers");
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self(format!("ri-{hex}"))
    }

    pub fn id(&self) -> &str {
        &self.0
    }

    /// Whether `s` has the shape of an instance id (`ri-` and 32 lowercase
    /// hex digits), whichever runner it names.
    pub fn is_id(s: &str) -> bool {
        s.strip_prefix("ri-").is_some_and(|h| {
            h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }
}

impl Default for RunnerInstance {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify a Bearer token from an `Authorization` header against the raw
/// request `body` and return its claims. Validates signature, expiry (with
/// `leeway_secs`), the lifetime bound, the body hash and that the token is
/// for this runner `instance` ([`RunnerInstance`]). The claims are then
/// held against the parsed body ([`check_binding`]) and the token is spent
/// ([`ReplayGuard::spend`]).
///
/// A token whose `aud` is no instance id at all (the scan route's
/// audience, say) is refused `unauthorized`, not `token_wrong_instance`:
/// it was never an execution token, so there is nothing to mint again.
pub fn verify_bearer(
    header_value: &str,
    secret: &str,
    leeway_secs: u64,
    body: &[u8],
    instance: &str,
) -> Result<Claims, AuthError> {
    let claims = verify_signed(header_value, secret, leeway_secs, body)?;
    match claims.aud.as_deref() {
        Some(aud) if aud == instance => Ok(claims),
        Some(aud) if !RunnerInstance::is_id(aud) => Err(AuthError::Mismatch("audience")),
        _ => Err(AuthError::WrongInstance),
    }
}

/// [`verify_bearer`] for a token of a fixed `audience` (claim `aud`,
/// required and equal) instead of this runner's instance: the scan route's
/// ([`crate::scan::SCAN_AUDIENCE`]). The token is still for one runner
/// `instance`, named in its `ins` claim: one for another instance, or for
/// none, is refused `token_wrong_instance` (after the audience, so only a
/// genuine scan token learns where it is). An execution token (its `aud`
/// an instance id) never passes here, and a scan token never passes
/// [`verify_bearer`]: one key signs both, the audience keeps them apart.
pub fn verify_bearer_for(
    header_value: &str,
    secret: &str,
    leeway_secs: u64,
    body: &[u8],
    audience: &str,
    instance: &str,
) -> Result<Claims, AuthError> {
    let claims = verify_signed(header_value, secret, leeway_secs, body)?;
    if claims.aud.as_deref() != Some(audience) {
        return Err(AuthError::Mismatch("audience"));
    }
    if claims.ins.as_deref() != Some(instance) {
        return Err(AuthError::WrongInstance);
    }
    Ok(claims)
}

/// The checks every token passes whatever its audience: the signature,
/// `exp` (with `leeway_secs`), the lifetime bound and the body hash. `aud`
/// is compared by the caller, after these, so only a genuine token for this
/// request learns it is at the wrong instance.
fn verify_signed(
    header_value: &str,
    secret: &str,
    leeway_secs: u64,
    body: &[u8],
) -> Result<Claims, AuthError> {
    let token = header_value
        .strip_prefix("Bearer ")
        .ok_or(AuthError::NotBearer)?;

    let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.leeway = leeway_secs;
    validation.set_required_spec_claims(&["exp"]);
    validation.validate_aud = false;

    let claims = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|e| AuthError::Invalid(e.to_string()))?
    .claims;

    if claims.exp > now_secs() + MAX_TOKEN_LIFETIME_SECS + leeway_secs {
        return Err(AuthError::TooLong);
    }
    let Some(bdy) = claims.bdy.as_deref() else {
        return Err(AuthError::BodyHashMissing);
    };
    if !crate::manifest::sha256_hex(body).eq_ignore_ascii_case(bdy) {
        return Err(AuthError::BodyMismatch);
    }
    Ok(claims)
}

/// The token's claims must name the request's execution, tenant, skill and
/// session (`session`: `Some` on `run_script`, `None` on `execute`).
pub fn check_binding(
    claims: &Claims,
    execution_id: &str,
    tenant_id: &str,
    skill_id: &str,
    session: Option<&str>,
) -> Result<(), AuthError> {
    if claims.exec != execution_id {
        return Err(AuthError::Mismatch("execution"));
    }
    if claims.tnt != tenant_id {
        return Err(AuthError::Mismatch("tenant"));
    }
    if claims.skl != skill_id {
        return Err(AuthError::Mismatch("skill"));
    }
    if claims.ses.as_deref() != session {
        return Err(AuthError::Mismatch("session"));
    }
    Ok(())
}

/// The record of spent tokens: each `exec` until its token expires.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    spent: Mutex<HashMap<String, u64>>,
}

impl ReplayGuard {
    /// Spend the token of `claims`: refused if its `exec` was spent before
    /// (and has not expired since). `leeway_secs` keeps a record as long as
    /// the token could still verify.
    pub fn spend(&self, claims: &Claims, leeway_secs: u64) -> Result<(), AuthError> {
        self.spend_at(claims, leeway_secs, now_secs())
    }

    fn spend_at(&self, claims: &Claims, leeway_secs: u64, now: u64) -> Result<(), AuthError> {
        let mut spent = self.spent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = spent.get(&claims.exec)
            && *until >= now
        {
            return Err(AuthError::Replayed);
        }
        if spent.len() >= MAX_REPLAY_RECORDS {
            spent.retain(|_, until| *until >= now);
            if spent.len() >= MAX_REPLAY_RECORDS {
                return Err(AuthError::ReplayRecordFull);
            }
        }
        spent.insert(claims.exec.clone(), claims.exp + leeway_secs);
        Ok(())
    }

    /// Records held (live or not yet pruned).
    pub fn len(&self) -> usize {
        self.spent.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Serialize;

    #[derive(Serialize, Clone)]
    struct TestClaims {
        exec: String,
        tnt: String,
        skl: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ses: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bdy: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        aud: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ins: Option<String>,
        exp: u64,
    }

    const INSTANCE: &str = "ri-00000000000000000000000000000001";

    const SECRET: &str = "01234567890123456789012345678901"; // 32 chars
    const BODY: &[u8] = br#"{"execution_id":"exec-1"}"#;

    fn claims() -> TestClaims {
        TestClaims {
            exec: "exec-1".into(),
            tnt: "t-1".into(),
            skl: "skl-1".into(),
            ses: None,
            sha: Some("ab".repeat(32)),
            bdy: Some(crate::manifest::sha256_hex(BODY)),
            aud: Some(INSTANCE.into()),
            ins: None,
            exp: now_secs() + 60,
        }
    }

    fn header(claims: &TestClaims) -> String {
        let token = encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();
        format!("Bearer {token}")
    }

    #[test]
    fn valid_token_passes() {
        let c = verify_bearer(&header(&claims()), SECRET, 30, BODY, INSTANCE).unwrap();
        assert_eq!((c.exec.as_str(), c.tnt.as_str()), ("exec-1", "t-1"));
        assert_eq!(c.sha, Some("ab".repeat(32)));
        check_binding(&c, "exec-1", "t-1", "skl-1", None).unwrap();
    }

    #[test]
    fn a_token_without_the_content_hash_still_decodes_and_says_so() {
        // The API refuses it (`content_hash_missing`); the claim is optional
        // here so the refusal can say what is missing.
        let c = TestClaims {
            sha: None,
            ..claims()
        };
        assert_eq!(
            verify_bearer(&header(&c), SECRET, 30, BODY, INSTANCE)
                .unwrap()
                .sha,
            None
        );
    }

    #[test]
    fn the_token_covers_the_body_byte_for_byte() {
        let other = br#"{"execution_id":"exec-1","tenant_id":"victim"}"#;
        assert!(matches!(
            verify_bearer(&header(&claims()), SECRET, 30, other, INSTANCE),
            Err(AuthError::BodyMismatch)
        ));
        let c = TestClaims {
            bdy: None,
            ..claims()
        };
        assert!(matches!(
            verify_bearer(&header(&c), SECRET, 30, BODY, INSTANCE),
            Err(AuthError::BodyHashMissing)
        ));
    }

    #[test]
    fn execution_tenant_skill_and_session_are_bound() {
        let c = verify_bearer(&header(&claims()), SECRET, 30, BODY, INSTANCE).unwrap();
        for (exec, tnt, skl, ses, what) in [
            ("exec-2", "t-1", "skl-1", None, "execution"),
            ("exec-1", "t-2", "skl-1", None, "tenant"),
            ("exec-1", "t-1", "skl-2", None, "skill"),
            ("exec-1", "t-1", "skl-1", Some("s-1"), "session"),
        ] {
            match check_binding(&c, exec, tnt, skl, ses) {
                Err(AuthError::Mismatch(w)) => assert_eq!(w, what),
                other => panic!("{what}: {other:?}"),
            }
        }
        let with_session = TestClaims {
            ses: Some("s-1".into()),
            ..claims()
        };
        let c = verify_bearer(&header(&with_session), SECRET, 30, BODY, INSTANCE).unwrap();
        check_binding(&c, "exec-1", "t-1", "skl-1", Some("s-1")).unwrap();
        assert!(matches!(
            check_binding(&c, "exec-1", "t-1", "skl-1", Some("s-2")),
            Err(AuthError::Mismatch("session"))
        ));
        assert!(
            matches!(
                check_binding(&c, "exec-1", "t-1", "skl-1", None),
                Err(AuthError::Mismatch("session"))
            ),
            "a run_script token does not authorise an execute"
        );
    }

    #[test]
    fn a_token_is_good_only_at_the_runner_instance_it_was_minted_for() {
        // Another replica, or this runner after a restart (a new instance),
        // refuses it before anything is looked at or spent: a captured token
        // replays nowhere its record is not.
        let err = verify_bearer(
            &header(&claims()),
            SECRET,
            30,
            BODY,
            "ri-00000000000000000000000000000002",
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::WrongInstance), "{err:?}");
        assert_eq!(err.code(), "token_wrong_instance");
        // A token that names no instance is good at none.
        let c = TestClaims {
            aud: None,
            ..claims()
        };
        assert!(matches!(
            verify_bearer(&header(&c), SECRET, 30, BODY, INSTANCE),
            Err(AuthError::WrongInstance)
        ));
        // The instance is checked only on a genuine token: a forged one is
        // refused as invalid, and learns nothing.
        let mut forged = header(&claims());
        forged.truncate(forged.len() - 3);
        forged.push_str("xyz");
        assert!(matches!(
            verify_bearer(&forged, SECRET, 30, BODY, "ri-other"),
            Err(AuthError::Invalid(_))
        ));
    }

    /// The scan route's audience and the execution routes' instance never
    /// stand in for each other, though one key signs both; a token with a
    /// non-instance audience at an execution route is plain `unauthorized`
    /// (nothing to mint again), not `token_wrong_instance`. A scan token is
    /// good at one instance (`ins`).
    #[test]
    fn scan_and_execution_audiences_are_not_interchangeable() {
        const SCAN: &str = "brutor-skill-runner/scan";
        let scan = TestClaims {
            aud: Some(SCAN.into()),
            ins: Some(INSTANCE.into()),
            ..claims()
        };
        let err = verify_bearer(&header(&scan), SECRET, 30, BODY, INSTANCE).unwrap_err();
        assert!(matches!(err, AuthError::Mismatch("audience")), "{err:?}");
        assert_eq!(err.code(), "unauthorized");
        verify_bearer_for(&header(&scan), SECRET, 30, BODY, SCAN, INSTANCE).unwrap();

        for aud in [Some(INSTANCE.to_string()), None] {
            let c = TestClaims {
                aud: aud.clone(),
                ins: Some(INSTANCE.into()),
                ..claims()
            };
            assert!(
                matches!(
                    verify_bearer_for(&header(&c), SECRET, 30, BODY, SCAN, INSTANCE),
                    Err(AuthError::Mismatch("audience"))
                ),
                "{aud:?}"
            );
        }
        // At another instance, or at none: refused naming nothing yet.
        for ins in [
            Some("ri-00000000000000000000000000000002".to_string()),
            None,
        ] {
            let c = TestClaims {
                ins: ins.clone(),
                ..scan.clone()
            };
            let err = verify_bearer_for(&header(&c), SECRET, 30, BODY, SCAN, INSTANCE).unwrap_err();
            assert!(matches!(err, AuthError::WrongInstance), "{ins:?}: {err:?}");
        }
        // The audience is compared only on a genuine token for this body.
        assert!(matches!(
            verify_bearer_for(&header(&scan), SECRET, 30, b"{}", SCAN, INSTANCE),
            Err(AuthError::BodyMismatch)
        ));
    }

    #[test]
    fn an_instance_id_has_one_shape() {
        assert!(RunnerInstance::is_id(INSTANCE));
        assert!(RunnerInstance::is_id(RunnerInstance::new().id()));
        for not in [
            "brutor-skill-runner/scan",
            "ri-",
            "ri-0000000000000000000000000000000",
            "ri-0000000000000000000000000000000A",
            "RI-00000000000000000000000000000001",
            "ri-000000000000000000000000000000011",
        ] {
            assert!(!RunnerInstance::is_id(not), "{not}");
        }
    }

    #[test]
    fn each_runner_instance_has_its_own_unguessable_id() {
        let a = RunnerInstance::new();
        let b = RunnerInstance::new();
        assert_ne!(a.id(), b.id());
        assert!(
            a.id().starts_with("ri-") && a.id().len() == 35,
            "{}",
            a.id()
        );
        assert!(
            a.id()[3..]
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn a_token_is_spent_once() {
        let guard = ReplayGuard::default();
        let c = verify_bearer(&header(&claims()), SECRET, 30, BODY, INSTANCE).unwrap();
        guard.spend(&c, 30).unwrap();
        assert!(matches!(guard.spend(&c, 30), Err(AuthError::Replayed)));
        assert_eq!(AuthError::Replayed.code(), "token_replayed");
        // Once it can no longer verify, its record may go.
        let later = c.exp + 31;
        guard.spend_at(&c, 30, later).unwrap();
    }

    #[test]
    fn a_full_record_refuses_rather_than_forgets() {
        let guard = ReplayGuard::default();
        let now = now_secs();
        {
            let mut spent = guard.spent.lock().unwrap();
            for i in 0..MAX_REPLAY_RECORDS {
                spent.insert(format!("live-{i}"), now + 60);
            }
        }
        let c = verify_bearer(&header(&claims()), SECRET, 30, BODY, INSTANCE).unwrap();
        assert!(matches!(
            guard.spend_at(&c, 30, now),
            Err(AuthError::ReplayRecordFull)
        ));
        // Expired records are pruned to make room.
        {
            let mut spent = guard.spent.lock().unwrap();
            spent.insert("live-0".into(), now - 1);
        }
        guard.spend_at(&c, 30, now).unwrap();
        assert!(!guard.spent.lock().unwrap().contains_key("live-0"));
    }

    #[test]
    fn a_long_lived_token_is_refused() {
        let c = TestClaims {
            exp: now_secs() + MAX_TOKEN_LIFETIME_SECS + 31 + 5,
            ..claims()
        };
        assert!(matches!(
            verify_bearer(&header(&c), SECRET, 30, BODY, INSTANCE),
            Err(AuthError::TooLong)
        ));
    }

    #[test]
    fn expired_token_rejected() {
        let c = TestClaims {
            exp: now_secs() - 60,
            ..claims()
        };
        assert!(matches!(
            verify_bearer(&header(&c), SECRET, 30, BODY, INSTANCE).unwrap_err(),
            AuthError::Invalid(_)
        ));
    }

    #[test]
    fn tampered_signature_rejected() {
        let mut bad = header(&claims());
        let last = bad.pop().unwrap();
        bad.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            verify_bearer(&bad, SECRET, 30, BODY, INSTANCE).unwrap_err(),
            AuthError::Invalid(_)
        ));
    }

    #[test]
    fn missing_bearer_prefix_rejected() {
        assert!(matches!(
            verify_bearer("token-without-bearer", SECRET, 30, BODY, INSTANCE).unwrap_err(),
            AuthError::NotBearer
        ));
    }
}

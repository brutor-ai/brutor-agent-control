// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The forwarded-certificate self-test
//!
//! Before a forwarded client certificate is honoured, the gateway proves,
//! from itself, that the path agents use removes a client's own
//! `X-Forwarded-Client-Cert` and arrives over the authenticated proxy hop.
//!
//! * **When**: only while `BRUTOR_FORWARDED_CLIENT_CERT` is not `off`; the
//!   first attempt [`FIRST_ATTEMPT_AFTER`] after the listeners are bound, then
//!   every [`EVERY_WHILE_PASSED`] while it passes, every [`EVERY_OTHERWISE`]
//!   otherwise. Each replica runs its own.
//! * **What**: one round is two requests,
//!   `GET <target>/.well-known/brutor-forwarded-certificate-canary/<c>`, `c`
//!   the base64url of 32 random bytes drawn per request, each carrying the
//!   canary (one forwarded field naming no certificate, built by
//!   `trusted_proxies::canary_header`), 5 s, no redirects, under the
//!   installation's trust: one presenting the self-test's client
//!   certificate (required: `BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE`,
//!   else the mTLS listener's), one presenting none. The target is
//!   `BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_URL`, else the public URL.
//! * **The answer** (the canary route, any replica), [`judge`]: the canary
//!   intact on either request (the proxy passed a forged header: `failed`;
//!   this is how `FORWARD_ONLY`, `ALWAYS_FORWARD_ONLY` and `APPEND_FORWARD`
//!   show); the request with the certificate answered on the proxy listener
//!   over the authenticated hop with exactly one forwarded element, the
//!   self-test's own certificate (`passed`: the proxy removed the forged
//!   header and set the client's, `SANITIZE_SET`); with anything else
//!   forwarded or nothing (`unproven`: the proxy did not show that it
//!   forwards the certificate of a mutual-TLS client, so it cannot be shown
//!   not to forward such a client's own header); either request on another
//!   listener or an unauthenticated hop (`bypassed`); the request with the
//!   certificate unanswered (`unreachable`). The request without a
//!   certificate may be refused by the proxy (one that requires client
//!   certificates does): it cannot carry a forged header to the gateway.
//!   Without a certificate of its own the self-test would reach Envoy as a
//!   client with none; Envoy drops the header of such a connection, so a
//!   `FORWARD_ONLY` Envoy, which passes every certificate-holding client's
//!   own header, would pass.
//!
//! | State | Forwarded certificates | Readiness |
//! |---|---|---|
//! | `passed` | honoured | ready |
//! | `failed` | 503 `FORWARDED_CERTIFICATE_UNAVAILABLE` | not ready (`forwarded_certificate_canary_intact`) |
//! | `bypassed`, `unproven`, `unreachable`, `not_run` | 503 | ready, detail degraded |
//!
//! Each `failed`, `bypassed`, `unproven` and (after [`UNREACHABLE_ITEM_AFTER`]
//! consecutive attempts) `unreachable` episode raises one critical
//! `identity` Inbox item per tenant that could present a forwarded
//! certificate (an enabled `spiffe` provider with a trust bundle source); a
//! pass after it adds `recovered_at` to the open item. Evidence names the
//! target's host only, never a URL or a body.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brutor_time::{SignedDuration, UtcDateTime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::tls::ForwardedClientCert;
use crate::services::trusted_proxies;

/// The canary route's path prefix.
pub const CANARY_PATH: &str = "/.well-known/brutor-forwarded-certificate-canary/";

/// When the first attempt runs after the listeners are bound.
pub const FIRST_ATTEMPT_AFTER: Duration = Duration::from_secs(5);
/// The interval while the test passes.
pub const EVERY_WHILE_PASSED: Duration = Duration::from_secs(300);
/// The interval in every other state.
pub const EVERY_OTHERWISE: Duration = Duration::from_secs(30);
/// How long one attempt may take.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Consecutive unreachable attempts before the Inbox item is raised.
pub const UNREACHABLE_ITEM_AFTER: u32 = 3;
/// How long a pass vouches for the proxy hop: two passing intervals plus
/// the time two rounds take. A round that cannot see (`unreachable`)
/// neither extends nor revokes it; a negative proof (`failed`, `bypassed`,
/// `unproven`) revokes it at once.
pub const PROOF_VALIDITY: Duration = Duration::from_secs(2 * 300 + 30);
/// How long a self-test challenge is accepted after it was made.
pub const CHALLENGE_LIFETIME: Duration =
    Duration::from_secs(brutor_keyring::FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS as u64);
/// The clock skew a challenge is accepted with, either way.
pub const CHALLENGE_SKEW: Duration =
    Duration::from_secs(brutor_keyring::FORWARDED_CANARY_CHALLENGE_SKEW_SECS as u64);
/// The keyring purpose of the challenge key. The only place it is named.
const CHALLENGE_PURPOSE: brutor_keyring::Purpose = brutor_keyring::Purpose::ForwardedCanary;
/// What the challenge's MAC is over, before its first 16 bytes.
const CHALLENGE_LABEL: &[u8] = b"brutor-forwarded-canary-challenge/v1\n";

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

fn challenge_mac(key: &brutor_keyring::SecretKey, head: &[u8]) -> HmacSha256 {
    use hmac::Mac as _;
    let mut mac = HmacSha256::new_from_slice(key.expose()).expect("HMAC takes a key of any length");
    mac.update(CHALLENGE_LABEL);
    mac.update(head);
    mac
}

/// A fresh challenge of this installation's self-test, made at `now` (Unix
/// seconds): 8 bytes of the time (big-endian), 8 random bytes, and the
/// first 16 bytes of an HMAC-SHA256 over both under the keyring's
/// `forwarded-canary` key. Every replica that shares the keyring
/// recognises it ([`is_self_test_challenge`]); nobody else can make one.
pub fn mint_challenge(
    keys: &crate::services::encryption::EncryptionService,
    now: i64,
) -> Result<[u8; 32], String> {
    use hmac::Mac as _;
    let key = keys
        .derive(CHALLENGE_PURPOSE, b"")
        .map_err(|_| "the self-test's challenge key cannot be derived".to_string())?;
    let mut challenge = [0u8; 32];
    challenge[..8].copy_from_slice(&now.to_be_bytes());
    brutor_keyring::secret::fill_random(&mut challenge[8..16])
        .map_err(|_| "the system random source failed".to_string())?;
    let tag = challenge_mac(&key.key, &challenge[..16])
        .finalize()
        .into_bytes();
    challenge[16..].copy_from_slice(&tag[..16]);
    Ok(challenge)
}

/// Whether `challenge` is one this installation's self-test made, under a
/// keyring version that still decrypts, no more than [`CHALLENGE_LIFETIME`]
/// before `now` and no more than [`CHALLENGE_SKEW`] after it (Unix
/// seconds). The tag is compared in constant time. A keyring that cannot
/// give the key recognises nothing: the request is then an outsider's.
pub fn is_self_test_challenge(
    keys: &crate::services::encryption::EncryptionService,
    challenge: &[u8; 32],
    now: i64,
) -> bool {
    use hmac::Mac as _;
    let made = i64::from_be_bytes(challenge[..8].try_into().unwrap_or([0; 8]));
    let lifetime = CHALLENGE_LIFETIME.as_secs() as i64;
    let skew = CHALLENGE_SKEW.as_secs() as i64;
    if made > now.saturating_add(skew) || now.saturating_sub(made) > lifetime + skew {
        return false;
    }
    let Ok(versions) = keys.derive_all(CHALLENGE_PURPOSE, b"") else {
        return false;
    };
    versions.iter().any(|k| {
        challenge_mac(&k.key, &challenge[..16])
            .verify_truncated_left(&challenge[16..])
            .is_ok()
    })
}

/// The self-test's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfTestState {
    /// The forwarded mode is off: no self-test, no forwarded certificate.
    NotApplicable,
    NotRun,
    Passed,
    Failed,
    Bypassed,
    /// The proxy did not forward the self-test's own certificate in place of
    /// the forged header: the sanitising is not proven.
    Unproven,
    Unreachable,
}

impl SelfTestState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::NotRun => "not_run",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Bypassed => "bypassed",
            Self::Unproven => "unproven",
            Self::Unreachable => "unreachable",
        }
    }

    /// The Inbox fingerprint of an episode of this state, if it raises one.
    pub const fn fingerprint(self) -> Option<&'static str> {
        match self {
            Self::Failed => Some("identity:forwarded_certificate_canary_intact"),
            Self::Bypassed => Some("identity:forwarded_certificate_self_test_bypassed"),
            Self::Unproven => Some("identity:forwarded_certificate_self_test_unproven"),
            Self::Unreachable => Some("identity:forwarded_certificate_self_test_unreachable"),
            _ => None,
        }
    }
}

/// The readiness reason of a replica whose proxy passes forged headers.
pub const NOT_READY_REASON: &str = "forwarded_certificate_canary_intact";

/// A pinned proxy as the proxy listener sees it: the SHA-256 of its leaf
/// certificate (`x5t#S256`, base64url) and its TCP address. A pass vouches
/// for exactly the proxy that carried it, and a forwarded certificate is
/// honoured only from a proxy with a pass of its own: one self-test URL
/// does not vouch for every pin (or for every replica, listener or filter
/// chain behind them).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyIdentity {
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
    pub address: std::net::IpAddr,
}

impl ProxyIdentity {
    /// The proxy of a request's pinned hop.
    pub fn of(hop: &crate::routes::request::ProxyHop) -> Self {
        Self {
            x5t_s256: hop.peer.leaf_x5t_s256.clone(),
            address: trusted_proxies::canonical(hop.tcp_peer),
        }
    }
}

/// The most proxies a replica remembers, proven or seen unproven. Only
/// pinned, trusted proxies are ever added (the TLS handshake and
/// `BRUTOR_TRUSTED_PROXIES` admit them), so the bound is never near; past
/// it the oldest entry is dropped.
const MAX_PROXIES: usize = 1_024;

/// The most extra requests with the certificate a round sends while some
/// proxy that brought a forwarded certificate is unproven.
pub const MAX_COVERAGE_ATTEMPTS: usize = 8;

/// The least time between two rounds, however often an unproven proxy is
/// seen.
pub const MIN_ROUND_GAP: Duration = Duration::from_secs(10);

fn validity() -> SignedDuration {
    SignedDuration::try_from(PROOF_VALIDITY).unwrap_or(SignedDuration::ZERO)
}

fn young(at: UtcDateTime, now: UtcDateTime) -> bool {
    now >= at && now - at < validity()
}

/// What the self-test knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestStatus {
    pub state: SelfTestState,
    pub last_attempt_at: Option<UtcDateTime>,
    pub last_passed_at: Option<UtcDateTime>,
    pub consecutive_failures: u32,
    /// The target's host (never the URL).
    pub target_host: Option<String>,
    /// The last verdict the canary route gave, or the error kind.
    pub last_verdict: Option<String>,
    pub last_error: Option<String>,
    /// Each proxy's last pass that still vouches for it: set by a pass that
    /// proxy carried, kept by an `unreachable` round, cleared (for every
    /// proxy) by a negative proof. A pass vouches for [`PROOF_VALIDITY`].
    pub proofs: std::collections::HashMap<ProxyIdentity, UtcDateTime>,
    /// The proxies that brought a forwarded certificate with no pass, and
    /// when they last did.
    pub unproven: std::collections::HashMap<ProxyIdentity, UtcDateTime>,
}

impl SelfTestStatus {
    /// Whether the state lets a pass vouch: `passed`, or `unreachable`
    /// after one.
    fn vouching(&self) -> bool {
        matches!(
            self.state,
            SelfTestState::Passed | SelfTestState::Unreachable
        )
    }

    /// Whether a forwarded certificate from `proxy` is honoured at `now`:
    /// a pass that proxy carried, younger than [`PROOF_VALIDITY`], in a
    /// state that has not revoked it.
    pub fn honours(&self, proxy: &ProxyIdentity, now: UtcDateTime) -> bool {
        self.vouching() && self.proofs.get(proxy).is_some_and(|at| young(*at, now))
    }

    /// Whether a forwarded certificate is honoured from at least one proxy.
    pub fn honours_any(&self, now: UtcDateTime) -> bool {
        self.vouching() && self.proofs.values().any(|at| young(*at, now))
    }

    /// The proxies with a pass that still vouches at `now`.
    fn proven_count(&self, now: UtcDateTime) -> usize {
        if !self.vouching() {
            return 0;
        }
        self.proofs.values().filter(|at| young(**at, now)).count()
    }

    /// The proxies seen with a forwarded certificate in the last
    /// [`PROOF_VALIDITY`] that no pass vouches for at `now`.
    pub fn unproven_proxies(&self, now: UtcDateTime) -> Vec<ProxyIdentity> {
        self.unproven
            .iter()
            .filter(|(proxy, seen)| young(**seen, now) && !self.honours(proxy, now))
            .map(|(proxy, _)| proxy.clone())
            .collect()
    }

    /// The readiness and health detail.
    pub fn detail(&self, now: UtcDateTime) -> Value {
        let honoured_until = if self.vouching() {
            self.proofs
                .values()
                .filter(|at| young(**at, now))
                .max()
                .map(|at| (*at + validity()).to_rfc3339())
        } else {
            None
        };
        json!({
            "state": self.state.as_str(),
            // Unproven (bypassed, unproven, unreachable) or proven unsafe
            // (failed): forwarded certificates are refused. Only `failed`
            // also takes the replica out of readiness.
            "degraded": matches!(
                self.state,
                SelfTestState::Bypassed
                    | SelfTestState::Unproven
                    | SelfTestState::Unreachable
                    | SelfTestState::Failed
            ),
            "last_attempt_at": self.last_attempt_at.map(|t| t.to_rfc3339()),
            "last_passed_at": self.last_passed_at.map(|t| t.to_rfc3339()),
            "consecutive_failures": self.consecutive_failures,
            "target_host": self.target_host,
            // Whether forwarded certificates are honoured from at least
            // one proxy now, and until when without another pass.
            "honoured": self.honours_any(now),
            "honoured_until": honoured_until,
            // Counts only: a proxy's certificate and address are in the
            // replica's log, not on a public probe.
            "proven_proxies": self.proven_count(now),
            "unproven_proxies": self.unproven_proxies(now).len(),
        })
    }
}

/// What the canary route answered.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct CanaryAnswer {
    pub verdict: String,
    pub listener: String,
    pub hop: String,
    /// The `Hash` of every forwarded element, lower case.
    #[serde(default)]
    pub hashes: Vec<String>,
    /// The pinned proxy that carried the request: named only to the
    /// self-test's own challenge on the proxy listener.
    #[serde(default)]
    pub proxy: Option<ProxyIdentity>,
}

impl CanaryAnswer {
    fn over_the_pinned_hop(&self) -> bool {
        self.listener == "proxy" && self.hop == "authenticated"
    }

    fn known(&self) -> bool {
        matches!(self.verdict.as_str(), "intact" | "replaced" | "absent")
    }
}

/// One request of the self-test with its client certificate, judged with
/// the round's request without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub presented: Result<CanaryAnswer, String>,
    pub bare: Result<CanaryAnswer, String>,
}

/// The state one round gives, for a self-test whose client certificate's
/// SHA-256 (hex, lower case) is `own_hash`. See the module documentation.
/// A pass needs the answer to name the proxy that carried it: a pass that
/// cannot say which proxy it proves proves none (`unproven`).
pub fn judge(round: &Round, own_hash: &str) -> SelfTestState {
    // Proven unsafe: a forged header came through, with a certificate or
    // without.
    if [&round.presented, &round.bare]
        .into_iter()
        .any(|a| matches!(a, Ok(a) if a.verdict == "intact"))
    {
        return SelfTestState::Failed;
    }
    let presented = match &round.presented {
        Ok(a) if a.known() => a,
        Ok(_) | Err(_) => return SelfTestState::Unreachable,
    };
    if !presented.over_the_pinned_hop() {
        return SelfTestState::Bypassed;
    }
    match &round.bare {
        Ok(a) if !a.known() => return SelfTestState::Unreachable,
        Ok(a) if !a.over_the_pinned_hop() => return SelfTestState::Bypassed,
        // Answered on the pinned hop without the canary, or refused by the
        // proxy (no certificate, no request): no forged header passes.
        Ok(_) | Err(_) => {}
    }
    match presented.hashes.as_slice() {
        [only]
            if presented.verdict == "replaced"
                && only.eq_ignore_ascii_case(own_hash)
                && presented.proxy.is_some() =>
        {
            SelfTestState::Passed
        }
        _ => SelfTestState::Unproven,
    }
}

/// How bad a round's state is, for the round of several requests: the
/// worst one is the round's.
const fn severity(state: SelfTestState) -> u8 {
    match state {
        SelfTestState::Failed => 5,
        SelfTestState::Bypassed => 4,
        SelfTestState::Unproven => 3,
        SelfTestState::Unreachable => 2,
        SelfTestState::Passed => 1,
        SelfTestState::NotRun | SelfTestState::NotApplicable => 0,
    }
}

/// Keep at most [`MAX_PROXIES`] entries: drop the oldest.
fn bound(map: &mut std::collections::HashMap<ProxyIdentity, UtcDateTime>) {
    while map.len() > MAX_PROXIES {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(p, _)| p.clone())
        else {
            return;
        };
        map.remove(&oldest);
    }
}

/// The self-test's configuration.
#[derive(Clone)]
pub struct SelfTestConfig {
    pub mode: ForwardedClientCert,
    /// The URL the attempts enter the proxy at.
    pub target: String,
    /// The client certificate and key (PEM) the attempts present; `None`
    /// only while the mode is off.
    pub identity_pem: Option<Vec<u8>>,
    /// The SHA-256 (hex, lower case) of that certificate's leaf: what a
    /// sanitising proxy forwards as the one element's `Hash`.
    pub own_hash: String,
}

impl SelfTestConfig {
    /// The self-test of a gateway whose TLS settings are `tls` and whose
    /// public URL is `public_url`: its target (the configured self-test URL,
    /// else the public URL) and the client certificate it presents (the
    /// configured one, else the mTLS listener's server certificate). None in
    /// a forwarded mode, or a certificate or key file that cannot be read,
    /// refuses the start; nothing of it is logged.
    pub fn from_settings(
        tls: &crate::config::tls::TlsSettings,
        public_url: &str,
    ) -> Result<Self, String> {
        let pair = tls.forwarded_self_test.client_cert.clone().or_else(|| {
            tls.mtls
                .as_ref()
                .map(|m| (m.cert_file.clone(), m.key_file.clone()))
        });
        let (identity_pem, own_hash) = match pair {
            None if tls.forwarded_client_cert == ForwardedClientCert::Off => (None, String::new()),
            None => {
                return Err(
                    "the forwarded-certificate self-test has no client certificate: set \
                     BRUTOR_FORWARDED_CLIENT_CERT_SELF_TEST_CERT_FILE and _KEY_FILE"
                        .to_string(),
                );
            }
            Some((cert, key)) => {
                let read = |path: &std::path::Path, what: &str| {
                    std::fs::read(path).map_err(|_| {
                        format!(
                            "the forwarded-certificate self-test's {what} cannot be read ({})",
                            path.display()
                        )
                    })
                };
                let mut pem = read(&cert, "certificate")?;
                let leaf = std::str::from_utf8(&pem)
                    .ok()
                    .and_then(trusted_proxies::pem_certificates)
                    .and_then(|certs| certs.into_iter().next())
                    .ok_or_else(|| {
                        "the forwarded-certificate self-test's certificate holds no certificate"
                            .to_string()
                    })?;
                let own_hash = {
                    use sha2::Digest as _;
                    hex::encode(sha2::Sha256::digest(&leaf))
                };
                pem.push(b'\n');
                pem.extend(read(&key, "key")?);
                (Some(pem), own_hash)
            }
        };
        Ok(Self {
            mode: tls.forwarded_client_cert,
            target: tls
                .forwarded_self_test
                .url
                .clone()
                .unwrap_or_else(|| public_url.to_owned()),
            identity_pem,
            own_hash,
        })
    }
}

impl std::fmt::Debug for SelfTestConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfTestConfig")
            .field("mode", &self.mode)
            .field("target_host", &host_of(&self.target))
            .field("identity", &self.identity_pem.is_some())
            .finish()
    }
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
}

/// The self-test of one replica.
#[derive(Debug)]
pub struct ForwardedSelfTest {
    mode: ForwardedClientCert,
    status: RwLock<SelfTestStatus>,
    /// Wakes the loop early when an unproven proxy brings a forwarded
    /// certificate.
    wake: tokio::sync::Notify,
}

impl ForwardedSelfTest {
    /// The self-test of a gateway whose forwarded mode is `mode`: `not_run`,
    /// or `not_applicable` when the mode is off.
    pub fn new(mode: ForwardedClientCert, target: Option<&str>) -> Arc<Self> {
        let state = match mode {
            ForwardedClientCert::Off => SelfTestState::NotApplicable,
            ForwardedClientCert::Envoy => SelfTestState::NotRun,
        };
        Arc::new(Self {
            mode,
            status: RwLock::new(SelfTestStatus {
                state,
                last_attempt_at: None,
                last_passed_at: None,
                consecutive_failures: 0,
                target_host: target.and_then(host_of),
                last_verdict: None,
                last_error: None,
                proofs: Default::default(),
                unproven: Default::default(),
            }),
            wake: tokio::sync::Notify::new(),
        })
    }

    /// The forwarded mode.
    pub fn mode(&self) -> ForwardedClientCert {
        self.mode
    }

    pub fn status(&self) -> SelfTestStatus {
        self.status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn state(&self) -> SelfTestState {
        self.status().state
    }

    /// Whether a forwarded certificate from `proxy` is honoured at `now`
    /// ([`SelfTestStatus::honours`]).
    pub fn honours(&self, proxy: &ProxyIdentity, now: UtcDateTime) -> bool {
        self.status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .honours(proxy, now)
    }

    /// Whether a forwarded certificate is honoured from at least one proxy.
    pub fn honours_any(&self, now: UtcDateTime) -> bool {
        self.status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .honours_any(now)
    }

    /// `proxy` brought a forwarded certificate it has no pass for: remember
    /// it, so the rounds look for it, and wake the loop.
    pub fn note_unproven(&self, proxy: ProxyIdentity, now: UtcDateTime) {
        let new = {
            let mut slot = self.status.write().unwrap_or_else(|p| p.into_inner());
            let new = slot
                .unproven
                .insert(proxy.clone(), now)
                .is_none_or(|seen| !young(seen, now));
            bound(&mut slot.unproven);
            new
        };
        metrics::counter!("brutor_forwarded_certificates_unproven_proxy_total").increment(1);
        // A newly seen proxy wakes the loop for a round within
        // MIN_ROUND_GAP; while it stays unproven the rounds run every
        // EVERY_OTHERWISE with extra requests to reach it.
        if new {
            tracing::warn!(
                proxy_x5t_s256 = %proxy.x5t_s256,
                proxy_address = %proxy.address,
                "forwarded client certificates from this pinned proxy are refused until a \
                 self-test round it carries passes; a round is due"
            );
            self.wake.notify_one();
        }
    }

    /// Record one round at `at`: its requests with the certificate, each
    /// judged with the round's request without one, for a self-test whose
    /// own certificate's hash is `own_hash`. The round's state is its worst
    /// request's; each pass vouches for the proxy that carried it; a
    /// negative proof revokes every proxy's pass. The state before and
    /// after.
    pub fn record(
        &self,
        rounds: &[Round],
        own_hash: &str,
        at: UtcDateTime,
    ) -> (SelfTestStatus, SelfTestStatus) {
        let judged: Vec<(SelfTestState, &Round)> =
            rounds.iter().map(|r| (judge(r, own_hash), r)).collect();
        let next_state = judged
            .iter()
            .map(|(s, _)| *s)
            .max_by_key(|s| severity(*s))
            .unwrap_or(SelfTestState::Unreachable);
        let mut slot = self.status.write().unwrap_or_else(|p| p.into_inner());
        let before = slot.clone();
        slot.state = next_state;
        slot.last_attempt_at = Some(at);
        match rounds.first().map(|r| &r.presented) {
            Some(Ok(answer)) => {
                slot.last_verdict = Some(answer.verdict.clone());
                slot.last_error = None;
            }
            Some(Err(error)) => {
                slot.last_verdict = None;
                slot.last_error = Some(error.clone());
            }
            None => {
                slot.last_verdict = None;
                slot.last_error = Some("no request".into());
            }
        }
        match next_state {
            // A round that cannot see proves nothing either way: each pass
            // keeps vouching until it is PROOF_VALIDITY old.
            SelfTestState::Passed | SelfTestState::Unreachable => {
                for (state, round) in &judged {
                    if let (SelfTestState::Passed, Ok(answer)) = (state, &round.presented)
                        && let Some(proxy) = &answer.proxy
                    {
                        slot.proofs.insert(proxy.clone(), at);
                        slot.unproven.remove(proxy);
                    }
                }
                bound(&mut slot.proofs);
                if next_state == SelfTestState::Passed {
                    slot.last_passed_at = Some(at);
                    slot.consecutive_failures = 0;
                } else {
                    slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
                }
            }
            // A negative proof revokes every proxy's pass at once.
            _ => {
                slot.proofs.clear();
                slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);
            }
        }
        // Proofs and sightings older than PROOF_VALIDITY vouch for nothing.
        slot.proofs.retain(|_, t| young(*t, at));
        slot.unproven.retain(|_, t| young(*t, at));
        for (state, _) in &judged {
            metrics::counter!("brutor_forwarded_self_test_attempts_total", "result" => state.as_str())
                .increment(1);
        }
        for state in [
            SelfTestState::NotRun,
            SelfTestState::Passed,
            SelfTestState::Failed,
            SelfTestState::Bypassed,
            SelfTestState::Unproven,
            SelfTestState::Unreachable,
        ] {
            metrics::gauge!("brutor_forwarded_self_test_state", "state" => state.as_str())
                .set(if state == next_state { 1.0 } else { 0.0 });
        }
        (before, slot.clone())
    }

    /// How many requests with the certificate the next round sends: one,
    /// plus two for each proxy that brought a forwarded certificate with no
    /// pass, at most [`MAX_COVERAGE_ATTEMPTS`] more.
    pub fn attempts_due(&self, now: UtcDateTime) -> usize {
        let unproven = self.status().unproven_proxies(now).len();
        1 + (2 * unproven).min(MAX_COVERAGE_ATTEMPTS)
    }

    /// Run the self-test until `shutdown` (nothing when the mode is off).
    pub fn spawn(
        self: &Arc<Self>,
        config: SelfTestConfig,
        db: sqlx::PgPool,
        keys: crate::services::encryption::EncryptionService,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<(), String> {
        if config.mode == ForwardedClientCert::Off {
            return Ok(());
        }
        let client = client(&config, true)?;
        let bare = client_without_certificate(&config)?;
        let test = self.clone();
        tokio::spawn(async move {
            let mut wait = FIRST_ATTEMPT_AFTER;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(wait) => {}
                    // An unproven proxy was seen: a round now, but never
                    // sooner than MIN_ROUND_GAP after the last one.
                    _ = test.wake.notified() => {
                        let since = test
                            .status()
                            .last_attempt_at
                            .and_then(|t| std::time::Duration::try_from(UtcDateTime::now() - t).ok())
                            .unwrap_or(MIN_ROUND_GAP);
                        if since < MIN_ROUND_GAP {
                            tokio::select! {
                                _ = shutdown.cancelled() => return,
                                _ = tokio::time::sleep(MIN_ROUND_GAP - since) => {}
                            }
                        }
                    }
                }
                let bare_answer = attempt(&bare, &config.target, &keys).await;
                let mut rounds = Vec::new();
                for _ in 0..test.attempts_due(UtcDateTime::now()) {
                    rounds.push(Round {
                        presented: attempt(&client, &config.target, &keys).await,
                        bare: bare_answer.clone(),
                    });
                }
                let now = UtcDateTime::now();
                let (before, after) = test.record(&rounds, &config.own_hash, now);
                raise_items(&db, &config, &before, &after).await;
                wait = match after.state {
                    SelfTestState::Passed if after.unproven_proxies(now).is_empty() => {
                        EVERY_WHILE_PASSED
                    }
                    _ => EVERY_OTHERWISE,
                };
            }
        });
        Ok(())
    }
}

/// Whether `config` can be used: its client can be built (its certificate
/// and key read, its target's host allowed). Nothing to check when the mode
/// is off.
pub fn check(config: &SelfTestConfig) -> Result<(), String> {
    if config.mode == ForwardedClientCert::Off {
        return Ok(());
    }
    client(config, true).map(|_| ())
}

/// The attempts' client that presents no certificate.
fn client_without_certificate(config: &SelfTestConfig) -> Result<reqwest::Client, String> {
    client(config, false)
}

/// The attempts' client: the installation's trust, no redirects, no proxy
/// from the environment (the trust builder turns those off for every
/// client), the self-test's client certificate when set.
fn client(config: &SelfTestConfig, with_certificate: bool) -> Result<reqwest::Client, String> {
    // The outbound policy with the configured target's host allowed (the
    // operator's own proxy, usually an internal address): nothing else
    // private is reached, and no redirect is followed.
    let host = host_of(&config.target)
        .ok_or_else(|| "the forwarded-certificate self-test URL names no host".to_string())?;
    let policy =
        crate::services::outbound_policy::OutboundPolicy::with_allowed(&[host]).map_err(|_| {
            "the forwarded-certificate self-test URL's host cannot be allowed".to_string()
        })?;
    let mut builder = crate::services::extra_ca::apply(
        crate::services::outbound_policy::client_builder_with(policy)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(ATTEMPT_TIMEOUT),
    );
    if with_certificate {
        let pem = config.identity_pem.as_ref().ok_or_else(|| {
            "the forwarded-certificate self-test has no client certificate".to_string()
        })?;
        let identity = reqwest::Identity::from_pem(pem)
            .map_err(|_| "the self-test's client certificate cannot be read".to_string())?;
        builder = builder.identity(identity);
    }
    builder
        .build()
        .map_err(|_| "the self-test's client cannot be built".to_string())
}

/// One attempt: a fresh challenge of this installation ([`mint_challenge`]:
/// the canary route never counts it against its public limit), the canary,
/// the answer read.
pub async fn attempt(
    client: &reqwest::Client,
    target: &str,
    keys: &crate::services::encryption::EncryptionService,
) -> Result<CanaryAnswer, String> {
    let challenge = mint_challenge(keys, UtcDateTime::now().unix_seconds())?;
    let url = format!(
        "{}{CANARY_PATH}{}",
        target.trim_end_matches('/'),
        URL_SAFE_NO_PAD.encode(challenge)
    );
    let (name, value) = trusted_proxies::canary_header(&challenge);
    let response = client
        .get(&url)
        .header(name, value)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "timeout".to_string()
            } else if e.is_connect() {
                "connect".to_string()
            } else {
                "request".to_string()
            }
        })?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("status {}", response.status().as_u16()));
    }
    let bytes = response.bytes().await.map_err(|_| "body".to_string())?;
    if bytes.len() > 4096 {
        return Err("body".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "body".to_string())
}

/// The tenants whose agents could present a forwarded certificate.
const TENANTS_SQL: &str = "SELECT DISTINCT s.tenant_id FROM idp_trust_bundle_sources s \
                           JOIN idp_servers i ON i.id = s.idp_server_id \
                          WHERE i.enabled AND i.protocol = 'oidc' AND i.workload_kind = 'spiffe'";

/// Raise or recover the Inbox items of the transition `before` → `after`.
async fn raise_items(
    db: &sqlx::PgPool,
    config: &SelfTestConfig,
    before: &SelfTestStatus,
    after: &SelfTestStatus,
) {
    let raise = match after.state {
        SelfTestState::Unreachable => after.consecutive_failures == UNREACHABLE_ITEM_AFTER,
        SelfTestState::Failed | SelfTestState::Bypassed | SelfTestState::Unproven => {
            before.state != after.state
        }
        _ => false,
    };
    let recovered = after.state == SelfTestState::Passed
        && before.state.fingerprint().is_some()
        && before.state != SelfTestState::Passed;
    if !raise && !recovered {
        return;
    }
    let tenants: Vec<String> = match sqlx::query_scalar(TENANTS_SQL).fetch_all(db).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "forwarded self-test: the tenants could not be read");
            return;
        }
    };
    let (state, fingerprint) = if raise {
        (after.state, after.state.fingerprint())
    } else {
        (before.state, before.state.fingerprint())
    };
    let Some(fingerprint) = fingerprint else {
        return;
    };
    let mut evidence = json!({
        "state": state.as_str(),
        "self_test_url_host": host_of(&config.target),
        "mode": config.mode.as_str(),
        "last_attempt_at": after.last_attempt_at.map(|t| t.to_rfc3339()),
    });
    if let Some(verdict) = &after.last_verdict {
        evidence["verdict"] = json!(verdict);
    }
    if let Some(error) = &after.last_error {
        evidence["error"] = json!(error);
    }
    if recovered {
        evidence["recovered_at"] = json!(after.last_attempt_at.map(|t| t.to_rfc3339()));
    }
    let title = match state {
        SelfTestState::Failed => {
            "The terminating proxy in front of the gateway passes a client's forwarded certificate header: \
             forwarded certificates are refused and this replica is not ready"
        }
        SelfTestState::Bypassed => {
            "The forwarded-certificate self-test does not reach the gateway through the \
             authenticated proxy hop: forwarded certificates are refused"
        }
        SelfTestState::Unproven => {
            "The terminating proxy in front of the gateway did not forward the self-test's own \
             client certificate in place of a forged header (forward_client_cert_details must be \
             SANITIZE_SET, with set_current_client_cert_details): forwarded certificates are refused"
        }
        _ => {
            "The forwarded-certificate self-test cannot reach the gateway: forwarded \
              certificates are refused"
        }
    };
    for tenant in tenants {
        crate::services::assurance_inbox::raise_item(
            db,
            &tenant,
            None,
            "identity",
            crate::services::assurance_inbox::SEV_CRITICAL,
            fingerprint,
            title,
            evidence.clone(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "a1b2";

    /// The proxy the answers of these tests name.
    fn proxy_a() -> ProxyIdentity {
        ProxyIdentity {
            x5t_s256: "proxy-a".into(),
            address: "10.0.0.7".parse().unwrap(),
        }
    }

    fn rec(test: &ForwardedSelfTest, r: &Round, own: &str, at: UtcDateTime) {
        test.record(std::slice::from_ref(r), own, at);
    }

    fn answer(
        verdict: &str,
        listener: &str,
        hop: &str,
        hashes: &[&str],
    ) -> Result<CanaryAnswer, String> {
        Ok(CanaryAnswer {
            verdict: verdict.into(),
            listener: listener.into(),
            hop: hop.into(),
            hashes: hashes.iter().map(|h| h.to_string()).collect(),
            proxy: (listener == "proxy").then(proxy_a),
        })
    }

    fn round(presented: Result<CanaryAnswer, String>, bare: Result<CanaryAnswer, String>) -> Round {
        Round { presented, bare }
    }

    /// A sanitising Envoy (SANITIZE_SET): the certificate request arrives
    /// with exactly the self-test's own certificate, the bare one with
    /// nothing or refused.
    fn sanitising() -> Round {
        round(
            answer("replaced", "proxy", "authenticated", &[OURS]),
            answer("absent", "proxy", "authenticated", &[]),
        )
    }

    #[test]
    fn each_round_gives_its_state() {
        use SelfTestState::*;
        assert_eq!(judge(&sanitising(), OURS), Passed);
        assert_eq!(judge(&sanitising(), &OURS.to_uppercase()), Passed);
        // A proxy that requires client certificates refuses the bare request.
        let refused_bare = round(
            answer("replaced", "proxy", "authenticated", &[OURS]),
            Err("connect".into()),
        );
        assert_eq!(judge(&refused_bare, OURS), Passed);
        // FORWARD_ONLY: a mutual-TLS client's own header passes untouched.
        let forward_only = round(
            answer("intact", "proxy", "authenticated", &["c0ffee"]),
            answer("absent", "proxy", "authenticated", &[]),
        );
        assert_eq!(judge(&forward_only, OURS), Failed);
        // ALWAYS_FORWARD_ONLY on a connection without a certificate.
        let always = round(
            answer("replaced", "proxy", "authenticated", &[OURS]),
            answer("intact", "proxy", "authenticated", &["c0ffee"]),
        );
        assert_eq!(judge(&always, OURS), Failed);
        // SANITIZE: the forged header removed, nothing set.
        let sanitize_only = round(
            answer("absent", "proxy", "authenticated", &[]),
            answer("absent", "proxy", "authenticated", &[]),
        );
        assert_eq!(judge(&sanitize_only, OURS), Unproven);
        // Another certificate, or ours beside another element.
        for hashes in [&["beef"][..], &[OURS, "beef"][..]] {
            let r = round(
                answer("replaced", "proxy", "authenticated", hashes),
                Err("connect".into()),
            );
            assert_eq!(judge(&r, OURS), Unproven, "{hashes:?}");
        }
        // Off the pinned hop, on either request.
        let bypassing = round(
            answer("replaced", "plain", "unauthenticated", &[OURS]),
            Err("connect".into()),
        );
        assert_eq!(judge(&bypassing, OURS), Bypassed);
        let bare_bypassing = round(
            answer("replaced", "proxy", "authenticated", &[OURS]),
            answer("absent", "plain", "unauthenticated", &[]),
        );
        assert_eq!(judge(&bare_bypassing, OURS), Bypassed);
        // The certificate request unanswered, or answered with nonsense.
        assert_eq!(
            judge(&round(Err("connect".into()), Err("connect".into())), OURS),
            Unreachable
        );
        assert_eq!(
            judge(
                &round(
                    answer("what", "proxy", "authenticated", &[]),
                    Err("x".into())
                ),
                OURS
            ),
            Unreachable
        );
    }

    #[test]
    fn only_a_pass_honours_and_the_failures_count() {
        let test = ForwardedSelfTest::new(
            ForwardedClientCert::Envoy,
            Some("https://proxy.internal:8445"),
        );
        let now = UtcDateTime::now();
        assert_eq!(test.state(), SelfTestState::NotRun);
        assert!(!test.honours(&proxy_a(), now));
        assert_eq!(test.status().target_host.as_deref(), Some("proxy.internal"));
        let down = round(Err("connect".into()), Err("connect".into()));
        rec(&test, &down, OURS, now);
        rec(&test, &down, OURS, now);
        assert_eq!(test.status().consecutive_failures, 2);
        assert!(
            !test.honours(&proxy_a(), now),
            "unreachable before any pass proves nothing"
        );
        rec(&test, &sanitising(), OURS, now);
        assert!(test.honours(&proxy_a(), now));
        assert_eq!(test.status().consecutive_failures, 0);
        rec(
            &test,
            &round(
                answer("intact", "proxy", "authenticated", &[]),
                Err("x".into()),
            ),
            OURS,
            now,
        );
        assert_eq!(test.state(), SelfTestState::Failed);
        assert!(!test.honours(&proxy_a(), now));
        let off = ForwardedSelfTest::new(ForwardedClientCert::Off, None);
        assert_eq!(off.state(), SelfTestState::NotApplicable);
        assert!(!off.honours_any(now));
    }

    /// R2-rv3-3: a round that cannot see (`unreachable`) does not revoke a
    /// recent pass: it keeps vouching until it is PROOF_VALIDITY old, and
    /// a negative proof revokes it at once, whatever comes after it.
    #[test]
    fn unreachable_keeps_a_recent_pass_for_its_validity_only() {
        let test = ForwardedSelfTest::new(ForwardedClientCert::Envoy, None);
        let t0 = UtcDateTime::now();
        let validity = SignedDuration::try_from(PROOF_VALIDITY).unwrap();
        let second = SignedDuration::from_secs(1);
        rec(&test, &sanitising(), OURS, t0);
        let down = round(Err("status 429".into()), Err("status 429".into()));
        rec(&test, &down, OURS, t0 + SignedDuration::from_secs(30));
        assert_eq!(test.state(), SelfTestState::Unreachable);
        assert!(test.honours(&proxy_a(), t0 + SignedDuration::from_secs(30)));
        assert!(test.honours(&proxy_a(), t0 + validity - second));
        assert!(
            !test.honours(&proxy_a(), t0 + validity),
            "a pass vouches for PROOF_VALIDITY only"
        );
        // A pass renews it.
        let t1 = t0 + validity;
        rec(&test, &sanitising(), OURS, t1);
        assert!(test.honours(&proxy_a(), t1));
        // A negative proof revokes it at once, and a later unreachable
        // round does not bring it back.
        let unproven = round(
            answer("absent", "proxy", "authenticated", &[]),
            Err("connect".into()),
        );
        rec(&test, &unproven, OURS, t1 + second);
        assert!(!test.honours(&proxy_a(), t1 + second));
        rec(&test, &down, OURS, t1 + second * 2);
        assert!(!test.honours(&proxy_a(), t1 + second * 2));
        let detail = test.status().detail(t1 + second * 2);
        assert_eq!(detail["honoured"], false);
        assert!(detail["honoured_until"].is_null());
    }

    /// The canary route's answer of an older shape (no `hashes`) reads as
    /// forwarding nothing: never as the self-test's own certificate.
    #[test]
    fn an_answer_without_hashes_proves_nothing() {
        let a: CanaryAnswer = serde_json::from_str(
            r#"{"verdict":"replaced","listener":"proxy","hop":"authenticated"}"#,
        )
        .expect("answer");
        assert!(a.hashes.is_empty());
        assert_eq!(
            judge(&round(Ok(a), Err("x".into())), OURS),
            SelfTestState::Unproven
        );
    }

    /// R2-rv3-5: a pass vouches only for the pinned proxy that carried it,
    /// never for another pin, replica or listener; a pass that cannot name
    /// its proxy proves nothing; a negative proof revokes every proxy.
    #[test]
    fn a_pass_vouches_only_for_the_proxy_that_carried_it() {
        let test = ForwardedSelfTest::new(ForwardedClientCert::Envoy, None);
        let now = UtcDateTime::now();
        let proxy_b = ProxyIdentity {
            x5t_s256: "proxy-b".into(),
            address: "10.0.0.8".parse().unwrap(),
        };
        let same_cert_elsewhere = ProxyIdentity {
            x5t_s256: "proxy-a".into(),
            address: "10.0.0.9".parse().unwrap(),
        };
        rec(&test, &sanitising(), OURS, now);
        assert!(test.honours(&proxy_a(), now));
        assert!(!test.honours(&proxy_b, now));
        assert!(!test.honours(&same_cert_elsewhere, now));
        assert!(test.honours_any(now));

        // Seen unproven: the next round looks for it with extra requests.
        test.note_unproven(proxy_b.clone(), now);
        assert_eq!(test.status().unproven_proxies(now), vec![proxy_b.clone()]);
        assert_eq!(test.attempts_due(now), 3);
        let through_b = round(
            Ok(CanaryAnswer {
                proxy: Some(proxy_b.clone()),
                ..sanitising().presented.unwrap()
            }),
            Err("connect".into()),
        );
        test.record(&[sanitising(), through_b], OURS, now);
        assert!(test.honours(&proxy_b, now));
        assert!(test.status().unproven_proxies(now).is_empty());
        assert_eq!(test.attempts_due(now), 1);
        assert_eq!(test.status().detail(now)["proven_proxies"], 2);

        // One request of a round that proves nothing for its proxy makes the
        // round's state, and a negative one revokes every proxy.
        let unproven = round(
            answer("absent", "proxy", "authenticated", &[]),
            Err("connect".into()),
        );
        test.record(&[sanitising(), unproven], OURS, now);
        assert_eq!(test.state(), SelfTestState::Unproven);
        assert!(!test.honours(&proxy_a(), now));
        assert!(!test.honours(&proxy_b, now));

        // An answer that names no proxy is no pass.
        let nameless = round(
            Ok(CanaryAnswer {
                proxy: None,
                ..sanitising().presented.unwrap()
            }),
            Err("connect".into()),
        );
        assert_eq!(judge(&nameless, OURS), SelfTestState::Unproven);
    }
}

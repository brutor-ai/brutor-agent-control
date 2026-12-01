// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The forwarded-certificate canary route,
//! `GET /.well-known/brutor-forwarded-certificate-canary/{c}`: what the
//! forwarded-certificate self-test (`services::forwarded_self_test`) reads
//! back. Public (no credential, no tenant), on every listener, stateless:
//! any replica answers for any replica's attempt, since the canary is a
//! function of `{c}`.
//!
//! `200 {"verdict": "intact"|"replaced"|"absent", "listener": "plain"|"mtls"|"proxy",
//! "hop": "authenticated"|"unauthenticated", "hashes": [..]}`: `intact` is a
//! forwarded field that still carries the canary's `Hash` (anywhere, in any
//! element), `replaced` a field present without it, `absent` none; `hashes`
//! the `Hash` of every forwarded element (at most eight, lower case), which
//! the self-test compares with its own certificate's; `hop` says whether the request
//! came over the authenticated proxy hop (the proxy listener, from an address
//! in `BRUTOR_TRUSTED_PROXIES`). A `{c}` that is not 32 bytes of base64url is
//! 404. At most [`RATE_PER_MINUTE`] requests a minute per caller address
//! (429 over it): the answer is no secret, but the route is no amplifier. No
//! log line per call; a counter by verdict.
//!
//! The self-test is never counted against that limit. Its challenge carries
//! a MAC under the keyring's `forwarded-canary` key
//! (`forwarded_self_test::mint_challenge`): a request whose challenge is one
//! of this installation's, still fresh, is admitted by a budget of its own
//! ([`SELF_TEST_USES`] answers per challenge), so no number of outsider
//! addresses can fill the window table and starve the self-test into
//! `unreachable`. Its answer alone also names the pinned proxy that carried
//! it (`"proxy": {"x5t#S256", "address"}`): a pass vouches for that proxy
//! only.

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use serde_json::json;

use crate::services::SharedState;
use crate::services::trusted_proxies;
use crate::services::url_params::Path;

/// Requests a minute one caller address may make.
pub const RATE_PER_MINUTE: u32 = 60;

/// The most caller addresses whose window is remembered. Past it, expired
/// windows are dropped; while it is still full of live windows, a caller
/// with none is refused until one lapses. The table is never cleared
/// wholesale: that reset every caller's window (pre-review L6).
const MAX_REMEMBERED: usize = 10_000;

/// The window a caller is counted in: its address, an IPv6 address by its
/// /64 (one subscriber's prefix), so rotating addresses inside it is one
/// caller.
fn caller_key(caller: Option<IpAddr>) -> Option<IpAddr> {
    caller.map(|ip| match ip {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(std::net::Ipv6Addr::from(prefix))
        }
        v4 => v4,
    })
}

/// The route.
pub fn router() -> Router<SharedState> {
    Router::new().route(
        "/.well-known/brutor-forwarded-certificate-canary/{c}",
        get(canary),
    )
}

/// The 32 challenge bytes of a path segment: base64url without padding,
/// canonical, exactly 32 bytes. Never panics.
pub fn challenge_of(segment: &str) -> Option<[u8; 32]> {
    if segment.len() != 43
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(segment).ok()?;
    bytes.try_into().ok()
}

/// How many answers one self-test challenge gets: the self-test sends each
/// once; a replay of a challenge seen on the path earns no more.
pub const SELF_TEST_USES: u8 = 2;

/// The most self-test challenges remembered. Only this installation's
/// replicas make them (two to ten a round per replica), so the table is
/// never near full; past it, expired challenges are dropped, and while it
/// is still full a challenge is refused.
const MAX_SELF_TEST_CHALLENGES: usize = 4_096;

/// What a request is admitted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CanaryCaller {
    /// An outsider: the per-address limit.
    Caller(Option<IpAddr>),
    /// The self-test: its challenge's own budget (the challenge's first 16
    /// bytes, its time and random part, name it).
    SelfTest([u8; 16]),
}

/// Whether a request is admitted.
fn admitted(caller_kind: CanaryCaller, now: Instant) -> bool {
    static WINDOWS: OnceLock<DashMap<Option<IpAddr>, (Instant, u32)>> = OnceLock::new();
    static CHALLENGES: OnceLock<DashMap<[u8; 16], (Instant, u8)>> = OnceLock::new();
    admit(
        WINDOWS.get_or_init(DashMap::new),
        CHALLENGES.get_or_init(DashMap::new),
        caller_kind,
        now,
    )
}

fn admit(
    windows: &DashMap<Option<IpAddr>, (Instant, u32)>,
    challenges: &DashMap<[u8; 16], (Instant, u8)>,
    caller_kind: CanaryCaller,
    now: Instant,
) -> bool {
    match caller_kind {
        CanaryCaller::Caller(caller) => admitted_in(windows, caller, now),
        CanaryCaller::SelfTest(id) => self_test_admitted_in(challenges, id, now),
    }
}

/// Whether the self-test's challenge `id` is admitted: at most
/// [`SELF_TEST_USES`] answers per challenge, in a table of its own.
fn self_test_admitted_in(
    challenges: &DashMap<[u8; 16], (Instant, u8)>,
    id: [u8; 16],
    now: Instant,
) -> bool {
    let remembered = crate::services::forwarded_self_test::CHALLENGE_LIFETIME
        + 2 * crate::services::forwarded_self_test::CHALLENGE_SKEW;
    if challenges.len() >= MAX_SELF_TEST_CHALLENGES && !challenges.contains_key(&id) {
        challenges.retain(|_, (seen, _)| now.duration_since(*seen) < remembered);
        if challenges.len() >= MAX_SELF_TEST_CHALLENGES {
            return false;
        }
    }
    let mut entry = challenges.entry(id).or_insert((now, 0));
    if entry.1 >= SELF_TEST_USES {
        return false;
    }
    entry.1 += 1;
    true
}

fn admitted_in(
    windows: &DashMap<Option<IpAddr>, (Instant, u32)>,
    caller: Option<IpAddr>,
    now: Instant,
) -> bool {
    let caller = caller_key(caller);
    let window = Duration::from_secs(60);
    if windows.len() >= MAX_REMEMBERED && !windows.contains_key(&caller) {
        windows.retain(|_, (started, _)| now.duration_since(*started) < window);
        if windows.len() >= MAX_REMEMBERED {
            return false;
        }
    }
    let mut entry = windows.entry(caller).or_insert((now, 0));
    let (started, count) = *entry;
    if now.duration_since(started) >= window {
        *entry = (now, 1);
        return true;
    }
    if count >= RATE_PER_MINUTE {
        return false;
    }
    entry.1 = count + 1;
    true
}

async fn canary(
    State(state): State<SharedState>,
    caller: crate::routes::request::Caller,
    Path(segment): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(challenge) = challenge_of(&segment) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let address = caller.ip().and_then(|ip| ip.parse::<IpAddr>().ok());
    let ours = crate::services::forwarded_self_test::is_self_test_challenge(
        &state.encryption,
        &challenge,
        brutor_time::UtcDateTime::now().unix_seconds(),
    );
    let caller_kind = if ours {
        let mut id = [0u8; 16];
        id.copy_from_slice(&challenge[..16]);
        CanaryCaller::SelfTest(id)
    } else {
        CanaryCaller::Caller(address)
    };
    if !admitted(caller_kind, Instant::now()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let verdict = trusted_proxies::canary_verdict(&headers, &challenge);
    let hop = caller.forwarding_hop();
    // The hop as authentication judges it (the same list the forwarded
    // certificate rule reads).
    let authenticated = trusted_proxies::hop_authenticated(hop, caller.pop().trusted_proxies());
    metrics::counter!("brutor_forwarded_canary_requests_total", "verdict" => verdict.as_str())
        .increment(1);
    let mut answer = json!({
        "verdict": verdict.as_str(),
        "listener": caller.listener().as_str(),
        "hop": if authenticated { "authenticated" } else { "unauthenticated" },
        "hashes": trusted_proxies::xfcc_hashes(&headers),
    });
    // The self-test proves each pinned proxy on its own: its own challenge
    // is told which proxy carried it (nobody else's is).
    if ours && let Some(hop) = caller.proxy_hop() {
        answer["proxy"] = json!(crate::services::forwarded_self_test::ProxyIdentity::of(hop));
    }
    (StatusCode::OK, Json(answer)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_32_byte_challenge_is_one() {
        let c = URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert_eq!(challenge_of(&c), Some([7u8; 32]));
        assert!(challenge_of(&URL_SAFE_NO_PAD.encode([7u8; 31])).is_none());
        assert!(challenge_of("").is_none());
        assert!(challenge_of(&format!("{c}=")).is_none());
        assert!(challenge_of(&c.replace('A', "+")).is_none() || !c.contains('A'));
    }

    #[test]
    fn the_limit_admits_sixty_a_minute_per_address() {
        let now = Instant::now();
        let ip: Option<IpAddr> = Some("192.0.2.77".parse().unwrap());
        for _ in 0..RATE_PER_MINUTE {
            assert!(admitted(CanaryCaller::Caller(ip), now));
        }
        assert!(!admitted(CanaryCaller::Caller(ip), now));
        assert!(admitted(
            CanaryCaller::Caller(Some("192.0.2.78".parse().unwrap())),
            now
        ));
        assert!(admitted(
            CanaryCaller::Caller(ip),
            now + Duration::from_secs(61)
        ));
    }

    /// A full table drops expired windows only: a caller over its limit is
    /// not given a fresh window by thousands of other addresses, and an IPv6
    /// caller rotating inside its /64 is one caller (pre-review L6).
    #[test]
    fn many_callers_reset_nobodys_window() {
        let windows = DashMap::new();
        let now = Instant::now();
        let abuser: Option<IpAddr> = Some("2001:db8:1:2::1".parse().unwrap());
        for _ in 0..RATE_PER_MINUTE {
            assert!(admitted_in(&windows, abuser, now));
        }
        assert!(!admitted_in(&windows, abuser, now));
        // Another address in the same /64 is the same caller.
        assert!(!admitted_in(
            &windows,
            Some("2001:db8:1:2::ffff".parse().unwrap()),
            now
        ));
        for i in 0..(MAX_REMEMBERED as u32 + 10) {
            let other = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            let _ = admitted_in(&windows, Some(other), now);
        }
        assert!(windows.len() <= MAX_REMEMBERED);
        assert!(
            !admitted_in(&windows, abuser, now),
            "the abuser's window survived"
        );
        // Once windows lapse, they make room.
        let later = now + Duration::from_secs(61);
        assert!(admitted_in(
            &windows,
            Some("192.0.2.200".parse().unwrap()),
            later
        ));
        assert!(admitted_in(&windows, abuser, later));
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;
        proptest! {
            #[test]
            fn the_path_parser_takes_any_input(s in "\\PC{0,120}") {
                let _ = challenge_of(&s);
            }
        }
    }

    /// R2-rv3-3: thousands of outsider addresses (one /64 each, or IPv4)
    /// filled the window table, after which every caller with no window,
    /// the self-test's included, was refused: the self-test went
    /// `unreachable` and forwarded certificates were refused for as long as
    /// the traffic lasted. The self-test's challenge has a budget of its
    /// own that no outsider can reach.
    #[test]
    fn a_full_table_never_refuses_the_self_test() {
        let windows = DashMap::new();
        let challenges = DashMap::new();
        let now = Instant::now();
        for i in 0..(MAX_REMEMBERED as u128 + 10) {
            let outsider = IpAddr::V6(std::net::Ipv6Addr::from(
                (0x2001_0db8_u128 << 96) | (i << 64),
            ));
            let _ = admit(
                &windows,
                &challenges,
                CanaryCaller::Caller(Some(outsider)),
                now,
            );
        }
        let newcomer: Option<IpAddr> = Some("198.51.100.9".parse().unwrap());
        assert!(
            !admit(&windows, &challenges, CanaryCaller::Caller(newcomer), now),
            "the public limit still holds for outsiders"
        );
        let challenge = [7u8; 16];
        for _ in 0..SELF_TEST_USES {
            assert!(admit(
                &windows,
                &challenges,
                CanaryCaller::SelfTest(challenge),
                now
            ));
        }
        assert!(
            !admit(
                &windows,
                &challenges,
                CanaryCaller::SelfTest(challenge),
                now
            ),
            "a replayed challenge earns no more answers"
        );
        assert!(admit(
            &windows,
            &challenges,
            CanaryCaller::SelfTest([8u8; 16]),
            now
        ));
    }

    /// Only this installation's fresh challenge is the self-test's: another
    /// installation's, a tampered one, a random one or a stale one is an
    /// outsider's.
    #[test]
    fn only_a_fresh_challenge_of_this_installation_is_the_self_tests() {
        use crate::services::encryption::EncryptionService;
        use crate::services::forwarded_self_test::{
            CHALLENGE_LIFETIME, CHALLENGE_SKEW, is_self_test_challenge, mint_challenge,
        };
        let ours = EncryptionService::new("forwarded-canary-test-master-0123456789abcdef");
        let theirs = EncryptionService::new("another-installation-master-0123456789abcdef");
        let now = 1_800_000_000_i64;
        let c = mint_challenge(&ours, now).expect("a challenge");
        assert!(is_self_test_challenge(&ours, &c, now));
        let lifetime = CHALLENGE_LIFETIME.as_secs() as i64;
        let skew = CHALLENGE_SKEW.as_secs() as i64;
        assert!(is_self_test_challenge(&ours, &c, now + lifetime + skew));
        assert!(!is_self_test_challenge(
            &ours,
            &c,
            now + lifetime + skew + 1
        ));
        assert!(is_self_test_challenge(&ours, &c, now - skew));
        assert!(!is_self_test_challenge(&ours, &c, now - skew - 1));
        assert!(!is_self_test_challenge(&theirs, &c, now));
        for at in [0, 9, 20, 31] {
            let mut tampered = c;
            tampered[at] ^= 1;
            assert!(!is_self_test_challenge(&ours, &tampered, now), "{at}");
        }
        assert!(!is_self_test_challenge(&ours, &[7u8; 32], now));
        assert_ne!(c, mint_challenge(&ours, now).expect("another"));
        // A challenge is still a canary path segment.
        assert_eq!(challenge_of(&URL_SAFE_NO_PAD.encode(c)), Some(c));
    }
}

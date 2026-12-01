// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Carried continuity: a virtual server's call joins its run as it came
//!
//! A virtual MCP server delegates each call over the loopback to its
//! member's route (`/v1/proxy/mcp/{upstream}`) with the run's delegation
//! chain, so the member's steps join the run the virtual server resolved.
//! A verified chain is the strongest proof of a run (it passes run
//! continuity `required_for_protected` and `required`), but the chain the
//! virtual server forwards proves only that the *gateway* forwarded the
//! call, not that the *caller* presented a handle or a chain. Read as a
//! chain, a call that presented nothing (or a run id of its own) became a
//! verified continuation by passing through a virtual server: a protected
//! action ran without the proof its AI System asks for, a handle's AI
//! System was no longer checked, and the rows the run-continuity floor
//! counts read `verified`.
//!
//! The same holds for the platform's self-calls made for a step (the
//! semantic-policy judge's chat call, the semantic cache's and the Knowledge
//! Base's embedding calls, `routes::llm_helpers::self_call_headers`): each
//! carries a signed child of the step's chain, which proves only that the
//! gateway made the call.
//!
//! The gateway therefore sends, beside the chain, how the caller's own
//! request joined the run ([`HEADER`]): its `trace_continuity`, its depth
//! source and, for a handle, the handle's AI System, MACed with the tenant's
//! key of its own keyring purpose ([`brutor_keyring::Purpose::CarriedContinuity`])
//! and bound to that chain (its root, parent, depth and principals), to the
//! caller's principal and to a short expiry. The receiving route then
//! resolves the step as the sending one resolved it
//! ([`crate::services::run_identity`]). A carried value that does not verify
//! is a spoofed chain (fail closed: a new root, `sig_failed`); a sender that
//! has no key sends no chain ([`header`]).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use brutor_keyring::{DerivedKey, Purpose};

use crate::services::a2a_delegation::TraceContinuity;
use crate::services::encryption::EncryptionService;
use crate::services::run_identity::DepthSource;

type HmacSha256 = Hmac<Sha256>;

/// The request header a virtual server's delegated call carries.
pub const HEADER: &str = "x-brutor-carried-continuity";

/// How long a carried value is good for: the loopback hop only (the
/// keyring keeps a version that made one at least this long, plus skew).
pub const TTL_SECS: i64 = brutor_keyring::CARRIED_CONTINUITY_LIFETIME_SECS;

/// The keyring purpose of the MAC key. The only place it is named.
const PURPOSE: Purpose = Purpose::CarriedContinuity;
/// What the key is derived for, before the tenant id.
const KEY_CONTEXT_PREFIX: &[u8] = b"brutor-carried-continuity-v1\0";

const VERSION: &str = "v1";
const DOMAIN: &[u8] = b"brutor-carried-continuity-v1";

/// How the caller's own request joined its run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    pub trace_continuity: TraceContinuity,
    pub depth_source: DepthSource,
    /// The AI System of the handle the caller presented.
    pub handle_ai_system_id: Option<String>,
    /// How the run was opened (`run_identity::opened_by`).
    pub opened_by: String,
}

fn trace_of(value: &str) -> Option<TraceContinuity> {
    Some(match value {
        "minted" => TraceContinuity::Minted,
        "verified" => TraceContinuity::Verified,
        "client_dropped" => TraceContinuity::ClientDropped,
        "sig_failed" => TraceContinuity::SigFailed,
        "client_asserted" => TraceContinuity::ClientAsserted,
        "handle" => TraceContinuity::Handle,
        _ => return None,
    })
}

fn source_of(value: &str) -> Option<DepthSource> {
    Some(match value {
        "chain" => DepthSource::Chain,
        "handle" => DepthSource::Handle,
        "floor" => DepthSource::Floor,
        "root" => DepthSource::Root,
        _ => return None,
    })
}

fn key_context(tenant_id: &str) -> Vec<u8> {
    let mut context = KEY_CONTEXT_PREFIX.to_vec();
    context.extend_from_slice(tenant_id.as_bytes());
    context
}

/// The tenant's key a carried value is made with now: the keyring's
/// encrypting version.
pub fn signing_key(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<DerivedKey, crate::services::encryption::EncryptionError> {
    encryption.derive(PURPOSE, &key_context(tenant_id))
}

/// The tenant's keys a carried value is checked with: every keyring version
/// that still decrypts (the encrypting one first), so a rotation within a
/// value's minute refuses nothing.
pub fn verifying_keys(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<Vec<DerivedKey>, crate::services::encryption::EncryptionError> {
    encryption.derive_all(PURPOSE, &key_context(tenant_id))
}

/// The header value for `carried` beside the chain whose signature header value is `chain_sig`
/// (the chain the delegated call presents) of the caller `principal_ref` in `tenant_id`, made now
/// with the tenant's key. `None` when the keyring gives no key: the sender
/// then sends no chain, since a chain without its carried value would read
/// as a verified chain (fail closed).
pub fn header(
    encryption: &EncryptionService,
    tenant_id: &str,
    chain_sig: &str,
    principal_ref: Option<&str>,
    carried: &Carried,
) -> Option<String> {
    match signing_key(encryption, tenant_id) {
        Ok(key) => Some(sign(
            &key.key.expose()[..],
            chain_sig,
            principal_ref,
            carried,
            crate::services::run_identity::now_secs(),
        )),
        Err(e) => {
            tracing::error!(
                tenant_id,
                error = %e,
                "no carried-continuity key: the delegated call carries no chain"
            );
            None
        }
    }
}

/// [`verify`] under any of `keys` ([`verifying_keys`]).
pub fn verify_any(
    keys: &[DerivedKey],
    chain_sig: &str,
    principal_ref: Option<&str>,
    value: &str,
    now: i64,
) -> Option<Carried> {
    keys.iter()
        .find_map(|k| verify(&k.key.expose()[..], chain_sig, principal_ref, value, now))
}

fn mac(key: &[u8], chain_sig: &str, principal_ref: Option<&str>, fields: &[&str]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    let mut part = |bytes: &[u8]| {
        mac.update(&(bytes.len() as u64).to_be_bytes());
        mac.update(bytes);
    };
    part(DOMAIN);
    part(principal_ref.unwrap_or("").as_bytes());
    // Bound to the chain as signed and presented: its root, parent, depth,
    // principals, presenter and expiry, through the chain's own signature
    // header value (`a2a_delegation::DelegationChain::sign`, format v3).
    part(chain_sig.as_bytes());
    for field in fields {
        part(field.as_bytes());
    }
    mac
}

/// The header value carrying `carried` beside `chain` (the chain the
/// delegated call presents), for the caller `principal_ref`, at `now`.
pub fn sign(
    key: &[u8],
    chain_sig: &str,
    principal_ref: Option<&str>,
    carried: &Carried,
    now: i64,
) -> String {
    let exp = (now + TTL_SECS).to_string();
    let sys = URL_SAFE_NO_PAD.encode(carried.handle_ai_system_id.as_deref().unwrap_or(""));
    let by = URL_SAFE_NO_PAD.encode(&carried.opened_by);
    let fields = [
        VERSION,
        carried.trace_continuity.as_str(),
        carried.depth_source.as_str(),
        sys.as_str(),
        by.as_str(),
        exp.as_str(),
    ];
    let tag = mac(key, chain_sig, principal_ref, &fields)
        .finalize()
        .into_bytes();
    format!("{}.{}", fields.join("."), URL_SAFE_NO_PAD.encode(tag))
}

/// The continuity `value` carries for `chain` (verified already) and the
/// caller `principal_ref` at `now`; `None` when it does not verify, names
/// another chain or principal, or has expired.
pub fn verify(
    key: &[u8],
    chain_sig: &str,
    principal_ref: Option<&str>,
    value: &str,
    now: i64,
) -> Option<Carried> {
    let parts: Vec<&str> = value.split('.').collect();
    let [version, trace, source, sys, by, exp, tag] = parts.as_slice() else {
        return None;
    };
    if *version != VERSION {
        return None;
    }
    let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
    mac(
        key,
        chain_sig,
        principal_ref,
        &[version, trace, source, sys, by, exp],
    )
    .verify_slice(&tag)
    .ok()?;
    let exp: i64 = exp.parse().ok()?;
    if now >= exp || exp - now > TTL_SECS {
        return None;
    }
    let text = |v: &str| String::from_utf8(URL_SAFE_NO_PAD.decode(v).ok()?).ok();
    let sys = text(sys)?;
    let opened_by = text(by)?;
    Some(Carried {
        trace_continuity: trace_of(trace)?,
        depth_source: source_of(source)?,
        handle_ai_system_id: Some(sys).filter(|s| !s.is_empty()),
        opened_by,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ulid::Ulid;

    const KEY: &[u8] = b"tenant-carried-continuity-key";
    const NOW: i64 = 1_800_000_000;

    /// The signature header value of a fresh chain issued for a caller.
    fn chain() -> String {
        crate::services::a2a_delegation::CallChain::root(Ulid::new()).sign(
            &derived("kr-chain", 9),
            &crate::services::a2a_delegation::Issue::at(Some("api_key:k"), NOW),
        )
    }

    fn handle() -> Carried {
        Carried {
            trace_continuity: TraceContinuity::Handle,
            depth_source: DepthSource::Handle,
            handle_ai_system_id: Some("sys-a".into()),
            opened_by: "api".into(),
        }
    }

    #[test]
    fn a_carried_value_reads_back_for_its_chain_and_principal() {
        let c = chain();
        let v = sign(KEY, &c, Some("api_key:k"), &handle(), NOW);
        assert_eq!(verify(KEY, &c, Some("api_key:k"), &v, NOW), Some(handle()));
        let minted = Carried {
            trace_continuity: TraceContinuity::Minted,
            depth_source: DepthSource::Root,
            handle_ai_system_id: None,
            opened_by: "first_call".into(),
        };
        let v = sign(KEY, &c, None, &minted, NOW);
        assert_eq!(verify(KEY, &c, None, &v, NOW + TTL_SECS - 1), Some(minted));
    }

    #[test]
    fn a_carried_value_is_nothing_for_another_chain_principal_key_or_time() {
        let c = chain();
        let v = sign(KEY, &c, Some("api_key:k"), &handle(), NOW);
        assert_eq!(verify(KEY, &chain(), Some("api_key:k"), &v, NOW), None);
        assert_eq!(verify(KEY, &c, Some("api_key:other"), &v, NOW), None);
        assert_eq!(verify(KEY, &c, None, &v, NOW), None);
        assert_eq!(verify(b"another key", &c, Some("api_key:k"), &v, NOW), None);
        assert_eq!(verify(KEY, &c, Some("api_key:k"), &v, NOW + TTL_SECS), None);
        assert_eq!(verify(KEY, &c, Some("api_key:k"), &v, NOW - 1), None);
    }

    fn derived(kid: &str, byte: u8) -> DerivedKey {
        DerivedKey {
            kid: kid.into(),
            key: brutor_keyring::SecretKey::from_bytes([byte; 32]),
        }
    }

    #[test]
    fn a_carried_value_verifies_under_any_decrypting_version_and_no_other() {
        let c = chain();
        let (old, new) = (derived("kr-old", 1), derived("kr-new", 2));
        let v = sign(&old.key.expose()[..], &c, Some("p"), &handle(), NOW);
        let keys = [new.clone(), old];
        assert_eq!(verify_any(&keys, &c, Some("p"), &v, NOW), Some(handle()));
        assert_eq!(verify_any(&keys[..1], &c, Some("p"), &v, NOW), None);
        assert_eq!(verify_any(&[], &c, Some("p"), &v, NOW), None);
    }

    #[test]
    fn the_key_is_the_tenants_own_of_its_own_purpose() {
        let enc = EncryptionService::new("carried-continuity-test-master-secret-0123456789");
        let a = signing_key(&enc, "tenant-a").expect("a key");
        let b = signing_key(&enc, "tenant-b").expect("a key");
        assert_ne!(a.key.expose(), b.key.expose(), "one key for two tenants");
        let chain_key = enc
            .derive(Purpose::CallChain, &key_context("tenant-a"))
            .expect("a key");
        assert_ne!(a.key.expose(), chain_key.key.expose());
        let all = verifying_keys(&enc, "tenant-a").expect("the keys");
        assert_eq!(all.first().map(|k| k.key.expose()), Some(a.key.expose()));

        let c = chain();
        let v = header(&enc, "tenant-a", &c, Some("p"), &handle()).expect("a value");
        let now = crate::services::run_identity::now_secs();
        assert_eq!(verify_any(&all, &c, Some("p"), &v, now), Some(handle()));
        let other = verifying_keys(&enc, "tenant-b").expect("the keys");
        assert_eq!(verify_any(&other, &c, Some("p"), &v, now), None);
    }

    #[test]
    fn an_altered_carried_value_does_not_verify() {
        let c = chain();
        let v = sign(KEY, &c, Some("p"), &handle(), NOW);
        // A caller cannot raise what it presented, nor change the AI System.
        for (from, to) in [("handle.handle", "verified.chain"), ("c3lzLWE", "c3lzLWI")] {
            let altered = v.replacen(from, to, 1);
            assert_ne!(altered, v);
            assert_eq!(verify(KEY, &c, Some("p"), &altered, NOW), None, "{altered}");
        }
        assert_eq!(verify(KEY, &c, Some("p"), "", NOW), None);
        assert_eq!(verify(KEY, &c, Some("p"), &format!("{v}.x"), NOW), None);
        assert_eq!(
            verify(KEY, &c, Some("p"), &v.replacen("v1", "v2", 1), NOW),
            None
        );
    }

    #[test]
    fn a_carried_value_is_bound_to_the_chain_as_issued() {
        // The same chain issued for another principal, for nobody, or until
        // another time is another signature: the carried value does not
        // move to it.
        use crate::services::a2a_delegation::{CallChain, Issue};
        let c = CallChain::root(Ulid::new());
        let sig = c.sign(&derived("kr-chain", 9), &Issue::at(Some("api_key:k"), NOW));
        let v = sign(KEY, &sig, Some("api_key:k"), &handle(), NOW);
        assert_eq!(
            verify(KEY, &sig, Some("api_key:k"), &v, NOW),
            Some(handle())
        );
        for other in [
            c.sign(
                &derived("kr-chain", 9),
                &Issue::at(Some("agent:upstream"), NOW),
            ),
            c.sign(&derived("kr-chain", 9), &Issue::at(None, NOW)),
            c.sign(
                &derived("kr-chain", 9),
                &Issue::at(Some("api_key:k"), NOW + 1),
            ),
        ] {
            assert_ne!(other, sig);
            assert_eq!(verify(KEY, &other, Some("api_key:k"), &v, NOW), None);
        }
    }
}

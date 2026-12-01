// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Carried possession: a DPoP-bound call through a virtual MCP server
//!
//! A virtual MCP server delegates each call over the loopback to its
//! member's route (`/v1/proxy/mcp/{member}`), which authenticates the
//! caller's credential again. A DPoP-bound Brutor token needs a proof on
//! every request, but the client's proof is bound to the virtual route (its
//! `htu` and `htm`) and its `jti` is spent there. The client's proof is
//! therefore **never** forwarded: presented at a member it names a URL it
//! was not made for, and accepting it would make a captured proof of the
//! virtual server good at every member directly.
//!
//! Instead the virtual route, having verified the client's proof in full
//! (`services::dpop`, checks 1 to 13), proves to each member that it did:
//! a record ([`HEADER`]) MACed with the tenant's key and bound to
//!
//! - the member server (the route that may accept it), which must be a
//!   member of
//! - the virtual server that verified the proof,
//! - the HTTP method of the member call,
//! - the access token (`ath`, its hash) and the key the token is bound to
//!   (`jkt`, the token's `cnf.jkt`, which the proof's key matched),
//! - the token's agent,
//! - a 128-bit record id, single use in the DPoP replay cache, and
//! - a 30 s expiry.
//!
//! The member accepts a record in place of a proof only on its own route,
//! with its method, for the token whose hash, binding and subject it names,
//! when it is a member of the enabled virtual server the record names, once
//! ([`verify`], then [`is_member`], then the replay write last). Nothing else changes: the call
//! is a DPoP form with possession, judged by the agent's credential binding
//! and identity policy as a direct DPoP call is. A gateway that has no key
//! sends no record, and the member refuses the call (fail closed).
//!
//! The key is the keyring purpose of carried continuity (the other value the
//! gateway makes and checks for one hop of its own delegated call), under a
//! context of its own: the record's lifetime is within that purpose's
//! registered overlap, so a rotation within a record's life refuses nothing.
//! Nothing here logs a record, a token or a key.
//!
//! ## Method `mtls`: a certificate through a virtual server
//!
//! The loopback carries no certificate either. A bearer token on an mTLS
//! connection, and a client certificate alone, are carried by a record of
//! the method `mtls` ([`certificate_header`]): the virtual route verified
//! the certificate in full (and the bearer's agent against it), and the
//! record binds, beside the member, the virtual server, the method of the
//! member call, the agent and the single-use id, the leaf's `x5t#S256`,
//! the hash of the presented bearer (empty for a certificate alone) and the
//! identity the verification established (SPIFFE ID, trust domain, the
//! tenant's provider, validity, source). The member checks it
//! ([`verify_certificate`]), checks again what can change without a chain
//! (`PopServices::check_carried_certificate`: the provider, its bundle, the
//! deny list, the validity), the agent the SPIFFE ID names, the membership
//! and, last, the replay write; the identity then stands in for a
//! presented certificate. The method is under the MAC and fixes the
//! record's shape: a `dpop` record is never read as `mtls`, nor the
//! reverse.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use brutor_keyring::{DerivedKey, Purpose};

use crate::services::encryption::EncryptionService;

type HmacSha256 = Hmac<Sha256>;

/// The request header a virtual server's delegated call of a DPoP-bound
/// token carries in place of the client's proof. Made and checked by the
/// gateway alone; never sent upstream (no `x-brutor-*` header is).
pub const HEADER: &str = "x-brutor-carried-possession";

/// How long a record is good for: the one loopback hop.
pub const TTL_SECS: i64 = 30;

/// How long a record id is kept in the replay cache: its lifetime and the
/// clock skew either way.
pub const REPLAY_TTL_SECS: u64 = (TTL_SECS as u64) + 60;

/// The keyring purpose of the MAC key. The only place it is named.
const PURPOSE: Purpose = Purpose::CarriedContinuity;
/// What the key is derived for, before the tenant id: kept apart from
/// carried continuity's own key by this context.
const KEY_CONTEXT_PREFIX: &[u8] = b"brutor-carried-possession-v1\0";
const DOMAIN: &[u8] = b"brutor-carried-possession-v1";
const VERSION: &str = "v1";
/// The possession the virtual route verified: a DPoP proof.
const METHOD_DPOP: &str = "dpop";
/// The possession the virtual route verified: a client certificate.
const METHOD_MTLS: &str = "mtls";
/// The record id's random bytes.
const RID_BYTES: usize = 16;
/// The replay key's prefix (the only place it is named).
const REPLAY_PREFIX: &str = "brutor:dpop:carried:";

// The record lives within the keyring overlap registered for its purpose.
const _: () = assert!(TTL_SECS <= brutor_keyring::CARRIED_CONTINUITY_LIFETIME_SECS);

/// What a record states: the virtual server verified a proof of the key
/// `jkt` for the token whose hash is `ath`, of agent `agent_id`, and
/// delegates the call to `member_server_id` with method `htm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    pub virtual_server_id: String,
    pub member_server_id: String,
    /// The HTTP method of the member call.
    pub htm: String,
    pub jkt: String,
    pub ath: String,
    pub agent_id: String,
    /// The record's single-use id.
    pub rid: String,
}

/// What the member sees, a record is checked against.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub tenant_id: &'a str,
    /// The member server of the route the record is presented on.
    pub member_server_id: &'a str,
    /// The request's HTTP method.
    pub method: &'a str,
    /// The access token presented with it.
    pub access_token: &'a str,
    /// That token's `cnf.jkt`.
    pub cnf_jkt: &'a str,
    /// That token's agent.
    pub agent_id: &'a str,
}

/// Why a record is refused (answered `invalid_dpop_proof`, reason
/// `dpop_carried_possession`, with the check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// More than one record, or one beside a DPoP proof.
    NotAlone,
    /// Not on a member server's route.
    Route,
    /// Not a record of this version and method, or the MAC does not verify
    /// under any of the tenant's keys.
    Signature,
    /// Expired, or made further ahead than its lifetime.
    Expired,
    /// Made for another member server.
    Member,
    /// Made for another HTTP method.
    Method,
    /// The member server is not a member of the (enabled) virtual server
    /// the record names, in this tenant.
    NotAMember,
    /// Made for another access token.
    Token,
    /// Made for another key than the token's binding.
    Key,
    /// Made for another agent than the token's.
    Agent,
    /// The record was already used.
    Replayed,
    /// The gateway has no key to check it with.
    NoKey,
    /// An `mtls` record whose certificate's SPIFFE ID is not in its trust
    /// domain, or whose validity cannot be read.
    Certificate,
}

impl Refusal {
    /// The check that refused, in the refusal's sentence.
    pub fn check(self) -> &'static str {
        match self {
            Self::NotAlone => "a request carries one carried possession and no DPoP proof",
            Self::Route => "a carried possession is accepted on a member server's route only",
            Self::Signature => "the carried possession does not verify",
            Self::Expired => "the carried possession has expired",
            Self::Member => "the carried possession was made for another member server",
            Self::Method => "the carried possession was made for another HTTP method",
            Self::NotAMember => {
                "the member server is not a member of the virtual server the carried possession \
                 names"
            }
            Self::Token => "the carried possession was made for another access token",
            Self::Key => "the carried possession names another key than the token's binding",
            Self::Agent => "the carried possession was made for another agent",
            Self::Replayed => "the carried possession was already used",
            Self::NoKey => "the gateway has no key to verify a carried possession",
            Self::Certificate => "the carried possession names a certificate it cannot be read as",
        }
    }
}

fn key_context(tenant_id: &str) -> Vec<u8> {
    let mut context = KEY_CONTEXT_PREFIX.to_vec();
    context.extend_from_slice(tenant_id.as_bytes());
    context
}

/// The tenant's key a record is made with now: the keyring's encrypting
/// version.
pub fn signing_key(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<DerivedKey, crate::services::encryption::EncryptionError> {
    encryption.derive(PURPOSE, &key_context(tenant_id))
}

/// The tenant's keys a record is checked with: every keyring version that
/// still decrypts (the encrypting one first).
pub fn verifying_keys(
    encryption: &EncryptionService,
    tenant_id: &str,
) -> Result<Vec<DerivedKey>, crate::services::encryption::EncryptionError> {
    encryption.derive_all(PURPOSE, &key_context(tenant_id))
}

/// The replay key of record `rid` in `tenant_id`.
pub fn replay_key(tenant_id: &str, rid: &str) -> String {
    format!("{REPLAY_PREFIX}{}:{tenant_id}:{rid}", tenant_id.len())
}

fn mac(key: &[u8], tenant_id: &str, fields: &[&str]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    let mut part = |bytes: &[u8]| {
        mac.update(&(bytes.len() as u64).to_be_bytes());
        mac.update(bytes);
    };
    part(DOMAIN);
    part(tenant_id.as_bytes());
    for field in fields {
        part(field.as_bytes());
    }
    mac
}

fn text(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

fn untext(value: &str) -> Option<String> {
    String::from_utf8(URL_SAFE_NO_PAD.decode(value).ok()?).ok()
}

/// A fresh record id: 128 random bits from the operating system.
pub fn new_rid() -> Option<String> {
    use rand::TryRngCore as _;
    let mut bytes = [0u8; RID_BYTES];
    rand::rngs::OsRng.try_fill_bytes(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// The header value of `carried` in `tenant_id`, made with `key` at `now`.
pub fn sign(key: &[u8], tenant_id: &str, carried: &Carried, now: i64) -> String {
    let exp = (now + TTL_SECS).to_string();
    let (htm, vs, member, agent) = (
        text(&carried.htm),
        text(&carried.virtual_server_id),
        text(&carried.member_server_id),
        text(&carried.agent_id),
    );
    let fields = [
        VERSION,
        METHOD_DPOP,
        htm.as_str(),
        vs.as_str(),
        member.as_str(),
        carried.jkt.as_str(),
        carried.ath.as_str(),
        agent.as_str(),
        carried.rid.as_str(),
        exp.as_str(),
    ];
    let tag = mac(key, tenant_id, &fields).finalize().into_bytes();
    format!("{}.{}", fields.join("."), URL_SAFE_NO_PAD.encode(tag))
}

/// A delegated member call a record is made for.
#[derive(Debug, Clone, Copy)]
pub struct Delegation<'a> {
    /// The virtual server that verified the client's proof.
    pub virtual_server_id: &'a str,
    /// The member server the call is delegated to.
    pub member_server_id: &'a str,
    /// The HTTP method of the member call.
    pub htm: &'a str,
    /// The access token, bound to (and proved with) `jkt`.
    pub access_token: &'a str,
    pub jkt: &'a str,
    /// The token's agent.
    pub agent_id: &'a str,
}

/// The record a virtual server sends with the delegated call `d` in
/// `tenant_id`, made now with the tenant's key. `None` when the keyring
/// gives no key or no random id can be drawn: no record is sent, and the
/// member refuses the call (fail closed).
pub fn header(
    encryption: &EncryptionService,
    tenant_id: &str,
    d: &Delegation<'_>,
) -> Option<String> {
    let key = match signing_key(encryption, tenant_id) {
        Ok(key) => key,
        Err(e) => {
            tracing::error!(
                tenant_id,
                error = %e,
                "no carried-possession key: the delegated DPoP call carries no possession"
            );
            return None;
        }
    };
    let rid = new_rid()?;
    Some(sign(
        &key.key.expose()[..],
        tenant_id,
        &Carried {
            virtual_server_id: d.virtual_server_id.to_string(),
            member_server_id: d.member_server_id.to_string(),
            htm: d.htm.to_string(),
            jkt: d.jkt.to_string(),
            ath: crate::services::dpop::access_token_hash(d.access_token),
            agent_id: d.agent_id.to_string(),
            rid,
        },
        brutor_time::UtcDateTime::now().unix_seconds(),
    ))
}

/// Whether `tag` is the MAC of `fields` in `tenant_id` under any of `keys`.
fn verifies(keys: &[DerivedKey], tenant_id: &str, fields: &[&str], tag: &str) -> bool {
    let Ok(tag) = URL_SAFE_NO_PAD.decode(tag) else {
        return false;
    };
    keys.iter().any(|k| {
        mac(&k.key.expose()[..], tenant_id, fields)
            .verify_slice(&tag)
            .is_ok()
    })
}

/// The expiry `exp` judged at `now`: unexpired, and made no further ahead
/// than a record's lifetime.
fn unexpired(exp: &str, now: i64) -> Result<(), Refusal> {
    let exp: i64 = exp.parse().map_err(|_| Refusal::Signature)?;
    if now >= exp || exp - now > TTL_SECS {
        return Err(Refusal::Expired);
    }
    Ok(())
}

/// The method field of a record (`dpop` or `mtls`) as presented, before
/// anything of it is verified: which checks the record is read with. A
/// value of no known shape is `None`.
pub fn method_of(value: &str) -> Option<&str> {
    let mut parts = value.split('.');
    match (parts.next(), parts.next()) {
        (Some(VERSION), Some(method)) if [METHOD_DPOP, METHOD_MTLS].contains(&method) => {
            Some(method)
        }
        _ => None,
    }
}

/// Whether `value` is, by its method field, an `mtls` record (nothing of it
/// is verified).
pub fn is_certificate_record(value: &str) -> bool {
    method_of(value) == Some(METHOD_MTLS)
}

/// The record `value` states, checked against what the member sees under
/// any of `keys` at `now`: the MAC first, then the expiry, the member, the
/// method, the token, its key and its agent. The membership
/// ([`is_member`]) and, last, the replay write ([`replay_key`]) are the
/// caller's.
pub fn verify(
    keys: &[DerivedKey],
    value: &str,
    expected: &Expected<'_>,
    now: i64,
) -> Result<Carried, Refusal> {
    let parts: Vec<&str> = value.split('.').collect();
    let [
        version,
        method,
        htm,
        vs,
        member,
        jkt,
        ath,
        agent,
        rid,
        exp,
        tag,
    ] = parts.as_slice()
    else {
        return Err(Refusal::Signature);
    };
    if *version != VERSION || *method != METHOD_DPOP {
        return Err(Refusal::Signature);
    }
    let fields = [
        *version, *method, *htm, *vs, *member, *jkt, *ath, *agent, *rid, *exp,
    ];
    if !verifies(keys, expected.tenant_id, &fields, tag) {
        return Err(Refusal::Signature);
    }
    unexpired(exp, now)?;
    let carried = Carried {
        virtual_server_id: untext(vs).ok_or(Refusal::Signature)?,
        member_server_id: untext(member).ok_or(Refusal::Signature)?,
        htm: untext(htm).ok_or(Refusal::Signature)?,
        jkt: (*jkt).to_string(),
        ath: (*ath).to_string(),
        agent_id: untext(agent).ok_or(Refusal::Signature)?,
        rid: (*rid).to_string(),
    };
    if carried.virtual_server_id.is_empty() || carried.rid.len() < 16 {
        return Err(Refusal::Signature);
    }
    if carried.member_server_id != expected.member_server_id {
        return Err(Refusal::Member);
    }
    // Exactly the method (RFC 9110 §9.1: case-sensitive), as a proof's `htm`.
    if carried.htm != expected.method {
        return Err(Refusal::Method);
    }
    if carried.ath != crate::services::dpop::access_token_hash(expected.access_token) {
        return Err(Refusal::Token);
    }
    if carried.jkt != expected.cnf_jkt {
        return Err(Refusal::Key);
    }
    if carried.agent_id != expected.agent_id {
        return Err(Refusal::Agent);
    }
    Ok(carried)
}

// ---------------------------------------------------------------------------
// Method `mtls`
// ---------------------------------------------------------------------------

/// What an `mtls` record states: the virtual server verified the client
/// certificate of leaf thumbprint `x5t_s256` (the identity below), and the
/// bearer of hash `ath` with it (empty: none), of agent `agent_id`, and
/// delegates the call to `member_server_id` with method `htm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedCertificate {
    pub virtual_server_id: String,
    pub member_server_id: String,
    /// The HTTP method of the member call.
    pub htm: String,
    /// The leaf's `x5t#S256` (base64url SHA-256 of its DER).
    pub x5t_s256: String,
    /// The hash of the bearer presented with the certificate; empty when
    /// the certificate was the request's one credential.
    pub ath: String,
    /// The certificate's agent identity.
    pub agent_id: String,
    /// The record's single-use id.
    pub rid: String,
    /// The certificate's SPIFFE ID.
    pub spiffe_id: String,
    pub trust_domain: String,
    /// The tenant's `spiffe` provider whose bundle verified it.
    pub idp_server_id: String,
    /// The certificate's validity (epoch seconds).
    pub not_before: i64,
    pub not_after: i64,
    /// Where the virtual route had the certificate from.
    pub source: crate::mtls::CertificateSource,
}

/// A delegated member call of a request authenticated with a verified
/// client certificate, an `mtls` record is made for.
#[derive(Debug, Clone, Copy)]
pub struct CertificateDelegation<'a> {
    /// The virtual server that verified the certificate.
    pub virtual_server_id: &'a str,
    /// The member server the call is delegated to.
    pub member_server_id: &'a str,
    /// The HTTP method of the member call.
    pub htm: &'a str,
    /// The bearer presented with the certificate; `None` when the
    /// certificate was the request's one credential.
    pub access_token: Option<&'a str>,
    /// The certificate's agent.
    pub agent_id: &'a str,
    /// What the verification of the certificate established.
    pub identity: &'a crate::mtls::svid::SvidIdentity,
}

/// What the member sees, an `mtls` record is checked against.
#[derive(Debug, Clone, Copy)]
pub struct CertificateExpected<'a> {
    pub tenant_id: &'a str,
    /// The member server of the route the record is presented on.
    pub member_server_id: &'a str,
    /// The request's HTTP method.
    pub method: &'a str,
    /// The credential of the request's `Authorization` header; `None` when
    /// it carries none.
    pub access_token: Option<&'a str>,
}

fn bearer_hash(token: Option<&str>) -> String {
    token
        .map(crate::services::dpop::access_token_hash)
        .unwrap_or_default()
}

/// The header value of the `mtls` record `carried` in `tenant_id`, made
/// with `key` at `now`.
pub fn sign_certificate(
    key: &[u8],
    tenant_id: &str,
    carried: &CarriedCertificate,
    now: i64,
) -> String {
    let exp = (now + TTL_SECS).to_string();
    let texts = [
        text(&carried.htm),
        text(&carried.virtual_server_id),
        text(&carried.member_server_id),
        text(&carried.agent_id),
        text(&carried.spiffe_id),
        text(&carried.trust_domain),
        text(&carried.idp_server_id),
    ];
    let [htm, vs, member, agent, spiffe, td, idp] = &texts;
    let (nbf, naf) = (
        carried.not_before.to_string(),
        carried.not_after.to_string(),
    );
    let fields = [
        VERSION,
        METHOD_MTLS,
        htm.as_str(),
        vs.as_str(),
        member.as_str(),
        carried.x5t_s256.as_str(),
        carried.ath.as_str(),
        agent.as_str(),
        carried.rid.as_str(),
        exp.as_str(),
        spiffe.as_str(),
        td.as_str(),
        idp.as_str(),
        nbf.as_str(),
        naf.as_str(),
        carried.source.as_str(),
    ];
    let tag = mac(key, tenant_id, &fields).finalize().into_bytes();
    format!("{}.{}", fields.join("."), URL_SAFE_NO_PAD.encode(tag))
}

/// The `mtls` record a virtual server sends with the delegated call `d` in
/// `tenant_id`, made now with the tenant's key. `None` when the keyring
/// gives no key or no random id can be drawn: no record is sent, and the
/// member refuses the call (fail closed).
pub fn certificate_header(
    encryption: &EncryptionService,
    tenant_id: &str,
    d: &CertificateDelegation<'_>,
) -> Option<String> {
    let key = match signing_key(encryption, tenant_id) {
        Ok(key) => key,
        Err(e) => {
            tracing::error!(
                tenant_id,
                error = %e,
                "no carried-possession key: the delegated certificate call carries no possession"
            );
            return None;
        }
    };
    let rid = new_rid()?;
    let identity = d.identity;
    Some(sign_certificate(
        &key.key.expose()[..],
        tenant_id,
        &CarriedCertificate {
            virtual_server_id: d.virtual_server_id.to_string(),
            member_server_id: d.member_server_id.to_string(),
            htm: d.htm.to_string(),
            x5t_s256: identity.x5t_s256.clone(),
            ath: bearer_hash(d.access_token),
            agent_id: d.agent_id.to_string(),
            rid,
            spiffe_id: identity.spiffe_id.clone(),
            trust_domain: identity.trust_domain.clone(),
            idp_server_id: identity.idp_server_id.clone(),
            not_before: identity.not_before.unix_seconds(),
            not_after: identity.not_after.unix_seconds(),
            source: identity.source,
        },
        brutor_time::UtcDateTime::now().unix_seconds(),
    ))
}

/// The `mtls` record `value` states, checked against what the member sees
/// under any of `keys` at `now`: the MAC first, then the expiry, the
/// member, the method and the bearer (or its absence). The certificate's
/// standing now, its agent, the membership and, last, the replay write are
/// the caller's.
pub fn verify_certificate(
    keys: &[DerivedKey],
    value: &str,
    expected: &CertificateExpected<'_>,
    now: i64,
) -> Result<CarriedCertificate, Refusal> {
    let parts: Vec<&str> = value.split('.').collect();
    let [
        version,
        method,
        htm,
        vs,
        member,
        x5t,
        ath,
        agent,
        rid,
        exp,
        spiffe,
        td,
        idp,
        nbf,
        naf,
        source,
        tag,
    ] = parts.as_slice()
    else {
        return Err(Refusal::Signature);
    };
    if *version != VERSION || *method != METHOD_MTLS {
        return Err(Refusal::Signature);
    }
    let fields = [
        *version, *method, *htm, *vs, *member, *x5t, *ath, *agent, *rid, *exp, *spiffe, *td, *idp,
        *nbf, *naf, *source,
    ];
    if !verifies(keys, expected.tenant_id, &fields, tag) {
        return Err(Refusal::Signature);
    }
    unexpired(exp, now)?;
    let carried = CarriedCertificate {
        virtual_server_id: untext(vs).ok_or(Refusal::Signature)?,
        member_server_id: untext(member).ok_or(Refusal::Signature)?,
        htm: untext(htm).ok_or(Refusal::Signature)?,
        x5t_s256: (*x5t).to_string(),
        ath: (*ath).to_string(),
        agent_id: untext(agent).ok_or(Refusal::Signature)?,
        rid: (*rid).to_string(),
        spiffe_id: untext(spiffe).ok_or(Refusal::Signature)?,
        trust_domain: untext(td).ok_or(Refusal::Signature)?,
        idp_server_id: untext(idp).ok_or(Refusal::Signature)?,
        not_before: nbf.parse().map_err(|_| Refusal::Certificate)?,
        not_after: naf.parse().map_err(|_| Refusal::Certificate)?,
        source: crate::mtls::CertificateSource::parse(source).ok_or(Refusal::Certificate)?,
    };
    if carried.virtual_server_id.is_empty() || carried.rid.len() < 16 {
        return Err(Refusal::Signature);
    }
    if carried.member_server_id != expected.member_server_id {
        return Err(Refusal::Member);
    }
    if carried.htm != expected.method {
        return Err(Refusal::Method);
    }
    // The bearer the virtual route verified with the certificate, and none
    // where it verified the certificate alone.
    if carried.ath != bearer_hash(expected.access_token) {
        return Err(Refusal::Token);
    }
    // The identity reads as one: a SPIFFE ID of its trust domain, a leaf
    // thumbprint of a SHA-256, a validity that is a range.
    let in_domain = carried
        .spiffe_id
        .strip_prefix("spiffe://")
        .and_then(|rest| rest.strip_prefix(carried.trust_domain.as_str()))
        .is_some_and(|path| path.starts_with('/'));
    let thumbprint = URL_SAFE_NO_PAD
        .decode(&carried.x5t_s256)
        .is_ok_and(|d| d.len() == 32);
    if carried.trust_domain.is_empty()
        || !in_domain
        || !thumbprint
        || carried.idp_server_id.is_empty()
        || carried.not_after <= carried.not_before
    {
        return Err(Refusal::Certificate);
    }
    Ok(carried)
}

impl CarriedCertificate {
    /// Lowercase hex SHA-256 of the leaf DER, from its `x5t#S256`
    /// (checked by [`verify_certificate`] to be one).
    pub fn leaf_sha256_hex(&self) -> String {
        URL_SAFE_NO_PAD
            .decode(&self.x5t_s256)
            .map(hex::encode)
            .unwrap_or_default()
    }
}

/// Whether `member_server_id` is a member of virtual server
/// `virtual_server_id` of `tenant_id` now: the virtual server is enabled
/// and routes a call of some kind to it (`vmcp_catalog::routes_to`), as
/// its route reads it. An error is the caller's to refuse with (fail
/// closed).
pub async fn is_member(
    db: &sqlx::PgPool,
    tenant_id: &str,
    virtual_server_id: &str,
    member_server_id: &str,
) -> Result<bool, sqlx::Error> {
    let capabilities: Option<Option<serde_json::Value>> = sqlx::query_scalar(
        "SELECT capabilities FROM virtual_servers WHERE id = $1 AND tenant_id = $2 AND enabled = true",
    )
    .bind(virtual_server_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await?;
    Ok(capabilities
        .flatten()
        .is_some_and(|c| crate::services::vmcp_catalog::routes_to(&c, member_server_id)))
}

/// The member server of a request's path when it is a member server's
/// governed route exactly (`/v1/proxy/mcp/{member}`), the only route a
/// record is accepted on.
pub fn member_of(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/v1/proxy/mcp/")?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "tenant-a";
    const NOW: i64 = 1_800_000_000;
    const TOKEN: &str = "eyJ.the-token.sig";
    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    fn key(byte: u8) -> DerivedKey {
        DerivedKey {
            kid: format!("kr-{byte}"),
            key: brutor_keyring::SecretKey::from_bytes([byte; 32]),
        }
    }

    fn carried() -> Carried {
        Carried {
            virtual_server_id: "vs-x".into(),
            member_server_id: "srv-a".into(),
            htm: "POST".into(),
            jkt: JKT.into(),
            ath: crate::services::dpop::access_token_hash(TOKEN),
            agent_id: "agent-1".into(),
            rid: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        }
    }

    fn expected() -> Expected<'static> {
        Expected {
            tenant_id: T,
            member_server_id: "srv-a",
            method: "POST",
            access_token: TOKEN,
            cnf_jkt: JKT,
            agent_id: "agent-1",
        }
    }

    fn signed() -> String {
        sign(&key(1).key.expose()[..], T, &carried(), NOW)
    }

    #[test]
    fn a_record_reads_back_for_its_member_token_key_and_agent() {
        assert_eq!(
            verify(&[key(1)], &signed(), &expected(), NOW),
            Ok(carried())
        );
        assert_eq!(
            verify(&[key(1)], &signed(), &expected(), NOW + TTL_SECS - 1),
            Ok(carried())
        );
    }

    #[test]
    fn a_record_is_nothing_for_another_member_token_key_agent_or_tenant() {
        let v = signed();
        let at = |e: Expected<'_>| verify(&[key(1)], &v, &e, NOW);
        assert_eq!(
            at(Expected {
                member_server_id: "srv-b",
                ..expected()
            }),
            Err(Refusal::Member)
        );
        for method in ["GET", "post", "PUT"] {
            assert_eq!(
                at(Expected {
                    method,
                    ..expected()
                }),
                Err(Refusal::Method),
                "{method}"
            );
        }
        assert_eq!(
            at(Expected {
                access_token: "eyJ.another-token.sig",
                ..expected()
            }),
            Err(Refusal::Token)
        );
        assert_eq!(
            at(Expected {
                cnf_jkt: "another-thumbprint",
                ..expected()
            }),
            Err(Refusal::Key)
        );
        assert_eq!(
            at(Expected {
                agent_id: "agent-2",
                ..expected()
            }),
            Err(Refusal::Agent)
        );
        // Another tenant: the MAC binds the tenant id.
        assert_eq!(
            at(Expected {
                tenant_id: "tenant-b",
                ..expected()
            }),
            Err(Refusal::Signature)
        );
    }

    #[test]
    fn a_record_expires_and_is_never_made_far_ahead() {
        let v = signed();
        assert_eq!(
            verify(&[key(1)], &v, &expected(), NOW + TTL_SECS),
            Err(Refusal::Expired)
        );
        assert_eq!(
            verify(&[key(1)], &v, &expected(), NOW - 1),
            Err(Refusal::Expired)
        );
    }

    #[test]
    fn a_record_verifies_under_any_decrypting_version_and_no_other() {
        let v = signed();
        assert!(verify(&[key(2), key(1)], &v, &expected(), NOW).is_ok());
        assert_eq!(
            verify(&[key(2)], &v, &expected(), NOW),
            Err(Refusal::Signature)
        );
        assert_eq!(verify(&[], &v, &expected(), NOW), Err(Refusal::Signature));
    }

    #[test]
    fn an_altered_record_does_not_verify() {
        let v = signed();
        // The method, the virtual server, the member, the key, the token hash,
        // the agent, the id and the expiry are each under the MAC.
        let fields: Vec<&str> = v.split('.').collect();
        for i in 2..=9 {
            let mut altered = fields.clone();
            let changed = format!("{}A", fields[i]);
            altered[i] = &changed;
            let altered = altered.join(".");
            assert_eq!(
                verify(&[key(1)], &altered, &expected(), NOW),
                Err(Refusal::Signature),
                "field {i}"
            );
        }
        for bad in [
            String::new(),
            format!("{v}.x"),
            v.replacen("v1", "v2", 1),
            v.replacen(".dpop.", ".mtls.", 1),
        ] {
            assert_eq!(
                verify(&[key(1)], &bad, &expected(), NOW),
                Err(Refusal::Signature),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_key_is_the_tenants_own_and_not_carried_continuitys() {
        let enc = EncryptionService::new("carried-possession-test-master-secret-0123456789");
        let a = signing_key(&enc, "tenant-a").expect("a key");
        let b = signing_key(&enc, "tenant-b").expect("a key");
        assert_ne!(a.key.expose(), b.key.expose(), "one key for two tenants");
        let continuity =
            crate::services::carried_continuity::signing_key(&enc, "tenant-a").expect("a key");
        assert_ne!(a.key.expose(), continuity.key.expose());
        let d = Delegation {
            virtual_server_id: "vs-x",
            member_server_id: "srv-a",
            htm: "POST",
            access_token: TOKEN,
            jkt: JKT,
            agent_id: "agent-1",
        };
        let value = header(&enc, T, &d).expect("a record");
        let now = brutor_time::UtcDateTime::now().unix_seconds();
        let keys = verifying_keys(&enc, T).expect("the keys");
        let read = verify(&keys, &value, &expected(), now).expect("verifies");
        assert_eq!(read.virtual_server_id, "vs-x");
        // Every record has its own id.
        let again = header(&enc, T, &d).expect("a record");
        let read_again = verify(&keys, &again, &expected(), now).expect("verifies");
        assert_ne!(read.rid, read_again.rid);
        let other = verifying_keys(&enc, "tenant-b").expect("the keys");
        assert_eq!(
            verify(&other, &value, &expected(), now),
            Err(Refusal::Signature)
        );
    }

    #[test]
    fn a_record_is_accepted_on_a_member_route_only() {
        assert_eq!(member_of("/v1/proxy/mcp/srv-a"), Some("srv-a"));
        for path in [
            "/v1/proxy/vmcp/vs-x",
            "/v1/proxy/mcp/",
            "/v1/proxy/mcp/srv-a/extra",
            "/v1/proxy/llm/chat/completions",
            "/v1/proxy/mcpx/srv-a",
        ] {
            assert_eq!(member_of(path), None, "{path}");
        }
    }

    #[test]
    fn replay_keys_are_per_tenant_and_unambiguous() {
        assert_ne!(replay_key("a:b", "c"), replay_key("a", "b:c"));
        assert!(replay_key(T, "r").starts_with(REPLAY_PREFIX));
    }

    // -- method mtls ---------------------------------------------------------

    const X5T: &str = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";

    fn carried_cert(ath: &str) -> CarriedCertificate {
        CarriedCertificate {
            virtual_server_id: "vs-x".into(),
            member_server_id: "srv-a".into(),
            htm: "POST".into(),
            x5t_s256: X5T.into(),
            ath: ath.into(),
            agent_id: "agent-1".into(),
            rid: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            spiffe_id: "spiffe://example.org/ns/pay/sa/agent".into(),
            trust_domain: "example.org".into(),
            idp_server_id: "idp-spiffe".into(),
            not_before: NOW - 60,
            not_after: NOW + 3000,
            source: crate::mtls::CertificateSource::Direct,
        }
    }

    fn cert_expected(token: Option<&'static str>) -> CertificateExpected<'static> {
        CertificateExpected {
            tenant_id: T,
            member_server_id: "srv-a",
            method: "POST",
            access_token: token,
        }
    }

    fn signed_cert(c: &CarriedCertificate) -> String {
        sign_certificate(&key(1).key.expose()[..], T, c, NOW)
    }

    #[test]
    fn an_mtls_record_reads_back_for_its_bearer_or_for_none() {
        let with_bearer = carried_cert(&crate::services::dpop::access_token_hash(TOKEN));
        let v = signed_cert(&with_bearer);
        assert!(is_certificate_record(&v));
        assert_eq!(method_of(&v), Some("mtls"));
        assert_eq!(
            verify_certificate(&[key(1)], &v, &cert_expected(Some(TOKEN)), NOW),
            Ok(with_bearer.clone())
        );
        assert_eq!(
            with_bearer.leaf_sha256_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let alone = carried_cert("");
        let v = signed_cert(&alone);
        assert_eq!(
            verify_certificate(&[key(1)], &v, &cert_expected(None), NOW),
            Ok(alone)
        );
    }

    #[test]
    fn an_mtls_record_is_nothing_for_another_bearer_member_method_or_tenant() {
        let bearer = signed_cert(&carried_cert(&crate::services::dpop::access_token_hash(
            TOKEN,
        )));
        let alone = signed_cert(&carried_cert(""));
        let at = |v: &str, e: CertificateExpected<'_>| verify_certificate(&[key(1)], v, &e, NOW);
        // The bearer it was made for, and no other; none where it was made
        // for none, and none where it was made for one.
        assert_eq!(
            at(&bearer, cert_expected(Some("eyJ.another.sig"))),
            Err(Refusal::Token)
        );
        assert_eq!(at(&bearer, cert_expected(None)), Err(Refusal::Token));
        assert_eq!(at(&alone, cert_expected(Some(TOKEN))), Err(Refusal::Token));
        assert_eq!(
            at(
                &alone,
                CertificateExpected {
                    member_server_id: "srv-b",
                    ..cert_expected(None)
                }
            ),
            Err(Refusal::Member)
        );
        for method in ["GET", "post"] {
            assert_eq!(
                at(
                    &alone,
                    CertificateExpected {
                        method,
                        ..cert_expected(None)
                    }
                ),
                Err(Refusal::Method)
            );
        }
        assert_eq!(
            at(
                &alone,
                CertificateExpected {
                    tenant_id: "tenant-b",
                    ..cert_expected(None)
                }
            ),
            Err(Refusal::Signature)
        );
        assert_eq!(
            verify_certificate(&[key(1)], &alone, &cert_expected(None), NOW + TTL_SECS),
            Err(Refusal::Expired)
        );
        assert_eq!(
            verify_certificate(&[key(2)], &alone, &cert_expected(None), NOW),
            Err(Refusal::Signature)
        );
    }

    #[test]
    fn every_field_of_an_mtls_record_is_under_the_mac() {
        let v = signed_cert(&carried_cert(""));
        let fields: Vec<&str> = v.split('.').collect();
        assert_eq!(fields.len(), 17);
        for i in 2..=15 {
            let mut altered = fields.clone();
            let changed = format!("{}A", fields[i]);
            altered[i] = &changed;
            assert_eq!(
                verify_certificate(&[key(1)], &altered.join("."), &cert_expected(None), NOW),
                Err(Refusal::Signature),
                "field {i}"
            );
        }
    }

    #[test]
    fn a_dpop_record_is_never_read_as_mtls_nor_the_reverse() {
        let dpop = signed();
        let mtls = signed_cert(&carried_cert(""));
        assert_eq!(method_of(&dpop), Some("dpop"));
        assert!(!is_certificate_record(&dpop));
        assert_eq!(
            verify_certificate(&[key(1)], &dpop, &cert_expected(None), NOW),
            Err(Refusal::Signature)
        );
        assert_eq!(
            verify(&[key(1)], &mtls, &expected(), NOW),
            Err(Refusal::Signature)
        );
        // The method relabelled: the MAC covers it.
        let relabelled = mtls.replacen(".mtls.", ".dpop.", 1);
        assert_eq!(
            verify(&[key(1)], &relabelled, &expected(), NOW),
            Err(Refusal::Signature)
        );
        for junk in ["", "v1", "v2.mtls.x", "v1.bearer.x", "garbage"] {
            assert_eq!(method_of(junk), None, "{junk}");
        }
    }

    #[test]
    fn an_mtls_record_names_a_certificate_that_reads_as_one() {
        for broken in [
            CarriedCertificate {
                trust_domain: "other.org".into(),
                ..carried_cert("")
            },
            CarriedCertificate {
                spiffe_id: "spiffe://example.orgx/a".into(),
                ..carried_cert("")
            },
            CarriedCertificate {
                x5t_s256: "short".into(),
                ..carried_cert("")
            },
            CarriedCertificate {
                idp_server_id: String::new(),
                ..carried_cert("")
            },
            CarriedCertificate {
                not_after: NOW - 60,
                ..carried_cert("")
            },
        ] {
            assert_eq!(
                verify_certificate(&[key(1)], &signed_cert(&broken), &cert_expected(None), NOW),
                Err(Refusal::Certificate),
                "{broken:?}"
            );
        }
    }
}

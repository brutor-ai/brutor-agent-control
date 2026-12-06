// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a key is for. Every key the keyring hands out is derived for one
//! purpose (and, for a per-tenant key, one tenant): a key of one purpose is
//! never a key of another, so a value sealed for one use cannot be opened
//! for another and a MAC of one kind is never a MAC of another.

/// Whether a purpose's keys seal values (envelope encryption) or are
/// derived keys handed to a caller (a MAC key, a nonce key). The two never
/// share a key: [`crate::envelope`] refuses a derive purpose and
/// [`crate::Keyring::derive`] refuses a seal purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PurposeKind {
    /// Envelope encryption of stored values.
    Seal,
    /// A key derived for the caller's own primitive.
    Derive,
}

/// The purposes of the installation's keys.
///
/// The label is part of every derivation and the code is part of every
/// envelope: neither may ever change for an existing purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Purpose {
    /// Stored secrets: provider keys, OAuth tokens and client secrets,
    /// second-factor secrets, the seeds of the tenants' own evidence keys.
    AtRest,
    /// The private halves of the tenants' token signing keys.
    TokenSigningKey,
    /// The private keys that sign A2A agent cards.
    CardSigningKey,
    /// The private keys of the control plane's token issuers.
    IssuerSigningKey,
    /// The MAC over a run's recorded facts.
    FactHmac,
    /// The key of the DPoP nonces the token endpoint issues.
    DpopTokenNonce,
    /// The key of the DPoP nonces the resource routes issue.
    DpopResourceNonce,
    /// Keyed references to business records sealed into evidence.
    RecordRef,
    /// The per-tenant MAC key of the keyed hashes of the business-record
    /// ids an outcome basis names. The audit chain seals only the hash and
    /// the version it was made under; erasure by record recomputes it under
    /// that version. Not [`Purpose::RecordRef`], which keys the record
    /// references of a call's data-scope accesses.
    RecordId,
    /// The per-tenant key of the call-chain headers.
    CallChain,
    /// Keyed placeholders for redacted personal data.
    PiiPlaceholder,
    /// The per-tenant key of the opaque run handles (an AEAD key).
    RunHandle,
    /// The MAC key of the gateway's signed media download links.
    MediaLink,
    /// The MAC key of an approval's content binding (a keyed digest of the
    /// call the caller sent, stored with the hold).
    ApprovalBinding,
    /// The per-tenant MAC key of the Portal's sign-in challenges (second
    /// factor, enrolment) the Enterprise gateway issues and verifies itself.
    PortalChallenge,
    /// The MAC key of the CSRF tokens of the browser sessions: the Admin
    /// Console's (the control plane) and the Portal's (the Enterprise
    /// gateway). A token is the MAC of the session's id, never stored.
    SessionCsrf,
    /// The MAC key of the forwarded-certificate self-test's challenges: a
    /// replica's canary route recognises the self-test of any replica by
    /// it (and never counts it against the public rate limit), and answers
    /// it alone with the pinned proxy that carried it.
    ForwardedCanary,
    /// The MAC of a skill activation handle (`bsa_v1.…`): the gateway
    /// proves it issued an activation id for a tenant. The binding (run,
    /// principal, skill row) is server state; the handle carries none of it.
    SkillActivation,
    /// The per-tenant MAC key of a carried continuity
    /// (`x-brutor-carried-continuity`): beside the call chain of the
    /// gateway's own delegated call (a virtual server's call to its member,
    /// a self-call made for a step), how the caller's request joined its
    /// run. Made and checked by the gateway alone; bound to that chain, the
    /// caller's principal and a short expiry.
    CarriedContinuity,
    /// The per-tenant MAC key of the run ids and session ids a client
    /// asserts (`X-Brutor-Run-Id`, `X-Brutor-Session-Id`): the gateway
    /// derives a run's root and a session's id from the asserted value and
    /// the caller's principal under it, and keeps no key id beside them, so
    /// the same asserted id is the same run or session only while the key
    /// stays. It does not rotate ([`Purpose::rotates`]): its key is the
    /// keying version's ([`crate::Keyring::derive_stable`]), which a
    /// rotation leaves in place; only a retirement of that version,
    /// acknowledged as splitting every asserted run and session, moves it
    /// ([`crate::rotation::RetirementCheck::split_asserted_ids`]).
    AssertedId,
    /// The per-tenant MAC key of configuration as code: the fingerprint of
    /// a secret a configuration document names and the signature of a saved
    /// plan. Made and checked by the control plane alone; listed here
    /// because the purposes are one list.
    ConfigAsCode,
}

impl Purpose {
    /// Every purpose, in code order.
    pub const ALL: [Purpose; 21] = [
        Purpose::AtRest,
        Purpose::TokenSigningKey,
        Purpose::CardSigningKey,
        Purpose::IssuerSigningKey,
        Purpose::FactHmac,
        Purpose::DpopTokenNonce,
        Purpose::DpopResourceNonce,
        Purpose::RecordRef,
        Purpose::CallChain,
        Purpose::PiiPlaceholder,
        Purpose::RunHandle,
        Purpose::MediaLink,
        Purpose::ApprovalBinding,
        Purpose::PortalChallenge,
        Purpose::SessionCsrf,
        Purpose::RecordId,
        Purpose::ForwardedCanary,
        Purpose::SkillActivation,
        Purpose::CarriedContinuity,
        Purpose::AssertedId,
        Purpose::ConfigAsCode,
    ];

    /// The label bound into every key of this purpose.
    pub fn label(self) -> &'static str {
        match self {
            Purpose::AtRest => "at-rest",
            Purpose::TokenSigningKey => "token-signing-key",
            Purpose::CardSigningKey => "card-signing-key",
            Purpose::IssuerSigningKey => "issuer-signing-key",
            Purpose::FactHmac => "fact-hmac",
            Purpose::DpopTokenNonce => "dpop-token-nonce",
            Purpose::DpopResourceNonce => "dpop-resource-nonce",
            Purpose::RecordRef => "record-ref",
            Purpose::RecordId => "record-id",
            Purpose::CallChain => "call-chain",
            Purpose::PiiPlaceholder => "pii-placeholder",
            Purpose::RunHandle => "run-handle",
            Purpose::MediaLink => "media-link",
            Purpose::ApprovalBinding => "approval-binding",
            Purpose::PortalChallenge => "portal-challenge",
            Purpose::SessionCsrf => "session-csrf",
            Purpose::ForwardedCanary => "forwarded-canary",
            Purpose::SkillActivation => "skill-activation",
            Purpose::CarriedContinuity => "carried-continuity",
            Purpose::AssertedId => "asserted-id",
            Purpose::ConfigAsCode => "config-as-code",
        }
    }

    /// The byte that names this purpose inside an envelope.
    pub fn code(self) -> u8 {
        match self {
            Purpose::AtRest => 1,
            Purpose::TokenSigningKey => 2,
            Purpose::CardSigningKey => 4,
            Purpose::IssuerSigningKey => 5,
            Purpose::FactHmac => 16,
            Purpose::DpopTokenNonce => 17,
            Purpose::DpopResourceNonce => 18,
            Purpose::RecordRef => 19,
            Purpose::RecordId => 28,
            Purpose::CallChain => 20,
            Purpose::PiiPlaceholder => 21,
            Purpose::RunHandle => 22,
            Purpose::MediaLink => 24,
            Purpose::ApprovalBinding => 25,
            Purpose::PortalChallenge => 26,
            Purpose::SessionCsrf => 27,
            Purpose::ForwardedCanary => 29,
            Purpose::SkillActivation => 30,
            Purpose::CarriedContinuity => 31,
            Purpose::AssertedId => 32,
            Purpose::ConfigAsCode => 33,
        }
    }

    /// The purpose an envelope's byte names; `None` for an unknown byte.
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.code() == code)
    }

    /// The purpose a label names.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.label() == label)
    }

    /// How long, at least, a version stays `decrypt_only` before it may be
    /// retired, for what this purpose's keys make outside the sealed
    /// columns (a sealed value is re-encrypted; a handle, a nonce or a MAC
    /// a client holds is not): a run handle lives 24 h after its last step,
    /// plus 60 s of clock skew; a DPoP nonce two 300 s epochs plus 5 s of
    /// skew; a call-chain header the delegation window plus 60 s of skew,
    /// registered for the longest window a gateway accepts
    /// ([`CALL_CHAIN_WINDOW_MAX_SECS`]: the component that retires a
    /// version does not read the gateways' setting, so it waits for every
    /// setting one may have). Zero for a purpose whose products are all
    /// re-encrypted or cited ([`Purpose::cited`]).
    pub fn min_decrypt_only_secs(self) -> i64 {
        match self {
            Purpose::RunHandle => 24 * 3600 + 60,
            Purpose::DpopTokenNonce | Purpose::DpopResourceNonce => 2 * 300 + 5,
            // A media link and a Portal sign-in challenge live at most a day
            // (the gateway refuses a longer setting), plus 60 s of clock skew.
            Purpose::MediaLink | Purpose::PortalChallenge => TOKEN_LIFETIME_MAX_SECS + 60,
            // An approval's content binding is made when its hold is raised
            // and checked when the approved call is retried: the longest
            // hold window, then the approved token's hour, plus 60 s.
            Purpose::ApprovalBinding => APPROVAL_BINDING_LIFETIME_MAX_SECS + 60,
            Purpose::CallChain => call_chain_overlap_secs(CALL_CHAIN_WINDOW_MAX_SECS),
            // A session's CSRF token is checked for as long as the session
            // lives, registered for the longest session a component issues.
            Purpose::SessionCsrf => session_csrf_overlap_secs(SESSION_LIFETIME_MAX_SECS),
            // A self-test challenge is accepted for its lifetime after it
            // was made, plus the clock skew either way.
            Purpose::ForwardedCanary => {
                FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS + 2 * FORWARDED_CANARY_CHALLENGE_SKEW_SECS
            }
            // An activation handle is presented for at most its capped
            // lifetime (a sliding lifetime never past a day from its issue),
            // plus 60 s of clock skew.
            Purpose::SkillActivation => SKILL_ACTIVATION_LIFETIME_MAX_SECS + 60,
            // A carried continuity is accepted within its lifetime of the
            // call it rides on, plus 60 s of clock skew.
            Purpose::CarriedContinuity => CARRIED_CONTINUITY_LIFETIME_SECS + 60,
            // A saved configuration plan is applied within its validity,
            // plus 60 s of clock skew.
            Purpose::ConfigAsCode => SAVED_PLAN_LIFETIME_MAX_SECS + 60,
            _ => 0,
        }
    }

    /// Whether what this purpose's keys make is kept in records that name
    /// the version: a keyed record reference, a run fact's MAC, a keyed
    /// placeholder of redacted personal data (kept in the audit records it
    /// replaced the data in, and matched against later only with the key
    /// of the version it names), and a keyed record id (kept in the sealed
    /// audit chain rows and run events for as long as they are retained,
    /// and recomputed by erasure by record). A version is never retired
    /// while a record cites it, however long ago it stopped sealing: such a
    /// purpose registers no overlap, since no time bounds a retained row.
    pub fn cited(self) -> bool {
        matches!(
            self,
            Purpose::RecordRef | Purpose::FactHmac | Purpose::PiiPlaceholder | Purpose::RecordId
        )
    }

    /// Whether this purpose's keys follow the keyring's rotation: made with
    /// the encrypting version ([`crate::Keyring::derive`]) and checked with
    /// the version they name. False for [`Purpose::AssertedId`] alone, whose
    /// products name no version and must stay stable for as long as a
    /// client asserts them: its key is the keying version's
    /// ([`crate::Keyring::derive_stable`]), and the rotating derivations
    /// refuse it.
    pub fn rotates(self) -> bool {
        !matches!(self, Purpose::AssertedId)
    }

    /// Whether this purpose seals values or derives keys.
    pub fn kind(self) -> PurposeKind {
        if self.code() < 16 {
            PurposeKind::Seal
        } else {
            PurposeKind::Derive
        }
    }
}

/// The longest a token or a media download link the gateway issues may
/// live, in seconds (`JWT_EXPIRES_IN_SECS` and
/// `BRUTOR_MEDIA_SIGNED_URL_TTL_SECS` are refused above it): the overlap of
/// their purposes is computed from it.
pub const TOKEN_LIFETIME_MAX_SECS: i64 = 24 * 3600;

/// The longest a skill activation lives from its issue, however often its
/// sliding lifetime is renewed (the gateway's cap).
pub const SKILL_ACTIVATION_LIFETIME_MAX_SECS: i64 = 24 * 3600;

/// How long a carried continuity is accepted after the gateway made it, in
/// seconds: the one hop of the gateway's own delegated call.
pub const CARRIED_CONTINUITY_LIFETIME_SECS: i64 = 60;
/// How long a saved configuration plan may be applied after the control
/// plane made it, in seconds.
pub const SAVED_PLAN_LIFETIME_MAX_SECS: i64 = 3600;

/// The longest an approval's content binding is checked after it was made,
/// in seconds: a hold waits at most seven days for its decision, and the
/// approved token is redeemed within the hour after it.
pub const APPROVAL_BINDING_LIFETIME_MAX_SECS: i64 = 7 * 24 * 3600 + 3600;

/// The longest browser session, in seconds: an Admin Console session (the
/// control plane issues it for eight hours) or a Portal session
/// (`JWT_EXPIRES_IN_SECS`, refused above [`TOKEN_LIFETIME_MAX_SECS`]).
pub const SESSION_LIFETIME_MAX_SECS: i64 = TOKEN_LIFETIME_MAX_SECS;

/// The clock skew a session's CSRF token is accepted with.
pub const SESSION_CSRF_LEEWAY_SECS: i64 = 60;

/// How long a CSRF token made under a version is checked, for a session
/// that lives `session_lifetime_secs`.
pub const fn session_csrf_overlap_secs(session_lifetime_secs: i64) -> i64 {
    session_lifetime_secs + SESSION_CSRF_LEEWAY_SECS
}

/// How long a forwarded-certificate self-test challenge is accepted after
/// it was made, in seconds.
pub const FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS: i64 = 120;

/// The clock skew a self-test challenge is accepted with, either way.
pub const FORWARDED_CANARY_CHALLENGE_SKEW_SECS: i64 = 60;

/// The longest delegation window, in seconds, a gateway accepts
/// (`BRUTOR_A2A_DELEGATION_MAX_AGE_SECS` is refused above it): one day, so
/// a call-chain header never outlives a run handle.
pub const CALL_CHAIN_WINDOW_MAX_SECS: i64 = 24 * 3600;

/// The clock skew a call-chain header is accepted with, either way.
pub const CALL_CHAIN_LEEWAY_SECS: i64 = 60;

/// How long a call-chain header made under a version is accepted, for a
/// gateway whose delegation window is `window_secs`.
pub const fn call_chain_overlap_secs(window_secs: i64) -> i64 {
    window_secs + CALL_CHAIN_LEEWAY_SECS
}

impl std::fmt::Display for Purpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn labels_and_codes_are_unique_and_round_trip() {
        let labels: HashSet<_> = Purpose::ALL.iter().map(|p| p.label()).collect();
        let codes: HashSet<_> = Purpose::ALL.iter().map(|p| p.code()).collect();
        assert_eq!(labels.len(), Purpose::ALL.len());
        assert_eq!(codes.len(), Purpose::ALL.len());
        for p in Purpose::ALL {
            assert_eq!(Purpose::from_code(p.code()), Some(p));
            assert_eq!(Purpose::from_label(p.label()), Some(p));
        }
        assert_eq!(Purpose::from_code(0), None);
        assert_eq!(Purpose::from_code(255), None);
        // Retired codes stay unused: 3 (the evidence seeds are sealed
        // `at-rest` for their row) and 23 (the MCP session tokens' MAC key).
        for retired in [3, 23] {
            assert_eq!(Purpose::from_code(retired), None);
        }
        assert_eq!(Purpose::from_label("evidence-signing-key"), None);
    }

    /// The labels and codes are part of stored data: this pins them.
    #[test]
    fn the_wire_names_never_change() {
        let pinned: Vec<(u8, &str)> = Purpose::ALL.iter().map(|p| (p.code(), p.label())).collect();
        assert_eq!(
            pinned,
            vec![
                (1, "at-rest"),
                (2, "token-signing-key"),
                (4, "card-signing-key"),
                (5, "issuer-signing-key"),
                (16, "fact-hmac"),
                (17, "dpop-token-nonce"),
                (18, "dpop-resource-nonce"),
                (19, "record-ref"),
                (20, "call-chain"),
                (21, "pii-placeholder"),
                (22, "run-handle"),
                (24, "media-link"),
                (25, "approval-binding"),
                (26, "portal-challenge"),
                (27, "session-csrf"),
                (28, "record-id"),
                (29, "forwarded-canary"),
                (30, "skill-activation"),
                (31, "carried-continuity"),
                (32, "asserted-id"),
                (33, "config-as-code"),
            ]
        );
    }

    #[test]
    fn a_skill_activation_handle_verifies_for_its_whole_capped_lifetime() {
        assert_eq!(Purpose::SkillActivation.kind(), PurposeKind::Derive);
        assert!(!Purpose::SkillActivation.cited());
        assert_eq!(
            Purpose::SkillActivation.min_decrypt_only_secs(),
            SKILL_ACTIVATION_LIFETIME_MAX_SECS + 60
        );
    }

    #[test]
    fn a_carried_continuity_verifies_for_its_whole_lifetime() {
        assert_eq!(Purpose::CarriedContinuity.kind(), PurposeKind::Derive);
        assert!(!Purpose::CarriedContinuity.cited());
        assert_eq!(
            Purpose::CarriedContinuity.min_decrypt_only_secs(),
            CARRIED_CONTINUITY_LIFETIME_SECS + 60
        );
    }

    #[test]
    fn a_csrf_token_verifies_for_as_long_as_any_session_it_belongs_to() {
        assert_eq!(Purpose::SessionCsrf.kind(), PurposeKind::Derive);
        assert!(!Purpose::SessionCsrf.cited());
        assert_eq!(
            Purpose::SessionCsrf.min_decrypt_only_secs(),
            SESSION_LIFETIME_MAX_SECS + SESSION_CSRF_LEEWAY_SECS
        );
        // Every session lifetime a component accepts: the version that
        // made a session's CSRF token keeps verifying it until the session
        // has ended, plus the clock skew.
        for lifetime in 1..=SESSION_LIFETIME_MAX_SECS {
            assert!(
                session_csrf_overlap_secs(lifetime) <= Purpose::SessionCsrf.min_decrypt_only_secs(),
                "{lifetime}"
            );
            assert!(session_csrf_overlap_secs(lifetime) > lifetime);
        }
    }

    #[test]
    fn sealing_and_deriving_purposes_are_disjoint() {
        assert_eq!(Purpose::AtRest.kind(), PurposeKind::Seal);
        assert_eq!(Purpose::TokenSigningKey.kind(), PurposeKind::Seal);
        assert_eq!(Purpose::FactHmac.kind(), PurposeKind::Derive);
        assert_eq!(Purpose::DpopTokenNonce.kind(), PurposeKind::Derive);
    }
}

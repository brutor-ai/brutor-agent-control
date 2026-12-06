# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a key is for. Every key the keyring hands out is derived for one
purpose (and, for a per-tenant key, one context): a value sealed for one use
cannot be opened for another, and a MAC of one kind is never a MAC of
another. The labels and codes are part of stored data and are the core's
(`crates/brutor-keyring/src/purpose.rs`); `tests/test_keyring_vectors.py`
holds the two lists equal.
"""

from __future__ import annotations

import enum
from typing import Optional


class PurposeKind(enum.Enum):
    #: Envelope encryption of stored values.
    SEAL = "seal"
    #: A key derived for the caller's own primitive (a MAC, a nonce key).
    DERIVE = "derive"


class Purpose(enum.Enum):
    """The purposes, in code order: `(code, label)`."""

    AT_REST = (1, "at-rest")
    TOKEN_SIGNING_KEY = (2, "token-signing-key")
    CARD_SIGNING_KEY = (4, "card-signing-key")
    ISSUER_SIGNING_KEY = (5, "issuer-signing-key")
    FACT_HMAC = (16, "fact-hmac")
    DPOP_TOKEN_NONCE = (17, "dpop-token-nonce")
    DPOP_RESOURCE_NONCE = (18, "dpop-resource-nonce")
    RECORD_REF = (19, "record-ref")
    CALL_CHAIN = (20, "call-chain")
    PII_PLACEHOLDER = (21, "pii-placeholder")
    RUN_HANDLE = (22, "run-handle")
    MEDIA_LINK = (24, "media-link")
    APPROVAL_BINDING = (25, "approval-binding")
    PORTAL_CHALLENGE = (26, "portal-challenge")
    #: The MAC key of the browser sessions' CSRF tokens (the Admin Console's
    #: and the Portal's): a token is the MAC of the session's id, never stored.
    SESSION_CSRF = (27, "session-csrf")

    #: The per-tenant MAC key of the keyed hashes of the business-record ids
    #: an outcome basis names: the audit chain seals only the hash and the
    #: version it was made under, so erasure by record can recompute it.
    RECORD_ID = (28, "record-id")

    #: The MAC key of the gateway's forwarded-certificate self-test
    #: challenges (made and checked by the gateway alone).
    FORWARDED_CANARY = (29, "forwarded-canary")

    #: The MAC key of the gateway's skill activation handles (`bsa_v1.…`):
    #: it proves the gateway issued an activation id for a tenant (made and
    #: checked by the gateway alone; the binding is server state).
    SKILL_ACTIVATION = (30, "skill-activation")

    #: The per-tenant MAC key of the continuity a gateway's own delegated
    #: call carries beside its call chain (`x-brutor-carried-continuity`: a
    #: virtual server's call to its member, a self-call made for a step):
    #: how the caller's request joined its run (made and checked by the
    #: gateway alone, valid 60 s).
    CARRIED_CONTINUITY = (31, "carried-continuity")

    #: The per-tenant MAC key of the run ids and session ids a client asserts
    #: (`X-Brutor-Run-Id`, `X-Brutor-Session-Id`): the gateway derives a run's
    #: root and a session's id under it and keeps no key id beside them. It
    #: does not rotate (`rotates`): its key is the keying version's
    #: (`Keyring.derive_stable`), which only a retirement acknowledged as a
    #: split (`service.retire(..., split_asserted_ids=True)`) moves.
    ASSERTED_ID = (32, "asserted-id")
    #: The per-tenant MAC key of configuration as code: the fingerprint of a
    #: secret a configuration document names (a plan says whether it changed
    #: without showing it) and the signature of a saved plan (an apply knows
    #: the plan is the server's, for this tenant, and unexpired). Made and
    #: checked by the control plane alone.
    CONFIG_AS_CODE = (33, "config-as-code")

    @property
    def code(self) -> int:
        return self.value[0]

    @property
    def label(self) -> str:
        return self.value[1]

    @property
    def kind(self) -> PurposeKind:
        return PurposeKind.SEAL if self.code < 16 else PurposeKind.DERIVE

    @property
    def min_decrypt_only_secs(self) -> int:
        """How long, at least, a version stays `decrypt_only` before it may
        be retired, for what this purpose's keys make outside the sealed
        columns (a sealed value is re-encrypted; a handle, a nonce or a MAC
        a client holds is not): a run handle lives 24 h after its last step,
        plus 60 s of clock skew; a DPoP nonce two 300 s epochs plus 5 s of
        skew; a call-chain header the delegation window plus 60 s of skew,
        registered for the longest window a gateway accepts
        (`CALL_CHAIN_WINDOW_MAX_SECS`: the component that retires a version
        does not read the gateways' setting, so it waits for every setting
        one may have). Zero for a purpose whose products are all
        re-encrypted or cited (`cited`). The core's
        `Purpose::min_decrypt_only_secs`, held equal by the vectors."""
        return {
            Purpose.RUN_HANDLE: 24 * 3600 + 60,
            Purpose.DPOP_TOKEN_NONCE: 2 * 300 + 5,
            Purpose.DPOP_RESOURCE_NONCE: 2 * 300 + 5,
            Purpose.CALL_CHAIN: call_chain_overlap_secs(CALL_CHAIN_WINDOW_MAX_SECS),
            # A media link and a Portal challenge live at most a day (the
            # gateway refuses a longer setting), plus 60 s.
            Purpose.MEDIA_LINK: TOKEN_LIFETIME_MAX_SECS + 60,
            Purpose.PORTAL_CHALLENGE: TOKEN_LIFETIME_MAX_SECS + 60,
            # An approval's content binding is made when its hold is raised
            # and checked when the approved call is retried: the longest hold
            # window, then the approved token's hour, plus 60 s.
            Purpose.APPROVAL_BINDING: APPROVAL_BINDING_LIFETIME_MAX_SECS + 60,
            Purpose.SESSION_CSRF: session_csrf_overlap_secs(SESSION_LIFETIME_MAX_SECS),
            # A self-test challenge lives 120 s, plus 60 s of skew either way.
            Purpose.FORWARDED_CANARY: FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS + 2 * FORWARDED_CANARY_CHALLENGE_SKEW_SECS,
            # An activation handle is presented for at most its capped
            # lifetime (a day from its issue), plus 60 s of skew.
            Purpose.SKILL_ACTIVATION: SKILL_ACTIVATION_LIFETIME_MAX_SECS + 60,
            # A carried continuity is checked within its lifetime of the
            # call it rides on, plus 60 s of skew.
            Purpose.CARRIED_CONTINUITY: CARRIED_CONTINUITY_LIFETIME_SECS + 60,
            # A saved plan is applied within its validity, plus 60 s of skew.
            Purpose.CONFIG_AS_CODE: SAVED_PLAN_LIFETIME_MAX_SECS + 60,
        }.get(self, 0)

    @property
    def rotates(self) -> bool:
        """Whether this purpose's keys follow the keyring's rotation (made
        with the encrypting version, checked with the version they name).
        False for `ASSERTED_ID` alone, whose products name no version: its
        key is the keying version's, and the rotating derivations refuse it.
        The core's `Purpose::rotates`, held equal by the vectors."""
        return self is not Purpose.ASSERTED_ID

    @property
    def cited(self) -> bool:
        """Whether what this purpose's keys make is kept in records that
        name the version: a keyed record reference, a run fact's MAC, a
        keyed placeholder of redacted personal data (kept in the audit
        records it replaced the data in, and matched against later only
        with the key of the version it names), and a keyed record id (kept
        in the sealed audit chain rows and run events for as long as they
        are retained, and recomputed by erasure by record). A version is
        never retired while a record cites it, however long ago it stopped
        sealing."""
        return self in (Purpose.RECORD_REF, Purpose.FACT_HMAC, Purpose.PII_PLACEHOLDER, Purpose.RECORD_ID)

    @classmethod
    def from_code(cls, code: int) -> Optional["Purpose"]:
        return next((p for p in cls if p.code == code), None)

    @classmethod
    def from_label(cls, label: str) -> Optional["Purpose"]:
        return next((p for p in cls if p.label == label), None)

    def __str__(self) -> str:
        return self.label


#: The longest an MCP session token or a media download link the gateway
#: issues may live, in seconds (`JWT_EXPIRES_IN_SECS` and
#: `BRUTOR_MEDIA_SIGNED_URL_TTL_SECS` are refused above it). The core's
#: `TOKEN_LIFETIME_MAX_SECS`, held equal by the vectors.
TOKEN_LIFETIME_MAX_SECS = 24 * 3600

#: The longest an approval's content binding is checked after it was made:
#: a hold waits at most seven days for its decision, and the approved token is
#: redeemed within the hour after it. The core's
#: `APPROVAL_BINDING_LIFETIME_MAX_SECS`.
APPROVAL_BINDING_LIFETIME_MAX_SECS = 7 * 24 * 3600 + 3600

#: The longest delegation window, in seconds, a gateway accepts (the core
#: refuses `BRUTOR_A2A_DELEGATION_MAX_AGE_SECS` above it): one day, so a
#: call-chain header never outlives a run handle. The core's
#: `CALL_CHAIN_WINDOW_MAX_SECS`, held equal by the vectors.
CALL_CHAIN_WINDOW_MAX_SECS = 24 * 3600

#: The clock skew a call-chain header is accepted with, either way.
CALL_CHAIN_LEEWAY_SECS = 60


def call_chain_overlap_secs(window_secs: int) -> int:
    """How long a call-chain header made under a version is accepted, for a
    gateway whose delegation window is `window_secs`."""
    return window_secs + CALL_CHAIN_LEEWAY_SECS


#: The longest browser session, in seconds: an Admin Console session (eight
#: hours) or a Portal session (`JWT_EXPIRES_IN_SECS`, which the gateway refuses
#: above one day). The core's `SESSION_LIFETIME_MAX_SECS`, held equal by the
#: vectors.
SESSION_LIFETIME_MAX_SECS = 24 * 3600

#: How long a forwarded-certificate self-test challenge is accepted after it
#: was made, and the clock skew either way (the core's constants).
FORWARDED_CANARY_CHALLENGE_LIFETIME_SECS = 120
FORWARDED_CANARY_CHALLENGE_SKEW_SECS = 60

#: The longest a skill activation lives from its issue, however often its
#: sliding lifetime is renewed (the core's `SKILL_ACTIVATION_LIFETIME_MAX_SECS`,
#: held equal by the vectors).
SKILL_ACTIVATION_LIFETIME_MAX_SECS = 24 * 3600

#: How long a carried continuity is accepted after it was made: the one hop
#: of the gateway's own delegated call (the core's
#: `CARRIED_CONTINUITY_LIFETIME_SECS`, held equal by the vectors).
CARRIED_CONTINUITY_LIFETIME_SECS = 60

#: The clock skew a session's CSRF token is accepted with.
SESSION_CSRF_LEEWAY_SECS = 60

#: How long a saved configuration plan may be applied after it was made
#: (`POST /v1/admin/config/plan`; the core's `SAVED_PLAN_LIFETIME_MAX_SECS`,
#: held equal by the vectors).
SAVED_PLAN_LIFETIME_MAX_SECS = 3600


def session_csrf_overlap_secs(session_lifetime_secs: int) -> int:
    """How long a CSRF token made under a version is checked, for a session
    that lives `session_lifetime_secs`."""
    return session_lifetime_secs + SESSION_CSRF_LEEWAY_SECS

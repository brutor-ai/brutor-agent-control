# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A loaded keyring: every version of the document, its root unwrapped through
its backend (a retired version's never is).

    backend KEK (the local master secret, or a KMS key)
      └─ wraps  version root (32 random bytes, one per key id)
           └─ HKDF-SHA256(salt = the version's salt, info = domain | "seal" | purpose)
                                                       → the purpose's key-encryption key
                └─ wraps a fresh data key per value (`envelope.py`)
           └─ HKDF-SHA256(salt, info = domain | "derive" | purpose | context)
                                                       → MAC and nonce keys

The encrypting version is the `active` one, or the `staged` one once its
activation time has passed. `staged`, `active` and `decrypt_only` versions
decrypt; a `retired` one never does. The same rules as the core's
`crates/brutor-keyring/src/keyring.rs`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from app.services.keyring import crypto
from app.services.keyring.backend import Backends
from app.services.keyring.document import KeyringDocument, VersionState
from app.services.keyring.errors import BackendError, Invalid, RetiredKid, UnknownKid, WrongPurpose
from app.services.keyring.local import LOCAL, LocalBackend
from app.services.keyring.purpose import Purpose, PurposeKind


def root_aad(kid: str) -> bytes:
    """The additional data a version's wrapped root is bound to."""
    return crypto.info([b"root", kid.encode()])


def check_value(kid: str, root: bytes) -> bytes:
    """The check value of a root: a root that unwraps to other bytes than it
    was created with is refused."""
    return crypto.hmac_sha256(root, crypto.info([b"check", kid.encode()]))[:16]


@dataclass(frozen=True)
class LoadedVersion:
    kid: str
    state: VersionState
    activate_at: Optional[int]
    salt: bytes = field(repr=False)
    check: bytes = field(repr=False)
    #: None for a retired version.
    root: Optional[bytes] = field(repr=False, default=None)


@dataclass(frozen=True)
class DerivedKey:
    """A key derived for a caller, with the key id of its version: store or
    send the key id with what the key made."""

    kid: str
    key: bytes = field(repr=False)


@dataclass(frozen=True)
class VersionStatus:
    kid: str
    #: The state at the time asked (a staged version past its activation
    #: time reports `active`, the version it replaced `decrypt_only`).
    state: VersionState
    encrypting: bool


class Keyring:
    """A loaded keyring. Immutable: a change is a new keyring."""

    def __init__(self, source: str, versions: List[LoadedVersion]):
        self.source = source
        self.versions = versions

    def __repr__(self) -> str:
        return f"Keyring(source={self.source!r}, kids={[v.kid for v in self.versions]})"

    @classmethod
    def load(cls, doc: KeyringDocument, backends: Backends, source: str) -> "Keyring":
        """Unwrap every root that is not retired and check it. All or
        nothing: a root that does not unwrap fails the whole load."""
        doc.validate()
        versions = []
        for record in doc.versions:
            root: Optional[bytes] = None
            if record.state is not VersionState.RETIRED:
                if record.root.origin == "destroyed":
                    raise Invalid(f"{record.kid}: the root of a version that is not retired is destroyed")
                if record.root.origin == "wrapped":
                    wrapped = record.root.wrapped
                    root = backends.get(wrapped.backend).unwrap(wrapped, root_aad(record.kid))
                else:
                    local = backends.get(LOCAL)
                    if not isinstance(local, LocalBackend):
                        raise BackendError(LOCAL, record.root.key_ref or "", "no local backend to derive from")
                    derived = local.bootstrap(record.root.key_ref or "")
                    if derived.kid != record.kid or derived.salt != record.salt:
                        raise Invalid(f"{record.kid}: the bootstrap version does not belong to this master secret")
                    root = derived.root
                if len(root) != crypto.KEY_LEN:
                    raise Invalid(f"a key is {crypto.KEY_LEN} bytes")
                if not crypto.equal(check_value(record.kid, root), record.check):
                    raise Invalid(f"{record.kid}: the root does not match its check value")
            versions.append(LoadedVersion(record.kid, record.state, record.activate_at, record.salt,
                                          record.check, root))
        return cls(source, versions)

    @classmethod
    def bootstrap(cls, local: LocalBackend) -> "Keyring":
        """The keyring of an installation whose key table is empty: its
        bootstrap version only."""
        b = local.bootstrap_version()
        return cls("bootstrap", [LoadedVersion(b.kid, VersionState.ACTIVE, None, b.salt,
                                               check_value(b.kid, b.root), b.root)])

    def _staged_live(self, now: int) -> Optional[LoadedVersion]:
        return next((v for v in self.versions if v.state is VersionState.STAGED
                     and v.activate_at is not None and v.activate_at <= now), None)

    def encrypting(self, now: int) -> LoadedVersion:
        staged = self._staged_live(now)
        if staged is not None:
            return staged
        return next(v for v in self.versions if v.state is VersionState.ACTIVE)

    def encrypting_kid(self, now: int) -> str:
        return self.encrypting(now).kid

    def effective_state(self, v: LoadedVersion, now: int) -> VersionState:
        if v.state is VersionState.STAGED and v.activate_at is not None and v.activate_at <= now:
            return VersionState.ACTIVE
        if v.state is VersionState.ACTIVE and self._staged_live(now) is not None:
            return VersionState.DECRYPT_ONLY
        return v.state

    def decrypting(self, kid: str) -> LoadedVersion:
        """The version `kid`, if it decrypts. Unknown and retired key ids are
        refused by name."""
        v = next((v for v in self.versions if v.kid == kid), None)
        if v is None:
            raise UnknownKid(kid)
        if v.root is None:
            raise RetiredKid(kid)
        return v

    def knows(self, kid: str) -> bool:
        return any(v.kid == kid for v in self.versions)

    def status(self, now: int) -> List[VersionStatus]:
        encrypting = self.encrypting_kid(now)
        return [VersionStatus(v.kid, self.effective_state(v, now), v.kid == encrypting) for v in self.versions]

    @staticmethod
    def sealing_kek(v: LoadedVersion, purpose: Purpose) -> bytes:
        if purpose.kind is not PurposeKind.SEAL:
            raise WrongPurpose(f"{purpose} derives keys; it does not seal")
        if v.root is None:
            raise RetiredKid(v.kid)
        return crypto.hkdf(v.salt, v.root, [b"seal", purpose.label.encode()])

    @staticmethod
    def _derive_from(v: LoadedVersion, purpose: Purpose, context: bytes) -> DerivedKey:
        if purpose.kind is not PurposeKind.DERIVE:
            raise WrongPurpose(f"{purpose} seals values; it derives no key")
        if v.root is None:
            raise RetiredKid(v.kid)
        return DerivedKey(v.kid, crypto.hkdf(v.salt, v.root, [b"derive", purpose.label.encode(), context]))

    @staticmethod
    def _rotating(purpose: Purpose) -> None:
        if not purpose.rotates:
            raise WrongPurpose(f"{purpose} does not rotate: its key is the keying version's (derive_stable)")

    def derive(self, purpose: Purpose, context: bytes, now: int) -> DerivedKey:
        """The key for `purpose` and `context` from the encrypting version.
        Refused for a purpose that does not rotate (`derive_stable`)."""
        self._rotating(purpose)
        return self._derive_from(self.encrypting(now), purpose, context)

    def keying(self) -> LoadedVersion:
        """The keying version: the oldest version that is active or decrypts
        only (the time plays no part)."""
        return next(v for v in self.versions if v.state in (VersionState.ACTIVE, VersionState.DECRYPT_ONLY))

    def keying_kid(self) -> str:
        return self.keying().kid

    def derive_stable(self, purpose: Purpose, context: bytes) -> DerivedKey:
        """The key for `purpose` (one that does not rotate) and `context` from
        the keying version: the same key through every rotation, until that
        version is retired as an acknowledged split. Refused for a rotating
        purpose."""
        if purpose.rotates:
            raise WrongPurpose(f"{purpose} rotates: its key is the encrypting version's (derive)")
        return self._derive_from(self.keying(), purpose, context)

    def derive_with(self, kid: str, purpose: Purpose, context: bytes) -> DerivedKey:
        """The key for `purpose` and `context` from version `kid`, to check
        what that version made."""
        return self._derive_from(self.decrypting(kid), purpose, context)

    def derive_all(self, purpose: Purpose, context: bytes, now: int) -> List[DerivedKey]:
        """The key from every version that decrypts, the encrypting one first.
        Refused for a purpose that does not rotate."""
        self._rotating(purpose)
        encrypting = self.encrypting(now)
        out = [self._derive_from(encrypting, purpose, context)]
        out += [self._derive_from(v, purpose, context) for v in self.versions
                if v.kid != encrypting.kid and v.root is not None]
        return out

    def transition_to(self, nxt: "Keyring") -> Optional[str]:
        """Why a change from this keyring to `nxt` would lose a key that may
        still protect data, or None when it keeps every one: a version that
        is not retired dropped, a version's material changed, or a retired
        version back."""
        for old in self.versions:
            new = next((n for n in nxt.versions if n.kid == old.kid), None)
            if new is None:
                if old.state is not VersionState.RETIRED:
                    return (f"the new keyring drops the version {old.kid} ({old.state}), which may still "
                            "protect data; retire it after its values are re-encrypted instead")
                continue
            if not crypto.equal(new.check, old.check):
                return f"the version {old.kid} has other key material in the new keyring"
            if old.state is VersionState.RETIRED and new.state is not VersionState.RETIRED:
                return f"the retired version {old.kid} cannot come back"
        return None

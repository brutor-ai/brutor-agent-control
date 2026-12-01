# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring document: the versions of the installation's root key, each with
its state and its root as a key backend wrapped it. It holds no clear key
material. The key table (`keyring_versions`) stores it a version per row;
this is its in-memory form and its JSON, which is the core's
(`crates/brutor-keyring/src/document.rs`), field for field, with the same
rules.
"""

from __future__ import annotations

import base64
import binascii
import enum
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional

from app.services.keyring.backend import WrappedKey
from app.services.keyring.errors import Invalid

FORMAT = "brutor-keyring/2"
MAX_VERSIONS = 256
#: The longest key id: a run handle carries the key id it was sealed under,
#: and its grammar has room for 16 characters (the core's `MAX_KID_LEN`).
MAX_KID_LEN = 16
_KID = re.compile(r"^[a-z][a-z0-9-]{2,%d}$" % (MAX_KID_LEN - 1))
#: What the bootstrap version's key id starts with; the hex digits of the
#: master's fingerprint fill it to `MAX_KID_LEN`.
BOOTSTRAP_KID_PREFIX = "boot-"
#: What a rotation's new key id starts with; random hex digits follow.
ROTATION_KID_PREFIX = "kr-"


class VersionState(enum.Enum):
    #: Created; decrypts at once, becomes the encrypting version at its
    #: activation time, when every component has had time to load it.
    STAGED = "staged"
    #: The encrypting version. Exactly one.
    ACTIVE = "active"
    #: Decrypts what it sealed; seals nothing. Its values are re-encrypted.
    DECRYPT_ONLY = "decrypt_only"
    #: Decrypts nothing; kept so a value under it is refused by name.
    RETIRED = "retired"

    def __str__(self) -> str:
        return self.value


def valid_kid(kid: str) -> bool:
    """3 to `MAX_KID_LEN` characters of lower-case letters, digits and `-`,
    starting with a letter."""
    return isinstance(kid, str) and _KID.match(kid) is not None


@dataclass(frozen=True)
class RootProtection:
    """How a version's root is protected: `wrapped` by a backend, or the
    `bootstrap` version derived from the local backend's master secret."""

    origin: str
    wrapped: Optional[WrappedKey] = None
    key_ref: Optional[str] = None

    @classmethod
    def wrapped_by(cls, wrapped: WrappedKey) -> "RootProtection":
        return cls(origin="wrapped", wrapped=wrapped)

    @classmethod
    def bootstrap(cls, key_ref: str) -> "RootProtection":
        return cls(origin="bootstrap", key_ref=key_ref)

    @classmethod
    def destroyed(cls, key_ref: str) -> "RootProtection":
        """A retired version's root, destroyed when it was retired: nothing
        can unwrap it again. `key_ref` names the key it was wrapped under."""
        return cls(origin="destroyed", key_ref=key_ref)

    def to_dict(self) -> Dict[str, Any]:
        if self.origin == "wrapped":
            w = self.wrapped
            return {"origin": "wrapped", "wrapped": {
                "backend": w.backend, "key_ref": w.key_ref, "blob": _b64(w.blob),
            }}
        return {"origin": self.origin, "key_ref": self.key_ref}

    @classmethod
    def from_dict(cls, value: Any) -> "RootProtection":
        if not isinstance(value, dict):
            raise Invalid("the keyring document is invalid: a root is not an object")
        origin = value.get("origin")
        if origin == "wrapped":
            _fields(value, {"origin", "wrapped"}, "root")
            w = value["wrapped"]
            if not isinstance(w, dict):
                raise Invalid("the keyring document is invalid: a wrapped root is not an object")
            _fields(w, {"backend", "key_ref", "blob"}, "wrapped root")
            return cls.wrapped_by(WrappedKey(_text(w["backend"]), _text(w["key_ref"]), _unb64(w["blob"])))
        if origin in ("bootstrap", "destroyed"):
            _fields(value, {"origin", "key_ref"}, "root")
            return cls(origin=origin, key_ref=_text(value["key_ref"]))
        raise Invalid(f"the keyring document is invalid: unknown root origin {origin!r}")


@dataclass(frozen=True)
class VersionRecord:
    kid: str
    state: VersionState
    created_at: int
    salt: bytes = field(repr=False)
    check: bytes = field(repr=False)
    root: RootProtection = field(repr=False)
    activate_at: Optional[int] = None
    retired_at: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"kid": self.kid, "state": self.state.value, "created_at": self.created_at}
        if self.activate_at is not None:
            out["activate_at"] = self.activate_at
        if self.retired_at is not None:
            out["retired_at"] = self.retired_at
        out.update({"salt": _b64(self.salt), "check": _b64(self.check), "root": self.root.to_dict()})
        return out

    @classmethod
    def from_dict(cls, value: Any) -> "VersionRecord":
        if not isinstance(value, dict):
            raise Invalid("the keyring document is invalid: a version is not an object")
        _fields(value, {"kid", "state", "created_at", "activate_at", "retired_at", "salt", "check", "root"},
                "version", required={"kid", "state", "created_at", "salt", "check", "root"})
        try:
            state = VersionState(value["state"])
        except ValueError:
            raise Invalid(f"the keyring document is invalid: unknown state {value['state']!r}") from None
        return cls(
            kid=_text(value["kid"]),
            state=state,
            created_at=_int(value["created_at"]),
            activate_at=None if value.get("activate_at") is None else _int(value["activate_at"]),
            retired_at=None if value.get("retired_at") is None else _int(value["retired_at"]),
            salt=_unb64(value["salt"]),
            check=_unb64(value["check"]),
            root=RootProtection.from_dict(value["root"]),
        )


@dataclass(frozen=True)
class KeyringDocument:
    format: str
    versions: List[VersionRecord]

    def version(self, kid: str) -> Optional[VersionRecord]:
        return next((v for v in self.versions if v.kid == kid), None)

    def active(self) -> Optional[VersionRecord]:
        return next((v for v in self.versions if v.state is VersionState.ACTIVE), None)

    def staged(self) -> Optional[VersionRecord]:
        return next((v for v in self.versions if v.state is VersionState.STAGED), None)

    def keying_version(self) -> Optional[VersionRecord]:
        """The keying version: the oldest listed version that is active or
        decrypts only. The key of a purpose that does not rotate (the
        asserted run and session ids) is this version's; staging, activating
        and retiring a later version never move it. The core's
        `KeyringDocument::keying_version`."""
        return next((v for v in self.versions
                     if v.state in (VersionState.ACTIVE, VersionState.DECRYPT_ONLY)), None)

    def with_version(self, record: VersionRecord) -> "KeyringDocument":
        """The document with `record` in place of the version of its key id,
        or added after the others."""
        if self.version(record.kid) is None:
            return replace(self, versions=[*self.versions, record])
        return replace(self, versions=[record if v.kid == record.kid else v for v in self.versions])

    def validate(self) -> None:
        """Every rule a document meets: the format, 1 to 256 versions, unique
        well-formed key ids, exactly one active version, at most one staged
        one (with an activation time), 32-byte salts, 16-byte check values, a
        retirement time on every retired version and on no other, and at most
        one bootstrap version, whose key id starts `boot-`."""

        def bad(why: str) -> None:
            raise Invalid(f"the keyring document is invalid: {why}")

        if self.format != FORMAT:
            bad(f"format {self.format!r}, expected {FORMAT!r}")
        if not 1 <= len(self.versions) <= MAX_VERSIONS:
            bad(f"it lists {len(self.versions)} versions (1 to {MAX_VERSIONS})")
        seen = set()
        for v in self.versions:
            if not valid_kid(v.kid):
                bad(f"the key id {v.kid!r} is not well formed")
            if v.kid in seen:
                bad(f"the key id {v.kid} is listed twice")
            seen.add(v.kid)
            if len(v.salt) != 32:
                bad(f"{v.kid}: the salt is not 32 bytes")
            if len(v.check) != 16:
                bad(f"{v.kid}: the check value is not 16 bytes")
            if v.state is VersionState.STAGED and v.activate_at is None:
                bad(f"{v.kid}: a staged version has an activation time")
            if v.state is not VersionState.STAGED and v.activate_at is not None:
                bad(f"{v.kid}: only a staged version has an activation time")
            if (v.state is VersionState.RETIRED) != (v.retired_at is not None):
                bad(f"{v.kid}: a retirement time is on retired versions only")
            if v.root.origin == "destroyed" and v.state is not VersionState.RETIRED:
                bad(f"{v.kid}: only a retired version's root is destroyed")
            if v.root.origin == "bootstrap" and not v.kid.startswith(BOOTSTRAP_KID_PREFIX):
                bad(f"{v.kid}: a bootstrap version's key id starts {BOOTSTRAP_KID_PREFIX}")
        active = sum(1 for v in self.versions if v.state is VersionState.ACTIVE)
        if active != 1:
            bad(f"{active} active versions (exactly one)")
        if sum(1 for v in self.versions if v.state is VersionState.STAGED) > 1:
            bad("more than one staged version")
        if sum(1 for v in self.versions if v.root.origin == "bootstrap") > 1:
            bad("more than one bootstrap version")

    def to_dict(self) -> Dict[str, Any]:
        return {"format": self.format, "versions": [v.to_dict() for v in self.versions]}

    def to_json(self) -> str:
        self.validate()
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, value: Any) -> "KeyringDocument":
        if not isinstance(value, dict):
            raise Invalid("the keyring document is invalid: not an object")
        _fields(value, {"format", "versions"}, "document")
        if not isinstance(value["versions"], list):
            raise Invalid("the keyring document is invalid: versions is not a list")
        doc = cls(format=_text(value["format"]), versions=[VersionRecord.from_dict(v) for v in value["versions"]])
        doc.validate()
        return doc

    @classmethod
    def from_json(cls, text: str) -> "KeyringDocument":
        try:
            value = json.loads(text)
        except ValueError as e:
            raise Invalid(f"the keyring document does not read: {e}") from None
        return cls.from_dict(value)


def _fields(value: Dict[str, Any], allowed: set, what: str, required: Optional[set] = None) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise Invalid(f"the keyring document is invalid: unknown field(s) {sorted(unknown)} in a {what}")
    missing = (required if required is not None else allowed) - set(value)
    if missing:
        raise Invalid(f"the keyring document is invalid: missing field(s) {sorted(missing)} in a {what}")


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise Invalid("the keyring document is invalid: a text field is not text")
    return value


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Invalid("the keyring document is invalid: a time is not a whole number")
    return value


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: Any) -> bytes:
    try:
        return base64.b64decode(_text(value), validate=True)
    except (binascii.Error, ValueError):
        raise Invalid("the keyring document is invalid: a value is not base64") from None

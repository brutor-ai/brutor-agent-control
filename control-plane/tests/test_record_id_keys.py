# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The record-id keys from the keyring

Erasure by record recomputes the keyed hash a sealed basis holds, under every
key version the tenant retains. The keys are the keyring's: one derived key of
the record-id purpose per keyring version, for the tenant's context. These
tests pin that a sealed value names its keyring version by the version's key
id, that a retired version keeps its id and only stops deriving, and that
every way of not having the key fails closed (`RecordKeyUnavailable`), never
a hash under some other key.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.services import record_id
from app.services.keyring import crypto
from app.services.keyring.document import VersionState
from app.services.keyring.keyring import Keyring, LoadedVersion, check_value
from app.services.keyring.purpose import Purpose

APP = Path(__file__).resolve().parent.parent / "app"


def _version(kid: str, state: VersionState, root: bytes) -> LoadedVersion:
    salt = crypto.hmac_sha256(b"salt", kid.encode())
    return LoadedVersion(kid, state, None, salt, check_value(kid, root),
                         None if state is VersionState.RETIRED else root)


def _ring(*states: VersionState) -> Keyring:
    return Keyring("test", [
        _version(f"kr-{i:012x}", state, crypto.hmac_sha256(b"root", bytes([i])))
        for i, state in enumerate(states, start=1)
    ])


@pytest.fixture
def stand_in_purpose(monkeypatch):
    """A derive purpose in place of the record-id one, for a build whose
    keyring does not have it yet; the real one where it does."""
    real = Purpose.from_label("record-id")
    purpose = real or Purpose.RECORD_REF
    monkeypatch.setattr(record_id, "_record_id_purpose", lambda: purpose)
    return purpose


def _keys(monkeypatch, ring: Keyring) -> record_id.KeyringRecordIdKeys:
    keys = record_id.KeyringRecordIdKeys(lambda: b"\x00" * 32)
    monkeypatch.setattr(keys, "_ring", lambda: ring)
    return keys


def _kid(i: int) -> str:
    return f"kr-{i:012x}"


def test_a_version_is_named_by_its_key_id_and_derives_per_tenant(monkeypatch, stand_in_purpose):
    ring = _ring(VersionState.DECRYPT_ONLY, VersionState.DECRYPT_ONLY, VersionState.ACTIVE)
    keys = _keys(monkeypatch, ring)
    for v in ring.versions:
        want = ring.derive_with(v.kid, stand_in_purpose, b"tenant-a").key
        assert keys.key("tenant-a", v.kid) == record_id.RecordIdKey(v.kid, want)
    assert keys.current("tenant-a").kid == _kid(3)
    assert keys.retained_kids("tenant-a") == [_kid(1), _kid(2), _kid(3)]
    # Per tenant: the same version derives another key for another tenant.
    assert keys.key("tenant-a", _kid(1)).key != keys.key("tenant-b", _kid(1)).key


def test_a_retired_version_keeps_its_id_and_derives_nothing(monkeypatch, stand_in_purpose):
    ring = _ring(VersionState.RETIRED, VersionState.DECRYPT_ONLY, VersionState.ACTIVE)
    keys = _keys(monkeypatch, ring)
    assert keys.retained_kids("t") == [_kid(2), _kid(3)]
    with pytest.raises(record_id.RecordKeyUnavailable):
        keys.key("t", _kid(1))
    assert keys.key("t", _kid(2)).key == ring.derive_with(_kid(2), stand_in_purpose, b"t").key


@pytest.mark.parametrize("kid", [_kid(4), "kr-unknown", "", 1, None, "KR-000000000001"])
def test_a_version_the_keyring_does_not_have_is_unavailable(monkeypatch, stand_in_purpose, kid):
    keys = _keys(monkeypatch, _ring(VersionState.DECRYPT_ONLY, VersionState.ACTIVE, VersionState.STAGED))
    with pytest.raises(record_id.RecordKeyUnavailable):
        keys.key("t", kid)


def test_a_version_whose_id_a_sealed_value_cannot_carry_does_not_seal(monkeypatch, stand_in_purpose):
    """A key id outside the keyring's grammar (a stored document the keyring
    would refuse; here a longer one) seals nothing (fail closed) and is not a
    version a sealed hash can name. A bootstrap id is in the grammar."""
    root = crypto.hmac_sha256(b"root", b"long")
    long_kid = "kr-" + "0" * 46
    ring = Keyring("test", [_version(long_kid, VersionState.ACTIVE, root)])
    keys = _keys(monkeypatch, ring)
    with pytest.raises(record_id.RecordKeyUnavailable):
        keys.current("t")
    assert keys.retained_kids("t") == []


def test_a_fresh_installation_seals_under_its_bootstrap_version(monkeypatch, stand_in_purpose):
    """A never-rotated keyring has only its bootstrap version (`boot-` and
    16 hex digits): it seals, never `RecordKeyUnavailable`."""
    boot = "boot-4f112d0d1e50a8b2"
    ring = Keyring("test", [_version(boot, VersionState.ACTIVE, crypto.hmac_sha256(b"root", b"boot"))])
    keys = _keys(monkeypatch, ring)
    key = keys.current("t")
    assert key.kid == boot
    assert record_id.seal_record_with(key, "t", "application", "APP-1").startswith(f"rid1:{boot}:")
    assert keys.retained_kids("t") == [boot]


def test_a_staged_version_is_retained_but_does_not_seal_yet(monkeypatch, stand_in_purpose):
    keys = _keys(monkeypatch, _ring(VersionState.ACTIVE, VersionState.STAGED))
    assert keys.current("t").kid == _kid(1)
    assert keys.retained_kids("t") == [_kid(1), _kid(2)]


def test_a_keyring_that_does_not_load_is_unavailable(monkeypatch, stand_in_purpose):
    from app.services.keyring.errors import NotLoaded

    class Broken:
        def keyring(self, master, *, sealing):
            raise NotLoaded("the key table does not read")

    monkeypatch.setattr("app.services.keyring.runtime.runtime", lambda: Broken())
    keys = record_id.KeyringRecordIdKeys(lambda: b"\x00" * 32)
    for call in (lambda: keys.current("t"), lambda: keys.key("t", _kid(1)), lambda: keys.retained_kids("t")):
        with pytest.raises(record_id.RecordKeyUnavailable):
            call()


def test_without_the_purpose_nothing_is_derived(monkeypatch):
    """A keyring without the record-id purpose seals and recomputes nothing:
    no fallback to another purpose's key."""
    from app.services.keyring import purpose as purpose_module

    real = purpose_module.Purpose.from_label
    monkeypatch.setattr(purpose_module.Purpose, "from_label",
                        classmethod(lambda cls, label: None if label == "record-id" else real(label)))
    keys = _keys(monkeypatch, _ring(VersionState.ACTIVE))
    for call in (lambda: keys.current("t"), lambda: keys.key("t", _kid(1)), lambda: keys.retained_kids("t")):
        with pytest.raises(record_id.RecordKeyUnavailable, match="no record-id purpose"):
            call()


def test_this_build_has_the_purpose_or_fails_closed(monkeypatch):
    """Today's keyring either has the record-id purpose (and it derives) or
    not (and every call is unavailable)."""
    keys = _keys(monkeypatch, _ring(VersionState.ACTIVE))
    if Purpose.from_label("record-id") is None:
        with pytest.raises(record_id.RecordKeyUnavailable):
            keys.current("t")
    else:
        assert keys.current("t").kid == _kid(1)


def test_the_process_default_is_unavailable_until_configured():
    previous = record_id.configure(record_id.UnavailableRecordIdKeys())
    try:
        with pytest.raises(record_id.RecordKeyUnavailable):
            record_id.seal_record("t", "application", "APP-1", _kid(1))
        with pytest.raises(record_id.RecordKeyUnavailable):
            record_id.retained_kids("t")
    finally:
        record_id.configure(previous)


def test_no_retained_version_is_unavailable():
    with pytest.raises(record_id.RecordKeyUnavailable):
        record_id.retained_kids("t", source=_EmptyKeys())


class _EmptyKeys:
    def current(self, tenant_id):
        raise record_id.RecordKeyUnavailable("none")

    def key(self, tenant_id, kid):
        raise record_id.RecordKeyUnavailable("none")

    def retained_kids(self, tenant_id):
        return []


def test_every_version_is_hashed_oldest_first():
    keys = record_id.FixedRecordIdKeys({_kid(1): b"\x01" * 32, _kid(2): b"\x02" * 32}, current=_kid(2))
    hashes = record_id.seal_under_every_version("t", "application", "APP-1", source=keys)
    assert [record_id.key_kid(h) for h in hashes] == [_kid(1), _kid(2)]
    assert len(set(hashes)) == 2


@pytest.mark.parametrize("kid", ["k1", "1abc", "kr_0001", "kr-" + "0" * 46, "", "KR-1"])
def test_a_key_id_a_sealed_value_cannot_carry_is_no_key(kid):
    with pytest.raises(ValueError):
        record_id.RecordIdKey(kid, b"\x07" * 32)


def test_a_key_never_prints():
    key = record_id.RecordIdKey(_kid(1), b"\x07" * 32)
    assert "\\x07" not in repr(key) and "07070707" not in repr(key)


def test_the_purpose_is_named_in_exactly_one_place():
    """Only `record_id._record_id_purpose` names the keyring purpose of the
    record-id key (the keyring's own purpose table aside)."""
    hits = []
    for path in sorted(APP.rglob("*.py")):
        if path.relative_to(APP).as_posix() == "services/keyring/purpose.py":
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if re.search(r"""["']record-id["']|Purpose\.RECORD_ID\b""", line):
                hits.append(f"{path.relative_to(APP)}:{n}")
    assert len(hits) == 1 and hits[0].startswith("services/record_id.py:"), hits


def test_only_the_record_id_module_macs_a_record_id():
    """The construction lives in one module: no other module of the
    application names the record-id or raw domain."""
    hits = []
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        text = path.read_text(encoding="utf-8")
        if rel in ("constants/outcomes.py", "services/record_id.py"):
            continue
        if re.search(r"RECORD_ID_HMAC_DOMAIN|RAW_HMAC_DOMAIN|brutor-record-id/1|brutor-outcome-basis-raw/1", text):
            hits.append(rel)
    assert hits == []


def test_the_real_purpose_derives_the_published_keyring_vectors(monkeypatch):
    """With the keyring's record-id purpose wired (no stand-in), each version
    of the published vector keyring (boot, retired, active) is named by its
    key id and derives the published per-tenant key; the hash under it is
    the construction over that key."""
    import json

    from app.services.keyring.backend import Backends
    from app.services.keyring.document import KeyringDocument
    from app.services.keyring.local import LocalBackend
    from tests.core_repo import core_repo_path

    vectors = json.loads((core_repo_path() / "crates" / "brutor-keyring" / "vectors" / "keyring-v2.json")
                         .read_text(encoding="utf-8"))
    master = vectors["master"].encode()
    ring = Keyring.load(KeyringDocument.from_dict(vectors["document"]), Backends([LocalBackend(master)]), "vectors")
    assert record_id._record_id_purpose() is Purpose.from_label("record-id") is not None
    keys = _keys(monkeypatch, ring)
    published = {d["context"]: d for d in vectors["derived"] if d["purpose"] == "record-id"}
    kids = [v.kid for v in ring.versions]
    active = published["tenant-a"]["kid"]
    boot = published["tenant-a"]["bootstrap_kid"]
    retired = next(k for k in kids if k not in (active, boot))
    assert keys.key("tenant-a", active).key.hex() == published["tenant-a"]["derived_hex"]
    assert keys.key("tenant-a", boot).key.hex() == published["tenant-a"]["bootstrap_derived_hex"]
    assert keys.key("", active).key.hex() == published[""]["derived_hex"]
    monkeypatch.setattr("app.services.keyring.runtime.now", lambda: 0)
    assert keys.current("tenant-a").kid == active
    # The middle version is retired: it keeps its id and derives nothing.
    assert keys.retained_kids("tenant-a") == [boot, active]
    with pytest.raises(record_id.RecordKeyUnavailable):
        keys.key("tenant-a", retired)
    sealed = record_id.seal_record("tenant-a", "application", "APP-1", active, source=keys)
    assert sealed == record_id.seal_record_with(
        record_id.RecordIdKey(active, bytes.fromhex(published["tenant-a"]["derived_hex"])),
        "tenant-a", "application", "APP-1")
    assert sealed.startswith(f"rid1:{active}:")

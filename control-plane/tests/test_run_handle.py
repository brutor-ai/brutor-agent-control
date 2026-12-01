# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run handle reads here exactly as the gateway reads it.

Support decodes a handle through `app/services/run_handle.py`; the gateway
verifies one in `run_identity.rs`. Both are held to the shared run-identity
cases: `handle_verify_cases` (the checks 1 to 6, in the gateway's order; the
seventh, the principal, is the gateway's alone: support never compares one)
and `handle_inspect_cases` (the route's answer, member for member). The
cases' keys (`constants.handle_keys`) stand for a version's purpose key:
their raw HKDF is injected as the key source.

The installation's keys are the keyring's: the same keyring document and
tenant give the same handle key here as in the gateway. The keyring's
published vectors prove both derive alike for the `run-handle` purpose; the
gateway's source shows the context it derives for; and the key of the
vectors' document for the cases' tenant is pinned as a literal the gateway
pins too.
"""

from __future__ import annotations

import base64
import json
import os
import re

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

from app.services import run_handle as rh
from app.services.keyring import local
from app.services.keyring.backend import Backends
from app.services.keyring.document import KeyringDocument
from app.services.keyring.keyring import Keyring
from app.services.keyring.purpose import Purpose
from tests.core_repo import core_repo_path, core_revision, core_source
from tests.run_identity_cases import constants, section

#: The handle key of the keyring's published vector document
#: (`crates/brutor-keyring/vectors/keyring-v2.json`), version
#: `kr-0123456789ab`, for the tenant `t-fixture`. The gateway pins the same
#: literal: a change to the derivation on either side fails both.
VECTOR_HANDLE_KEY_HEX = "f74efe3e7144599d849a425b6c358b426971c3e08d336a76e0ad9bcee4138166"
VECTOR_KID = "kr-0123456789ab"


class FixtureKeys:
    """The cases' versions: raw HKDF-SHA256 of `ikm` with `salt`, info the
    purpose prefix and the tenant."""

    def __init__(self, handle_keys):
        self._versions = {v["kid"]: v for v in handle_keys}

    def state(self, kid, now):
        v = self._versions.get(kid)
        return v["state"] if v is not None and v["state"] in ("active", "decrypt_only") else None

    def key(self, kid, tenant_id):
        v = self._versions[kid]
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(v["salt_hex"]),
                    info=rh.key_context(tenant_id)).derive(bytes.fromhex(v["ikm_hex"]))


@pytest.fixture(scope="module")
def keys():
    return FixtureKeys(constants()["handle_keys"])


class TestTheConstantsAreTheGateways:
    def test_every_constant(self):
        c = constants()
        assert c["handle_prefix"] == rh.HANDLE_PREFIX and c["handle_version"] == rh.HANDLE_VERSION
        assert c["ad_prefix"].encode() == rh.AD_PREFIX
        assert c["hkdf_info_prefix"].encode() == rh.KEY_CONTEXT_PREFIX
        assert (c["pad_block"], c["max_plaintext_len"], c["max_handle_len"]) == (
            rh.PAD_BLOCK, rh.MAX_PLAINTEXT, rh.MAX_HANDLE_LEN)
        assert (c["min_sealed_len"], c["max_sealed_len"], c["nonce_len"], c["tag_len"]) == (
            rh.MIN_SEALED, rh.MAX_SEALED, rh.NONCE_LEN, rh.TAG_LEN)
        assert (c["max_dep"], c["skew_s"], c["ttl_s"]) == (rh.MAX_DEP, rh.SKEW_SECS, rh.RUN_TTL_SECS)
        assert c["handle_members"] == list(rh.MEMBERS)
        assert c["kid_pattern"] == "^[a-z0-9-]{1,16}$" and c["opened_by_pattern"] == "^[a-z][a-z_]{1,31}$"

    def test_the_primitive_is_the_published_one(self):
        """The cases carry the XChaCha20-Poly1305 vector of the draft that
        defines it: the primitive used here reproduces it."""
        v = constants()["xchacha20poly1305_vector"]
        sealed = crypto_aead_xchacha20poly1305_ietf_encrypt(
            v["plaintext"].encode(), bytes.fromhex(v["aad"]), bytes.fromhex(v["nonce"]), bytes.fromhex(v["key"]))
        assert sealed.hex() == v["sealed"]


class TestTheSharedCases:
    def test_verification_up_to_the_principal(self, keys):
        rows = section("handle_verify_cases")
        assert len(rows) >= 60
        failures = []
        for case in rows:
            opened, step = rh.open_handle(keys, case["request_tenant"], case["handle"], case["now"])
            expect = case["expect"]
            if opened is None:
                got = {"result": "sig_failed", "failed_step": step}
            elif case["now"] >= opened.exp:
                got = {"result": "expired", "kid": opened.kid}
            elif opened.prn != case["request_principal"]:
                # The gateway's seventh check: support never compares a principal.
                got = {"result": "principal_mismatch", "kid": opened.kid}
            else:
                got = {"result": "valid", "root": opened.root, "dep": opened.dep, "sys": opened.sys,
                       "by": opened.by, "iat": opened.iat, "kid": opened.kid}
            if got != expect:
                failures.append(f"{case['name']}: {got} != {expect}")
        assert not failures, failures

    def test_the_inspection_answer(self, keys):
        rows = section("handle_inspect_cases")
        assert len(rows) >= 10
        failures = []
        for case in rows:
            got = rh.inspect_handle(keys, case["request_tenant"], case["handle"], case["now"])
            if got != case["expect"]:
                failures.append(f"{case['name']}: {got} != {case['expect']}")
        assert not failures, failures

    def test_a_failed_handle_yields_none_of_its_plaintext(self, keys):
        for case in section("handle_verify_cases"):
            body = rh.inspect_handle(keys, case["request_tenant"], case["handle"], case["now"])
            if body["result"] == "sig_failed":
                assert set(body) == {"valid", "result", "failed_step", "kid"}, case["name"]


def _vector_ring():
    path = core_repo_path() / "crates" / "brutor-keyring" / "vectors" / "keyring-v2.json"
    assert path.is_file(), f"the keyring vectors are not at {path} ({core_revision()})"
    vectors = json.loads(path.read_text(encoding="utf-8"))
    ring = Keyring.load(KeyringDocument.from_dict(vectors["document"]),
                        Backends([local.LocalBackend(vectors["master"].encode())]), "vectors")
    return ring, vectors


class TestTheKeyIsTheKeyringsAsTheGatewayDerivesIt:
    def test_the_gateway_derives_for_this_context_and_purpose(self):
        source = core_source("services", "run_identity.rs").read_text(encoding="utf-8")
        (prefix,) = re.findall(r'pub const HANDLE_KEY_CONTEXT_PREFIX: &\[u8\] = b"([^"]+)";', source)
        assert prefix.replace("\\0", "\x00").encode() == rh.KEY_CONTEXT_PREFIX
        assert re.search(r"derive_with\(\s*kid,\s*brutor_keyring::Purpose::RunHandle,\s*&handle_key_context\(tenant_id\),",
                         source), f"the gateway's handle key is no longer the keyring's ({core_revision()})"

    def test_the_purpose_derives_alike_on_both_sides(self):
        ring, vectors = _vector_ring()
        rows = [d for d in vectors["derived"] if d["purpose"] == Purpose.RUN_HANDLE.label]
        assert rows, "the keyring vectors derive nothing for the run-handle purpose"
        for d in rows:
            assert ring.derive_with(d["kid"], Purpose.RUN_HANDLE, d["context"].encode()).key.hex() == d["derived_hex"]

    def test_the_handle_key_of_the_vector_keyring(self):
        ring, _ = _vector_ring()
        keys = rh.KeyringHandleKeys(ring)
        assert keys.key(VECTOR_KID, "t-fixture").hex() == VECTOR_HANDLE_KEY_HEX
        assert keys.key(VECTOR_KID, "t-other").hex() != VECTOR_HANDLE_KEY_HEX
        assert keys.state(VECTOR_KID, 0) == "active"
        assert keys.state("kr-00000000dead", 0) is None
        assert keys.state("kr-unknown", 0) is None

    def test_a_handle_sealed_under_the_keyring_reads(self):
        ring, _ = _vector_ring()
        keys = rh.KeyringHandleKeys(ring)
        now = 1_796_126_400
        body = json.dumps({"root": "2ECQ9ZQT5DCMTPG6R23CR7GPRJ", "dep": 1, "prn": "agent:a1", "sys": None,
                           "by": "api", "iat": now, "exp": now + 600}, separators=(",", ":")).encode()
        body += b" " * (-len(body) % 64)
        nonce = bytes(range(24))
        ad = b"brr\x00v1\x00" + VECTOR_KID.encode() + b"\x00t-fixture"
        sealed = nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(body, ad, nonce, keys.key(VECTOR_KID, "t-fixture"))
        handle = f"brr_v1.{VECTOR_KID}." + base64.urlsafe_b64encode(sealed).rstrip(b"=").decode()
        got = rh.inspect_handle(keys, "t-fixture", handle, now)
        assert got["valid"] is True and got["key_state"] == "active" and got["ai_system_id"] is None
        assert got["opened_by"] == "api" and got["delegation_depth"] == 1
        assert rh.inspect_handle(keys, "t-other", handle, now)["failed_step"] == 3


# ---------------------------------------------------------------------------
# The route
# ---------------------------------------------------------------------------

INSPECT = "/v1/admin/runs/handles/inspect"


class _Service:
    master = b"a-master-secret-for-the-route-tests-only-0000"


@pytest.fixture()
def h(monkeypatch, keys):
    from app.api.v1.endpoints.admin.run_handles import create_run_handles_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_run_handles_router(_Service(), BrutorLogger("t"))], extra_tenants=("t-fixture",))
    # The installation keys are the cases' versions; the clock is the cases'.
    monkeypatch.setattr(rh, "installation_keys", lambda master: keys)
    monkeypatch.setattr("app.services.keyring.runtime.now", lambda: constants()["clock_unix"])
    yield harness
    harness.close()


def _trail(h):
    from app.database.models.admin import TenantAdminAuditLog

    s = h.Factory()
    try:
        return [(r.resource_id, r.details) for r in
                s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == "run_handle_inspected").all()]
    finally:
        s.close()


def _case(name):
    return next(c for c in section("handle_inspect_cases") if c["name"] == name)


class TestTheRoute:
    def test_a_handle_reads_and_the_reading_is_audited(self, h):
        case = _case("valid_under_k2")
        r = h.client.post(INSPECT, json={"handle": case["handle"]}, headers=h.headers("t-fixture"))
        assert r.status_code == 200, r.text
        assert r.json() == case["expect"]
        assert r.headers["cache-control"] == "no-store"
        [(resource_id, details)] = _trail(h)
        assert resource_id == case["expect"]["root_task_id"]
        assert {k: details[k] for k in ("kid", "result", "root_task_id", "principal_ref")} == {
            "kid": "k2", "result": "valid", "root_task_id": case["expect"]["root_task_id"], "principal_ref": "agent:a1"}
        assert case["handle"] not in json.dumps(details) and case["handle"].split(".")[2] not in json.dumps(details)

    def test_an_expired_handle_reads(self, h, monkeypatch):
        case = _case("expired_still_decodes")
        monkeypatch.setattr("app.services.keyring.runtime.now", lambda: case["now"])
        r = h.client.post(INSPECT, json={"handle": case["handle"]}, headers=h.headers("t-fixture"))
        assert r.json() == case["expect"]

    def test_a_handle_that_fails_says_which_check_and_nothing_else(self, h):
        case = _case("tampered")
        r = h.client.post(INSPECT, json={"handle": case["handle"]}, headers=h.headers("t-fixture"))
        assert r.status_code == 200 and r.json() == case["expect"]
        [(resource_id, details)] = _trail(h)
        assert resource_id is None and details["failed_step"] == 3 and details["kid"] == "k2"
        assert "principal_ref" not in details and "root_task_id" not in details

    def test_the_tenant_is_the_callers(self, h):
        case = _case("valid_under_k2")
        r = h.client.post(INSPECT, json={"handle": case["handle"]}, headers=h.headers("t1"))
        assert r.json() == {"valid": False, "result": "sig_failed", "failed_step": 3, "kid": "k2"}
        other = h.client.post(INSPECT, json={"handle": case["handle"], "tenant_id": "t-fixture"}, headers=h.headers("t1"))
        assert other.status_code == 403
        assert len(_trail(h)) == 1

    def test_only_the_permission_reads_a_handle(self, h):
        from app.core.admin_user.permissions import PERMISSION_READ_ONLY, Permission

        assert PERMISSION_READ_ONLY[Permission.RUN_INSPECT_HANDLE] is False
        assert Permission.RUN_INSPECT_HANDLE.value == "run:inspect_handle"
        reader = h.limited_headers("t-fixture", [Permission.RESOURCE_GROUP_READ, Permission.PROXY_LOGS_READ])
        r = h.client.post(INSPECT, json={"handle": _case("valid_under_k2")["handle"]}, headers=reader)
        assert r.status_code == 403
        allowed = h.limited_headers("t-fixture", [Permission.RUN_INSPECT_HANDLE])
        assert h.client.post(INSPECT, json={"handle": _case("valid_under_k2")["handle"]}, headers=allowed).status_code == 200

    def test_a_body_that_does_not_validate_never_repeats_the_handle(self, h):
        from app.core import validation_errors

        validation_errors.install(h.app)  # as `create_app` does
        long = "brr_v1.k2." + "A" * 2100
        r = h.client.post(INSPECT, json={"handle": long}, headers=h.headers("t-fixture"))
        assert r.status_code == 422 and "AAAAAAAAAA" not in r.text
        handle = _case("valid_under_k2")["handle"]
        extra = h.client.post(INSPECT, json={"handle": handle, "note": 1}, headers=h.headers("t-fixture"))
        assert extra.status_code == 422 and handle.split(".")[2] not in extra.text
        assert _trail(h) == []


def test_the_installation_keys_are_the_loaded_keyrings():
    from app.services.keyring import runtime as keyring_runtime

    previous = keyring_runtime._runtime
    keyring_runtime.configure(reader=lambda: [], reload_every=30)
    try:
        master = _Service.master
        keys = rh.installation_keys(master)
        ring = keyring_runtime.runtime().keyring(master, sealing=False)
        kid = ring.encrypting_kid(0)
        assert keys.state(kid, 0) == "active"
        assert keys.key(kid, "t1") == ring.derive_with(kid, Purpose.RUN_HANDLE, b"brutor-run-handle-v1\x00t1").key
    finally:
        keyring_runtime._runtime = previous

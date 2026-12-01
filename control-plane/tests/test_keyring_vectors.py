# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring's published vectors, reproduced byte for byte.

`crates/brutor-keyring/vectors/keyring-v2.json` in the core is the one
definition of the keyring's wire formats: a keyring document wrapped by the
local backend (with a retired version whose root is destroyed), an envelope of
each sealing purpose, a key of each deriving purpose, row contexts (whole
values and places in a document) with an envelope bound to each, each
purpose's registered overlap and the longest call-chain window, and the
gateway's call-chain signature headers under a tenant's call-chain key, all
from fixed inputs. The core's own test pins the Rust keyring to
it; this file pins the control plane's. Both components seal and open the
same stored values, so a difference in one byte is a value one of them cannot
read.

The vectors are read from the core's committed HEAD (`tests/core_repo.py`):
the control plane is compared with the core that exists, never with a file
somebody is editing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from app.services.keyring import envelope, local, rotation
from app.services.keyring.context import Row, field_context, json_pointer, row_context
from app.services.keyring.document import KeyringDocument, RootProtection, VersionRecord, VersionState
from app.services.keyring.backend import Backends
from app.services.keyring.keyring import Keyring, check_value, root_aad
from app.services.keyring.purpose import CALL_CHAIN_WINDOW_MAX_SECS, Purpose, PurposeKind, call_chain_overlap_secs
from tests.core_repo import core_repo_path, core_revision, core_source


def _vectors() -> dict:
    path = core_repo_path() / "crates" / "brutor-keyring" / "vectors" / "keyring-v2.json"
    assert path.is_file(), f"the keyring vectors are not at {path} ({core_revision()})"
    return json.loads(path.read_text(encoding="utf-8"))


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _fixed(byte: int) -> bytes:
    return bytes((byte + i) & 0xFF for i in range(32))


def _compute() -> dict:
    """What the Rust test computes, from the same fixed inputs."""
    master = b"keyring-vector-master-secret-do-not-use-0001"
    backend = local.LocalBackend(master)
    kid = "kr-0123456789ab"
    root = _fixed(0x10)
    salt = _fixed(0x40)
    wrapped = backend.wrap_deterministic(_fixed(0x70), bytes([0x0A] * 12), root, root_aad(kid))
    boot = backend.bootstrap_version()
    doc = KeyringDocument(
        format="brutor-keyring/2",
        versions=[
            VersionRecord(
                kid=boot.kid,
                state=VersionState.DECRYPT_ONLY,
                created_at=0,
                salt=boot.salt,
                check=check_value(boot.kid, boot.root),
                root=RootProtection.bootstrap(backend.key_ref),
            ),
            VersionRecord(
                kid="kr-00000000dead",
                state=VersionState.RETIRED,
                created_at=1_700_000_000,
                retired_at=1_760_000_000,
                salt=_fixed(0x50),
                check=_fixed(0x60)[:16],
                root=RootProtection.destroyed(backend.key_ref),
            ),
            VersionRecord(
                kid=kid,
                state=VersionState.ACTIVE,
                created_at=1_763_600_000,
                salt=salt,
                check=check_value(kid, root),
                root=RootProtection.wrapped_by(wrapped),
            ),
        ],
    )
    ring = Keyring.load(doc, Backends([local.LocalBackend(master)]), "vectors")

    envelopes, derived = [], []
    for purpose in Purpose:
        if purpose.kind is PurposeKind.SEAL:
            context = f"table.column:{purpose.code}"
            randomness = envelope.EnvelopeRandomness(
                dek=_fixed(purpose.code),
                wrap_nonce=bytes([purpose.code] * 12),
                value_nonce=bytes([(purpose.code + 0x80) & 0xFF] * 12),
            )
            plaintext = f"the {purpose.label} value"
            token = envelope.seal_deterministic(
                ring, purpose, context.encode(), plaintext.encode(), 0, randomness
            )
            envelopes.append({
                "purpose": purpose.label,
                "code": purpose.code,
                "context": context,
                "plaintext": plaintext,
                "dek_hex": randomness.dek.hex(),
                "wrap_nonce_hex": randomness.wrap_nonce.hex(),
                "value_nonce_hex": randomness.value_nonce.hex(),
                "envelope": token,
            })
        else:
            for context in ("", "tenant-a"):
                # A purpose that does not rotate comes from the keying version
                # (the bootstrap version here, the oldest that decrypts).
                if purpose.rotates:
                    key = ring.derive(purpose, context.encode(), 0)
                else:
                    key = ring.derive_stable(purpose, context.encode())
                boot_key = ring.derive_with(boot.kid, purpose, context.encode())
                derived.append({
                    "purpose": purpose.label,
                    "context": context,
                    "kid": key.kid,
                    "derived_hex": key.key.hex(),
                    "bootstrap_kid": boot_key.kid,
                    "bootstrap_derived_hex": boot_key.key.hex(),
                })
    # The gateway's keyed PII placeholders under the `pii-placeholder` key of
    # a tenant: the first 10 bytes of HMAC-SHA256(key, label 0 category 0
    # canonical value), in `[REDACTED-<CAT>:<kid>:<hex>]`.
    placeholder_key = ring.derive(Purpose.PII_PLACEHOLDER, b"tenant-a", 0)
    pii_placeholders = []
    for category, value in (
        ("email", "Jane.Doe@Example.com"),
        ("email", " jane.doe@example.com "),
        ("phone", "+1 (415) 555-0100"),
        ("ssn", "123-45-6789"),
    ):
        if category == "email":
            # ASCII only, as the gateway does: trimmed of ASCII white space,
            # A-Z lowered.
            canonical = value.strip(" \t\n\r\x0c").translate(_ASCII_LOWER)
        elif category == "phone":
            canonical = "".join(c for c in value if c in "0123456789+")
        else:
            canonical = value
        mac = hmac.new(
            placeholder_key.key,
            b"brutor-pii-placeholder/v1\0" + category.encode() + b"\0" + canonical.encode(),
            hashlib.sha256,
        ).digest()
        pii_placeholders.append({
            "purpose": Purpose.PII_PLACEHOLDER.label,
            "context": "tenant-a",
            "category": category,
            "value": value,
            "canonical": canonical,
            "placeholder": f"[REDACTED-{category.upper()}:{placeholder_key.kid}:{mac[:10].hex()}]",
        })
    # The gateway's call-chain signature headers (`x-brutor-delegation-sig`,
    # `v4.<kid>.<expires_at>.<base64url HMAC-SHA256>`) under a tenant's
    # `call-chain` key (context `call-chain-headers/<len>:<tenant>`), of the
    # active and the bootstrap version: the MAC over the length-prefixed
    # fields (8-byte big-endian length, then the bytes).
    one, two = "01HQJ8MYV6RYMHVY9V2YBKFQP4", "01HQJ8N3F5W2B6Y0Z7XK4M9TQR"
    cases = [
        (one, one, 0, None, None, "api_key:k1", 1_800_000_600),
        (one, two, 2, "agent-x", "user:42", "agent:caller", 1_800_086_400),
        (one, two, 1, None, "user:42", None, 1_800_000_060),
    ]
    call_chains = []
    for version_kid, tenant in ((kid, "tenant-a"), (boot.kid, "tenant-a"), (kid, "tenant-b")):
        context = f"call-chain-headers/{len(tenant)}:{tenant}"
        chain_key = ring.derive_with(version_kid, Purpose.CALL_CHAIN, context.encode())
        for root_id, parent, depth, actor, subject, presenter, expires_at in cases:
            message = b""
            for field in (
                "brutor-call-chain", "v4", chain_key.kid, root_id, parent, str(depth),
                actor or "", subject or "", presenter or "", str(expires_at),
            ):
                raw = field.encode()
                message += len(raw).to_bytes(8, "big") + raw
            tag = hmac.new(chain_key.key, message, hashlib.sha256).digest()
            call_chains.append({
                "purpose": Purpose.CALL_CHAIN.label,
                "tenant": tenant,
                "context": context,
                "kid": chain_key.kid,
                "key_hex": chain_key.key.hex(),
                "root": root_id,
                "parent": parent,
                "depth": depth,
                "actor": actor,
                "subject": subject,
                "presenter": presenter,
                "expires_at": expires_at,
                "signature": f"v4.{chain_key.kid}.{expires_at}."
                + base64.urlsafe_b64encode(tag).rstrip(b"=").decode(),
            })
    # The asserted run and session ids' key of a tenant (`asserted-id`,
    # context `asserted-ids/<len>:<tenant>`, the length in UTF-8 bytes): the
    # keying version's. `tenant-é` is 8 characters and 9 bytes.
    asserted_ids = []
    for tenant in ("tenant-a", "tenant-b", "a:b", "tenant-é"):
        context = f"asserted-ids/{len(tenant.encode())}:{tenant}"
        asserted_key = ring.derive_stable(Purpose.ASSERTED_ID, context.encode())
        asserted_ids.append({
            "purpose": Purpose.ASSERTED_ID.label,
            "tenant": tenant,
            "context": context,
            "kid": asserted_key.kid,
            "key_hex": asserted_key.key.hex(),
        })
    rows = []
    for i, (table, column, key, tenant, path) in enumerate([
        ("llm_model", "api_key", "llm-01J0000000000000000000000", "default", None),
        ("evidence_signing_keys", "encrypted_seed", "kid-without-tenant", None, None),
        ("tenant_admins", "totp_secret", "ta-1", "", None),
        ("ab", "c", "1", "t", None),
        ("a", "bc", "1", "t", None),
        ("guardrail_configs", "providers", "gc-1", "default", "/0/api_key"),
        ("guardrail_configs", "providers", "gc-1", "default", "/1/api_key"),
        ("guardrail_configs", "providers", "gc-1", "default", "/2/config/aws_secret_access_key"),
        ("policy_bundles", "yaml_content", "pb-1", "default", json_pointer(["guardrails", "providers", "a/b", "api_key"])),
        ("t", "c", "1", None, ""),
    ]):
        context = field_context(table, column, key, tenant, path)
        randomness = envelope.EnvelopeRandomness(
            dek=_fixed(0xA0 + i), wrap_nonce=bytes([0xB0 + i] * 12), value_nonce=bytes([0xC0 + i] * 12),
        )
        plaintext = f"the secret of {table}.{column} row {key}"
        rows.append({
            "table": table, "column": column, "key": key, "tenant": tenant, "path": path,
            "context_hex": context.hex(),
            "plaintext": plaintext,
            "dek_hex": randomness.dek.hex(),
            "wrap_nonce_hex": randomness.wrap_nonce.hex(),
            "value_nonce_hex": randomness.value_nonce.hex(),
            "envelope": envelope.seal_deterministic(ring, Purpose.AT_REST, context, plaintext.encode(), 0, randomness),
        })
    return {
        "description": "brutor-keyring v2 vectors: reproduce every value byte for byte",
        "call_chain_window_max_secs": CALL_CHAIN_WINDOW_MAX_SECS,
        "retirement_wait_secs": rotation.retirement_wait_secs(),
        "purposes": {p.label: {"min_decrypt_only_secs": p.min_decrypt_only_secs, "cited": p.cited, "rotates": p.rotates}
                     for p in Purpose},
        "rows": rows,
        "master": master.decode(),
        "local_key_ref": backend.key_ref,
        "bootstrap": {
            "kid": boot.kid,
            "salt_b64": base64.b64encode(boot.salt).decode(),
            "root_hex": boot.root.hex(),
        },
        "version": {
            "kid": kid,
            "root_hex": root.hex(),
            "salt_b64": base64.b64encode(salt).decode(),
            "wrap_salt_hex": _fixed(0x70).hex(),
            "wrap_nonce_hex": bytes([0x0A] * 12).hex(),
        },
        "document": doc.to_dict(),
        "envelopes": envelopes,
        "derived": derived,
        "pii_placeholders": pii_placeholders,
        "call_chains": call_chains,
        "keying_kid": ring.keying_kid(),
        "asserted_ids": asserted_ids,
    }


def test_the_control_plane_reproduces_the_published_vectors():
    """Every value of the file, recomputed from its fixed inputs."""
    assert _compute() == _vectors(), f"the control plane's keyring differs from the core's ({core_revision()})"


def test_the_published_document_serialises_as_the_core_writes_it():
    expected = _vectors()["document"]
    assert KeyringDocument.from_dict(expected).to_dict() == expected
    assert json.loads(KeyringDocument.from_dict(expected).to_json()) == expected


def test_the_published_envelopes_open_and_another_row_does_not():
    vectors = _vectors()
    doc = KeyringDocument.from_dict(vectors["document"])
    ring = Keyring.load(doc, Backends([local.LocalBackend(vectors["master"].encode())]), "vectors")
    assert len(vectors["envelopes"]) == len([p for p in Purpose if p.kind is PurposeKind.SEAL])
    for e in vectors["envelopes"]:
        purpose = Purpose.from_label(e["purpose"])
        plain = envelope.open_(ring, purpose, e["context"].encode(), e["envelope"])
        assert plain == e["plaintext"].encode()
        with pytest.raises(envelope.NotOpened):
            envelope.open_(ring, purpose, b"another row", e["envelope"])
    for r in vectors["rows"]:
        context = bytes.fromhex(r["context_hex"])
        row = Row(r["table"], r["column"], r["key"], r["tenant"])
        assert (row.at(r["path"]) if r["path"] is not None else row).context() == context
        assert envelope.open_(ring, Purpose.AT_REST, context, r["envelope"]) == r["plaintext"].encode()
        with pytest.raises(envelope.NotOpened):
            envelope.open_(ring, Purpose.AT_REST, b"", r["envelope"])
        # Under any other row or place it does not open: two secrets of one
        # document cannot be swapped.
        for other in vectors["rows"]:
            if other["context_hex"] != r["context_hex"]:
                with pytest.raises(envelope.NotOpened):
                    envelope.open_(ring, Purpose.AT_REST, bytes.fromhex(other["context_hex"]), r["envelope"])


def test_a_whole_value_and_a_place_in_a_document_are_the_cores():
    """The core's own unit cases: a pointer escapes its tokens, a place and
    a tenant never shift into each other, a whole value is not the empty
    pointer."""
    assert json_pointer(["0", "api_key"]) == "/0/api_key"
    assert json_pointer(["a/b", "c~d"]) == "/a~1b/c~0d"
    assert json_pointer([]) == ""
    row = Row("t", "c", "1", "a")
    assert row.context() == row_context("t", "c", "1", "a") == field_context("t", "c", "1", "a", None)
    assert row.at("").context() != row.context()
    assert row.at("/0/api_key").context() != row.at("/1/api_key").context()
    assert field_context("t", "c", "1", None, "a") != field_context("t", "c", "1", "a", None)


def test_the_call_chain_overlap_is_the_longest_window_plus_skew():
    """A call-chain header lives the delegation window plus 60 s; the
    component that retires a version waits for the longest window a gateway
    accepts."""
    v = _vectors()
    assert CALL_CHAIN_WINDOW_MAX_SECS == v["call_chain_window_max_secs"] == 86400
    assert Purpose.CALL_CHAIN.min_decrypt_only_secs == call_chain_overlap_secs(CALL_CHAIN_WINDOW_MAX_SECS) == 86460
    assert v["purposes"]["call-chain"]["min_decrypt_only_secs"] == 86460
    assert {p.label for p in Purpose if p.cited} == {"record-ref", "fact-hmac", "pii-placeholder", "record-id"}


def test_the_asserted_id_key_does_not_rotate():
    """The asserted run and session ids' key is the keying version's: the
    rotating derivations refuse it, and it refuses every rotating purpose."""
    from app.services.keyring.errors import WrongPurpose

    v = _vectors()
    assert v["purposes"]["asserted-id"] == {"min_decrypt_only_secs": 0, "cited": False, "rotates": False}
    assert [p for p in Purpose if not p.rotates] == [Purpose.ASSERTED_ID]
    doc = KeyringDocument.from_dict(v["document"])
    ring = Keyring.load(doc, Backends([local.LocalBackend(v["master"].encode())]), "vectors")
    assert ring.keying_kid() == doc.keying_version().kid == v["bootstrap"]["kid"] != ring.encrypting_kid(0)
    with pytest.raises(WrongPurpose):
        ring.derive(Purpose.ASSERTED_ID, b"tenant-a", 0)
    with pytest.raises(WrongPurpose):
        ring.derive_all(Purpose.ASSERTED_ID, b"tenant-a", 0)
    with pytest.raises(WrongPurpose):
        ring.derive_stable(Purpose.CALL_CHAIN, b"tenant-a")
    keys = {a["tenant"]: a["key_hex"] for a in v["asserted_ids"]}
    assert len(set(keys.values())) == len(keys) == 4


def test_the_asserted_id_context_binds_the_tenant_by_its_utf8_byte_length():
    """The core binds a tenant by its length in UTF-8 bytes: the published
    file has a tenant whose byte and character lengths differ, and every
    context it publishes is the byte-length form."""
    v = _vectors()
    tenants = [a["tenant"] for a in v["asserted_ids"]]
    assert any(len(t.encode()) != len(t) for t in tenants), "no non-ASCII tenant is published"
    for a in v["asserted_ids"]:
        assert a["context"] == f"asserted-ids/{len(a['tenant'].encode())}:{a['tenant']}"


def test_the_purposes_are_the_cores():
    """Labels and codes are part of stored data: the same list, in the same
    order, as the core's."""
    from tests.core_repo import core_repo_path

    rust = (core_repo_path() / "crates" / "brutor-keyring" / "src" / "purpose.rs").read_text(encoding="utf-8")
    pinned = rust[rust.index("fn the_wire_names_never_change"):]
    pinned = pinned[: pinned.index("]\n")]
    expected = [(code, label) for code, label in
                __import__("re").findall(r'\((\d+), "([a-z-]+)"\)', pinned)]
    assert [(str(p.code), p.label) for p in Purpose] == expected


def test_the_media_and_approval_purposes_are_registered_and_published():
    """Two purposes the keyring derives keys for: media links and approval
    bindings. Labels and codes are part of stored data; the published vectors
    carry their derived keys, which the core reproduces byte for byte. Code 23
    (an MCP session token's MAC key, which nothing uses since the OAuth
    facade's tokens are ES256 under the tenants' token keys) is no purpose."""
    assert Purpose.from_code(23) is None and Purpose.from_label("mcp-session-token") is None
    expected = {24: "media-link", 25: "approval-binding"}
    for code, label in expected.items():
        purpose = Purpose.from_code(code)
        assert purpose is not None and purpose.label == label and Purpose.from_label(label) is purpose
        assert purpose.kind is PurposeKind.DERIVE
    v = _vectors()
    published = {e["purpose"] for e in v["derived"]}
    assert set(expected.values()) <= published
    assert set(expected.values()) <= set(v["purposes"])


def test_the_evidence_seeds_have_no_purpose_of_their_own():
    """Code 3 (`evidence-signing-key`) is no purpose: nothing derives with it.
    The evidence keys are never derived from the keyring (the installation key
    is BRUTOR_EVIDENCE_SIGNING_KEY or a KMS/HSM key reference); a tenant's own
    seed is an ordinary stored secret, sealed `at-rest` for its row
    (`evidence_signing_keys.encrypted_seed`), which the row vectors pin and
    both planes re-encrypt as such. The code stays unused."""
    from app.services.keyring.columns import SEALED_COLUMNS

    assert Purpose.from_code(3) is None and Purpose.from_label("evidence-signing-key") is None
    v = _vectors()
    assert "evidence-signing-key" not in v["purposes"]
    assert all(e.get("purpose") != "evidence-signing-key" for e in v["derived"] + v.get("envelopes", []))
    seed = next(r for r in v["rows"] if r["table"] == "evidence_signing_keys")
    assert seed["column"] == "encrypted_seed"
    column = next(c for c in SEALED_COLUMNS if c.name == "evidence_signing_keys.encrypted_seed")
    assert column.purpose is Purpose.AT_REST and column.writer == "core"


def test_the_token_purposes_overlaps_come_from_the_bounds_the_gateway_enforces():
    """A decrypt-only version outlives what its keys made: the overlaps of the
    session, media, Portal challenge and approval purposes are the longest
    lifetime the gateway allows, plus 60 s. Each lifetime is a setting or a
    constant of the gateway, and each must be refused (or clamped) at that
    bound, or a version could be retired while a token it made still has to
    verify."""
    import re as _re

    from app.services.keyring.purpose import APPROVAL_BINDING_LIFETIME_MAX_SECS, TOKEN_LIFETIME_MAX_SECS

    assert TOKEN_LIFETIME_MAX_SECS == 86400
    for p in (Purpose.MEDIA_LINK, Purpose.PORTAL_CHALLENGE):
        assert p.min_decrypt_only_secs == TOKEN_LIFETIME_MAX_SECS + 60 and not p.cited
    assert Purpose.APPROVAL_BINDING.min_decrypt_only_secs == APPROVAL_BINDING_LIFETIME_MAX_SECS + 60 == 608460
    assert not Purpose.APPROVAL_BINDING.cited

    # The approval hold window is clamped to seven days and the approved
    # token lives an hour: their sum is the binding's lifetime.
    window = core_source("services", "approval_window.rs").read_text(encoding="utf-8")
    assert "pub const MAX_SECONDS: i32 = 7 * 24 * 3600;" in window and "seconds.clamp(1, MAX_SECONDS)" in window
    approval = core_source("services", "agent_approval.rs").read_text(encoding="utf-8")
    assert "const APPROVED_TOKEN_TTL_SECS: i64 = 3600;" in approval
    assert APPROVAL_BINDING_LIFETIME_MAX_SECS == 7 * 24 * 3600 + 3600

    # JWT_EXPIRES_IN_SECS (the MCP session tokens) and the media signed-URL
    # TTL are read with an upper bound of TOKEN_LIFETIME_MAX_SECS.
    config = core_source("config", "mod.rs").read_text(encoding="utf-8")
    for name in ("JWT_EXPIRES_IN_SECS", "BRUTOR_MEDIA_SIGNED_URL_TTL_SECS"):
        read = _re.search(r"positive_at_most\(\s*env,\s*&env_vars::" + name + r",\s*([^)]+)\)", config)
        assert read is not None, f"{name} is read without an upper bound: the gateway accepts a lifetime above 86400"
        assert "TOKEN_LIFETIME_MAX_SECS" in read.group(1), read.group(1)

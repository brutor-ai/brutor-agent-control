# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Cross-language crypto interop — Python ↔ Rust

The control plane (Python) seals stored secrets that the core gateway (Rust)
opens at request time, and the reverse (the gateway seals OAuth tokens the
control plane opens), and the control plane verifies Ed25519 signatures the
gateway makes. This file pins both:

  * keyring envelopes (`bk1.`): each side opens what the other sealed under
    the bootstrap version of the fixture's master secret, each envelope bound
    to its case's row and refused under any other (fresh data keys and
    nonces each time; the deterministic byte layout is pinned by the
    keyring's published vectors, `tests/test_keyring_vectors.py`);
  * Ed25519: RFC 8032 makes signatures deterministic, so both signers produce
    the same bytes.

Fixture: `tests/fixtures/crypto_interop_v1.json`, read by the matching Rust
test `core-gateway/tests/crypto_interop_v1.rs` too. To regenerate the
envelopes after a change of the fixture's cases: `tokens_from_python` from
`EncryptionService.seal_row` for each case's row, `tokens_from_rust` from the
Rust test's ignored `print_rust_envelopes`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest
# v0.8.0 migrated card_signing from pyca/cryptography to PyNaCl. The
# interop test follows — exercising the same library production uses
# proves we're not regression-testing a different code path.
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from app.core.logging_system import BrutorLogger
from app.services.keyring.context import Row
from app.services.keyring.errors import NotOpened
from app.services.oauth.encryption_service import EncryptionService

# ---------------------------------------------------------------------------
# Fixture loading
# ---------------------------------------------------------------------------

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "crypto_interop_v1.json"


@pytest.fixture(scope="module")
def fixture() -> Dict[str, Any]:
    with FIXTURE_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["format_version"] == 3, "Fixture version drift — update tests"
    return data


class _StubConfigManager:
    def __init__(self, key: str):
        self._key = key

    def get_encryption_key(self) -> str:
        return self._key


@pytest.fixture(scope="module")
def service(fixture: Dict[str, Any]) -> EncryptionService:
    return EncryptionService(
        config_manager=_StubConfigManager(fixture["master_key"]),  # type: ignore[arg-type]
        logger=BrutorLogger("interop-test"),
    )


# ---------------------------------------------------------------------------
# Sections A and B — keyring envelopes: Python opens what each side sealed
# ---------------------------------------------------------------------------

CASES = ["ascii_short", "oauth_token", "unicode", "json_blob", "newlines"]


@pytest.mark.parametrize("section", ["tokens_from_rust", "tokens_from_python"])
@pytest.mark.parametrize("case_name", CASES)
def test_python_opens_every_recorded_envelope(fixture: Dict[str, Any], service: EncryptionService, section: str,
                                              case_name: str):
    entry = fixture[section][case_name]
    assert entry["ciphertext"].startswith("bk1.")
    row = Row(**fixture["rows"][case_name])
    with pytest.raises(NotOpened):
        service.open_row(Row(row.table, row.column, "another-row", row.tenant), entry["ciphertext"])
    # Nor at a place inside the row's value: a whole value is not a field.
    with pytest.raises(NotOpened):
        service.open_row(row.at(""), entry["ciphertext"])
    assert service.open_row(row, entry["ciphertext"]) == entry["plaintext"], (
        f"Python did not open {section}/{case_name}: the two keyrings differ. Compare "
        "app/services/keyring/ with the core's crates/brutor-keyring (their vectors pin both)."
    )


# ---------------------------------------------------------------------------
# Section C — Ed25519: deterministic-signature parity
#
# Per RFC 8032 §5.1, Ed25519 signatures are deterministic — every
# spec-compliant signer produces the same 64-byte signature for the same
# (private-key, message) pair. If Python's signature ever differs from
# Rust's for the fixture's key+message, ONE of the two libraries is no
# longer RFC-conformant.
# ---------------------------------------------------------------------------


class TestEd25519Determinism:
    """Ed25519 is deterministic per RFC 8032 §5.1. The same (private-key,
    message) pair produces the same 64-byte signature under every
    spec-compliant implementation. We verify that PyNaCl (post-0.8.0
    Python signer) agrees with both the pinned pre-refactor signature
    AND with ed25519-dalek (the Rust signer). Any future
    implementation that breaks this property is non-conformant."""

    def _seed_to_signing_key(self, seed_hex: str) -> SigningKey:
        # PyNaCl's `SigningKey(bytes)` takes the raw 32-byte RFC 8032
        # seed directly — same shape pyca's
        # `Ed25519PrivateKey.from_private_bytes` accepted.
        return SigningKey(bytes.fromhex(seed_hex))

    def test_python_signature_matches_recorded_value(self, fixture: Dict[str, Any]):
        # Python signs the fixture message with the fixture's seed.
        # Result must equal the pinned hex value — proves PyNaCl
        # produces the exact same 64 bytes as the old pyca-cryptography
        # signer did. This is the byte-level compat the swap promises.
        ed = fixture["ed25519"]
        signing = self._seed_to_signing_key(ed["private_key_hex_seed"])
        signed = signing.sign(ed["message_utf8"].encode("utf-8"))
        assert signed.signature.hex() == ed["signature_hex_from_python"]

    def test_python_signature_byte_identical_to_rust(self, fixture: Dict[str, Any]):
        # Cross-language determinism — same property tested differently.
        # PyNaCl-output bytes must equal ed25519-dalek-output bytes
        # for the same input.
        ed = fixture["ed25519"]
        signing = self._seed_to_signing_key(ed["private_key_hex_seed"])
        py_sig = signing.sign(ed["message_utf8"].encode("utf-8")).signature
        assert py_sig.hex() == ed["signature_hex_from_rust"]

    def test_python_verifies_rust_signature(self, fixture: Dict[str, Any]):
        # The production verify-card path: PyNaCl receives a signature
        # produced by ed25519-dalek (the Rust side) and accepts it.
        # PyNaCl's `verify(message, signature)` raises on failure,
        # returns the message bytes on success — note the argument
        # order differs from cryptography's `.verify(sig, msg)`.
        ed = fixture["ed25519"]
        verify_key = VerifyKey(bytes.fromhex(ed["public_key_hex"]))
        sig = bytes.fromhex(ed["signature_hex_from_rust"])
        verify_key.verify(ed["message_utf8"].encode("utf-8"), sig)

    def test_python_rejects_tampered_rust_signature(self, fixture: Dict[str, Any]):
        # Belt-and-braces: flip a byte in the Rust-side signature and
        # confirm PyNaCl's verifier rejects. Catches a (theoretical)
        # over-permissive verifier that would accept any 64 bytes.
        ed = fixture["ed25519"]
        verify_key = VerifyKey(bytes.fromhex(ed["public_key_hex"]))
        sig = bytearray.fromhex(ed["signature_hex_from_rust"])
        sig[10] ^= 0x42
        with pytest.raises(BadSignatureError):
            verify_key.verify(ed["message_utf8"].encode("utf-8"), bytes(sig))


# ---------------------------------------------------------------------------
# Regeneration helper — kept inline so future contributors find it
# ---------------------------------------------------------------------------
#
# The envelopes become invalid when the keyring's wire format or the row
# context changes (the published vectors fail first). To regenerate the
# Python side, seal each case's plaintext for its row under the fixture's
# master secret:
#
#   from app.services.keyring.context import Row
from app.services.keyring.errors import NotOpened
#   from app.services.oauth.encryption_service import EncryptionService
#   class S:
#       def __init__(self, k): self.k = k
#       def get_encryption_key(self): return self.k
#   svc = EncryptionService(config_manager=S(fixture["master_key"]))
#   for case_name, entry in fixture["tokens_from_python"].items():
#       print(case_name, svc.seal_row(Row(**fixture["rows"][case_name]), entry["plaintext"]))
#
# Then regenerate the Rust side with the core's ignored test
#   `cargo test --features db-tests --test crypto_interop_v1 -- --ignored print_rust_envelopes --nocapture`
# and paste both into `tests/fixtures/crypto_interop_v1.json`.

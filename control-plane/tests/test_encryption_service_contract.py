# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The contract of `EncryptionService`: it seals with the installation keyring
and writes keyring envelopes (`bk1.`) only.

Every assertion targets a public method of the service or an invariant of
the envelope the core parses: the prefix, the purpose and key id in clear,
unpadded base64url, a fresh data key and nonces per value, every byte
authenticated, the row it is bound to. The byte layout itself is pinned by
the published vectors (`tests/test_keyring_vectors.py`).
"""

from __future__ import annotations

import base64
import inspect
import re

import pytest

from app.core.logging_system import BrutorLogger
from app.services.keyring import envelope
from app.services.keyring.purpose import Purpose
from app.services.keyring.runtime import now, runtime
from app.services.oauth import encryption_service as module
from app.services.oauth.encryption_service import EncryptionService, has_ciphertext_shape, key_id

TEST_MASTER_KEY = "brutor-test-master-key-do-not-use-anywhere-real-32chars"


from app.services.keyring.context import Row  # noqa: E402

#: The row the values of these tests are sealed for.
ROW = Row("test_values", "secret", "1", "t1")


class _StubConfigManager:
    """The one method `EncryptionService.__init__` calls."""

    def __init__(self, key: str = TEST_MASTER_KEY):
        self._key = key

    def get_encryption_key(self) -> str:
        return self._key


def _svc(key: str = TEST_MASTER_KEY) -> EncryptionService:
    return EncryptionService(config_manager=_StubConfigManager(key), logger=BrutorLogger("test"))  # type: ignore[arg-type]


@pytest.fixture
def service() -> EncryptionService:
    return _svc()


def _body(token: str) -> bytes:
    rest = token[len("bk1."):]
    return base64.urlsafe_b64decode(rest + "=" * (-len(rest) % 4))


def _token(body: bytes) -> str:
    return "bk1." + base64.urlsafe_b64encode(body).rstrip(b"=").decode()


class TestConstructor:
    @pytest.mark.parametrize("bad_key", ["", "your-encryption-key", "change-this-key", "your-actual-secret-key-here"])
    def test_rejects_unset_and_placeholder_keys(self, bad_key: str):
        with pytest.raises(ValueError, match="not configured"):
            _svc(bad_key)

    def test_rejects_a_master_secret_shorter_than_the_gateway_accepts(self):
        with pytest.raises(ValueError, match="at least 32"):
            _svc("x" * 31)
        assert _svc("x" * 32).open_row(ROW, _svc("x" * 32).seal_row(ROW, "ok")) == "ok"


class TestRoundTrip:
    @pytest.mark.parametrize("plaintext", [
        "x", "sk-proj-" + "A" * 48, "你好 \U0001F600", "a longer secret " * 300, "0123456789abcdef",
    ])
    def test_round_trip_identity(self, service: EncryptionService, plaintext: str):
        assert service.open_row(ROW, service.seal_row(ROW, plaintext)) == plaintext

    def test_another_instance_with_the_same_key_reads_it(self, service: EncryptionService):
        assert _svc().open_row(ROW, service.seal_row(ROW, "shared")) == "shared"

    def test_empty_input_is_refused(self, service: EncryptionService):
        with pytest.raises(ValueError):
            service.seal_row(ROW, "")
        with pytest.raises(ValueError):
            service.open_row(ROW, "")


class TestWireFormat:
    def test_an_envelope_naming_the_encrypting_key_id_and_at_rest(self, service: EncryptionService):
        token = service.seal_row(ROW, "secret")
        assert token.startswith("bk1.") and not token.endswith("=")
        assert re.fullmatch(r"bk1\.[A-Za-z0-9_-]+", token)
        h = envelope.header(token)
        assert h.purpose is Purpose.AT_REST
        assert h.kid == key_id(token) == runtime().keyring(service.master, sealing=True).encrypting_kid(now())
        assert has_ciphertext_shape(token) and service.is_current(token)

    def test_two_seals_of_one_value_differ_in_every_random_part(self, service: EncryptionService):
        a, b = _body(service.seal_row(ROW, "same")), _body(service.seal_row(ROW, "same"))
        head = 2 + a[1] + 2
        assert a[:head] == b[:head]
        assert a[head:head + 12] != b[head:head + 12]  # the wrap nonce
        assert a[head + 60:head + 72] != b[head + 60:head + 72]  # the value nonce

    def test_nothing_of_the_retired_format_is_left(self):
        assert not hasattr(EncryptionService, "encrypt_dict") and not hasattr(EncryptionService, "decrypt_dict")
        assert not hasattr(EncryptionService, "rotate_key")
        source = inspect.getsource(module)
        for word in ("pbkdf2", "AES.MODE_CBC", "_fernet_encrypt", "LocalKeyProvider"):
            assert word not in source, word


class TestRefusals:
    def test_every_altered_byte_is_refused(self, service: EncryptionService):
        body = _body(service.seal_row(ROW, "secret value"))
        for i in range(len(body)):
            altered = bytearray(body)
            altered[i] ^= 0x01
            with pytest.raises(ValueError):
                service.open_row(ROW, _token(bytes(altered)))

    def test_a_truncated_value_is_refused(self, service: EncryptionService):
        token = service.seal_row(ROW, "secret value")
        with pytest.raises(ValueError):
            service.open_row(ROW, token[:-8])

    @pytest.mark.parametrize("value", ["not-a-token", "bk1.", "bk1.AAAA", "sk-live-made-up", "gAAAAAnotatoken"])
    def test_what_is_not_an_envelope_is_refused(self, service: EncryptionService, value: str):
        with pytest.raises(ValueError):
            service.open_row(ROW, value)

    def test_a_retired_format_is_refused_by_name(self, service: EncryptionService):
        fernet_layout = base64.urlsafe_b64encode(b"\x80" + b"\x00" * 8 + b"\x11" * 64).decode().rstrip("=")
        for value in (fernet_layout, "BAEv1:local:AAAA:" + service.seal_row(ROW, "x")):
            assert has_ciphertext_shape(value)
            with pytest.raises(ValueError, match="retired format"):
                service.open_row(ROW, value)

    def test_another_installations_value_is_refused(self, service: EncryptionService):
        other = _svc("alternate-master-key-totally-different-32chars-padded")
        with pytest.raises(ValueError, match="not in the keyring"):
            service.open_row(ROW, other.seal_row(ROW, "theirs"))

    def test_another_purpose_or_row_is_refused(self, service: EncryptionService):
        sealed = service.encrypt_for(Purpose.TOKEN_SIGNING_KEY, b"row-1", "pem")
        assert service.decrypt_for(Purpose.TOKEN_SIGNING_KEY, b"row-1", sealed) == "pem"
        with pytest.raises(ValueError, match="does not open"):
            service.decrypt_for(Purpose.TOKEN_SIGNING_KEY, b"row-2", sealed)
        with pytest.raises(ValueError, match="sealed for token-signing-key"):
            service.open_row(ROW, sealed)

    def test_a_derive_purpose_never_seals(self, service: EncryptionService):
        with pytest.raises(ValueError):
            service.encrypt_for(Purpose.FACT_HMAC, b"", "x")


class TestGenerateKey:
    def test_a_generated_key_drives_a_working_service(self):
        key = EncryptionService.generate_key()
        assert len(key) == 44
        svc = _svc(key)
        assert svc.open_row(ROW, svc.seal_row(ROW, "hello")) == "hello"

    def test_generated_keys_are_unique(self):
        assert len({EncryptionService.generate_key() for _ in range(32)}) == 32

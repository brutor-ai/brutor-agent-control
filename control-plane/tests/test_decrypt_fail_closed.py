# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A stored secret that does not decrypt is never used: the caller refuses,
with a coded error, and the stored value is never sent as the secret.

* The guardrail provider connection test refuses a saved key or Bedrock
  secret that does not decrypt (`409 guardrail_stored_secret_unreadable`)
  and never probes with it; a value typed into the form is used as typed.
* `provider_secrets.decrypt_config_secrets` raises for a stored secret that
  does not decrypt instead of handing it on.
* An IdP revocation whose stored client secret does not decrypt is not sent
  without client authentication: it is recorded as refused.
* The guard: no handler of a decryption in the control plane swallows the
  failure (`pass`) or carries on after only logging it. Proven against a
  plant in `logs/guard-plants.log`.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.guardrails import provider_secrets as ps

REPO = Path(__file__).resolve().parents[1]

from app.services.keyring.context import Row  # noqa: E402

#: The row the unit tests' values are sealed for.
ROW = Row("k3_values", "secret", "x", None)

#: Handlers of a decryption that only log, each with why nothing goes on with
#: the stored value: the one diagnostic probe at start.
DIAGNOSTIC_ONLY = {
    "app/services/secret_preflight.py": "the start-up probe of ENCRYPTION_KEY: it reports, and decrypts nothing for use",
}


class _Cipher:
    """The installation's encryption service (the suite's key)."""

    def __init__(self):
        from app.services.config_manager import ConfigManager
        from app.services.oauth.encryption_service import EncryptionService

        self._svc = EncryptionService(config_manager=ConfigManager(validate=False))

    def encrypt(self, value):
        return self._svc.seal_row(ROW, value)

    def decrypt(self, value, key=None):
        return self._svc.open_row(ROW, value)

    def seal_row(self, row, value):
        return self._svc.seal_row(row, value)

    def open_row(self, row, value):
        return self._svc.open_row(row, value)


def _foreign() -> str:
    """An envelope of another installation: ciphertext this one cannot open."""
    from app.services.oauth.encryption_service import EncryptionService

    class _Config:
        def get_encryption_key(self):
            return "another-installations-master-secret-0123456789"

    return EncryptionService(config_manager=_Config()).seal_row(ROW, "theirs")  # type: ignore[arg-type]


def test_a_stored_config_secret_that_does_not_decrypt_is_refused_never_handed_on():
    foreign = _foreign()
    with pytest.raises(ps.StoredSecretUnreadable) as refused:
        ps.decrypt_config_secrets({"aws_secret_access_key": foreign, "region": "eu-west-1"}, _Cipher().decrypt)
    assert refused.value.field == "aws_secret_access_key"
    assert foreign not in str(refused.value)


def test_a_typed_clear_value_is_used_as_typed():
    cipher = _Cipher()
    sealed = cipher.encrypt("stored-secret")
    clear = ps.decrypt_config_secrets(
        {"aws_secret_access_key": sealed, "aws_session_token": "typed-in-the-form"}, cipher.decrypt
    )
    assert clear == {"aws_secret_access_key": "stored-secret", "aws_session_token": "typed-in-the-form"}


def test_an_idp_revocation_is_not_sent_without_its_client_secret(monkeypatch):
    from app.api.v1.endpoints.admin import oauth_tokens
    from app.core.logging_system import BrutorLogger

    sent = []

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, *a, **k):
            sent.append(k)
            raise AssertionError("nothing is sent")

    monkeypatch.setattr(oauth_tokens, "outbound_async_client", lambda **k: _Client())
    cipher = _Cipher()
    from app.database.models.oauth_token import OAuthToken

    token = OAuthToken(id=1, tenant_id="t1", mcp_server_id="m", idp_id="i", client_id="client",
                       encrypted_client_secret=_foreign())
    # The access token opens for its row: the refusal is the client secret's.
    token.encrypted_access_token = cipher.seal_row(token.secret_row("encrypted_access_token"), "access")
    idp = SimpleNamespace(revocation_endpoint="https://idp.example/revoke")
    result = asyncio.run(oauth_tokens._revoke_at_idp(token, idp, cipher, BrutorLogger("revoke")))
    assert sent == []
    assert result.idp_revoked is False
    assert result.idp_error.startswith("client_secret_unreadable")


# --- the guard -------------------------------------------------------------------------------

_DECRYPTS = ("decrypt", "decrypt_for", "open_token", "open_row", "reseal_row", "decrypt_config", "decrypt_config_secrets")


def _calls_decrypt(nodes) -> bool:
    for node in (n for b in nodes for n in ast.walk(b)):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in _DECRYPTS:
                return True
    return False


def _swallows(handler: ast.ExceptHandler) -> bool:
    """A handler that lets the code go on as if it had decrypted: only
    `pass`, or only calls (a log line) and `pass`."""
    return all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call))
               for s in handler.body)


def offences(source: str, path: str):
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Try) and _calls_decrypt(node.body):
            for handler in node.handlers:
                if _swallows(handler):
                    out.append(f"{path}:{handler.lineno}")
    return out


def test_no_handler_of_a_decryption_swallows_it():
    found = []
    for root in ("app", "enterprise/brutor_enterprise"):
        for path in sorted((REPO / root).rglob("*.py")):
            rel = str(path.relative_to(REPO))
            if rel in DIAGNOSTIC_ONLY:
                continue
            found += offences(path.read_text(encoding="utf-8"), rel)
    assert found == [], f"a decryption failure is swallowed and the code goes on: {found}"
    assert all(len(why) > 20 for why in DIAGNOSTIC_ONLY.values())


@pytest.mark.parametrize("handler", [
    "pass",
    "logger.warning('could not decrypt, going on')",
    "logger.warning('x')\n        pass",
])
def test_the_guard_finds_each_shape(handler):
    source = f"try:\n    key = svc.decrypt(key)\nexcept Exception:\n        {handler}\n"
    assert offences(source, "x.py") == ["x.py:3"]
    refused = "try:\n    key = svc.decrypt(key)\nexcept Exception:\n    raise Refused()\n"
    assert offences(refused, "x.py") == []


# --- the guardrail provider connection test ------------------------------------------------------


@pytest.fixture()
def probe_harness(monkeypatch):
    from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
    from app.core.logging_system import BrutorLogger
    from app.services.guardrails import provider_probe
    from tests.admin_endpoint_harness import build_admin_harness

    probed = []

    async def probe(provider, endpoint, api_key, config):
        probed.append((api_key, dict(config or {})))
        return provider_probe.ProbeResult(status="healthy", detail="ok")

    monkeypatch.setattr(provider_probe, "probe_provider", probe)
    log = BrutorLogger("decrypt-fail-closed")
    cipher = _Cipher()
    h = build_admin_harness([create_guardrails_router(log, encryption_service=cipher)],
                            logger_name="decrypt-fail-closed")
    yield h, probed
    h.close()


def _saved_config(h, providers) -> str:
    from app.database.models.guardrail_config import GuardrailConfig

    def seed(s):
        s.add(GuardrailConfig(id="gc-unreadable", tenant_id="t1", name="unreadable", providers=providers))

    h.seed(seed)
    return "gc-unreadable"


@pytest.mark.parametrize("entry,form", [
    ({"provider": "lakera", "enabled": True, "api_key": "FOREIGN"}, {"provider": "lakera"}),
    ({"provider": "bedrock", "enabled": True, "config": {"guardrail_id": "g", "guardrail_version": "1",
      "region": "eu-west-1", "aws_access_key_id": "AKIAMADEUP0000000001", "aws_secret_access_key": "FOREIGN"}},
     {"provider": "bedrock", "config": {"guardrail_id": "g", "guardrail_version": "1", "region": "eu-west-1",
                                        "aws_access_key_id": "AKIAMADEUP0000000001"}}),
])
def test_the_connection_test_refuses_a_saved_secret_that_does_not_decrypt(probe_harness, entry, form):
    h, probed = probe_harness
    foreign = _foreign()
    entry = {**entry, **({"api_key": foreign} if "api_key" in entry else {})}
    if "config" in entry:
        entry["config"] = {**entry["config"], "aws_secret_access_key": foreign}
    cid = _saved_config(h, [entry])
    r = h.client.post("/v1/admin/guardrails/providers/test", json={**form, "config_id": cid}, headers=h.headers())
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == "guardrail_stored_secret_unreadable"
    assert foreign not in r.text
    assert probed == []

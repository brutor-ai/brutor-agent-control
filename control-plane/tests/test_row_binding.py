# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every stored secret is bound to its row: its table, its column, its row's
primary key and its tenant. A value copied into another row, another
column, another table or another tenant's row does not open; copying a
secret into another row opens it for its own row and seals it for the new
one. The bytes of the context are the core's (`test_keyring_vectors.py`
opens the core's row vectors).
"""

from __future__ import annotations

import pytest

from app.services.keyring.columns import SEALED_COLUMNS, by_name
from app.services.keyring.context import Row, row_context
from app.services.oauth.encryption_service import EncryptionService


def _svc() -> EncryptionService:
    from app.services.config_manager import ConfigManager

    return EncryptionService(config_manager=ConfigManager(validate=False))


ROW = Row("llm_model", "api_key", "llm-1", "tenant-a")


@pytest.mark.parametrize("other", [
    Row("llm_model", "api_key", "llm-2", "tenant-a"),          # another row
    Row("llm_model", "provider_config", "llm-1", "tenant-a"),  # another column
    Row("mcp_servers", "api_key", "llm-1", "tenant-a"),        # another table
    Row("llm_model", "api_key", "llm-1", "tenant-b"),          # another tenant
    Row("llm_model", "api_key", "llm-1", None),                # no tenant
    Row("llm_model", "api_key", "llm-1", ""),                  # an empty tenant is a tenant
])
def test_a_value_sealed_for_one_row_opens_for_that_row_only(other):
    svc = _svc()
    sealed = svc.seal_row(ROW, "sk-the-secret")
    assert svc.open_row(ROW, sealed) == "sk-the-secret"
    with pytest.raises(ValueError):
        svc.open_row(other, sealed)


def test_a_copy_into_another_row_is_resealed_never_verbatim():
    svc = _svc()
    source = Row("policy_bundles", "resolved_config", "pb-1", "tenant-a")
    destination = Row("guardrail_configs", "providers", "gc-1", "tenant-a")
    sealed = svc.seal_row(source, "gr-key")
    copied = svc.reseal_row(source, destination, sealed)
    assert copied != sealed
    assert svc.open_row(destination, copied) == "gr-key"
    with pytest.raises(ValueError):
        svc.open_row(destination, sealed)


def test_no_context_free_seal_is_left():
    svc = _svc()
    assert not hasattr(svc, "encrypt") and not hasattr(svc, "decrypt")


def test_each_listed_column_binds_its_row():
    llm = by_name()["llm_model.api_key"]
    assert llm.context_of("llm-1", {"tenant_id": "tenant-a"}) == row_context("llm_model", "api_key", "llm-1", "tenant-a")
    admins = by_name()["system_admins.totp_secret"]
    assert admins.tenant is None
    assert admins.context_of("sa-1", {}) == row_context("system_admins", "totp_secret", "sa-1", None)
    evidence = by_name()["evidence_signing_keys.encrypted_seed"]
    assert evidence.context_of("kid-1", {"tenant_id": None}) == row_context(
        "evidence_signing_keys", "encrypted_seed", "kid-1", None)
    cards = by_name()["a2a_card_signing_keys.private_key_encrypted"]
    assert cards.key == "id" and cards.context_of("csk-1", {"tenant_id": "t1", "kid": "k1"}) == \
        b"a2a_card_signing_keys/2:t1/k1"
    contexts = {c.context_of("same-key", {k: "same-tenant" for k in c.read_columns}) for c in SEALED_COLUMNS}
    assert len(contexts) == len(SEALED_COLUMNS), "two listed columns share a context"

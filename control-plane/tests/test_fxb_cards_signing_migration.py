# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision of the card signing keys, the card trust settings and the A2A
task caller: it follows the replay-run revision, creates exactly the models'
tables and columns with their checks and indexes, drops `tenant_a2a_keys`
and the flat signature columns, and its downgrade undoes each step.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_cards_signing"


def _path() -> Path:
    [path] = [p for p in VERSIONS.glob("*.py") if f'revision: str = "{REVISION}"' in p.read_text()]
    return path


def _module():
    spec = importlib.util.spec_from_file_location("cards_revision", _path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_replay_run_revision():
    assert 'down_revision: Union[str, None] = "fxb_llm_batch_prices_claims"' in _path().read_text()


def test_it_creates_the_key_table_of_the_model_with_its_checks_and_indexes():
    from app.database.models.a2a_card_signing_key import (
        CARD_KEY_STATUS_CHECK,
        A2ACardSigningKey,
        TenantA2ASettings,
    )

    up, down = _path().read_text().split("def downgrade", 1)
    for table in (A2ACardSigningKey.__table__, TenantA2ASettings.__table__):
        for column in table.columns:
            assert f'sa.Column("{column.name}"' in up, f"{table.name}.{column.name}"
    for name in ("ck_a2a_card_signing_keys_algorithm", "ck_a2a_card_signing_keys_status",
                 "uq_a2a_card_signing_keys_kid", "uq_a2a_card_signing_keys_active",
                 "uq_a2a_card_signing_keys_staged"):
        assert name in up, name
    assert _module()._STATUS == CARD_KEY_STATUS_CHECK
    assert 'op.drop_table("a2a_card_signing_keys")' in down and 'op.drop_table("tenant_a2a_settings")' in down


def test_it_replaces_the_flat_signature_and_the_old_key_table():
    from app.database.models.agent_card import AgentCard

    up, down = _path().read_text().split("def downgrade", 1)
    assert 'op.drop_table("tenant_a2a_keys")' in up
    for gone in ("signature", "signature_algorithm", "signatures"):
        assert f'op.drop_column("agent_cards", "{gone}")' in up
        assert gone not in AgentCard.__table__.columns
    for added in ("signed_card_json", "signature_kid", "require_signed_cards", "partner_jwks_url"):
        assert f'"{added}"' in up and added in AgentCard.__table__.columns
        assert f'op.drop_column("agent_cards", "{added}")' in down
    assert 'op.create_table(\n        "tenant_a2a_keys"' in down


def test_it_records_each_tasks_caller_as_the_model_does():
    from app.database.models.a2a_task import A2aTask

    columns = [c for c, _ in _module()._TASK_CALLER]
    assert columns == ["api_key_id", "gateway_user_id", "idp_user_id", "subject_id", "actor_agent_id"]
    indexes = {i.name for i in A2aTask.__table__.indexes}
    for column in columns:
        assert column in A2aTask.__table__.columns
        assert f"ix_a2a_tasks_tenant_{column}" in indexes

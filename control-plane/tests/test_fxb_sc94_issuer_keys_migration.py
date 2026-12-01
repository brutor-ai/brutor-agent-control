# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The revision that adds `issuer_signing_keys`: it follows the replay-run
revision, is the head, and creates exactly the model's table, with its
checks (the issuers' binding among them, the model's own) and the
one-active and one-staged key indexes, which its downgrade drops.
"""

from __future__ import annotations

from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_sc94_issuer_keys"


def _path() -> Path:
    [path] = [p for p in VERSIONS.glob("*.py") if f'revision: str = "{REVISION}"' in p.read_text()]
    return path


def test_it_follows_the_replay_run_revision():
    assert 'down_revision: Union[str, None] = "a012_change_previews"' in _path().read_text()


def test_the_chain_stays_linear_after_it():
    after = [p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()]
    # One chain: at most one revision follows it (tests/test_alembic_single_head.py
    # holds the one head).
    assert len(after) <= 1, after


def test_it_creates_the_models_table_and_its_downgrade_drops_it():
    from app.database.models.issuer_signing_key import IssuerSigningKey

    up, down = _path().read_text().split("def downgrade", 1)
    table = IssuerSigningKey.__table__
    for column in table.columns:
        assert f'sa.Column("{column.name}"' in up, column.name
    for constraint in ("ck_issuer_signing_keys_binding", "ck_issuer_signing_keys_algorithm",
                       "ck_issuer_signing_keys_status", "uq_issuer_signing_keys_kid", "uq_issuer_signing_keys_active",
                       "uq_issuer_signing_keys_staged"):
        assert constraint in up, constraint
    assert 'op.drop_table("issuer_signing_keys")' in down
    assert "uq_issuer_signing_keys_active" in down and "uq_issuer_signing_keys_staged" in down


def test_the_binding_the_revision_installs_is_the_models():
    """One rule: the check the revision writes is the one the model states,
    for every issuer and its JOSE type, session type and lifetime."""
    import importlib.util

    from app.database.models.issuer_signing_key import IssuerSigningKey, _binding_check

    spec = importlib.util.spec_from_file_location("sc94_revision", _path())
    revision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(revision)
    assert revision._BINDING == _binding_check()
    [status] = [c for c in IssuerSigningKey.__table__.constraints if c.name == "ck_issuer_signing_keys_status"]
    assert revision._STATUS == str(status.sqltext)

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`rcv1_received_partner_card`: a signed partner card is kept exactly as it was
received (`agent_cards.received_card`, bytea), and a card holds one signed
document at most (`ck_agent_cards_one_signed_document`). The Postgres-gated
class applies the chain to a fresh database, writes received bytes through
the model and reads back the same bytes, probes the check, and downgrades to
the revision before it and back.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.database.models.agent_card import AgentCard

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "rcv1_received_partner_card"
PREVIOUS = "crd1_card_skill_settings"

#: Bytes no JSON round trip keeps: whitespace, member order, escapes, numbers.
RAW = (b"\r\n {\"version\" : \"2\",\t\"name\":\"p\",\"description\":\"Caf\\u00e9 caf\xc3\xa9 \\/\","
       b"\"n\":1e2,\"f\":0.1000}\r\n")


class TestTheModel:
    def test_the_revision_follows_crd1(self):
        (path,) = VERSIONS.glob(f"*_{REVISION}.py")
        text = path.read_text()
        assert f'revision: str = "{REVISION}"' in text
        assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in text

    def test_the_column_and_the_check_are_the_models(self):
        col = AgentCard.__table__.c.received_card
        assert col.nullable
        assert type(col.type).__name__ == "LargeBinary"
        names = {c.name for c in AgentCard.__table__.constraints}
        assert "ck_agent_cards_one_signed_document" in names


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("final_rcv1"):
        if url is None:
            pytest.skip("needs BRUTOR_PG_TESTS=1 (Postgres)")
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES "
                "('t1','t1','t1','ops@t1.test', true, false, false, false, '{}', '{}')"))
        yield engine, alembic
        engine.dispose()


class TestOnPostgres:
    def test_received_bytes_are_stored_unchanged(self, database):
        from sqlalchemy import text
        from sqlalchemy.orm import Session

        engine, _ = database
        with Session(engine) as s:
            s.add(AgentCard(id="c-rcv", tenant_id="t1", name="p", version="2", card_json={"name": "p"},
                            received_card=RAW, signed_card_json=None))
            s.commit()
        with Session(engine) as s:
            assert bytes(s.get(AgentCard, "c-rcv").received_card) == RAW
        with engine.begin() as c:
            row = c.execute(text("SELECT received_card, signed_card_json IS NULL FROM agent_cards "
                                 "WHERE id = 'c-rcv'")).one()
            assert bytes(row[0]) == RAW and row[1] is True
            c.execute(text("DELETE FROM agent_cards WHERE id = 'c-rcv'"))

    def test_a_card_holds_one_signed_document(self, database):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        engine, _ = database
        with pytest.raises(IntegrityError, match="ck_agent_cards_one_signed_document"):
            with engine.begin() as c:
                c.execute(text(
                    "INSERT INTO agent_cards (id, tenant_id, name, version, card_json, received_card, "
                    "signed_card_json, trust_tier, enabled) VALUES ('c-both', 't1', 'b', '1', '{}', "
                    "'\\x7b7d'::bytea, '{}'::jsonb, 'unsigned', true)"))

    def test_downgrade_and_upgrade_round_trip(self, database):
        _, alembic = database
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", "head")

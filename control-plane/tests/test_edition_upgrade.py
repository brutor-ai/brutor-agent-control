# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The move from the Community Edition to the Enterprise Edition, verified
(`app/services/edition/upgrade.py`): the inventory before, the verification
after, the preflight.

* Every carried table, its key, its creation column and its digested
  columns are the schema's.
* An unchanged installation verifies; every kind of difference fails and is
  named: a carried row changed or gone, a chain that no longer verifies, an
  evidence head or receipt that no longer verifies, a log that does not grow
  by consistent and witnessed heads, a value that no longer opens, another
  release, a database the Enterprise Edition has not started on.
* What legitimately changes does not fail it: a row written after the
  inventory, a column that is not digested (a run's end).
* Nothing of a row's content is in an inventory or a report.

The core gateway's verifications are replaced by a fake that answers what
the core answers. The live move, end to end, is `deploy/e2e/` of the
repository (the Enterprise packages' end-to-end run).

Every test runs on SQLite; with `BRUTOR_PG_TESTS=1` also on a throwaway
Postgres database.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.composition.features import MULTI_TENANT
from app.services.edition import upgrade
from app.services.edition.move import EditionMoveRefusal
from app.services.edition.upgrade import CARRIED, Verifier
from tests.edition_compositions import empty_every_table, insert_row, insert_tenant, pg_enabled, scratch_database

DIALECTS = [
    "sqlite",
    pytest.param(
        "postgresql",
        marks=pytest.mark.skipif(not pg_enabled(), reason="needs Postgres; set BRUTOR_PG_TESTS=1"),
    ),
]

EARLIER = datetime(2026, 1, 1, tzinfo=timezone.utc)
SECRET = "row-content-that-must-never-be-printed"


@pytest.fixture(scope="module", params=DIALECTS)
def engine(request, tmp_path_factory):
    with scratch_database(request.param, tmp_path_factory) as scratch:
        yield scratch


class FakeCore:
    """What the core gateway answers, with switches for each failure."""

    def __init__(self):
        self.chain = "verified"
        self.head_ok = True
        self.grade = "witnessed"
        self.consistent = True
        self.issue = None  # a callable that writes the issued head, or None

    def verifier(self) -> Verifier:
        return Verifier(
            verify_chain=self.verify_chain,
            verify_tree_head=self.verify_tree_head,
            verify_receipt=self.verify_receipt,
            force_tree_head=self.force_tree_head,
        )

    def verify_chain(self, chain_id, from_seq=0, **_):
        return {"verdict": self.chain, "rows_checked": 2, "seq_start": 1, "seq_end": 2, "truncated": False}

    def verify_tree_head(self, statement_b64, previous_statement_b64=None, **_):
        out = {"verified": self.head_ok}
        if previous_statement_b64 is not None:
            out["consistent_with_previous"] = self.consistent
        return out

    def verify_receipt(self, receipt_b64, statement_b64, **_):
        return {"grade": self.grade, "errors": []}

    def force_tree_head(self, tenant_id, **_):
        if self.issue is None:
            return {"issued": False, "head": None}
        self.issue()
        return {"issued": True, "head": {"id": "head-2"}}


def _keyring_ok(_engine):
    return {"llm_model.api_key": {"scanned": 1, "opened": 1, "failed": 0}}


def _keyring_failed(_engine):
    return {"llm_model.api_key": {"scanned": 1, "opened": 0, "failed": 1}}


def _head(conn, head_id, size, root):
    insert_row(conn, "evidence_tree_heads", id=head_id, log_id="log-default", tenant_id="default", tree_size=size,
               root=root, prev_size=0, statement=b"statement-" + head_id.encode(), issued_at=EARLIER,
               created_at=EARLIER if head_id == "head-1" else datetime.now(timezone.utc))
    insert_row(conn, "evidence_receipts", id=f"rcpt-{head_id}", tree_head_id=head_id, witness_id="wit-1",
               kind="scitt", receipt=b"receipt", created_at=EARLIER if head_id == "head-1" else datetime.now(timezone.utc))


@pytest.fixture
def db(engine):
    """A Community installation: a tenant, an AI System, a run, a contract,
    an approval, a model, an audit chain, an evidence log with a witnessed
    head."""
    empty_every_table(engine)
    with engine.begin() as conn:
        insert_tenant(conn, created_at=EARLIER)
        conn.execute(text("INSERT INTO schema_version (id, schema_version, app_version, schema_created_at, "
                          "app_started_at) VALUES (1, '1.4.0', '1.4.0', :t, :t)"), {"t": EARLIER})
        conn.execute(text("CREATE TABLE IF NOT EXISTS alembic_version (version_num VARCHAR(32) NOT NULL)"))
        conn.execute(text("DELETE FROM alembic_version"))
        conn.execute(text("INSERT INTO alembic_version (version_num) VALUES ('a010_head')"))
        insert_row(conn, "resource_groups", id="sys-1", name="Support agent", group_type="ai_system",
                   lifecycle_stage="proposed", description=SECRET, created_at=EARLIER)
        insert_row(conn, "ai_system_runs", id="run-1", root_task_id="root-1", ai_system_id="sys-1",
                   started_at=EARLIER, ended_at=EARLIER, created_at=EARLIER)
        insert_row(conn, "ai_system_contracts", id="ctr-1", ai_system_id="sys-1", version=1, contract_hash="h1",
                   created_at=EARLIER)
        insert_row(conn, "tool_approval_requests", id="apr-1", capability_name="refund", created_at=EARLIER)
        insert_row(conn, "llm_model", id="model-1", model_name="gpt", created_at=EARLIER)
        for seq in (1, 2):
            insert_row(conn, "proxy_logs", id=f"log-{seq}", chain_id="chain-1", chain_seq=seq,
                       row_hash=f"hash-{seq}", prev_hash=f"hash-{seq - 1}", timestamp=EARLIER)
        insert_row(conn, "evidence_logs", log_id="log-default", tenant_id="default", tree_size=4, created_at=EARLIER)
        _head(conn, "head-1", 4, "root-4")
    yield engine
    empty_every_table(engine)


def _mark_enterprise(engine):
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO edition_marker (id, enterprise_first_started_at, enterprise_last_started_at, "
                          "enterprise_first_version, enterprise_last_version) VALUES (1, :t, :t, '1.4.0', '1.4.0')"),
                     {"t": datetime.now(timezone.utc)})


def _before(engine, core):
    return upgrade.inventory(engine, core.verifier(), _keyring_ok, now=datetime.now(timezone.utc) - timedelta(seconds=1))


def _failed(result):
    return {c.name: c.detail for c in result.checks if not c.ok}


# ---------------------------------------------------------------------------
# The carried tables are the schema's
# ---------------------------------------------------------------------------


class TestTheCarriedTables:
    def test_every_name_is_the_schemas(self):
        import app.database.models  # noqa: F401
        from app.database import Base

        for carried in CARRIED:
            table = Base.metadata.tables.get(carried.table)
            assert table is not None, carried.table
            names = set(table.columns.keys())
            missing = [c for c in (*carried.key, carried.created, *carried.columns) if c not in names]
            assert not missing, (carried.table, missing)
            assert tuple(c.name for c in table.primary_key) == carried.key, carried.table

    def test_each_table_is_listed_once(self):
        assert len({c.table for c in CARRIED}) == len(CARRIED)

    def test_what_the_move_promises_is_carried(self):
        tables = {c.table for c in CARRIED}
        # The AI Systems, the runs, the contracts, the approvals, the sealed
        # provider keys' rows, the audit chain, the evidence and its witness.
        assert {"resource_groups", "ai_system_runs", "ai_system_contracts", "tool_approval_requests", "llm_model",
                "proxy_logs", "audit_chain_checkpoints", "action_records", "evidence_log_entries",
                "evidence_tree_heads", "evidence_receipts", "witnesses", "keyring_versions",
                "media_files"} <= tables

    def test_a_column_that_changes_after_a_row_is_written_is_not_digested(self):
        by_table = {c.table: set(c.columns) for c in CARRIED}
        assert not {"ended_at", "terminal_state"} & by_table["ai_system_runs"]
        assert not {"status", "resolved_at"} & by_table["tool_approval_requests"]
        assert not {"status", "approved_at"} & by_table["ai_system_contracts"]
        assert not {"last_used_at", "usage_count"} & by_table["api_keys"]


# ---------------------------------------------------------------------------
# The verification
# ---------------------------------------------------------------------------


class TestTheVerification:
    def test_an_unchanged_installation_verifies(self, db):
        core = FakeCore()
        before = _before(db, core)
        assert upgrade.problems_of(before) == []
        assert before["tables"]["ai_system_runs"]["rows"] == 1
        _mark_enterprise(db)
        result = upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0)
        assert result.ok, _failed(result)
        names = {c.name for c in result.checks}
        assert {"release", "edition", "table ai_system_runs", "audit chain chain-1", "evidence log log-default",
                "evidence head head-1", "keyring llm_model.api_key"} <= names

    def test_the_evidence_is_proven_forward_by_a_consistent_witnessed_head(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)

        def issue():
            with db.begin() as conn:
                conn.execute(text("UPDATE evidence_logs SET tree_size = 6"))
                _head(conn, "head-2", 6, "root-6")

        core.issue = issue
        result = upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0)
        assert result.ok, _failed(result)
        forward = next(c for c in result.checks if c.name == "evidence forward log-default")
        assert "4->6 consistent" in forward.detail

    def test_a_head_that_is_not_consistent_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)

        def issue():
            with db.begin() as conn:
                _head(conn, "head-2", 6, "root-6")

        core.issue = issue
        core.consistent = False
        assert "evidence forward log-default" in _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))

    def test_a_head_the_witness_did_not_receipt_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        core.grade = "invalid"
        failed = _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))
        assert "evidence head head-1" in failed

    def test_a_carried_row_that_changed_fails_and_is_named(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        with db.begin() as conn:
            conn.execute(text("UPDATE ai_system_contracts SET contract_hash = 'other' WHERE id = 'ctr-1'"))
        failed = _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))
        assert set(failed) == {"table ai_system_contracts"}
        assert "not the same rows" in failed["table ai_system_contracts"]

    def test_a_carried_row_that_is_gone_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        with db.begin() as conn:
            conn.execute(text("DELETE FROM ai_system_runs"))
        failed = _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))
        assert "1 row(s) before, 0 after" in failed["table ai_system_runs"]

    def test_what_legitimately_changes_does_not_fail(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        with db.begin() as conn:
            # A run ends, an approval is decided, a key is used.
            conn.execute(text("UPDATE ai_system_runs SET ended_at = :t, terminal_state = 'success'"),
                         {"t": datetime.now(timezone.utc)})
            conn.execute(text("UPDATE tool_approval_requests SET status = 'approved'"))
            # Rows written after the inventory: the Enterprise Edition's own.
            insert_row(conn, "ai_system_runs", id="run-2", root_task_id="root-2", ai_system_id="sys-1",
                       started_at=datetime.now(timezone.utc), created_at=datetime.now(timezone.utc))
            insert_row(conn, "tenant_admins", id="adm-new", username="sysadmin-like",
                       created_at=datetime.now(timezone.utc))
        result = upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0)
        assert result.ok, _failed(result)

    def test_a_chain_that_no_longer_verifies_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        core.chain = "broken"
        assert "audit chain chain-1" in _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))

    def test_a_value_that_no_longer_opens_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        failed = _failed(upgrade.verify(db, core.verifier(), before, _keyring_failed, wait_seconds=0))
        assert "1 do not" in failed["keyring llm_model.api_key"]

    def test_a_database_the_enterprise_edition_has_not_started_on_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        assert "edition" in _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))

    def test_another_release_fails(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        with db.begin() as conn:
            conn.execute(text("UPDATE schema_version SET app_version = '1.5.0'"))
        assert "release" in _failed(upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0))

    def test_an_inventory_that_does_not_verify_says_what(self, db):
        core = FakeCore()
        core.chain = "unattested"
        core.grade = "unverified"
        problems = upgrade.problems_of(upgrade.inventory(db, core.verifier(), _keyring_failed))
        assert any(p.startswith("audit chain chain-1: unattested") for p in problems)
        assert any("receipt rcpt-head-1 of witness wit-1 is unverified" in p for p in problems)
        assert any("llm_model.api_key: 1 value(s) do not open" in p for p in problems)

    def test_nothing_of_a_rows_content_is_in_an_inventory_or_a_report(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)
        result = upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=0)
        assert SECRET not in json.dumps(before) and SECRET not in json.dumps(result.to_dict())
        assert "statement-head-1" not in json.dumps(before)

    def test_it_waits_for_the_receipt_of_the_head_it_issued(self, db):
        core = FakeCore()
        before = _before(db, core)
        _mark_enterprise(db)

        def issue():
            # The head is issued, its receipt comes a moment later.
            with db.begin() as conn:
                conn.execute(text("UPDATE evidence_logs SET tree_size = 6"))
                insert_row(conn, "evidence_tree_heads", id="head-2", log_id="log-default", tenant_id="default",
                           tree_size=6, root="root-6", prev_size=0, statement=b"statement-head-2", issued_at=EARLIER,
                           created_at=datetime.now(timezone.utc))
            import threading

            def receipt():
                with db.begin() as conn:
                    insert_row(conn, "evidence_receipts", id="rcpt-head-2", tree_head_id="head-2", witness_id="wit-1",
                               kind="scitt", receipt=b"receipt", created_at=datetime.now(timezone.utc))

            threading.Timer(1.5, receipt).start()

        core.issue = issue
        result = upgrade.verify(db, core.verifier(), before, _keyring_ok, wait_seconds=10)
        assert result.ok, _failed(result)

    def test_another_document_is_refused(self, db):
        with pytest.raises(ValueError, match="not an inventory"):
            upgrade.verify(db, FakeCore().verifier(), {"format": "something else"}, _keyring_ok, wait_seconds=0)


# ---------------------------------------------------------------------------
# The preflight
# ---------------------------------------------------------------------------


class TestThePreflight:
    def test_the_same_release_is_a_move(self, db):
        found = upgrade.preflight(db, frozenset({MULTI_TENANT}), "1.4.0")
        assert found["ok"] and found["move"] == {"from": "1.4.0", "to": "1.4.0"}

    def test_another_release_is_refused(self, db):
        with pytest.raises(EditionMoveRefusal):
            upgrade.preflight(db, frozenset({MULTI_TENANT}), "1.5.0")

    def test_a_database_the_enterprise_edition_ran_is_no_move(self, db):
        _mark_enterprise(db)
        found = upgrade.preflight(db, frozenset({MULTI_TENANT}), "1.5.0")
        assert found["ok"] and found["move"] is None


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

REPO = Path(__file__).resolve().parents[1]


class TestTheCommandLine:
    def test_it_is_a_command_of_the_control_plane(self):
        import inspect

        from app import cli

        assert "edition-upgrade" in inspect.getsource(cli.dispatch)
        assert "edition-upgrade" in cli.__doc__

    def test_verify_refuses_a_file_that_is_no_inventory(self, tmp_path):
        from app.services.edition import upgrade_cli

        path = tmp_path / "x.json"
        path.write_text("{}")
        assert upgrade_cli.main(["verify", "--against", str(path)], engine=object()) == 2

    def test_verify_reads_the_inventory_from_standard_input(self, monkeypatch, capsys):
        """`--against -`: the start scripts pass the inventory on standard
        input, so the backup's file (0600, the operator's) never has to be
        readable by the container's user, and no copy is left in it."""
        import io
        import json as _json

        from app.services.edition import upgrade, upgrade_cli

        seen = {}

        class Result:
            ok, checks = True, []

            def to_dict(self):
                return {"ok": True, "checks": []}

        def fake_verify(engine, verifier, before, expect_enterprise):
            seen["before"] = before
            return Result()

        monkeypatch.setattr(upgrade, "verify", fake_verify)
        monkeypatch.setattr(upgrade.Verifier, "of_the_core", classmethod(lambda cls: object()))
        inventory = {"format": upgrade.FORMAT, "release": {"version": "1"}}
        monkeypatch.setattr("sys.stdin", io.StringIO(_json.dumps(inventory)))
        assert upgrade_cli.main(["verify", "--against", "-"], engine=object()) == 0
        assert seen["before"] == inventory
        assert _json.loads(capsys.readouterr().out)["ok"] is True

    def test_verify_refuses_standard_input_that_is_no_inventory(self, monkeypatch, capsys):
        import io

        from app.services.edition import upgrade_cli

        monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
        assert upgrade_cli.main(["verify", "--against", "-"], engine=object()) == 2
        assert "standard input cannot be read as JSON" in capsys.readouterr().err

    def test_preflight_is_the_enterprise_editions(self, capsys):
        from app.services.edition import upgrade_cli

        assert upgrade_cli.main(["preflight"], engine=object(), enterprise_features=frozenset()) == 2
        assert "Enterprise Edition" in capsys.readouterr().err

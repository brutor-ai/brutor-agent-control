# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The retry state of judged-evidence seals, in the schema.

The three tables whose rows are sealed as judged evidence (a judged result
as an assessment, a frozen rubric, a graded review as an adjudication)
each carry the same five columns: `seal_state`, `seal_attempts`,
`seal_next_attempt_at`, `seal_error`, `seal_detail`, with the state's
vocabulary checked, a next attempt only (and always) on a pending row, and
an index on the due rows.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and
the models build the same schema; the Postgres-gated class applies the
revision, its downgrade and the revision again on a fresh database and
probes each rule with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.assurance_check import AssuranceCheckResult
from app.database.models.assurance_check_calibration import AssuranceCheckReview, AssuranceCheckRubric

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_evidence_judged_seal"
PREVIOUS = "fxb_cards_signing"
TABLES = ("assurance_check_results", "assurance_check_rubrics", "assurance_check_reviews")
COLUMNS = ("seal_state", "seal_attempts", "seal_next_attempt_at", "seal_error", "seal_detail")
DUE_INDEXES = {
    "assurance_check_results": "ix_ckr_seal_due",
    "assurance_check_rubrics": "ix_assurance_check_rubrics_seal_due",
    "assurance_check_reviews": "ix_assurance_check_reviews_seal_due",
}


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_run_contract(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_the_chain_stays_linear_after_it(self):
        followers = [
            p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()
        ]
        assert len(followers) <= 1, followers

    def test_its_downgrade_removes_what_it_adds(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("add_column", "create_check_constraint", "create_index"):
            assert name in up, name
        for name in ("drop_column", "drop_constraint", "drop_index"):
            assert name in down, name


class TestModels:
    @pytest.mark.parametrize("model", [AssuranceCheckResult, AssuranceCheckRubric, AssuranceCheckReview])
    def test_every_sealed_table_has_the_retry_columns(self, model):
        cols = model.__table__.c
        for name in COLUMNS:
            assert name in cols, (model.__tablename__, name)
        assert cols.seal_state.nullable and cols.seal_next_attempt_at.nullable
        assert cols.seal_attempts.nullable is False and cols.seal_attempts.server_default.arg == "0"
        assert cols.seal_detail.type.length == 300


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("judged_seal_revision"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _seed(self, c):
        from sqlalchemy import text

        c.execute(text(
            "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
            "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
            "'a@t1.example',true,false,false,false,'{}','{}') ON CONFLICT DO NOTHING"
        ))
        c.execute(text(
            "INSERT INTO assurance_checks (id, tenant_id, name, version, spec_hash, scope, tier, evaluator, "
            "output, trigger, route_to_inbox, enabled) VALUES ('chk-1','t1','c',1,:h,'{}','semantic','{}',"
            "'boolean','batch',true,true) ON CONFLICT DO NOTHING"
        ), {"h": "a" * 64})

    def _insert(self, engine, **seal) -> bool:
        """True when the row is refused."""
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        cols = ", ".join(seal)
        vals = ", ".join(f":{k}" for k in seal)
        with engine.connect() as c:
            tx = c.begin()
            self._seed(c)
            try:
                c.execute(text(
                    "INSERT INTO assurance_check_results (id, tenant_id, check_id, check_version, run_id, value, "
                    f"evaluator_fingerprint{', ' + cols if cols else ''}) VALUES ('ckr-x','t1','chk-1',1,'run-1',"
                    f"'{{}}',:fp{', ' + vals if vals else ''})"
                ), {"fp": "f" * 64, **seal})
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_columns_and_due_indexes_exist(self, engine):
        from sqlalchemy import inspect

        inspector = inspect(engine)
        for table in TABLES:
            names = {c["name"] for c in inspector.get_columns(table)}
            assert set(COLUMNS) <= names, table
            assert DUE_INDEXES[table] in {i["name"] for i in inspector.get_indexes(table)}

    def test_a_row_the_core_writes_needs_none_of_them(self, engine):
        # The core inserts deterministic results naming only its own columns.
        assert not self._insert(engine)

    def test_the_state_vocabulary_is_checked(self, engine):
        assert self._insert(engine, seal_state="lost")
        for state in ("sealed", "exhausted", "refused"):
            assert not self._insert(engine, seal_state=state)

    def test_a_next_attempt_belongs_to_a_pending_row_only(self, engine):
        from datetime import datetime, timezone

        at = datetime(2026, 11, 20, tzinfo=timezone.utc)
        assert self._insert(engine, seal_state="pending")
        assert not self._insert(engine, seal_state="pending", seal_next_attempt_at=at)
        assert self._insert(engine, seal_state="sealed", seal_next_attempt_at=at)
        assert self._insert(engine, seal_next_attempt_at=at)


class TestSigningKeyCustodyModel:
    """`evidence_signing_keys` carries where a tenant key's private half is:
    a sealed seed, or a key on the keyring's key backend (created by the core,
    or named by the operator)."""

    def test_the_model_has_the_custody_columns(self):
        from app.database.models.evidence_signing_key import KEY_CUSTODIES, EvidenceSigningKey

        cols = EvidenceSigningKey.__table__.c
        assert cols.kid.type.length == 182, "a P-256 kid is its SPKI in hex"
        assert cols.encrypted_seed.nullable
        assert cols.custody.nullable is False and cols.custody.server_default.arg == "sealed"
        assert cols.key_ref.nullable and cols.backend.nullable and cols.disabled_at.nullable
        assert KEY_CUSTODIES == {"sealed", "created", "referenced"}

    def test_to_dict_names_no_seed_and_no_key_reference(self):
        from app.database.models.evidence_signing_key import EvidenceSigningKey

        k = EvidenceSigningKey(kid="ab" * 91, tenant_id="t1", custody="created", key_ref="arn:aws:kms:x",
                               backend="aws_kms", status="active")
        d = k.to_dict()
        assert "encrypted_seed" not in d and "key_ref" not in d
        assert d["custody"] == "created" and d["backend"] == "aws_kms"

    def test_an_unknown_custody_is_refused(self):
        from app.database.models.evidence_signing_key import EvidenceSigningKey

        with pytest.raises(ValueError):
            EvidenceSigningKey(kid="ab" * 32, custody="hsm")


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestSigningKeyCustodyOnPostgres:
    def _refused(self, engine, **row) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        row = {"kid": "ab" * 91, "tenant_id": "t1", "status": "active", **row}
        cols = ", ".join(row)
        vals = ", ".join(f":{k}" for k in row)
        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(f"INSERT INTO evidence_signing_keys ({cols}) VALUES ({vals})"), row)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_a_sealed_key_has_a_seed_and_no_reference(self, engine):
        assert not self._refused(engine, encrypted_seed="bk1.x")
        assert not self._refused(engine, custody="sealed", encrypted_seed="bk1.x")
        assert self._refused(engine)  # no seed
        assert self._refused(engine, encrypted_seed="bk1.x", key_ref="arn:x", backend="aws_kms")

    def test_a_backend_key_has_a_reference_and_a_backend_and_no_seed(self, engine):
        for custody in ("created", "referenced"):
            assert not self._refused(engine, custody=custody, key_ref="arn:x", backend="aws_kms")
            assert self._refused(engine, custody=custody, key_ref="arn:x")
            assert self._refused(engine, custody=custody, backend="aws_kms")
            assert self._refused(engine, custody=custody, key_ref="arn:x", backend="aws_kms", encrypted_seed="s")
        assert self._refused(engine, custody="hsm", key_ref="arn:x", backend="aws_kms")

    def test_only_a_retired_created_key_is_disabled(self, engine):
        from datetime import datetime, timezone

        at = datetime(2026, 11, 24, tzinfo=timezone.utc)
        backend = {"key_ref": "arn:x", "backend": "aws_kms"}
        assert not self._refused(engine, custody="created", status="retired", disabled_at=at, **backend)
        assert self._refused(engine, custody="created", disabled_at=at, **backend)
        assert self._refused(engine, custody="referenced", status="retired", disabled_at=at, **backend)

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The outcome basis in the schema.

* `proxy_logs.outcome_basis` holds the basis a delegate reported, in the
  sealed form only: no `raw` member, no clear `records[].id`, every record
  sealed as an `id_hmac` of the form `rid1:<kid>:<64 hex>` (the key id of
  the keyring version that made it), a `raw_hmac` (when present) of the
  form `rraw1:<kid>:<64 hex>`, and the delegate's signature only as its
  verdict (`basis_signature`: `verdict`, and `kid` for a registered key); an
  `id_hmac` that is not a string is refused, and neither the basis nor a
  record may carry a member the sealed form does not define. The CHECK holds
  whatever a writer does; every sealed basis of the shared outcome basis
  fixture passes it. Its clear values sit beside it in
  `outcome_basis_clear`, only with a sealed basis. A basis and its
  conformance (one of five) are on a row with an outcome only. A partial GIN
  index finds the rows that sealed one record id.
* `proxy_logs.run_policy_decisions` holds the sealed run-policy decisions
  of a step: a non-empty array of decisions with exactly the defined
  members, closed vocabularies and bounded integers.
* The chain-version CHECK admits `v6` only.
* `agent_cards.outcome_signing_jwks` is a JWK Set whose keys are objects.
* Segments hold the sealed form only, with the re-judged conformance; a run
  counts its basis deviations; an AI System opts in to the basis health
  signal; the signal is a share between 0 and 1.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision to
a fresh database, downgrades it to the previous revision, applies it again,
and probes each rule with rows it must accept or refuse.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

from app.constants.outcomes import BASIS_CONFORMANCES
from app.database.models.ai_system_health import AISystemHealth
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import ResourceGroup

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a019_outcome_basis"
PREVIOUS = "a018_identity_detection"

ADDED_COLUMNS = {
    "proxy_logs": {"outcome_basis", "outcome_basis_clear", "outcome_basis_conformance", "run_policy_decisions"},
    "ai_system_run_segments": {"outcome_basis", "outcome_basis_conformance"},
    "ai_system_runs": {"delegate_basis_deviation_count"},
    "resource_groups": {"delegate_basis_health"},
    "ai_system_health": {"delegate_basis_score"},
    "agent_cards": {"outcome_signing_jwks"},
}

ID_HMAC = "rid1:kr-000000000001:" + "a" * 64
RAW_HMAC = "rraw1:kr-000000000002:" + "b" * 64
BOOT_KID = "boot-4f112d0d1e50a8b2"
SEALED = {
    "records": [{"kind": "credit_report", "id_hmac": ID_HMAC, "version": "3"}],
    "as_of": "2026-11-20T10:00:00Z",
    "raw_hmac": RAW_HMAC,
}

#: Every shape the sealed-form CHECK must refuse, beside one it must accept.
SEALED_FORM_CASES = [
    ("the sealed form", SEALED, False),
    ("no records, no raw digest", {"as_of": "2026-11-20T10:00:00Z"}, False),
    ("two sealed records", {"records": [{"id_hmac": ID_HMAC}, {"id_hmac": f"rid1:{BOOT_KID}:" + "0" * 64}]}, False),
    ("a key id of 48 characters", {"records": [{"id_hmac": "rid1:k" + "0" * 47 + ":" + "0" * 64}]}, False),
    ("a verified signature", {**SEALED, "basis_signature": {"verdict": "verified", "kid": "delegate-ed-1"}}, False),
    ("an invalid signature of a registered key", {**SEALED, "basis_signature": {"verdict": "invalid", "kid": "k.1_A-b"}}, False),
    ("an invalid signature", {**SEALED, "basis_signature": {"verdict": "invalid"}}, False),
    ("an absent signature", {**SEALED, "basis_signature": {"verdict": "absent"}}, False),
    ("a raw member", {**SEALED, "raw": "credit_report:12345"}, True),
    ("a clear record id", {"records": [{"kind": "credit_report", "id": "12345", "id_hmac": ID_HMAC}]}, True),
    ("a record without id_hmac", {"records": [{"kind": "credit_report"}]}, True),
    ("a record id_hmac of the wrong prefix", {"records": [{"id_hmac": ID_HMAC.replace("rid1:", "rid2:")}]}, True),
    ("a record id_hmac in upper-case hex", {"records": [{"id_hmac": "rid1:kr-000000000001:" + "A" * 64}]}, True),
    ("a record id_hmac with an ordinal key version", {"records": [{"id_hmac": "rid1:k1:" + "a" * 64}]}, True),
    ("a record id_hmac with an upper-case key id", {"records": [{"id_hmac": "rid1:KR-000000000001:" + "a" * 64}]}, True),
    ("a record id_hmac with a key id of 49 characters", {"records": [{"id_hmac": "rid1:k" + "0" * 48 + ":" + "a" * 64}]}, True),
    ("a record id_hmac with a key id starting with a digit", {"records": [{"id_hmac": "rid1:1kr:" + "a" * 64}]}, True),
    ("a record id_hmac one hex short", {"records": [{"id_hmac": "rid1:kr-000000000001:" + "a" * 63}]}, True),
    ("a raw_hmac of the wrong form", {**SEALED, "raw_hmac": "rraw1:kr-000000000001:xyz"}, True),
    ("a raw_hmac with the record prefix", {**SEALED, "raw_hmac": ID_HMAC}, True),
    # The signature is sealed only as its verdict.
    ("a signature that is a string", {**SEALED, "basis_signature": "verified"}, True),
    ("a signature that is an array", {**SEALED, "basis_signature": [{"verdict": "verified", "kid": "k1"}]}, True),
    ("a signature verdict unknown", {**SEALED, "basis_signature": {"verdict": "ok"}}, True),
    ("a signature without a verdict", {**SEALED, "basis_signature": {"kid": "k1"}}, True),
    ("a numeric signature verdict", {**SEALED, "basis_signature": {"verdict": 1}}, True),
    ("a verified signature without a key", {**SEALED, "basis_signature": {"verdict": "verified"}}, True),
    ("an absent signature naming a key", {**SEALED, "basis_signature": {"verdict": "absent", "kid": "k1"}}, True),
    ("a signature key id with a space", {**SEALED, "basis_signature": {"verdict": "invalid", "kid": "a b"}}, True),
    ("a signature key id of 65 characters", {**SEALED, "basis_signature": {"verdict": "invalid", "kid": "k" * 65}}, True),
    ("a numeric signature key id", {**SEALED, "basis_signature": {"verdict": "invalid", "kid": 7}}, True),
    ("a signature key id array", {**SEALED, "basis_signature": {"verdict": "verified", "kid": ["k1"]}}, True),
    ("the token sealed beside the verdict",
     {**SEALED, "basis_signature": {"verdict": "verified", "kid": "k1", "jws": "e30..AA"}}, True),
    ("a second record in the clear", {"records": [{"id_hmac": ID_HMAC}, {"id": "67890"}]}, True),
    # An id_hmac that is not a string: a number, null, an array holding a
    # well-formed hash, an object.
    ("a numeric id_hmac", {"records": [{"id_hmac": 12345}]}, True),
    ("a null id_hmac", {"records": [{"id_hmac": None}]}, True),
    ("an id_hmac array", {"records": [{"id_hmac": [ID_HMAC]}]}, True),
    ("an id_hmac object", {"records": [{"id_hmac": {"h": ID_HMAC}}]}, True),
    # A clear value under a name the sealed form does not define.
    ("an unknown member on a record", {"records": [{"id_hmac": ID_HMAC, "record_id": "12345"}]}, True),
    ("an unknown member on the basis", {**SEALED, "application": "APP-1"}, True),
    ("a record that is not an object", {"records": ["credit_report:12345"]}, True),
    ("records that are not an array", {"records": "credit_report:12345"}, True),
]

#: A well-formed sealed decision, and the shapes the decisions CHECK refuses.
DECISION = {
    "seq": 4, "policy_id": "kyc-before-credit", "policy_version": 3, "ai_system_id": "sys-1",
    "kind": "requires", "mode": "enforce", "verdict": "deny", "reason": "no_event", "relied_on_seqs": [],
    "decided_at": "2026-11-20T10:00:00.123456Z",
}
AUDIT_PASS = {
    "seq": 5, "policy_id": "no-export-after-pii", "policy_version": 1, "ai_system_id": "sys-1",
    "kind": "forbids_after", "mode": "audit", "verdict": "pass", "relied_on_seqs": [1, 2],
    "correlation_ref": "hmac:" + "5e" * 32, "decided_at": "2026-11-20T10:00:00.000000Z",
}


def _without(d, key):
    return {k: v for k, v in d.items() if k != key}


DECISIONS_CASES = [
    ("one decision", [DECISION], False),
    ("two decisions", [DECISION, AUDIT_PASS], False),
    ("an audited pass with a reason", [{**AUDIT_PASS, "reason": "history_unavailable"}], False),
    ("every kind", [{**DECISION, "kind": k} for k in
                    ("requires", "forbids_after", "at_most", "sum_at_most", "exclusive", "once_per", "consumes")], False),
    ("64 events relied on", [{**AUDIT_PASS, "relied_on_seqs": list(range(1, 65))}], False),
    ("the last event", [{**DECISION, "seq": 100000}], False),
    ("an empty array", [], True),
    ("an object", DECISION, True),
    ("a decision that is not an object", ["deny"], True),
    ("an unknown member", [{**DECISION, "applicant": "APP-1"}], True),
    *[(f"no {k}", [_without(DECISION, k)], True)
      for k in ("seq", "policy_id", "policy_version", "ai_system_id", "kind", "mode", "verdict", "relied_on_seqs",
                "decided_at")],
    ("no reason", [_without(DECISION, "reason")], False),
    ("seq 0", [{**DECISION, "seq": 0}], True),
    ("seq past the limit", [{**DECISION, "seq": 100001}], True),
    ("a fractional seq", [{**DECISION, "seq": 4.5}], True),
    ("seq as text", [{**DECISION, "seq": "4"}], True),
    ("policy version 0", [{**DECISION, "policy_version": 0}], True),
    ("a policy id that is not a slug", [{**DECISION, "policy_id": "KYC before credit"}], True),
    ("an unknown kind", [{**DECISION, "kind": "requires_all"}], True),
    ("an unknown mode", [{**DECISION, "mode": "shadow"}], True),
    ("an unknown verdict", [{**DECISION, "verdict": "allow"}], True),
    ("a verdict that is not a string", [{**DECISION, "verdict": True}], True),
    ("a reason with free text", [{**DECISION, "reason": "Applicant APP-1 has no KYC"}], True),
    ("65 events relied on", [{**AUDIT_PASS, "relied_on_seqs": list(range(1, 66))}], True),
    ("a relied-on event that is not a number", [{**AUDIT_PASS, "relied_on_seqs": ["1"]}], True),
    ("relied-on events that are not an array", [{**AUDIT_PASS, "relied_on_seqs": 1}], True),
    ("a correlation reference past 512 characters", [{**AUDIT_PASS, "correlation_ref": "x" * 513}], True),
    ("a correlation reference that is not a string", [{**AUDIT_PASS, "correlation_ref": ["APP-1"]}], True),
    ("a decision time without microseconds", [{**DECISION, "decided_at": "2026-11-20T10:00:00Z"}], True),
    ("an empty AI System", [{**DECISION, "ai_system_id": ""}], True),
]


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_identity_detection(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE "):
            assert verb not in text, verb

    def test_its_downgrade_reverses_the_upgrade_and_restores_v5(self):
        up, down = _revision_path().read_text().split("def upgrade", 1)[1].split("def downgrade", 1)
        names = [
            "ck_proxy_logs_outcome_basis_conformance", "ck_proxy_logs_outcome_basis_object",
            "ck_proxy_logs_outcome_basis_needs_outcome", "ck_proxy_logs_outcome_basis_sealed_form",
            "ck_proxy_logs_outcome_basis_clear_object", "ck_proxy_logs_run_policy_decisions_sealed_form",
            "ix_proxy_logs_outcome_basis_records",
            "ck_ai_system_run_segments_outcome_basis_conformance", "ck_ai_system_run_segments_outcome_basis_object",
            "ck_ai_system_run_segments_outcome_basis_sealed_form",
            "ck_ai_system_runs_delegate_basis_deviation_count", "delegate_basis_health",
            "ck_ai_system_health_delegate_basis_score",
        ]

        def order(body):
            for name in names:
                assert f'"{name}"' in body, name
            return sorted(names, key=lambda n: body.index(f'"{n}"'))

        assert order(up) == names
        assert order(down) == list(reversed(names))
        assert "\"chain_version IN ('v6')\"" in up
        assert "\"chain_version IN ('v5')\"" in down

    def test_the_sealed_form_is_one_text(self):
        from app.database.models.proxy_log import OUTCOME_BASIS_SEALED_FORM_CHECK

        assert _revision().SEALED_FORM == OUTCOME_BASIS_SEALED_FORM_CHECK

    def test_the_decisions_check_is_one_text(self):
        # The revision holds the form as of its own day: the model's, over the
        # kinds of that day (a later revision, skl5_activation, adds `confines`
        # and rewrites the check with the model's kind clause the same way).
        from app.database.models import proxy_log

        def clause(kinds):
            return proxy_log._one_of("@.kind", kinds)

        then = tuple(k for k in proxy_log.RUN_POLICY_KINDS if k != "confines")
        now = proxy_log.RUN_POLICY_DECISIONS_CHECK
        assert now.count(clause(proxy_log.RUN_POLICY_KINDS)) == 1
        expected = now.replace(clause(proxy_log.RUN_POLICY_KINDS), clause(then))
        assert _revision().RUN_POLICY_DECISIONS == expected

    def test_the_sealed_form_refuses_an_id_hmac_that_is_not_a_string(self):
        from app.database.models.proxy_log import OUTCOME_BASIS_SEALED_FORM_CHECK

        assert '@.id_hmac.type() != "string"' in OUTCOME_BASIS_SEALED_FORM_CHECK


class TestModel:
    def test_the_vocabulary(self):
        assert BASIS_CONFORMANCES == ("none", "ok", "capped", "missing", "invalid")

    @pytest.mark.parametrize(("table", "columns"), sorted(ADDED_COLUMNS.items()))
    def test_every_added_column_has_a_comment(self, table, columns):
        from app.database import Base

        for name in columns:
            assert Base.metadata.tables[table].c[name].comment, (table, name)

    def test_the_chain_version_check_admits_v6_only(self):
        (ck,) = [c for c in ProxyLog.__table__.constraints if c.name == "ck_proxy_logs_chain_version"]
        assert str(ck.sqltext) == "chain_version IN ('v6')"

    def test_to_dicts(self):
        row = ProxyLog(id="pl-1", tenant_id="t1", proxy_type="a2a", outcome_id="approved",
                       outcome_basis=SEALED, outcome_basis_conformance="ok",
                       outcome_basis_clear={"records": [{"id": "12345"}]},
                       run_policy_decisions=[DECISION])
        # The clear basis is content: shown under the bodies permission only.
        assert row.to_dict()["outcome_basis_clear"] is None
        assert row.to_dict()["outcome_basis_clear_state"] == "withheld"
        row = row.to_dict(include_sensitive=True)
        assert (row["outcome_basis"], row["outcome_basis_conformance"], row["outcome_basis_clear"]) == (
            SEALED, "ok", {"records": [{"id": "12345"}]})
        assert row["run_policy_decisions"] == [DECISION]
        seg = AISystemRunSegment(id="seg-1", tenant_id="t1", run_id="r", root_task_id="r", segment_system_id="s",
                                 outcome="answered", outcome_basis=SEALED, outcome_basis_conformance="capped").to_dict()
        assert (seg["outcome_basis"], seg["outcome_basis_conformance"]) == (SEALED, "capped")
        run = AISystemRun(id="run-1", tenant_id="t1", root_task_id="r", delegate_basis_deviation_count=2).to_dict()
        assert run["delegate_basis_deviation_count"] == 2
        assert AISystemHealth(id="h", tenant_id="t1", ai_system_id="s", health_state="healthy",
                              delegate_basis_score=0.75).to_dict()["delegate_basis_score"] == 0.75

    def test_the_segment_refuses_an_unknown_conformance(self):
        with pytest.raises(ValueError, match="outcome_basis_conformance"):
            AISystemRunSegment(outcome_basis_conformance="stale")
        AISystemRunSegment(outcome_basis_conformance=None)

    def test_the_opt_in_defaults_off(self):
        column = ResourceGroup.__table__.c.delegate_basis_health
        assert column.nullable is False and column.server_default.arg.text == "false"


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("outcome_basis"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", PREVIOUS)
        down = inspect(create_engine(url, future=True))
        left = {t: cols & {c["name"] for c in down.get_columns(t)} for t, cols in ADDED_COLUMNS.items()}
        chain_check = [
            c["sqltext"] for c in down.get_check_constraints("proxy_logs") if c["name"] == "ck_proxy_logs_chain_version"
        ]
        down.bind.dispose()
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys-1','t1','sys',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
        engine.after_downgrade = {"columns": left, "chain_check": chain_check}
        yield engine
        engine.dispose()


def _refused(engine, sql: str, **params) -> bool:
    from sqlalchemy import text
    from sqlalchemy.exc import DataError, IntegrityError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(sql), params)
        except (IntegrityError, DataError):
            tx.rollback()
            return True
        tx.rollback()
        return False


_PROXY = (
    "INSERT INTO proxy_logs (id, tenant_id, proxy_type, end_user_session_id, http_method, endpoint, success, "
    "outcome_id, outcome_basis, outcome_basis_conformance, outcome_basis_clear, run_policy_decisions, "
    "chain_version) VALUES "
    "('pl-x','t1','a2a','','POST','/x',true,:outcome,CAST(:basis AS JSONB),:conformance,CAST(:clear AS JSONB),"
    "CAST(:decisions AS JSONB),:chain)"
)


_CARD = (
    "INSERT INTO agent_cards (id, tenant_id, name, version, card_json, trust_tier, protocol_version, enabled, "
    "health_status, created_at, updated_at, outcome_signing_jwks) VALUES ('card-x','t1','card x','1.0.0','{}',"
    "'unsigned','1.0',true,'unknown',now(),now(),CAST(:jwks AS JSONB))"
)

#: The outer shape the database holds (the key rules are control's).
JWKS_SHAPE_CASES = [
    ("none", None, False),
    ("a key set", {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "AA"}]}, False),
    ("an empty key set", {"keys": []}, False),
    ("an array", [{"kty": "OKP"}], True),
    ("no keys member", {"key": []}, True),
    ("keys not an array", {"keys": {"kty": "OKP"}}, True),
    ("a key that is not an object", {"keys": ["k1"]}, True),
]


def _proxy(**over):
    row = dict(outcome="approved", basis=json.dumps(SEALED), conformance="ok", clear=None, decisions=None,
               chain=None)
    row.update(over)
    return row


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_the_downgrade_removed_everything_and_restored_v5(self, engine):
        assert engine.after_downgrade["columns"] == {t: set() for t in ADDED_COLUMNS}
        (check,) = engine.after_downgrade["chain_check"]
        assert "'v5'" in check and "'v6'" not in check

    @pytest.mark.parametrize(("version", "refused"), [("v6", False), (None, False), ("v5", True), ("v4", True)])
    def test_the_chain_version(self, engine, version, refused):
        assert _refused(engine, _PROXY, **_proxy(chain=version)) is refused

    @pytest.mark.parametrize("conformance", [*BASIS_CONFORMANCES, None, "stale", "OK"])
    def test_the_conformance_vocabulary(self, engine, conformance):
        refused = _refused(engine, _PROXY, **_proxy(conformance=conformance))
        assert refused is (conformance is not None and conformance not in BASIS_CONFORMANCES)

    @pytest.mark.parametrize(("basis", "refused"), [("[]", True), ('"x"', True), ("null", False), ("{}", False)])
    def test_a_basis_is_an_object(self, engine, basis, refused):
        # JSON null in the column is a value, not SQL NULL; it is not an object.
        expected = True if basis == "null" else refused
        assert _refused(engine, _PROXY, **_proxy(basis=basis)) is expected

    @pytest.mark.parametrize(
        ("outcome", "basis", "conformance", "refused"),
        [
            ("approved", json.dumps(SEALED), "ok", False),
            (None, None, None, False),
            (None, json.dumps(SEALED), None, True),
            (None, None, "missing", True),
            ("approved", None, "missing", False),
        ],
    )
    def test_a_basis_needs_an_outcome(self, engine, outcome, basis, conformance, refused):
        assert _refused(engine, _PROXY, **_proxy(outcome=outcome, basis=basis, conformance=conformance)) is refused

    @pytest.mark.parametrize(("name", "basis", "refused"), SEALED_FORM_CASES, ids=[c[0] for c in SEALED_FORM_CASES])
    def test_the_sealed_form_on_the_audit_row(self, engine, name, basis, refused):
        assert _refused(engine, _PROXY, **_proxy(basis=json.dumps(basis))) is refused, name

    def test_every_sealed_basis_of_the_shared_fixture_passes(self, engine):
        # Real gateway output: every sealed basis the outcome basis fixture
        # expects is a row the CHECK takes, and its clear basis beside it.
        from tests.core_repo import core_repo_path

        path = core_repo_path() / "tests" / "fixtures" / "outcome_basis_cases.json"
        if not path.exists():
            pytest.fail(f"{path} is not in the core — the outcome basis fixture is required")
        cases = [c for c in json.loads(path.read_text())["cases"] if c["expect"]["outcome_basis"] is not None]
        assert len(cases) > 50
        for case in cases:
            row = _proxy(
                outcome=case["outcome_id"],
                basis=json.dumps(case["expect"]["outcome_basis"]),
                conformance=case["expect"]["basis_conformance"],
                clear=json.dumps(case["expect"]["outcome_basis_clear"]) if case["expect"]["outcome_basis_clear"] else None,
            )
            assert not _refused(engine, _PROXY, **row), case["name"]

    @pytest.mark.parametrize(("name", "decisions", "refused"), DECISIONS_CASES, ids=[c[0] for c in DECISIONS_CASES])
    def test_the_sealed_decisions(self, engine, name, decisions, refused):
        assert _refused(engine, _PROXY, **_proxy(decisions=json.dumps(decisions))) is refused, name

    def test_no_decisions_is_null(self, engine):
        assert not _refused(engine, _PROXY, **_proxy(decisions=None))
        assert _refused(engine, _PROXY, **_proxy(decisions="null"))

    @pytest.mark.parametrize(("name", "basis", "refused"), SEALED_FORM_CASES, ids=[c[0] for c in SEALED_FORM_CASES])
    def test_the_sealed_form_on_the_segment(self, engine, name, basis, refused):
        from sqlalchemy import text

        sql = (
            "INSERT INTO ai_system_run_segments (id, tenant_id, run_id, root_task_id, segment_system_id, "
            "first_action_at, last_action_at, outcome, outcome_basis, outcome_basis_conformance) "
            "VALUES ('seg-x','t1','run-b','run-b','sys-1', now(), now(), 'answered', CAST(:b AS JSONB), 'ok')"
        )
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO ai_system_runs (id, tenant_id, root_task_id, ai_system_id, started_at, terminal_state, "
                "finalized_by) VALUES ('run-b','t1','run-b','sys-1', now(), 'completed', 'sweeper')"
            ))
            try:
                with c.begin_nested():
                    c.execute(text(sql), {"b": json.dumps(basis)})
                got = False
            except IntegrityError:
                got = True
            tx.rollback()
        assert got is refused, name

    @pytest.mark.parametrize(
        ("basis", "clear", "refused"),
        [
            (json.dumps(SEALED), '{"records": [{"id": "12345"}], "raw": "credit_report:12345"}', False),
            (json.dumps(SEALED), "[]", True),
            (None, '{"records": [{"id": "12345"}]}', True),
        ],
    )
    def test_a_clear_basis_sits_beside_a_sealed_one(self, engine, basis, clear, refused):
        assert _refused(engine, _PROXY, **_proxy(basis=basis, clear=clear, conformance="ok" if basis else None)) is refused

    @pytest.mark.parametrize(("name", "jwks", "refused"), JWKS_SHAPE_CASES, ids=[c[0] for c in JWKS_SHAPE_CASES])
    def test_the_card_outcome_signing_key_set_shape(self, engine, name, jwks, refused):
        assert _refused(engine, _CARD, jwks=None if jwks is None else json.dumps(jwks)) is refused, name

    def test_one_record_is_found_through_the_partial_gin_index(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            for i in range(200):
                basis = {"records": [{"id_hmac": f"rid1:kr-000000000001:{i:064x}"}]}
                c.execute(text(_PROXY.replace("'pl-x'", f"'pl-{i}'")), _proxy(basis=json.dumps(basis)))
            c.execute(text("ANALYZE proxy_logs"))
            c.execute(text("SET LOCAL enable_seqscan = off"))
            plan = "\n".join(r[0] for r in c.execute(text(
                "EXPLAIN SELECT id FROM proxy_logs WHERE outcome_basis IS NOT NULL AND outcome_basis @> "
                "CAST(:probe AS JSONB)"
            ), {"probe": json.dumps({"records": [{"id_hmac": f"rid1:kr-000000000001:{7:064x}"}]})}))
            definition = c.execute(text(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_proxy_logs_outcome_basis_records'"
            )).scalar()
            tx.rollback()
        assert "ix_proxy_logs_outcome_basis_records" in plan, plan
        assert "USING gin (outcome_basis jsonb_path_ops) WHERE (outcome_basis IS NOT NULL)" in definition

    @pytest.mark.parametrize(("count", "refused"), [(0, False), (3, False), (-1, True)])
    def test_the_run_deviation_count(self, engine, count, refused):
        sql = (
            "INSERT INTO ai_system_runs (id, tenant_id, root_task_id, ai_system_id, started_at, terminal_state, "
            "finalized_by, delegate_basis_deviation_count) VALUES ('run-x','t1','run-x','sys-1', now(), "
            "'completed', 'sweeper', :n)"
        )
        assert _refused(engine, sql, n=count) is refused

    @pytest.mark.parametrize(("score", "refused"), [(None, False), (0, False), (1, False), (0.5, False), (1.01, True), (-0.01, True)])
    def test_the_basis_score_is_a_share(self, engine, score, refused):
        sql = (
            "INSERT INTO ai_system_health (id, tenant_id, ai_system_id, health_state, delegate_basis_score) "
            "VALUES ('h-x','t1','sys-1','unknown',:s)"
        )
        assert _refused(engine, sql, s=score) is refused

    def test_a_group_has_not_opted_in(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            assert c.execute(text("SELECT delegate_basis_health FROM resource_groups WHERE id = 'sys-1'")).scalar() is False

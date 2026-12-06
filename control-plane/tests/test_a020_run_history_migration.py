# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run policies and the run history in the schema.

* `run_policies` keys a rule by an operator-chosen slug per AI System, and
  holds closed vocabularies for kind, effect and mode; the enabled ones of a
  system are found through a partial index.
* `run_fact_extractors` reads one action's result per phase, only for the
  families that can be a fact source: an MCP tool, a skill, an A2A agent.
* `run_event_facts` is dense by `seq` up to the published limit, and holds its
  inputs and facts in one tagged scalar form: a JSON string, number or
  boolean is itself, a time is `{"t": <integer ms>}` and a keyed hash
  `{"h": "<64 lower hex>"}`; anything else (JSON null, an array, another
  object, an empty map, a key of the wrong form, too many entries) is refused,
  whatever the writer does. Facts are only on an `extracted` row, except a
  delegation that reported nothing: its delegate event holds exactly how the
  card resolved, with `facts_state = 'none'`.
* A delegate's event (`delegate_reported`) is exactly what the gateway
  records of a delegation's outcome: an A2A action, allowed, no inputs, no
  keyed hash, and a closed set of facts, each of its type. Its `records` fact
  is the one list a row holds: 1 to 8 sealed records, each exactly
  `{kind, id_hmac, version}` with the id as its keyed hash, never in clear;
  no other event holds one.
* `run_policy_decisions` holds the same vocabularies as the sealed column of
  the audit row, and at most 64 relied-on events, each in range.
* `run_policy_named_actions` and `mcp_server_tool_fact_trust` go with their AI
  System and server.
* `trusted_fact_source` is off on every new server, skill and card; a run's
  run-policy counts and history level start at zero.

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

from app.composition.edition import enterprise_values_of
from app.constants import run_policies as vocab
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.ai_system_run import AISystemRun
from app.database.models.mcp_server import MCPServer
from app.database.models.run_event_fact import (
    RUN_EVENT_FACTS_FACTS_CHECK,
    RUN_EVENT_FACTS_INPUTS_CHECK,
    RunEventFact,
)
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.run_policy_named_action import RunPolicyNamedAction
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a020_run_history"
PREVIOUS = "a019_outcome_basis"

NEW_TABLES = (
    "run_policies", "run_fact_extractors", "run_event_facts", "run_policy_decisions",
    "run_policy_named_actions", "mcp_server_tool_fact_trust",
)
ADDED_COLUMNS = {
    "resource_groups": {"a2a_pending_timeout_seconds"},
    "mcp_servers": {"trusted_fact_source"},
    "agent_skills": {"trusted_fact_source"},
    "agent_cards": {"trusted_fact_source"},
    "ai_system_runs": {
        "run_policy_denial_count", "run_policy_hold_count", "run_policy_audit_hit_count",
        "run_history_events", "run_history_level", "run_history_incomplete",
    },
}

HEX = "0123456789abcdef" * 4


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision(revision: str = REVISION):
    (path,) = VERSIONS.glob(f"*_{revision}.py")
    spec = importlib.util.spec_from_file_location(revision, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_outcome_basis(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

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

    def test_its_downgrade_drops_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def upgrade", 1)[1].split("def downgrade", 1)
        for table in NEW_TABLES:
            assert f'"{table}"' in up and f'"{table}"' in down, table
        assert sorted(NEW_TABLES, key=lambda t: up.index(f'"{t}"')) == list(NEW_TABLES)
        assert sorted(NEW_TABLES, key=lambda t: down.index(f'"{t}"')) == list(reversed(NEW_TABLES))
        # The columns on existing tables come last up, first down.
        assert up.index('"trusted_fact_source"') > up.index('"mcp_server_tool_fact_trust"')
        assert down.index('"trusted_fact_source"') < down.index('"mcp_server_tool_fact_trust"')

    def test_the_tagged_scalar_checks_are_one_text(self):
        from app.database.models.run_event_fact import (
            RUN_EVENT_FACTS_DELEGATE_CHECK,
            RUN_EVENT_FACTS_FACTS_EXTRACTED_CHECK,
            RUN_EVENT_FACTS_FACTS_KID_CHECK,
            RUN_EVENT_FACTS_INPUTS_KID_CHECK,
            RUN_EVENT_FACTS_RECORDS_CHECK,
        )

        module = _revision()
        assert module.INPUTS_CHECK == RUN_EVENT_FACTS_INPUTS_CHECK
        assert module.FACTS_CHECK == RUN_EVENT_FACTS_FACTS_CHECK
        assert module.FACTS_EXTRACTED_CHECK == RUN_EVENT_FACTS_FACTS_EXTRACTED_CHECK
        assert module.RECORDS_CHECK == RUN_EVENT_FACTS_RECORDS_CHECK
        assert module.DELEGATE_CHECK == RUN_EVENT_FACTS_DELEGATE_CHECK
        assert module.INPUTS_KID_CHECK == RUN_EVENT_FACTS_INPUTS_KID_CHECK
        assert module.FACTS_KID_CHECK == RUN_EVENT_FACTS_FACTS_KID_CHECK
        assert module.KEY_ID == vocab.KEY_ID_PATTERN

    def test_a_row_citing_a_fact_hmac_version_is_registered(self):
        from app.services.keyring.citations import registered
        from app.services.keyring.purpose import Purpose

        (citation,) = [c for c in registered() if c.name == "run_event_facts"]
        assert citation.purpose is Purpose.FACT_HMAC
        assert "inputs_hmac_kid = :kid" in citation.count_sql and "facts_hmac_kid = :kid" in citation.count_sql

    def test_the_vocabularies_are_the_models(self):
        module = _revision()
        # The run history revision created the kinds of its day; skl5_activation added `confines`. The chain
        # ends on the models' vocabulary: that list is skl5's "before", skl5's "after" is
        # the models'.
        activation = _revision("skl5_activation")
        assert module.KINDS == vocab.sql_list(activation.KINDS_BEFORE)
        assert activation.KINDS_AFTER == vocab.RUN_POLICY_KINDS
        assert module.POLICY_ID == vocab.RUN_POLICY_ID_PATTERN


class TestModel:
    def test_the_vocabulary(self):
        assert vocab.RUN_POLICY_KINDS == (
            "requires", "forbids_after", "at_most", "sum_at_most", "exclusive", "once_per", "consumes",
            "confines")
        assert vocab.RUN_POLICY_EFFECTS == ("deny", "approval_required", "warn")
        assert vocab.RUN_EVENT_PROVENANCES == ("gateway_observed", "delegate_reported")
        assert enterprise_values_of("run_event_facts.provenance") == ("host_reported",)
        assert vocab.RUN_EVENT_FACTS_STATES == ("none", "extracted", "untrusted", "unparseable", "oversize")
        assert vocab.RUN_HISTORY_MAX_EVENTS == 100_000
        assert vocab.RUN_HISTORY_LEVELS == (0, 80, 100)

    def test_the_vocabulary_is_the_shared_fixture(self):
        # The core and the Control Plane read one vocabulary: the fixture's.
        from tests.core_repo import core_repo_path

        path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
        if not path.exists():
            pytest.fail(f"{path} is not in the core: the run policy fixture is required")
        constants = json.loads(path.read_text())["constants"]
        complete = core_repo_path() / "tests" / "fixtures" / "run_policy_complete_cases.json"
        if not complete.exists():
            pytest.fail(f"{complete} is not in the core: the complete run policy fixture is required")
        assert tuple(json.loads(complete.read_text())["constants"]["kinds"]) == vocab.RUN_POLICY_KINDS
        assert tuple(constants["effects"]) == vocab.RUN_POLICY_EFFECTS
        assert tuple(constants["modes"]) == vocab.RUN_POLICY_MODES
        assert tuple(constants["phases"]) == vocab.RUN_EVENT_PHASES
        assert tuple(constants["community_provenances"]) == vocab.RUN_EVENT_PROVENANCES
        assert tuple(constants["extractor_phases"]) == vocab.FACT_EXTRACTOR_PHASES
        assert constants["policy_id_pattern"] == vocab.RUN_POLICY_ID_PATTERN
        assert constants["run_history_max_events"] == vocab.RUN_HISTORY_MAX_EVENTS
        assert constants["relied_on_max"] == vocab.RELIED_ON_SEQS_MAX
        assert constants["tool_fact_trust_max"] == vocab.TOOL_FACT_TRUST_MAX
        assert constants["input_pointers_per_action"] == 8
        assert constants["facts_per_extractor"] == [1, 16]
        assert tuple(p.rstrip(":") for p in constants["fact_source_prefixes"]) == ("mcp", "skill", "a2a")

    @pytest.mark.parametrize("table", NEW_TABLES + tuple(ADDED_COLUMNS))
    def test_every_column_and_table_has_a_comment(self, table):
        from app.database import Base

        t = Base.metadata.tables[table]
        names = ADDED_COLUMNS.get(table) or {c.name for c in t.c}
        for name in names:
            assert t.c[name].comment, (table, name)
        if table in NEW_TABLES:
            assert t.comment, table

    def test_trust_is_off_by_default(self):
        for model in (MCPServer, AgentSkill, AgentCard):
            column = model.__table__.c.trusted_fact_source
            assert column.nullable is False and column.server_default.arg == "false", model

    def test_the_platform_idle_window_is_24_hours(self):
        from app.api.v1.models.admin.resource_group import ResourceGroupUpdate
        from app.database.models.ai_system_run import DEFAULT_RUN_IDLE_TIMEOUT_SECONDS
        from app.database.models.resource_group import ResourceGroup

        assert DEFAULT_RUN_IDLE_TIMEOUT_SECONDS == 86_400
        comment = ResourceGroup.__table__.c.run_idle_timeout_seconds.comment
        assert "24 hours, 86400 s" in comment and "120" not in comment
        assert _revision().IDLE_COMMENT == comment
        field = ResourceGroupUpdate.model_fields["run_idle_timeout_seconds"]
        assert "24 hours (86400 s)" in field.description and "120" not in field.description

    def test_to_dicts(self):
        policy = RunPolicy(tenant_id="t1", group_id="sys-1", id="kyc-first", kind="requires",
                           definition={"applies_to": {"action": "mcp:crm/export"}}, effect="deny",
                           mode="audit", version=2, enabled=True).to_dict()
        assert policy["id"] == "kyc-first" and policy["ai_system_id"] == "sys-1"
        assert policy["applies_to"] == {"action": "mcp:crm/export"} and policy["version"] == 2
        extractor = RunFactExtractor(id="rfx_1", tenant_id="t1", group_id="sys-1", action="skill:score",
                                     phase="response", facts=[{"name": "s", "path": "/output/s", "type": "number"}],
                                     version=1).to_dict()
        assert extractor["facts"][0]["name"] == "s" and extractor["ai_system_id"] == "sys-1"
        event = RunEventFact(seq=3, action="mcp:a/b", facts={"v": {"h": HEX}}, facts_state="extracted").to_dict()
        assert event["facts"] == {"v": {"h": HEX}} and event["seq"] == 3
        decision = RunPolicyDecision(seq=3, policy_id="kyc-first", relied_on_seqs=[1, 2], verdict="pass").to_dict()
        assert decision["relied_on_seqs"] == [1, 2]
        assert RunPolicyNamedAction(pattern="mcp:crm/*").to_dict()["pattern"] == "mcp:crm/*"
        assert MCPServerToolFactTrust(tool_name="lookup", trusted=False).to_dict()["trusted"] is False
        run = AISystemRun(id="run-1", tenant_id="t1", root_task_id="r", run_policy_denial_count=2,
                          run_policy_hold_count=1, run_policy_audit_hit_count=4, run_history_events=80_000,
                          run_history_level=80, run_history_incomplete=True).to_dict()
        assert (run["run_policy_denial_count"], run["run_policy_hold_count"], run["run_policy_audit_hit_count"],
                run["run_history_events"], run["run_history_level"], run["run_history_incomplete"]) == (
            2, 1, 4, 80_000, 80, True)
        assert MCPServer(id="m", name="m", trusted_fact_source=True).to_dict()["trusted_fact_source"] is True


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("run_history"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", PREVIOUS)
        down = inspect(create_engine(url, future=True))
        tables_left = set(NEW_TABLES) & set(down.get_table_names())
        columns_left = {t: cols & {c["name"] for c in down.get_columns(t)} for t, cols in ADDED_COLUMNS.items()}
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
        engine.after_downgrade = {"tables": tables_left, "columns": columns_left}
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


_POLICY = (
    "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect, mode) "
    "VALUES ('t1','sys-1',:id,:kind,CAST(:definition AS JSONB),:effect,:mode)"
)


def _policy(**over):
    row = dict(id="kyc-before-credit", kind="requires", definition='{"applies_to": {"action": "mcp:a/b"}}',
               effect="deny", mode="audit")
    row.update(over)
    return row


def _extractor(n: int = 1, group: str = "sys-1") -> str:
    # Each its own name: the name is the extractor's natural key within its
    # AI System (cfg3_group_extractor_names), so only the CHECK or the
    # constraint under test refuses a row.
    return (
        "INSERT INTO run_fact_extractors (id, tenant_id, group_id, name, action, phase, facts) "
        f"VALUES ('rfx_{n}','t1','{group}','extractor-{n}',:action,:phase,CAST(:facts AS JSONB))"
    )


_EXTRACTOR = _extractor()
_FACT = '[{"name": "verified", "path": "/structuredContent/verified", "type": "boolean"}]'

_EVENT = (
    "INSERT INTO run_event_facts (tenant_id, root_task_id, seq, proxy_log_id, decided_at, durability, "
    "ai_system_id, action, decision, phase, provenance, occurred_at, inputs, facts, facts_state, "
    "inputs_hmac_kid, facts_hmac_kid, final_reason) VALUES "
    "('t1','run-1',:seq,'log-1',now(),:durability,'sys-1',:action,:decision,:phase,:provenance,now(),"
    "CAST(:inputs AS JSONB),CAST(:facts AS JSONB),:facts_state,:inputs_kid,:facts_kid,:final_reason)"
)


def _has_hmac(text):
    return text is not None and '"h"' in text


def _event(**over):
    row = dict(seq=1, durability="async", action="mcp:a/b", decision="allowed", phase="response",
               provenance="gateway_observed", inputs=None, facts=None, facts_state="none", final_reason=None)
    if over.get("provenance") == "delegate_reported":
        # A delegate's event is only ever of its delegation's A2A action.
        row["action"] = "a2a:brutor-demo-fraud-screener"
    row.update(over)
    # A map with a keyed hash names its key version (unless the test says otherwise).
    row.setdefault("inputs_kid", "kr-0123456789ab" if _has_hmac(row["inputs"]) else None)
    row.setdefault("facts_kid", "kr-0123456789ab" if _has_hmac(row["facts"]) else None)
    return row


_DECISION = (
    "INSERT INTO run_policy_decisions (tenant_id, root_task_id, seq, proxy_log_id, ai_system_id, policy_id, "
    "policy_version, kind, verdict, mode, reason, relied_on_seqs, correlation_ref, decided_at) VALUES "
    "('t1','run-1',:seq,'log-1','sys-1',:policy_id,:version,:kind,:verdict,:mode,:reason,:relied,:ref,now())"
)


def _decision(**over):
    row = dict(seq=4, policy_id="kyc-before-credit", version=1, kind="requires", verdict="deny", mode="enforce",
               reason="no_event", relied=[], ref=None)
    row.update(over)
    return row


#: (name, map, refused) for the tagged scalar form, on facts.
FACTS_CASES = [
    ("a boolean", {"verified": True}, False),
    ("a string, an integer and a number", {"band": "Ü", "n": 3, "score": 712.5}, False),
    ("a time", {"checked_at": {"t": 1796125800000}}, False),
    ("a keyed hash", {"applicant_id": {"h": HEX}}, False),
    ("a string that reads like a hash stays a string", {"note": "hmac:" + HEX}, False),
    ("sixteen facts", {f"f{i}": i for i in range(16)}, False),
    ("an empty map", {}, True),
    ("seventeen facts", {f"f{i}": i for i in range(17)}, True),
    ("a JSON null", {"verified": None}, True),
    ("an array", {"verified": [True]}, True),
    ("an untagged object", {"verified": {"value": True}}, True),
    ("an empty object", {"verified": {}}, True),
    ("a time and a hash at once", {"x": {"t": 1, "h": HEX}}, True),
    ("a time with another member", {"x": {"t": 1, "tz": "Z"}}, True),
    ("a fractional time", {"x": {"t": 1.5}}, True),
    ("a time as text", {"x": {"t": "1796125800000"}}, True),
    ("a hash in upper case", {"x": {"h": HEX.upper()}}, True),
    ("a hash one hex short", {"x": {"h": HEX[:-1]}}, True),
    ("a hash that is not a string", {"x": {"h": 5}}, True),
    ("a fact name in upper case", {"Verified": True}, True),
    ("a fact name with a dash", {"is-verified": True}, True),
]

#: (name, map, refused) for inputs: action-argument pointers.
INPUTS_CASES = [
    ("one pointer", {"/applicant_id": "APP-A-1001"}, False),
    ("a hashed pointer value", {"/applicant_id": {"h": HEX}}, False),
    ("eight pointers", {f"/a{i}": i for i in range(8)}, False),
    ("nine pointers", {f"/a{i}": i for i in range(9)}, True),
    ("a key that is not a pointer", {"applicant_id": "APP-A-1001"}, True),
    ("a 257-character pointer", {"/" + "a" * 256: 1}, True),
    ("an empty map", {}, True),
    ("a JSON null value", {"/a": None}, True),
]


# --- The delegate's event (a delegation's outcome, recorded by the gateway) ---

RID = "rid1:kr-0123456789ab:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f"
RECORD = {"kind": "application", "id_hmac": RID, "version": "14"}
#: The two facts every final delegate event holds: how the card resolved.
RESOLUTION = {"dependency_id": "dep-loans-to-screener", "delegate_system_id": "sys-fraud-screener"}
#: A declared outcome with a judged basis: every fact a delegate event can hold.
DELEGATED = {
    **RESOLUTION, "outcome_id": "screening_completed.clear", "outcome_conformance": "declared",
    "basis_conformance": "ok", "records": [RECORD], "as_of": {"t": 1794996131000},
    "ruleset": "fc-rules@2026.11.3", "expires": {"t": 1794997031000},
}


def _without(facts, *keys):
    return {k: v for k, v in facts.items() if k not in keys}


def _with_record(**over):
    return {**DELEGATED, "records": [{**RECORD, **over}]}


#: (name, facts_state, facts) of every delegate event the gateway records.
DELEGATE_ROWS = [
    ("a declared outcome on a judged basis", "extracted", DELEGATED),
    ("a capped expiry", "extracted", {**DELEGATED, "basis_conformance": "capped"}),
    ("a missing basis keeps what was reported", "extracted",
     _without({**DELEGATED, "basis_conformance": "missing"}, "ruleset")),
    ("a declared outcome with nothing sent", "extracted",
     _without({**DELEGATED, "basis_conformance": "missing"}, "records", "as_of", "ruleset", "expires")),
    ("an outcome that requires no basis", "extracted",
     _without({**DELEGATED, "basis_conformance": "none"}, "records", "as_of", "ruleset", "expires")),
    ("no as_of and no expiry", "extracted", _without(DELEGATED, "as_of", "ruleset", "expires")),
    ("eight records in received order", "extracted",
     {**DELEGATED, "records": [{"kind": "application", "id_hmac": RID[:-1] + str(i), "version": "1"}
                               for i in range(8)]}),
    ("two kinds", "extracted",
     {**DELEGATED, "records": [{"kind": "case", "id_hmac": RID, "version": "v14"}, RECORD]}),
    ("record grammar at its edges", "extracted",
     _with_record(kind="A.z_9-" + "k" * 58, id_hmac="rid1:boot-4f112d0d1e5" + "x" * 32 + ":" + HEX, version="1.0+b:rc-" + "v" * 55)),
    ("an undeclared outcome keeps what was parsed, unjudged", "extracted",
     _without({**DELEGATED, "outcome_conformance": "undeclared", "outcome_id": "screening_completed.maybe"},
              "basis_conformance", "expires")),
    ("a malformed outcome id is kept verbatim", "extracted",
     _without({**DELEGATED, "outcome_conformance": "undeclared", "outcome_id": "Not An Id!" + "x" * 118},
              "basis_conformance")),
    ("an invalid basis has no records", "extracted",
     _without({**DELEGATED, "basis_conformance": "invalid"}, "records", "as_of", "ruleset", "expires")),
    ("a delegation that reported nothing", "none", RESOLUTION),
]

#: (name, facts_state, facts, other columns) a delegate event can never be.
DELEGATE_REFUSED = [
    # The records list: 1 to 8 sealed records, exactly {kind, id_hmac, version}.
    ("no records", "extracted", {**DELEGATED, "records": []}, {}),
    ("nine records", "extracted", {**DELEGATED, "records": [RECORD] * 9}, {}),
    ("records that are not a list", "extracted", {**DELEGATED, "records": "application:14"}, {}),
    ("records that are one object", "extracted", {**DELEGATED, "records": RECORD}, {}),
    ("a record that is not an object", "extracted", {**DELEGATED, "records": [RID]}, {}),
    ("a record with its clear id", "extracted", _with_record(id="APP-20261118-0001"), {}),
    ("a record with another member", "extracted", _with_record(note="x"), {}),
    ("a record without its kind", "extracted", {**DELEGATED, "records": [_without(RECORD, "kind")]}, {}),
    ("a record without its hash", "extracted", {**DELEGATED, "records": [_without(RECORD, "id_hmac")]}, {}),
    ("a record without its version", "extracted", {**DELEGATED, "records": [_without(RECORD, "version")]}, {}),
    ("a record with a null version", "extracted", _with_record(version=None), {}),
    ("a numeric version", "extracted", _with_record(version=14), {}),
    ("a version of 65 characters", "extracted", _with_record(version="v" * 65), {}),
    ("an empty version", "extracted", _with_record(version=""), {}),
    ("a version with a space", "extracted", _with_record(version="1 4"), {}),
    ("a kind with a colon", "extracted", _with_record(kind="app:lication"), {}),
    ("a kind of 65 characters", "extracted", _with_record(kind="k" * 65), {}),
    ("a kind that is not a string", "extracted", _with_record(kind=7), {}),
    ("a clear id as the hash", "extracted", _with_record(id_hmac="APP-20261118-0001"), {}),
    ("a hash without its key version", "extracted", _with_record(id_hmac="rid1:" + HEX), {}),
    ("a hash under a key id that is not a keyring kid", "extracted", _with_record(id_hmac="rid1:Some_Id:" + HEX), {}),
    ("a hash in upper case", "extracted", _with_record(id_hmac="rid1:kr-0123456789ab:" + HEX.upper()), {}),
    ("a hash one hex short", "extracted", _with_record(id_hmac=RID[:-1]), {}),
    ("a raw-text hash as a record", "extracted", _with_record(id_hmac="rraw1:k1:" + HEX), {}),
    ("a hash that is not a string", "extracted", _with_record(id_hmac=5), {}),
    ("records beside an invalid basis", "extracted", {**DELEGATED, "basis_conformance": "invalid"}, {}),
    # The closed set of facts, each of its type.
    ("an extracted fact", "extracted", {**DELEGATED, "verified": True}, {}),
    ("another list", "extracted", {**DELEGATED, "ruleset": ["fc-rules@2026.11.3"]}, {}),
    ("no dependency", "extracted", _without(DELEGATED, "dependency_id"), {}),
    ("no delegate system", "extracted", _without(DELEGATED, "delegate_system_id"), {}),
    ("an empty dependency", "extracted", {**DELEGATED, "dependency_id": ""}, {}),
    ("a dependency that is not a string", "extracted", {**DELEGATED, "dependency_id": 7}, {}),
    ("a delegate system of 256 characters", "extracted", {**DELEGATED, "delegate_system_id": "s" * 256}, {}),
    ("an outcome without its id", "extracted", _without(DELEGATED, "outcome_id"), {}),
    ("an empty outcome id", "extracted", {**DELEGATED, "outcome_id": ""}, {}),
    ("an outcome id over 128 characters", "extracted", {**DELEGATED, "outcome_id": "o" * 129}, {}),
    ("an outcome without its conformance", "extracted", _without(DELEGATED, "outcome_conformance"), {}),
    ("an unreported outcome with an id", "extracted", {**DELEGATED, "outcome_conformance": "unreported"}, {}),
    ("an unknown outcome conformance", "extracted", {**DELEGATED, "outcome_conformance": "partial"}, {}),
    ("a declared outcome left unjudged", "extracted", _without(DELEGATED, "basis_conformance"), {}),
    ("an undeclared outcome judged", "extracted", {**DELEGATED, "outcome_conformance": "undeclared"}, {}),
    ("an unknown basis conformance", "extracted", {**DELEGATED, "basis_conformance": "expired"}, {}),
    ("a ruleset without its version", "extracted", {**DELEGATED, "ruleset": "fc-rules"}, {}),
    ("a ruleset with a wildcard", "extracted", {**DELEGATED, "ruleset": "fc-rules@2026.*"}, {}),
    ("an as_of as text", "extracted", {**DELEGATED, "as_of": "2026-11-18T10:02:11.000000Z"}, {}),
    ("an expiry as a number", "extracted", {**DELEGATED, "expires": 1794997031000}, {}),
    ("a keyed hash", "extracted", {**DELEGATED, "outcome_id": {"h": HEX}}, {"facts_kid": "kr-0123456789ab"}),
    # A delegation that reported nothing holds exactly its resolution.
    ("nothing reported, an outcome id", "none", {**RESOLUTION, "outcome_id": "screening_completed.clear"}, {}),
    ("nothing reported, records", "none", {**RESOLUTION, "records": [RECORD]}, {}),
    ("nothing reported, no dependency", "none", _without(RESOLUTION, "dependency_id"), {}),
    ("nothing reported, no delegate system", "none", _without(RESOLUTION, "delegate_system_id"), {}),
    ("nothing reported, a dependency that is not a string", "none", {**RESOLUTION, "dependency_id": 1}, {}),
    ("nothing reported, a time for a system", "none", {**RESOLUTION, "delegate_system_id": {"t": 1}}, {}),
    ("nothing reported, a key version", "none", RESOLUTION, {"facts_kid": "kr-0123456789ab"}),
    ("the resolution as untrusted facts", "untrusted", RESOLUTION, {}),
    ("the resolution as unparseable facts", "unparseable", RESOLUTION, {}),
    # The other columns of a delegate's event.
    ("a delegate event of an MCP tool", "extracted", DELEGATED, {"action": "mcp:a/b"}),
    ("a delegate event of a skill", "none", RESOLUTION, {"action": "skill:score"}),
    ("a refused delegate event", "extracted", DELEGATED, {"decision": "refused"}),
    ("a held delegate event", "none", RESOLUTION, {"decision": "held"}),
    ("a delegate event with inputs", "extracted", DELEGATED, {"inputs": json.dumps({"/applicant_id": "A-1"})}),
    ("a delegate event with keyed inputs", "none", RESOLUTION,
     {"inputs": json.dumps({"/a": {"h": HEX}}), "inputs_kid": "kr-0123456789ab"}),
]

#: Records on an event that is not the delegate's own: (provenance, action).
NOT_THE_DELEGATE = [
    ("gateway_observed", "a2a:brutor-demo-fraud-screener"),
    ("gateway_observed", "mcp:a/b"),
    ("host_reported", "a2a:brutor-demo-fraud-screener"),
]


def _delegate(facts_state, facts, **over):
    row = _event(provenance="delegate_reported", facts_state=facts_state,
                 facts=None if facts is None else json.dumps(facts))
    row.update(over)
    return row


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_the_downgrade_removed_everything(self, engine):
        assert engine.after_downgrade["tables"] == set()
        assert engine.after_downgrade["columns"] == {t: set() for t in ADDED_COLUMNS}

    # --- run_policies ---------------------------------------------------

    @pytest.mark.parametrize(("policy_id", "refused"), [
        ("kyc-before-credit", False), ("a1b", False), ("a" * 64, False), ("ab", True), ("a" * 65, True),
        ("-abc", True), ("abc-", True), ("Kyc", True), ("kyc_first", True), ("kyc first", True),
    ])
    def test_the_policy_id_is_a_slug(self, engine, policy_id, refused):
        assert _refused(engine, _POLICY, **_policy(id=policy_id)) is refused

    @pytest.mark.parametrize("kind", [*vocab.RUN_POLICY_KINDS, "requires_all", "invalidated_by"])
    def test_the_stored_kinds(self, engine, kind):
        assert _refused(engine, _POLICY, **_policy(kind=kind)) is (kind not in vocab.RUN_POLICY_KINDS)

    @pytest.mark.parametrize(("effect", "mode", "refused"), [
        ("deny", "enforce", False), ("approval_required", "audit", False), ("warn", "audit", False),
        ("allow", "audit", True), ("deny", "shadow", True),
    ])
    def test_effect_and_mode(self, engine, effect, mode, refused):
        assert _refused(engine, _POLICY, **_policy(effect=effect, mode=mode)) is refused

    @pytest.mark.parametrize(("definition", "refused"), [("{}", False), ("[]", True), ('"x"', True)])
    def test_the_definition_is_an_object(self, engine, definition, refused):
        assert _refused(engine, _POLICY, **_policy(definition=definition)) is refused

    def test_a_new_policy_is_an_enabled_audit_at_version_one(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO run_policies (tenant_id, group_id, id, kind, definition, effect) "
                "VALUES ('t1','sys-1','p-one','requires','{}','deny')"
            ))
            row = c.execute(text("SELECT mode, version, enabled FROM run_policies WHERE id = 'p-one'")).one()
            with pytest.raises(Exception):
                with c.begin_nested():
                    c.execute(text("UPDATE run_policies SET version = 0 WHERE id = 'p-one'"))
            tx.rollback()
        assert tuple(row) == ("audit", 1, True)

    def test_the_id_is_unique_per_system_not_per_tenant(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                "is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys-2','t1','sys2',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text(_POLICY), _policy())
            c.execute(text(_POLICY.replace("'sys-1'", "'sys-2'")), _policy())
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(_POLICY), _policy())
            tx.rollback()

    def test_the_enabled_policies_of_a_system_are_found_by_the_partial_index(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            definition = c.execute(text(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_run_policies_group'"
            )).scalar()
        assert "(tenant_id, group_id) WHERE enabled" in definition

    def test_a_policy_goes_with_its_system(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                "is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys-gone','t1','gone',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text(_POLICY.replace("'sys-1'", "'sys-gone'")), _policy())
            c.execute(text(
                "INSERT INTO run_policy_named_actions (tenant_id, group_id, pattern) VALUES ('t1','sys-gone','mcp:a/b')"
            ))
            c.execute(text(_extractor(group="sys-gone")),
                      dict(action="mcp:a/b", phase="response", facts=_FACT))
            c.execute(text("DELETE FROM resource_groups WHERE id = 'sys-gone'"))
            left = [c.execute(text(f"SELECT count(*) FROM {t} WHERE group_id = 'sys-gone'")).scalar()
                    for t in ("run_policies", "run_policy_named_actions", "run_fact_extractors")]
            tx.rollback()
        assert left == [0, 0, 0]

    # --- run_fact_extractors -------------------------------------------

    @pytest.mark.parametrize(("action", "refused"), [
        ("mcp:brutor-demo-credit-bureau/bureau_verify_identity", False),
        ("skill:credit-score", False),
        ("a2a:kyc-agent", False),
        ("mcp:server-without-tool", True),
        ("mcp:/tool", True),
        ("system:lookup", True),
        ("llm:gpt-4o", True),
        ("model:lookup", True),
        # A host tool's: shared vocabulary in the one schema since a023_host_fact_sources
        # (tests/test_a023_host_fact_sources_migration.py).
        ("host:shell", False),
        ("skill:", True),
        ("lookup", True),
    ])
    def test_only_a_fact_source_family_has_an_extractor(self, engine, action, refused):
        assert _refused(engine, _EXTRACTOR, action=action, phase="response", facts=_FACT) is refused

    @pytest.mark.parametrize(("phase", "refused"), [("response", False), ("error", False), ("request", True)])
    def test_the_extractor_phase(self, engine, phase, refused):
        assert _refused(engine, _EXTRACTOR, action="mcp:a/b", phase=phase, facts=_FACT) is refused

    @pytest.mark.parametrize(("facts", "refused"), [
        (_FACT, False),
        (json.dumps([{"name": f"f{i}"} for i in range(16)]), False),
        ("[]", True),
        (json.dumps([{"name": f"f{i}"} for i in range(17)]), True),
        ('{"name": "verified"}', True),
    ])
    def test_the_extractor_facts(self, engine, facts, refused):
        assert _refused(engine, _EXTRACTOR, action="mcp:a/b", phase="response", facts=facts) is refused

    def test_one_extractor_per_action_and_phase(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_EXTRACTOR), dict(action="mcp:a/b", phase="response", facts=_FACT))
            c.execute(text(_extractor(2)), dict(action="mcp:a/b", phase="error", facts=_FACT))
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(_extractor(3)),
                              dict(action="mcp:a/b", phase="response", facts=_FACT))
            tx.rollback()

    # --- run_event_facts -----------------------------------------------

    @pytest.mark.parametrize(("seq", "refused"), [(1, False), (100_000, False), (0, True), (100_001, True)])
    def test_seq_is_within_the_published_limit(self, engine, seq, refused):
        assert _refused(engine, _EVENT, **_event(seq=seq)) is refused

    @pytest.mark.parametrize(("column", "value", "refused"), [
        *[("durability", v, False) for v in vocab.RUN_EVENT_DURABILITIES], ("durability", "spooled", True),
        *[("decision", v, False) for v in vocab.RUN_EVENT_DECISIONS], ("decision", "dispatched", True),
        *[("phase", v, False) for v in vocab.RUN_EVENT_PHASES], ("phase", "pending", True),
        *[("provenance", v, False) for v in vocab.RUN_EVENT_PROVENANCES], ("provenance", "agent_reported", True),
        # The value only an Enterprise feature writes is in the one schema.
        *[("provenance", v, False) for v in enterprise_values_of("run_event_facts.provenance")],
        *[("facts_state", v, False) for v in vocab.RUN_EVENT_FACTS_STATES], ("facts_state", "partial", True),
    ])
    def test_the_event_vocabularies(self, engine, column, value, refused):
        assert _refused(engine, _EVENT, **_event(**{column: value})) is refused

    @pytest.mark.parametrize(("name", "facts", "refused"), FACTS_CASES, ids=[c[0] for c in FACTS_CASES])
    def test_facts_are_tagged_scalars(self, engine, name, facts, refused):
        row = _event(facts=json.dumps(facts), facts_state="extracted")
        assert _refused(engine, _EVENT, **row) is refused, name

    @pytest.mark.parametrize(("name", "inputs", "refused"), INPUTS_CASES, ids=[c[0] for c in INPUTS_CASES])
    def test_inputs_are_tagged_scalars_under_pointers(self, engine, name, inputs, refused):
        assert _refused(engine, _EVENT, **_event(inputs=json.dumps(inputs))) is refused, name

    def test_no_facts_or_inputs_is_sql_null(self, engine):
        assert not _refused(engine, _EVENT, **_event())
        assert _refused(engine, _EVENT, **_event(facts="null", facts_state="extracted"))
        assert _refused(engine, _EVENT, **_event(inputs="null"))

    @pytest.mark.parametrize("state", [s for s in vocab.RUN_EVENT_FACTS_STATES if s != "extracted"])
    def test_facts_are_only_on_an_extracted_event(self, engine, state):
        assert _refused(engine, _EVENT, **_event(facts='{"verified": true}', facts_state=state))
        assert not _refused(engine, _EVENT, **_event(facts=None, facts_state=state))

    def test_every_tagged_event_of_the_shared_fixture_is_a_row(self, engine):
        # The core's event encodings: every inputs and facts map it can hold
        # is a value the columns take.
        from tests.core_repo import core_repo_path

        path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
        if not path.exists():
            pytest.fail(f"{path} is not in the core: the run policy fixture is required")
        cases = json.loads(path.read_text())["event_encoding"]
        assert len(cases) >= 10
        for case in cases:
            ev = case["event"]
            row = _event(seq=ev["seq"], decision=ev["decision"], phase=ev["phase"], provenance=ev["provenance"],
                         inputs=json.dumps(ev["inputs"]) if ev["inputs"] else None,
                         facts=json.dumps(ev["facts"]) if ev["facts"] else None, facts_state=ev["facts_state"])
            assert not _refused(engine, _EVENT, **row), case["name"]

    @pytest.mark.parametrize(("column", "value", "kid", "refused"), [
        ("facts", {"a": {"h": HEX}}, "kr-0123456789ab", False),
        ("facts", {"a": {"h": HEX}}, None, True),
        ("facts", {"a": True}, "kr-0123456789ab", True),
        ("facts", None, "kr-0123456789ab", True),
        ("facts", {"a": {"h": HEX}}, "KR-bad", True),
        ("inputs", {"/a": {"h": HEX}}, "kr-0123456789ab", False),
        ("inputs", {"/a": {"h": HEX}}, None, True),
        ("inputs", {"/a": "x"}, "kr-0123456789ab", True),
    ])
    def test_a_keyed_hash_names_its_key_version(self, engine, column, value, kid, refused):
        over = {column: None if value is None else json.dumps(value), f"{column}_kid": kid}
        if column == "facts":
            over["facts_state"] = "extracted"
        assert _refused(engine, _EVENT, **_event(**over)) is refused

    @pytest.mark.parametrize(("over", "refused"), [
        ({"final_reason": "a2a_pending_timeout", "phase": "error"}, False),
        ({"final_reason": "a2a_pending_timeout", "phase": "response"}, True),
        ({"final_reason": "a2a_pending_timeout", "phase": "error", "decision": "refused"}, True),
        ({"final_reason": "batch_expired", "phase": "error"}, False),
        ({"final_reason": "batch_expired", "phase": "response"}, True),
        ({"final_reason": "timed_out", "phase": "error"}, True),
    ])
    def test_a_final_reason(self, engine, over, refused):
        assert _refused(engine, _EVENT, **_event(**over)) is refused

    @pytest.mark.parametrize(("value", "refused"), [(None, False), (60, False), (86400, False), (59, True),
                                                    (86401, True)])
    def test_the_a2a_pending_timeout(self, engine, value, refused):
        sql = "UPDATE resource_groups SET a2a_pending_timeout_seconds = :v WHERE id = 'sys-1'"
        assert _refused(engine, sql, v=value) is refused

    def test_the_cold_read_of_a_clause_uses_the_run_action_index(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO run_event_facts (tenant_id, root_task_id, seq, proxy_log_id, decided_at, durability, "
                "ai_system_id, action, decision, phase, provenance, occurred_at, facts_state) "
                "SELECT 't1', 'run-' || (g % 50), g / 50 + 1, 'log-' || g, now(), 'async', 'sys-1', "
                "'mcp:a/t' || (g % 7), 'allowed', 'response', 'gateway_observed', now(), 'none' "
                "FROM generate_series(0, 4999) g"
            ))
            c.execute(text("ANALYZE run_event_facts"))
            c.execute(text("SET LOCAL enable_seqscan = off"))
            plans = {
                name: "\n".join(r[0] for r in c.execute(text("EXPLAIN " + sql)))
                for name, sql in {
                    "ix_run_event_facts_run_action": (
                        "SELECT seq FROM run_event_facts WHERE tenant_id = 't1' AND root_task_id = 'run-3' "
                        "AND action IN ('mcp:a/t1','mcp:a/t2') AND seq > 10 AND seq <= 90 ORDER BY seq"
                    ),
                    "ix_run_event_facts_log": (
                        "SELECT seq FROM run_event_facts WHERE tenant_id = 't1' AND proxy_log_id = 'log-77'"
                    ),
                    "ix_run_event_facts_time": (
                        "SELECT count(*) FROM run_event_facts WHERE tenant_id = 't1' AND occurred_at < now()"
                    ),
                }.items()
            }
            tx.rollback()
        for index, plan in plans.items():
            assert index in plan, plan

    def test_a_replay_of_the_same_seq_upserts(self, engine):
        from sqlalchemy import text

        upsert = _EVENT + (
            " ON CONFLICT (tenant_id, root_task_id, seq) DO UPDATE SET phase = EXCLUDED.phase, "
            "durability = CASE WHEN run_event_facts.durability = 'sync' THEN 'sync' ELSE EXCLUDED.durability END"
        )
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(upsert), _event(seq=9, durability="sync", phase="request"))
            c.execute(text(upsert), _event(seq=9, durability="async", phase="response"))
            row = c.execute(text("SELECT durability, phase FROM run_event_facts WHERE seq = 9")).one()
            tx.rollback()
        assert tuple(row) == ("sync", "response")

    # --- run_event_facts: the delegate's event -------------------------

    @pytest.mark.parametrize(("name", "state", "facts"), DELEGATE_ROWS, ids=[c[0] for c in DELEGATE_ROWS])
    def test_every_delegate_event_is_a_row(self, engine, name, state, facts):
        assert not _refused(engine, _EVENT, **_delegate(state, facts)), name

    @pytest.mark.parametrize(("name", "state", "facts", "over"), DELEGATE_REFUSED,
                             ids=[c[0] for c in DELEGATE_REFUSED])
    def test_a_delegate_event_is_exactly_its_shape(self, engine, name, state, facts, over):
        assert _refused(engine, _EVENT, **_delegate(state, facts, **over)), name

    def test_a_delegation_in_flight_is_a_pending_row_without_facts(self, engine):
        # Written before dispatch (a policy names the action): at its decision, nothing reported yet.
        assert not _refused(engine, _EVENT, **_delegate("none", None, durability="sync", phase="request"))

    @pytest.mark.parametrize(("provenance", "action"), NOT_THE_DELEGATE)
    def test_records_are_only_on_the_delegates_event(self, engine, provenance, action):
        for state, facts in (("extracted", DELEGATED), ("extracted", {"records": [RECORD]})):
            row = _event(provenance=provenance, facts_state=state, facts=json.dumps(facts))
            row["action"] = action
            assert _refused(engine, _EVENT, **row), (provenance, action, facts)

    @pytest.mark.parametrize("state", [s for s in vocab.RUN_EVENT_FACTS_STATES if s not in ("none", "extracted")])
    def test_a_delegate_event_has_no_facts_in_another_state(self, engine, state):
        assert not _refused(engine, _EVENT, **_delegate(state, None))
        assert _refused(engine, _EVENT, **_delegate(state, DELEGATED))

    def test_resolution_facts_alone_are_only_the_delegates(self, engine):
        # The resolution of a delegation that reported nothing is no observed step's facts.
        assert _refused(engine, _EVENT, **_event(facts=json.dumps(RESOLUTION), facts_state="none"))

    def test_an_extracted_fact_named_records_stays_a_scalar(self, engine):
        # An operator may name a fact "records": its value is a scalar like any fact's.
        for value in ("14 records", 14, {"h": HEX}):
            row = _event(facts=json.dumps({"records": value}), facts_state="extracted")
            assert not _refused(engine, _EVENT, **row), value
        assert _refused(engine, _EVENT, **_event(facts=json.dumps({"records": [RECORD]}), facts_state="extracted"))

    def test_every_delegate_event_of_the_shared_fixture_is_a_row(self, engine):
        # The core's delegate event cases: every final event it can record is a row.
        from tests.core_repo import core_repo_path

        path = core_repo_path() / "tests" / "fixtures" / "run_policy_complete_cases.json"
        if not path.exists():
            pytest.skip(f"{path} is not in this core yet: the delegate's event lands with it")
        cases = json.loads(path.read_text())["delegate_event_cases"]
        assert len(cases) >= 10
        for case in cases:
            ev = case["expect"]["event"]
            row = _event(seq=ev["seq"], decision=ev["decision"], phase=ev["phase"], provenance=ev["provenance"],
                         inputs=json.dumps(ev["inputs"]) if ev["inputs"] else None,
                         facts=json.dumps(ev["facts"]) if ev["facts"] else None, facts_state=ev["facts_state"])
            row["action"] = ev["action"]
            assert not _refused(engine, _EVENT, **row), case["name"]

    # --- run_policy_decisions -------------------------------------------

    @pytest.mark.parametrize(("over", "refused"), [
        ({}, False),
        ({"verdict": "pass", "reason": None, "relied": [1, 2, 3]}, False),
        ({"relied": list(range(1, 65))}, False),
        ({"relied": list(range(1, 66))}, True),
        ({"relied": [0]}, True),
        ({"relied": [100_001]}, True),
        ({"verdict": "allow"}, True),
        ({"mode": "shadow"}, True),
        ({"kind": "requires_all"}, True),
        ({"seq": 0}, True),
        ({"seq": 100_001}, True),
        ({"version": 0}, True),
        ({"policy_id": "KYC"}, True),
        ({"reason": "Applicant APP-1 has no KYC"}, True),
        ({"reason": "history_limit_reached"}, False),
        ({"ref": "x" * 512}, False),
    ])
    def test_the_decision_row(self, engine, over, refused):
        assert _refused(engine, _DECISION, **_decision(**over)) is refused

    def test_one_decision_per_policy_per_judged_step(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_DECISION), _decision())
            c.execute(text(_DECISION), _decision(policy_id="no-export-after-pii"))
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(_DECISION), _decision())
            tx.rollback()

    def test_every_sealed_decision_vocabulary_is_a_row(self, engine):
        # A decision the sealed column of the audit row takes, the table takes.
        for kind in vocab.RUN_POLICY_KINDS:
            for verdict in vocab.RUN_POLICY_VERDICTS:
                for mode in vocab.RUN_POLICY_MODES:
                    row = _decision(kind=kind, verdict=verdict, mode=mode)
                    assert not _refused(engine, _DECISION, **row), (kind, verdict, mode)

    # --- named actions and tool trust -------------------------------------

    def test_a_named_pattern_is_timed_by_the_database(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO run_policy_named_actions (tenant_id, group_id, pattern) VALUES ('t1','sys-1','mcp:a/*')"
            ))
            named, now = c.execute(text(
                "SELECT named_at, now() FROM run_policy_named_actions WHERE pattern = 'mcp:a/*'"
            )).one()
            tx.rollback()
        assert named == now

    @pytest.mark.parametrize(("tool", "refused"), [("lookup", False), ("t" * 255, False), ("", True)])
    def test_a_tool_override(self, engine, tool, refused):
        from sqlalchemy import text
        from sqlalchemy.exc import DataError, IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO mcp_servers (id, tenant_id, name, base_url, mcp_endpoint_path) "
                "VALUES ('srv-1','t1','crm','http://crm','/mcp')"
            ))
            trust = c.execute(text("SELECT trusted_fact_source FROM mcp_servers WHERE id = 'srv-1'")).scalar()
            try:
                with c.begin_nested():
                    c.execute(text(
                        "INSERT INTO mcp_server_tool_fact_trust (tenant_id, mcp_server_id, tool_name, trusted) "
                        "VALUES ('t1','srv-1',:tool,false)"
                    ), {"tool": tool})
                got = False
            except (IntegrityError, DataError):
                got = True
            c.execute(text("DELETE FROM mcp_servers WHERE id = 'srv-1'"))
            left = c.execute(text("SELECT count(*) FROM mcp_server_tool_fact_trust")).scalar()
            tx.rollback()
        assert trust is False
        assert got is refused
        assert left == 0

    # --- ai_system_runs ---------------------------------------------------

    @pytest.mark.parametrize(("over", "refused"), [
        ({}, False),
        ({"run_history_level": 80, "run_history_events": 80_000}, False),
        ({"run_history_level": 100, "run_history_events": 100_000, "run_history_incomplete": True}, False),
        ({"run_history_level": 50}, True),
        ({"run_history_events": 100_001}, True),
        ({"run_history_events": -1}, True),
        ({"run_policy_denial_count": -1}, True),
        ({"run_policy_hold_count": -1}, True),
        ({"run_policy_audit_hit_count": -1}, True),
    ])
    def test_the_run_columns(self, engine, over, refused):
        columns = "".join(f", {k}" for k in over)
        values = "".join(f", :{k}" for k in over)
        sql = (
            f"INSERT INTO ai_system_runs (id, tenant_id, root_task_id, ai_system_id, started_at, terminal_state, "
            f"finalized_by{columns}) VALUES ('run-x','t1','run-x','sys-1', now(), 'completed', 'sweeper'{values})"
        )
        assert _refused(engine, sql, **over) is refused

    def test_a_new_run_starts_at_zero(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO ai_system_runs (id, tenant_id, root_task_id, ai_system_id, started_at, terminal_state, "
                "finalized_by) VALUES ('run-z','t1','run-z','sys-1', now(), 'completed', 'sweeper')"
            ))
            row = c.execute(text(
                "SELECT run_policy_denial_count, run_policy_hold_count, run_policy_audit_hit_count, "
                "run_history_events, run_history_level, run_history_incomplete FROM ai_system_runs WHERE id = 'run-z'"
            )).one()
            tx.rollback()
        assert tuple(row) == (0, 0, 0, 0, 0, False)

    @pytest.mark.parametrize("table", ["agent_skills", "agent_cards"])
    def test_skills_and_cards_are_untrusted_by_default(self, engine, table):
        from sqlalchemy import text

        with engine.connect() as c:
            default = c.execute(text(
                "SELECT column_default, is_nullable FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = 'trusted_fact_source'"
            ), {"t": table}).one()
        assert tuple(default) == ("false", "NO")

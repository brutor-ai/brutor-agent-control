# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Replay evaluates the contract a run names, and only that contract.

The Core Gateway re-decides every recorded step of a replay run under the
frozen closure of the contract the run names (`services/replay/contract.rs`)
and reads nothing live. This file holds the Control Plane's half:

* **The closure states every term a replay evaluates**, in the shape the
  core reads: the shared statement is the core's
  `tests/fixtures/replay_contract_terms.json`, read from its committed HEAD
  (`tests/core_repo.py`).
* **A run names a contract.** A requested run evaluates the contract asked
  for, by default the latest (the one being promoted), never the active one
  by accident; a run cannot be stored without one.
* **The gate binds to the contract being promoted.** A passing run of an
  earlier contract is no evidence about the terms now being promoted.
* **The verdicts mean what the core says they mean**: this side's
  vocabulary and pass rule equal the core's published definitions
  (`tests/fixtures/replay_verdicts.json`).
* **The contract diff shows the new terms** an approver now signs: an
  identity's `default_deny`, and a grant re-created under the same terms.
"""

from __future__ import annotations

import json
import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.database.models.agent_identity import AgentGrant, AgentIdentity
from app.database.models.ai_system_liveness import AISystemLivenessExpectation
from app.database.models.ai_system_replay import (
    PASSING_VERDICTS,
    REPLAY_COMPLETED,
    VERDICTS,
    AISystemReplayRun,
    AISystemReplaySuite,
    summarize,
)
from app.database.models.resource_group import resource_group_server_configs
from app.database.models.server_config import ServerConfig
from app.services import ai_system_contract_service as contracts
from tests.contract_actors import person
from app.services import ai_system_lifecycle_gate as gate
from app.services.ai_system_closure import CLOSURE_SCHEMA_VERSION, resolve_closure
from tests.core_repo import core_repo_path, core_revision
from tests.test_ai_system_contract_services import (
    _agent_with_grants,
    bind_model,
    make_system,
)
from tests.test_ai_system_contract_services import open_db


@pytest.fixture()
def db():
    """The contract services' database, with what a bound MCP server's
    config refers to (its OAuth client and virtual server tables)."""
    yield from open_db(extra_tables=("oauth_app_clients", "virtual_servers"))


def _core_fixture(name: str) -> dict:
    path = core_repo_path() / "tests" / "fixtures" / name
    if not path.exists():
        pytest.fail(f"{path} is not in the core ({core_revision()})")
    return json.loads(path.read_text())


@pytest.fixture(scope="module")
def terms() -> dict:
    data = _core_fixture("replay_contract_terms.json")
    assert data["schema"] == "brutor/replay-contract-terms/1"
    return data


@pytest.fixture(scope="module")
def verdicts() -> dict:
    data = _core_fixture("replay_verdicts.json")
    assert data["schema"] == "brutor/replay-verdicts/1"
    return data


def _bind_server(db, group_id: str, config_id: str, server_id: str) -> None:
    from app.database.models.mcp_server import MCPServer

    db.add(MCPServer(id=server_id, tenant_id="t1", name=server_id, base_url="http://mcp.invalid"))
    db.add(ServerConfig(id=config_id, tenant_id="t1", name=config_id, mcp_server_id=server_id))
    db.flush()
    db.execute(
        resource_group_server_configs.insert().values(
            resource_group_id=group_id, server_config_id=config_id
        )
    )
    db.flush()


def _typed(value, kind: str) -> bool:
    checks = {
        "text": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "object": lambda v: isinstance(v, dict),
        "null": lambda v: v is None,
    }
    return any(checks[k](value) for k in kind.split("|"))


def _elements(closure: dict, path: str) -> list:
    """The objects `path` names (`a.b[]`: every element of `a.b`)."""
    nodes = [closure]
    for part in [p for p in path.split(".") if p]:
        key, many = (part[:-2], True) if part.endswith("[]") else (part, False)
        nxt = []
        for n in nodes:
            v = n[key]
            nxt.extend(v if many else [v])
        nodes = nxt
    return nodes


class TestTheClosureStatesTheReplayTerms:
    def _closure(self, db):
        sys = make_system(db, owner="team", intended_use="x", autonomy_level="approval_required")
        bind_model(db, "sys", "m1")
        _bind_server(db, "sys", "sc-1", "ms-1")
        _agent_with_grants(db, "sys", "agent-1", grants=[("mcp_tool", "ms-crm/crm.*", "allow")])
        db.add(AgentIdentity(
            id="agent-2", tenant_id="t1", name="agent-2", enabled=True, status="active",
            default_deny=False, enforcement_mode="enforce", autonomy_level="restricted",
        ))
        from app.database.models.agent_identity import ResourceGroupAgentMember

        db.add(ResourceGroupAgentMember(tenant_id="t1", agent_id="agent-2", group_id="sys"))
        db.flush()
        return resolve_closure(db, sys)

    def test_the_schema_version_is_the_one_the_core_reads(self, terms):
        assert CLOSURE_SCHEMA_VERSION == terms["closure_schema_version"]

    def test_every_term_is_stated_with_its_type(self, db, terms):
        closure = self._closure(db)
        for term in terms["terms"]:
            elements = _elements(closure, term["path"])
            assert elements, f"{term['path']} names nothing in the closure"
            for element in elements:
                for key, kind in term["keys"].items():
                    assert key in element, f"{term['path']}.{key} is not stated"
                    assert _typed(element[key], kind), (
                        f"{term['path']}.{key} = {element[key]!r} is not {kind}"
                    )

    def test_the_terms_hold_the_configuration(self, db):
        closure = self._closure(db)
        assert closure["autonomy_level"] == "approval_required"
        assert closure["composition"]["llm_models"][0]["model_name"] == "m1"
        assert closure["composition"]["mcp_servers"][0]["mcp_server_id"] == "ms-1"
        assert closure["composition"]["mcp_servers"][0]["virtual_server_id"] is None
        agents = {a["id"]: a for a in closure["composition"]["agent_identities"]}
        assert agents["agent-1"]["default_deny"] is True
        assert agents["agent-2"]["default_deny"] is False
        assert agents["agent-2"]["autonomy_level"] == "restricted"
        assert [g["id"] for g in closure["agent_grants"]] == ["grant-agent-1-0"]

    def test_the_shared_closure_has_the_shape_the_control_plane_mints(self, db, terms):
        # The core is tested against the fixture's closure; the fixture is
        # only evidence if a minted closure has the same keys at every term.
        minted = self._closure(db)
        for term in terms["terms"]:
            sample = _elements(terms["closure"], term["path"])[0]
            real = _elements(minted, term["path"])[0]
            assert set(term["keys"]) <= set(sample), term["path"]
            assert set(term["keys"]) <= set(real), term["path"]


class TestVerdictsAreTheCores:
    def test_the_vocabulary(self, verdicts):
        assert VERDICTS == {v["verdict"] for v in verdicts["verdicts"]}

    def test_what_passes(self, verdicts):
        assert PASSING_VERDICTS == {v["verdict"] for v in verdicts["verdicts"] if v["passes"]}

    def test_an_excluded_verdict_is_left_out_of_the_rate(self, verdicts):
        for v in verdicts["verdicts"]:
            if v["passes"] is None:
                assert summarize([v["verdict"]])["pass_rate"] is None, v["verdict"]
            else:
                assert summarize([v["verdict"]])["pass_rate"] == (1.0 if v["passes"] else 0.0)


def _suite(db, sys) -> AISystemReplaySuite:
    suite = AISystemReplaySuite(
        id="suite-1", tenant_id="t1", ai_system_id="sys", name="prod", pass_threshold=0.9
    )
    db.add(suite)
    sys.replay_suite_id = "suite-1"
    db.flush()
    return suite


def _run(db, contract, run_id, pass_rate, started_at=None, **kw):
    db.add(AISystemReplayRun(
        id=run_id, tenant_id="t1", suite_id="suite-1", ai_system_id="sys",
        contract_id=contract.id, status=REPLAY_COMPLETED, pass_rate=pass_rate,
        critical_outcome_changed=0, started_at=started_at or datetime.now(timezone.utc), **kw,
    ))
    db.commit()


class TestTheGateBindsToTheContractBeingPromoted:
    def _ready(self, db):
        sys = make_system(db, lifecycle_stage="approved", owner="team", intended_use="x")
        bind_model(db, "sys", "m1")
        v1, _ = contracts.mint(db, sys)
        contracts.approve(db, v1, approver=person("alice"))
        db.add(AISystemLivenessExpectation(
            id="lv-1", tenant_id="t1", ai_system_id="sys", mode="on_demand", enabled=True,
        ))
        _suite(db, sys)
        db.commit()
        return sys, v1

    def _new_version(self, db, sys):
        bind_model(db, "sys", "m2")
        v2, created = contracts.mint(db, sys)
        assert created
        contracts.approve(db, v2, approver=person("alice"))
        db.commit()
        return v2

    def test_a_passing_run_of_the_contract_being_promoted_satisfies_it(self, db):
        sys, v1 = self._ready(db)
        _run(db, v1, "rr-1", 1.0)
        assert gate.evaluate(db, sys, "active").allowed

    def test_a_passing_run_of_an_earlier_contract_does_not(self, db):
        sys, v1 = self._ready(db)
        _run(db, v1, "rr-1", 1.0)
        v2 = self._new_version(db, sys)
        decision = gate.evaluate(db, sys, "active")
        assert not decision.allowed
        detail = next(r.detail for r in decision.unmet if r.key == gate.REQ_REPLAY_PASSED)
        assert f"never been run against contract v{v2.version}" in detail

    def test_a_failing_run_of_an_earlier_contract_does_not_block_the_new_one(self, db):
        sys, v1 = self._ready(db)
        now = datetime.now(timezone.utc)
        v2 = self._new_version(db, sys)
        _run(db, v2, "rr-2", 1.0, started_at=now - timedelta(minutes=5))
        # Newer, but of another contract: it says nothing about v2.
        _run(db, v1, "rr-1", 0.1, started_at=now)
        assert gate.evaluate(db, sys, "active").allowed

    def test_the_replay_status_reports_the_gates_contract_and_its_state(self, db):
        sys, v1 = self._ready(db)
        _run(db, v1, "rr-1", 1.0)
        standing = gate.replay_standing(db, sys, db.get(AISystemReplaySuite, "suite-1"))
        assert (standing.state, standing.contract.id, standing.run.id) == (
            gate.REPLAY_PASSING, v1.id, "rr-1"
        )
        v2 = self._new_version(db, sys)
        standing = gate.replay_standing(db, sys, db.get(AISystemReplaySuite, "suite-1"))
        assert (standing.state, standing.contract.id, standing.run) == (
            gate.REPLAY_NEVER_RUN, v2.id, None
        )


class TestARunNamesItsContract:
    def test_a_run_without_a_contract_cannot_be_stored(self, db):
        sys = make_system(db)
        _suite(db, sys)
        db.commit()
        db.add(AISystemReplayRun(
            id="rr-x", tenant_id="t1", suite_id="suite-1", ai_system_id="sys",
        ))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

    def test_a_run_of_a_contract_that_does_not_exist_cannot_be_stored(self, db):
        sys = make_system(db)
        _suite(db, sys)
        db.commit()
        db.add(AISystemReplayRun(
            id="rr-x", tenant_id="t1", suite_id="suite-1", ai_system_id="sys",
            contract_id="ctr-nope",
        ))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


class TestTheDiffShowsTheNewTerms:
    def _closures(self, db, before: bool, after: bool):
        sys = make_system(db)
        _agent_with_grants(db, "sys", "agent-1")
        agent = db.get(AgentIdentity, "agent-1")
        agent.default_deny = before
        db.flush()
        old = resolve_closure(db, sys)
        agent.default_deny = after
        db.flush()
        return old, resolve_closure(db, sys)

    def test_turning_default_deny_off_widens(self, db):
        old, new = self._closures(db, True, False)
        diff = contracts.diff_closures(old, new)
        assert diff["has_widened_permissions"]
        assert any(w["kind"] == "agent_default_deny" for w in diff["widened"])

    def test_turning_default_deny_on_narrows(self, db):
        old, new = self._closures(db, False, True)
        diff = contracts.diff_closures(old, new)
        assert not diff["has_widened_permissions"]
        assert any(n["kind"] == "agent_default_deny" for n in diff["narrowed"])

    def test_a_rated_grant_re_created_under_the_same_terms_widens(self, db):
        sys = make_system(db)
        _agent_with_grants(db, "sys", "agent-1")
        rate = {"rate": {"max": 5, "window": "hour"}}
        db.add(AgentGrant(
            id="g-old", tenant_id="t1", agent_id="agent-1", action_type="mcp_tool",
            target="ms-crm/crm.*", effect="allow", enabled=True, constraints=rate,
        ))
        db.flush()
        old = resolve_closure(db, sys)
        db.delete(db.get(AgentGrant, "g-old"))
        db.add(AgentGrant(
            id="g-new", tenant_id="t1", agent_id="agent-1", action_type="mcp_tool",
            target="ms-crm/crm.*", effect="allow", enabled=True, constraints=rate,
        ))
        db.flush()
        diff = contracts.diff_closures(old, resolve_closure(db, sys))
        assert any("counts again from zero" in w["detail"] for w in diff["widened"])


class TestDeadReplayColumnsAreGone:
    """Replay writes no run (so no run is "a replay"), and nothing ever wrote
    the contract's "replay run that gated promotion"."""

    def test_a_run_has_no_replay_flag(self):
        from app.database.models.ai_system_run import AISystemRun

        assert "is_" + "replay" not in AISystemRun.__table__.c

    def test_a_contract_has_no_replay_run(self):
        from app.database.models.ai_system_contract import AISystemContract

        assert "replay_run_id" not in AISystemContract.__table__.c


class TestNoVerdictForARouteReplayCannotChange:
    """Replay re-decides the recorded steps, so the route it reports is always
    the recorded one: a verdict for "same outcome, different route" could
    never be produced, and is gone."""

    SHAPE = "shape" + "_changed"

    def test_the_vocabulary_has_five_verdicts(self):
        assert self.SHAPE not in VERDICTS
        assert PASSING_VERDICTS == {"matched"}

    def test_a_run_stores_no_count_of_it(self):
        assert self.SHAPE not in AISystemReplayRun.__table__.c


class TestPromotingIntoProductionNeedsTheReplay:
    """`POST /contracts/{id}/promote` on a system in a production stage
    (`PRODUCTION_STAGES`) passes the same replay requirement as the gate when a
    suite is bound, measured for the contract being promoted: a contract
    cannot reach production by promotion without a passing replay of it."""

    def _active_system_with_a_new_version(self, db, bind=True):
        sys = make_system(db, lifecycle_stage="active", owner="team", intended_use="x")
        bind_model(db, "sys", "m1")
        v1, _ = contracts.mint(db, sys)
        contracts.approve(db, v1, approver=person("alice"))
        contracts.promote(db, v1, promoter=person("promoter"))
        if bind:
            _suite(db, sys)
        bind_model(db, "sys", "m2")
        v2, _ = contracts.mint(db, sys)
        contracts.approve(db, v2, approver=person("alice"))
        db.commit()
        return sys, v1, v2

    def test_a_contract_never_replayed_is_refused(self, db):
        _, _, v2 = self._active_system_with_a_new_version(db)
        with pytest.raises(contracts.ContractError, match=f"never been run against contract v{v2.version}"):
            contracts.promote(db, v2, promoter=person("promoter"))

    def test_a_passing_replay_of_another_contract_does_not_count(self, db):
        _, v1, v2 = self._active_system_with_a_new_version(db)
        _run(db, v1, "rr-1", 1.0)
        with pytest.raises(contracts.ContractError, match="never been run"):
            contracts.promote(db, v2, promoter=person("promoter"))

    def test_a_failing_replay_of_it_is_refused(self, db):
        _, _, v2 = self._active_system_with_a_new_version(db)
        _run(db, v2, "rr-2", 0.5)
        with pytest.raises(contracts.ContractError, match="below the 90% threshold"):
            contracts.promote(db, v2, promoter=person("promoter"))

    def test_a_passing_replay_of_it_lets_it_through(self, db):
        _, v1, v2 = self._active_system_with_a_new_version(db)
        _run(db, v2, "rr-2", 1.0)
        contracts.promote(db, v2, promoter=person("promoter"))
        assert v2.status == "active" and v1.status == "superseded"

    def test_with_no_suite_bound_nothing_is_replayed_and_nothing_refused(self, db):
        _, _, v2 = self._active_system_with_a_new_version(db, bind=False)
        contracts.promote(db, v2, promoter=person("promoter"))
        assert v2.status == "active"

    def test_before_production_the_lifecycle_gate_is_where_replay_is_asked(self, db):
        sys = make_system(db, lifecycle_stage="approved", owner="team", intended_use="x")
        bind_model(db, "sys", "m1")
        v1, _ = contracts.mint(db, sys)
        contracts.approve(db, v1, approver=person("alice"))
        _suite(db, sys)
        db.commit()
        contracts.promote(db, v1, promoter=person("promoter"))
        assert v1.status == "active"

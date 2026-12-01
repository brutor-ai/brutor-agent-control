# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An agent grant's constraints against the cases the core runs.

The core keeps the one copy of the shared cases
(`tests/fixtures/grant_constraint_cases.json`) and reads a stored constraint
with the same rules (`GrantConstraints::parse`); this file runs the schema and
the validation cases against `app/services/grant_constraints.py`, read from
the core's committed HEAD (`tests/core_repo.py`), so the Control Plane saves
nothing the gateway would not enforce. The route test holds that a refused
grant is answered 422 `grant_constraints_invalid` and nothing is stored.
"""

from __future__ import annotations

import json
import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

from app.services import grant_constraints as gc
from tests.core_repo import core_repo_path, core_revision
from tests.test_agent_identity_endpoint import client  # noqa: F401  (the route fixture)

SCHEMA = "brutor/grant-constraint-cases/1"


@pytest.fixture(scope="module")
def cases() -> dict:
    path = core_repo_path() / "tests" / "fixtures" / "grant_constraint_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core ({core_revision()}): the shared cases cannot run")
    data = json.loads(path.read_text())
    assert data["schema"] == SCHEMA
    return data


class TestSchema:
    def test_the_keys_are_the_cores(self, cases):
        assert sorted(cases["action_types"]) == sorted(gc.KEYS)
        for action_type, keys in cases["keys"].items():
            assert list(gc.keys_for(action_type)) == keys, action_type

    def test_the_values_are_the_cores(self, cases):
        assert list(cases["risk_classes"]) == list(gc.RISK_CLASSES)
        assert list(cases["rate_windows"]) == list(gc.RATE_WINDOWS)
        assert cases["rate_window_default"] == gc.RATE_WINDOW_DEFAULT
        assert cases["max_delegation_depth"] == {"min": 0, "max": gc.MAX_DELEGATION_DEPTH}
        assert cases["rate_max"] == {"min": 1, "max": gc.RATE_MAX}

    def test_the_action_types_are_the_models(self):
        from app.database.models.agent_identity import GRANT_ACTION_TYPES

        assert set(gc.KEYS) == set(GRANT_ACTION_TYPES)


class TestValidationCases:
    def test_there_are_cases(self, cases):
        assert len(cases["validation_cases"]) > 40

    def test_every_case(self, cases):
        failures = []
        for case in cases["validation_cases"]:
            got = gc.validate(case["action_type"], case["constraints"])
            want = case["expect"]
            if want == "ok":
                if got:
                    failures.append((case["name"], [p.to_dict() for p in got]))
            else:
                if gc.refusal(got).detail["problems"] != want["problems"] or not got:
                    failures.append((case["name"], [p.to_dict() for p in got], want["problems"]))
                assert want["code"] == gc.INVALID_CODE
        assert not failures, failures


class TestSave:
    """`POST /v1/admin/agent-identities/{id}/grants` refuses what the gateway
    could not enforce, and stores what it can."""

    def _agent(self, client):  # noqa: F811
        return client.post("/v1/admin/agent-identities", json={"name": "bot"}).json()["id"]

    def _post(self, client, aid, action_type, constraints):  # noqa: F811
        return client.post(
            f"/v1/admin/agent-identities/{aid}/grants",
            json={"action_type": action_type, "target": "*/*" if action_type == "mcp_tool" else "*",
                  "effect": "allow", "constraints": constraints},
        )

    def test_the_documented_max_depth_is_refused_naming_the_real_key(self, client):  # noqa: F811
        aid = self._agent(client)
        r = self._post(client, aid, "a2a_call", {"max_depth": 2})
        assert r.status_code == 422, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "grant_constraints_invalid"
        assert detail["problems"] == [{
            "key": "max_depth",
            "problem": "unknown constraint; the delegation depth cap is max_delegation_depth",
        }]
        assert "max_delegation_depth" in detail["message"]
        assert client.get(f"/v1/admin/agent-identities/{aid}/grants").json()["total"] == 0

    def test_deny_tool_risk_on_a_model_is_refused(self, client):  # noqa: F811
        aid = self._agent(client)
        r = self._post(client, aid, "llm_call", {"deny_tool_risk": ["destructive"]})
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["problems"][0]["key"] == "deny_tool_risk"
        assert client.get(f"/v1/admin/agent-identities/{aid}/grants").json()["total"] == 0

    @pytest.mark.parametrize("action_type", ["mcp_tool", "a2a_call", "skill_exec"])
    def test_deny_tool_risk_is_stored_on_every_target_with_risk_classes(self, client, action_type):  # noqa: F811
        aid = self._agent(client)
        r = self._post(client, aid, action_type, {"deny_tool_risk": ["destructive"]})
        assert r.status_code == 201, r.text
        assert r.json()["constraints"] == {"deny_tool_risk": ["destructive"]}

    @pytest.mark.parametrize("constraints", [
        {"rate": {"max": 0}},
        {"max_delegation_depth": -1},
        {"max_delegation_depth": "2"},
        {"burst": 1},
    ])
    def test_malformed_values_are_refused(self, client, constraints):  # noqa: F811
        aid = self._agent(client)
        r = self._post(client, aid, "llm_call", constraints)
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "grant_constraints_invalid"

    def test_valid_constraints_are_stored(self, client):  # noqa: F811
        aid = self._agent(client)
        constraints = {
            "rate": {"max": 300, "window": "hour"},
            "time_window": {"days": [1, 2, 3, 4, 5], "start": "09:00", "end": "17:00"},
            "max_delegation_depth": 2,
        }
        r = self._post(client, aid, "a2a_call", constraints)
        assert r.status_code == 201, r.text
        assert r.json()["constraints"] == constraints
        r = self._post(client, aid, "mcp_tool", {"deny_tool_risk": ["destructive"]})
        assert r.status_code == 201, r.text

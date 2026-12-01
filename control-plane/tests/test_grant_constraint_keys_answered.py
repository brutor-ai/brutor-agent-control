# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The grant list answers what a grant's constraints may hold, so the console
reads it instead of spelling it: `grant_constraint_keys` (each action type a
new grant may have, with the constraint keys a grant of it accepts) and
`risk_classes` (the tool-risk classes `deny_tool_risk` takes). Both are
derived from the validator's own tables (`app/services/grant_constraints.py`),
so a key accepted for another action type there is answered here with no
second edit; and both are the Community answer whatever an extension
registers.
"""

from __future__ import annotations

from app.api.v1.models.admin.agent_identity import AgentGrantListResponse
from app.services import grant_constraints as gc
from tests.shared_vocabulary import ALL_HOST_VALUES
from tests.test_shared_vocabulary import composition, grants  # noqa: F401  (fixtures)


def test_the_answer_is_the_validators_table():
    answer = AgentGrantListResponse(grants=[], total=0)
    assert answer.grant_constraint_keys == {t: list(gc.keys_for(t)) for t in answer.grant_action_types}
    assert list(answer.grant_constraint_keys) == answer.grant_action_types
    assert answer.risk_classes == list(gc.RISK_CLASSES)
    assert all("deny_tool_risk" in gc.KEYS[t] for t, keys in answer.grant_constraint_keys.items()
               if "deny_tool_risk" in keys)


def test_every_key_answered_is_one_the_validator_accepts_for_its_type():
    answer = AgentGrantListResponse(grants=[], total=0)
    for action_type, keys in answer.grant_constraint_keys.items():
        for key in keys:
            example = {
                "rate": {"max": 1},
                "time_window": {"start": "09:00", "end": "17:00"},
                "max_delegation_depth": 1,
                "deny_tool_risk": [answer.risk_classes[0]],
            }[key]
            assert gc.validate(action_type, {key: example}) == [], (action_type, key)
        for other in {k for ks in gc.KEYS.values() for k in ks} - set(keys):
            assert gc.validate(action_type, {other: None}), (action_type, other)


def test_a_widened_table_is_answered_without_another_edit(monkeypatch):
    widened = {t: tuple(sorted(set(keys) | {"deny_tool_risk"})) for t, keys in gc.KEYS.items()}
    monkeypatch.setattr(gc, "KEYS", widened)
    answer = AgentGrantListResponse(grants=[], total=0)
    assert all("deny_tool_risk" in keys for keys in answer.grant_constraint_keys.values())


def test_the_route_answers_both_and_no_host_value(grants, composition):  # noqa: F811
    client, url, _session, _AgentGrant = grants
    body = client.get(url).json()
    assert body["grant_constraint_keys"] == {t: list(gc.keys_for(t)) for t in body["grant_action_types"]}
    assert body["risk_classes"] == list(gc.RISK_CLASSES)
    text = str(body["grant_constraint_keys"]) + str(body["risk_classes"])
    for host in ALL_HOST_VALUES:
        assert host not in text


def test_the_document_describes_both():
    schema = AgentGrantListResponse.model_json_schema()["properties"]
    assert schema["grant_constraint_keys"]["type"] == "object"
    assert schema["grant_constraint_keys"]["additionalProperties"]["items"]["type"] == "string"
    assert schema["risk_classes"]["items"]["type"] == "string"
    assert schema["grant_constraint_keys"]["description"] and schema["risk_classes"]["description"]


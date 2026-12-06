# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The shared vocabulary: names in the one schema that an Enterprise feature
writes beside the Community ones.

A grant's action type, an argument policy's surface, a guardrail check's
surface token and a run step's provenance are each a list the Community
Edition owns. An Enterprise feature adds values to it by registering them at
a value point (`app/composition/hooks.py`), and then:

* the models accept them (the feature writes through the models), and a
  Community response that echoes stored rows can carry them;
* every Community request validator, `Literal` and API document still
  refuses them, whatever is registered: they are written only through the
  feature's own routes;
* with nothing registered (the Community Edition) they exist nowhere: no
  Community source names one.

Held here: each value point with nothing registered, with an extension that
registers values, and with a hook that breaks its contract; the Community
validators against every value the feature registers; the Community API
document; and the gateway's list of guardrail surface tokens against the
Community list and the feature's.
"""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1.models.admin import argument_policy as policy_schema
from app.api.v1.models.admin import guardrail as guardrail_schema
from app.composition import hooks
from app.composition.extensions import EXTENSION_INTERFACE_VERSION, Extension, compose
from app.composition.features import RUNTIME_HOOKS
from app.composition.hooks import (
    ARGUMENT_POLICY_SURFACES,
    ASSURANCE_REPORT_SECTIONS,
    GRANT_ACTION_TYPES,
    GUARDRAIL_SURFACES,
    HOOK_POINTS,
    RUN_POLICY_PROVENANCES,
    HookSpec,
)
from app.constants.guardrail_surfaces import GUARDRAIL_CHECK_SURFACES
from app.database.models.agent_identity import GRANT_ACTION_TYPES as COMMUNITY_ACTION_TYPES
from app.database.models.argument_policy import ALLOWED_SURFACES as COMMUNITY_POLICY_SURFACES
from tests.community_process import fresh_registries
from tests.guardrail_payloads import surfaces
from tests.core_repo import core_revision, core_source
from tests.shared_vocabulary import ALL_HOST_VALUES, GUARDED_VALUES, HOST_GUARDRAIL_SURFACES, HOST_VALUES

REPO = Path(__file__).resolve().parents[1]
# The Enterprise feature the hooks below stand for.
FEATURE = RUNTIME_HOOKS
VALUE_POINTS = (GRANT_ACTION_TYPES, ARGUMENT_POLICY_SURFACES, GUARDRAIL_SURFACES, RUN_POLICY_PROVENANCES)
SURFACE_FIELDS = (
    "pii_surfaces",
    "prompt_injection_surfaces",
    "jailbreak_surfaces",
    "toxic_content_surfaces",
    "banned_words_surfaces",
    "banned_patterns_surfaces",
    "secrets_surfaces",
)
PER_SURFACE_FIELDS = (
    "pii_per_surface",
    "prompt_injection_per_surface",
    "jailbreak_per_surface",
    "toxic_content_per_surface",
    "secrets_per_surface",
    "banned_words_per_surface",
    "banned_patterns_per_surface",
)


# ---------------------------------------------------------------------------
# An extension that registers values, for the length of one test
# ---------------------------------------------------------------------------


@contextmanager
def extension_registers(*specs: HookSpec):
    """Compose an extension with `specs`, as the Enterprise Edition composes
    its own, and put the process-wide registry back afterwards."""
    saved = dict(hooks.HOOKS._specs)
    try:
        compose([Extension(name="test-shared-vocabulary", interface_version=EXTENSION_INTERFACE_VERSION, hooks=list(specs))])
        yield
    finally:
        hooks.HOOKS._specs = saved


def _values_hook(name: str, point: str, values) -> HookSpec:
    return HookSpec(name, point, lambda: list(values), feature=FEATURE)


def the_host_feature() -> tuple:
    """What the runtime hooks feature registers at every value point."""
    return (
        _values_hook("test_grant_action_types", GRANT_ACTION_TYPES, HOST_VALUES[GRANT_ACTION_TYPES]),
        _values_hook(
            "test_argument_policy_surfaces",
            ARGUMENT_POLICY_SURFACES,
            [(s, ("deny", "approval_required", "warn")) for s in HOST_VALUES[ARGUMENT_POLICY_SURFACES]],
        ),
        _values_hook("test_guardrail_surfaces", GUARDRAIL_SURFACES, HOST_GUARDRAIL_SURFACES),
        _values_hook(
            "test_run_policy_provenances",
            RUN_POLICY_PROVENANCES,
            [(p, "host:") for p in HOST_VALUES[RUN_POLICY_PROVENANCES]],
        ),
    )


@pytest.fixture(autouse=True)
def _a_community_process():
    """"Nothing registered" is a Community process: in an Enterprise run the
    process holds the Enterprise extension's own hooks, so each test starts
    from one without."""
    with fresh_registries():
        yield


@pytest.fixture(params=["nothing registered", "the feature registered"])
def composition(request):
    """Both compositions a Community validator must answer the same in."""
    if request.param == "nothing registered":
        yield request.param
    else:
        with extension_registers(*the_host_feature()):
            yield request.param


# ---------------------------------------------------------------------------
# The value points
# ---------------------------------------------------------------------------


class TestTheValuePoints:
    def test_they_are_hook_points_that_call_every_hook(self):
        for point in VALUE_POINTS + (ASSURANCE_REPORT_SECTIONS,):
            assert HOOK_POINTS[point] is False, point
        assert hooks.VALUE_POINTS == VALUE_POINTS

    def test_with_nothing_registered_each_is_its_community_list(self):
        assert hooks.vocabulary(GRANT_ACTION_TYPES).community == tuple(sorted(COMMUNITY_ACTION_TYPES))
        assert hooks.vocabulary(ARGUMENT_POLICY_SURFACES).community == tuple(COMMUNITY_POLICY_SURFACES)
        assert hooks.vocabulary(GUARDRAIL_SURFACES).community == tuple(GUARDRAIL_CHECK_SURFACES)
        assert hooks.vocabulary(RUN_POLICY_PROVENANCES).community == ("gateway_observed", "delegate_reported")
        for point in VALUE_POINTS:
            found = hooks.vocabulary(point)
            assert found.registered == (), point
            assert found.all == found.community, point
        assert hooks.argument_policy_surface_severities() == {}
        assert hooks.run_policy_action_prefixes() == {}

    def test_the_community_lists_hold_no_value_of_the_feature(self):
        for point in VALUE_POINTS:
            assert not set(hooks.vocabulary(point).community) & set(ALL_HOST_VALUES), point

    def test_an_extension_adds_its_values_after_the_community_ones(self):
        with extension_registers(*the_host_feature()):
            for point in VALUE_POINTS:
                found = hooks.vocabulary(point)
                assert found.registered == tuple(HOST_VALUES[point]), point
                assert found.all == found.community + found.registered, point
                assert not set(found.community) & set(ALL_HOST_VALUES), point
            assert hooks.argument_policy_surface_severities() == {
                "host_tool_input": ("deny", "approval_required", "warn"),
            }
            assert hooks.run_policy_action_prefixes() == {"host_reported": "host:"}
        for point in VALUE_POINTS:
            assert hooks.vocabulary(point).registered == (), point

    def test_two_hooks_at_one_point_are_both_read_in_registration_order(self):
        with extension_registers(
            _values_hook("first", GUARDRAIL_SURFACES, ["host_input"]),
            _values_hook("second", GUARDRAIL_SURFACES, ["host_output", "host_tool_output"]),
        ):
            assert hooks.vocabulary(GUARDRAIL_SURFACES).registered == HOST_GUARDRAIL_SURFACES

    def test_a_point_that_adds_no_values_has_no_vocabulary(self):
        for point in set(HOOK_POINTS) - set(VALUE_POINTS):
            with pytest.raises(ValueError, match="not a value point"):
                hooks.vocabulary(point)
        with pytest.raises(ValueError, match="unknown hook point"):
            hooks.vocabulary("nowhere")

    @pytest.mark.parametrize("point", [GRANT_ACTION_TYPES, GUARDRAIL_SURFACES])
    @pytest.mark.parametrize(
        "returned, problem",
        [
            (["Host_Tool"], "not a lower-case name"),
            ([""], "not a lower-case name"),
            ([" host_tool"], "not a lower-case name"),
            (["host-tool"], "not a lower-case name"),
            ([3], "not a lower-case name"),
            ("host_tool", "an iterable of values"),
            (None, "an iterable of values"),
            (["host_x", "host_x"], "twice"),
        ],
    )
    def test_a_hook_that_returns_something_else_is_an_error(self, point, returned, problem):
        with extension_registers(HookSpec("bad", point, lambda: returned, feature=FEATURE)):
            with pytest.raises(ValueError, match=problem):
                hooks.vocabulary(point)

    def test_a_hook_may_not_add_a_community_value(self):
        with extension_registers(_values_hook("again", GRANT_ACTION_TYPES, ["mcp_tool"])):
            with pytest.raises(ValueError, match="already a Community value"):
                hooks.vocabulary(GRANT_ACTION_TYPES)

    def test_two_hooks_may_not_add_the_same_value(self):
        with extension_registers(
            _values_hook("one", GRANT_ACTION_TYPES, ["host_tool"]),
            _values_hook("two", GRANT_ACTION_TYPES, ["host_tool"]),
        ):
            with pytest.raises(ValueError, match="twice"):
                hooks.vocabulary(GRANT_ACTION_TYPES)

    def test_a_hook_that_raises_is_an_error_at_its_point(self):
        def broken():
            raise RuntimeError("boom")

        with extension_registers(HookSpec("broken", GRANT_ACTION_TYPES, broken, feature=FEATURE)):
            with pytest.raises(RuntimeError, match="boom"):
                hooks.vocabulary(GRANT_ACTION_TYPES)

    def test_the_community_values_are_answered_without_asking_a_hook(self):
        def never():
            raise AssertionError("a Community validator asked an extension")

        specs = [HookSpec(f"never_{i}", point, never, feature=FEATURE) for i, point in enumerate(VALUE_POINTS)]
        with extension_registers(*specs):
            answered = {point: hooks.community_values(point) for point in VALUE_POINTS}
        assert answered == {
            point: hooks.vocabulary(point).community for point in VALUE_POINTS
        }
        with pytest.raises(ValueError, match="not a value point"):
            hooks.community_values(ASSURANCE_REPORT_SECTIONS)


class TestArgumentPolicySurfaces:
    @pytest.mark.parametrize(
        "returned, problem",
        [
            (["host_tool_input"], r"\(surface, severities\) pair"),
            ([("host_tool_input",)], r"\(surface, severities\) pair"),
            ([("host_tool_input", ())], "no severity"),
            ([("host_tool_input", "deny")], "a list of severities"),
            ([("host_tool_input", ("deny", "maybe"))], "not a policy severity"),
            ([("host_tool_input", ("deny", "deny"))], "twice"),
            ([("Host", ("deny",))], "not a lower-case name"),
            ([("mcp_input", ("deny",))], "already a Community value"),
        ],
    )
    def test_a_pair_of_another_shape_is_an_error(self, returned, problem):
        with extension_registers(HookSpec("bad", ARGUMENT_POLICY_SURFACES, lambda: returned, feature=FEATURE)):
            with pytest.raises(ValueError, match=problem):
                hooks.argument_policy_surface_severities()
            with pytest.raises(ValueError, match=problem):
                hooks.vocabulary(ARGUMENT_POLICY_SURFACES)

    def test_the_severities_are_kept_in_the_order_given(self):
        with extension_registers(
            _values_hook("s", ARGUMENT_POLICY_SURFACES, [("host_tool_input", ["warn", "deny"])]),
        ):
            assert hooks.argument_policy_surface_severities() == {"host_tool_input": ("warn", "deny")}


class TestRunPolicyProvenances:
    @pytest.mark.parametrize(
        "returned, problem",
        [
            (["host_reported"], r"\(provenance, action_prefix\) pair"),
            ([("host_reported", "host")], "not an action prefix"),
            ([("host_reported", "Host:")], "not an action prefix"),
            ([("host_reported", "")], "not an action prefix"),
            ([("host_reported", "host:"), ("other_reported", "host:")], "twice"),
            ([("gateway_observed", "gw:")], "already a Community value"),
        ],
    )
    def test_a_pair_of_another_shape_is_an_error(self, returned, problem):
        with extension_registers(HookSpec("bad", RUN_POLICY_PROVENANCES, lambda: returned, feature=FEATURE)):
            with pytest.raises(ValueError, match=problem):
                hooks.run_policy_action_prefixes()


class TestAssuranceReportSections:
    """The point is a hook point that calls every hook; what its hooks are
    and what the report does with them is `tests/test_report_extension_sections.py`."""

    ARGS = dict(db=object(), tenant_id="default", system=object(), period={"hours": 24})

    def test_with_nothing_registered_there_is_no_extra_section(self):
        assert hooks.assurance_report_sections(**self.ARGS) == []

    def test_a_hook_of_another_shape_is_refused_when_composed(self):
        with pytest.raises(ValueError, match="ReportSection"):
            with extension_registers(HookSpec("bad", ASSURANCE_REPORT_SECTIONS, lambda **kw: None, feature=FEATURE)):
                pass


# ---------------------------------------------------------------------------
# The Community request validators refuse every value of the feature
# ---------------------------------------------------------------------------


@pytest.fixture()
def grants():
    from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
    from app.core.admin_user.dependencies import get_current_admin
    from app.core.logging_system import BrutorLogger
    from app.database import Base, get_db
    from app.database.models.agent_identity import AgentGrant, AgentIdentity, ResourceGroupAgentMember
    from app.database.models.agent_identity_approval_history import AgentIdentityApprovalHistory
    from app.database.models.mcp_server import MCPServer
    from app.database.models.tenant import Tenant

    class Admin:
        id = "admin-1"
        username = "admin"
        tenant_id = "default"

        def has_permission(self, _permission):
            return True

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool, future=True)
    # mcp_servers: the grant list answers the servers an mcp_tool grant can name.
    tables = [Tenant.__table__, AgentIdentity.__table__, AgentGrant.__table__, ResourceGroupAgentMember.__table__,
              AgentIdentityApprovalHistory.__table__, MCPServer.__table__]
    Base.metadata.create_all(bind=engine, tables=tables)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)()
    session.add(Tenant(id="default", name="default", display_name="default",
                       primary_contact_email="default@example.com", features={}, settings={}))
    session.flush()
    app = FastAPI()
    app.include_router(create_agent_identities_router(BrutorLogger("t")), prefix="/v1")
    app.dependency_overrides[get_db] = lambda: session
    app.dependency_overrides[get_current_admin] = lambda: (Admin(), "tenant")

    def unguard(dependant):
        for sub in dependant.dependencies:
            if "require_permission" in getattr(sub.call, "__qualname__", ""):
                sub.call = lambda: object()
            unguard(sub)

    for route in app.routes:
        if getattr(route, "dependant", None):
            unguard(route.dependant)
    client = TestClient(app)
    agent = client.post("/v1/admin/agent-identities", json={"name": "bot"}).json()["id"]
    try:
        yield client, f"/v1/admin/agent-identities/{agent}/grants", session, AgentGrant
    finally:
        session.close()
        engine.dispose()


class TestTheCommunityValidators:
    def test_a_grant_for_an_action_type_of_the_feature_is_refused(self, grants, composition):
        client, url, session, AgentGrant = grants
        for action_type in HOST_VALUES[GRANT_ACTION_TYPES]:
            # With constraints that are wrong too: the action type is the first refusal.
            refused = client.post(url, json={"action_type": action_type, "effect": "allow", "constraints": {"nope": 1}})
            assert refused.status_code == 400, refused.text
            detail = refused.json()["detail"]
            assert detail == (
                f"Invalid action_type {action_type!r}; expected {sorted(COMMUNITY_ACTION_TYPES)}"
            )
            for host in ALL_HOST_VALUES:
                assert host not in detail.split("expected", 1)[1]
        assert session.query(AgentGrant).count() == 0
        for action_type in sorted(COMMUNITY_ACTION_TYPES):
            # An mcp_tool grant names its server; the others keep the default `*`.
            body = {"action_type": action_type, "effect": "allow"}
            if action_type == "mcp_tool":
                body["target"] = "*/*"
            assert client.post(url, json=body).status_code == 201

    def test_the_grant_list_answers_the_action_types_a_new_grant_may_have(self, grants, composition):
        client, url, _session, _AgentGrant = grants
        listed = client.get(url)
        assert listed.status_code == 200, listed.text
        assert listed.json()["grant_action_types"] == sorted(COMMUNITY_ACTION_TYPES)

    def test_a_new_argument_policy_on_a_surface_of_the_feature_is_refused(self, composition):
        for surface in HOST_VALUES[ARGUMENT_POLICY_SURFACES]:
            with pytest.raises(ValidationError):
                policy_schema.ArgumentPolicyCreateRequest(
                    name="p", surface=surface, target="*", argument_key="*", analyzer="json",
                )
        for surface in COMMUNITY_POLICY_SURFACES:
            # An mcp_input policy names its server.
            target = "*/*" if surface == "mcp_input" else "*"
            policy_schema.ArgumentPolicyCreateRequest(name="p", surface=surface, target=target, argument_key="*",
                                                      analyzer="json")
            policy_schema.ArgumentPolicyUpdateRequest(revision=1, surface=surface)
        assert policy_schema.ArgumentPolicyListResponse(policies=[], total=0).create_surfaces == list(
            COMMUNITY_POLICY_SURFACES
        )

    def test_an_update_names_a_surface_of_the_feature_only_when_it_is_registered(self, composition):
        for surface in HOST_VALUES[ARGUMENT_POLICY_SURFACES] + ("bogus",):
            if composition == "the feature registered" and surface != "bogus":
                assert policy_schema.ArgumentPolicyUpdateRequest(revision=1, surface=surface).surface == surface
            else:
                with pytest.raises(ValidationError, match="is not one of"):
                    policy_schema.ArgumentPolicyUpdateRequest(revision=1, surface=surface)

    def test_an_update_keeps_the_policys_own_surface_and_never_moves_to_one(self):
        host = HOST_VALUES[ARGUMENT_POLICY_SURFACES][0]
        assert policy_schema.refuse_surface_not_kept(host, host) is None
        assert policy_schema.refuse_surface_not_kept(None, host) is None
        assert policy_schema.refuse_surface_not_kept("mcp_input", host) is None
        refused = policy_schema.refuse_surface_not_kept(host, "mcp_input")
        assert refused and host in refused
        for other in ALL_HOST_VALUES:
            assert other not in refused.split("Use one of", 1)[1]

    @pytest.mark.parametrize("field", SURFACE_FIELDS)
    def test_with_nothing_registered_a_check_on_a_surface_of_the_feature_is_refused(self, field):
        for surface in HOST_GUARDRAIL_SURFACES:
            with pytest.raises(ValidationError) as refused:
                guardrail_schema.GuardrailBuiltinConfig(**{field: ["chat_input", surface]})
            message = str(refused.value)
            assert repr(surface) in message
            listed = message.split("A check runs only on:", 1)[1].split(" [type=", 1)[0]
            for host in HOST_GUARDRAIL_SURFACES:
                assert host not in listed

    @pytest.mark.parametrize("field", PER_SURFACE_FIELDS)
    def test_with_nothing_registered_an_override_for_a_surface_of_the_feature_is_refused(self, field):
        for surface in HOST_GUARDRAIL_SURFACES:
            with pytest.raises(ValidationError, match=re.escape(repr(surface))):
                guardrail_schema.GuardrailBuiltinConfig(**{field: {surface: {"enabled": True}}})

    def test_the_lists_the_validators_read_are_the_community_lists(self, composition):
        assert tuple(guardrail_schema.ALLOWED_CHECK_SURFACES) == hooks.vocabulary(GUARDRAIL_SURFACES).community
        assert tuple(policy_schema.COMMUNITY_SURFACES) == hooks.vocabulary(ARGUMENT_POLICY_SURFACES).community


# ---------------------------------------------------------------------------
# A full-replacement save keeps a stored value of the feature, never adds one
# ---------------------------------------------------------------------------


@pytest.fixture()
def guardrails():
    from app.api.v1.endpoints.admin.guardrails import create_guardrails_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness, patch_at_current_revision

    log = BrutorLogger("shared-vocabulary-guardrails")
    h = build_admin_harness(
        [create_guardrails_router(log, encryption_service=None)],
        logger_name="shared-vocabulary-guardrails",
    )
    try:
        yield h
    finally:
        h.close()


GUARDRAILS = "/v1/admin/guardrails/configs"


class TestGuardrailSaves:
    def test_the_answer_lists_the_surfaces_a_check_may_name(self, guardrails, composition):
        listed = guardrails.client.get(GUARDRAILS, headers=guardrails.headers())
        assert listed.status_code == 200, listed.text
        expected = list(GUARDRAIL_CHECK_SURFACES)
        assert listed.json()["selectable_check_surfaces"] == expected
        if composition == "the feature registered":
            expected += list(HOST_GUARDRAIL_SURFACES)
        assert listed.json()["check_surfaces"] == expected

    @pytest.mark.parametrize("field", ("pii_surfaces", "secrets_surfaces"))
    def test_a_new_configuration_may_not_name_a_surface_of_the_feature(self, guardrails, composition, field):
        for surface in HOST_GUARDRAIL_SURFACES:
            created = guardrails.client.post(
                GUARDRAILS,
                json={"name": f"new-{surface}", "builtin": {field: ["chat_input", surface]}},
                headers=guardrails.headers(),
            )
            assert created.status_code == 422, created.text
            assert surface in created.text

    def test_a_full_replacement_keeps_a_stored_surface_of_the_feature(self, guardrails):
        from app.database.models.guardrail_config import GuardrailConfig

        with extension_registers(*the_host_feature()):
            created = guardrails.client.post(
                GUARDRAILS,
                json={"name": "hosted", "builtin": {"pii_surfaces": ["chat_input"]}, "surfaces": surfaces(chat_input=True)},
                headers=guardrails.headers(),
            )
            assert created.status_code in (200, 201), created.text
            cid = created.json()["config"]["id"]
            # What the feature's own route writes.
            with guardrails.Factory() as s:
                row = s.get(GuardrailConfig, cid)
                row.pii_surfaces = ["chat_input", "host_input"]
                row.pii_per_surface = {"host_output": {"enabled": True}}
                s.commit()
            # The console sends the whole configuration back, as it read it.
            def revision():
                return guardrails.client.get(f"{GUARDRAILS}/{cid}", headers=guardrails.headers()).json()["config"]["revision"]

            kept = guardrails.client.patch(
                f"{GUARDRAILS}/{cid}",
                json={"revision": revision(),
                      "builtin": {"pii_surfaces": ["chat_input", "chat_output", "host_input"],
                                  "pii_per_surface": {"host_output": {"enabled": False}}}},
                headers=guardrails.headers(),
            )
            assert kept.status_code == 200, kept.text
            with guardrails.Factory() as s:
                row = s.get(GuardrailConfig, cid)
                assert row.pii_surfaces == ["chat_input", "chat_output", "host_input"]
                assert row.pii_per_surface == {"host_output": {"enabled": False}}
            # ... but may not add one, nor put a kept one in another field.
            for builtin in (
                {"pii_surfaces": ["chat_input", "host_input", "host_tool_output"]},
                {"secrets_surfaces": ["host_input"]},
                {"pii_per_surface": {"host_input": {"enabled": True}}},
            ):
                refused = guardrails.client.patch(
                    f"{GUARDRAILS}/{cid}", json={"revision": revision(), "builtin": builtin}, headers=guardrails.headers()
                )
                assert refused.status_code == 422, (builtin, refused.text)
            with guardrails.Factory() as s:
                assert s.get(GuardrailConfig, cid).pii_surfaces == ["chat_input", "chat_output", "host_input"]


# ---------------------------------------------------------------------------
# The list of argument policies answers for every stored surface
# ---------------------------------------------------------------------------


class TestSeveritiesBySurface:
    def test_with_nothing_registered_it_is_the_community_surfaces(self):
        answered = policy_schema.ArgumentPolicyListResponse(policies=[], total=0).severities_by_surface
        assert list(answered) == list(COMMUNITY_POLICY_SURFACES)
        assert answered["llm_output_tool_calls"] == ["deny", "warn"]

    def test_a_registered_surface_is_answered_with_its_severities(self):
        with extension_registers(
            _values_hook("s", ARGUMENT_POLICY_SURFACES, [("host_tool_input", ("deny", "warn"))]),
        ):
            answered = policy_schema.ArgumentPolicyListResponse(policies=[], total=0).severities_by_surface
        assert list(answered) == list(COMMUNITY_POLICY_SURFACES) + ["host_tool_input"]
        assert answered["host_tool_input"] == ["deny", "warn"]

    def test_a_key_that_is_no_surface_is_refused(self):
        for key in ("bogus", "host_tool_input"):
            with pytest.raises(ValidationError, match="not an argument policy surface"):
                policy_schema.ArgumentPolicyListResponse(policies=[], total=0, severities_by_surface={key: ["deny"]})
        with extension_registers(*the_host_feature()):
            policy_schema.ArgumentPolicyListResponse(policies=[], total=0, severities_by_surface={"host_tool_input": ["deny"]})
            with pytest.raises(ValidationError, match="not an argument policy surface"):
                policy_schema.ArgumentPolicyListResponse(policies=[], total=0, severities_by_surface={"bogus": ["deny"]})

    def test_the_list_route_answers_every_surface_and_applies_community_ones_only(self, composition):
        from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
        from app.api.v1.endpoints.admin.config import create_config_router
        from app.core.logging_system import BrutorLogger
        from app.database.models.argument_policy import ArgumentPolicy
        from tests.admin_endpoint_harness import build_admin_harness

        h = build_admin_harness([create_argument_policies_router(BrutorLogger("test-shared-vocabulary")),
                                 create_config_router(BrutorLogger("test-shared-vocabulary"))],
                                logger_name="shared-vocabulary")
        try:
            listed = h.client.get("/v1/admin/argument-policies", headers=h.headers())
            assert listed.status_code == 200, listed.text
            expected = list(COMMUNITY_POLICY_SURFACES)
            if composition == "the feature registered":
                expected += list(HOST_VALUES[ARGUMENT_POLICY_SURFACES])
            assert list(listed.json()["severities_by_surface"]) == expected
            document = {"apiVersion": "ai.brutor/config/v1", "kind": "ArgumentPolicy", "metadata": {"name": "hosted"},
                        "spec": {"surface": "host_tool_input", "target": "t", "argumentKey": "*", "analyzer": "json"}}
            applied = h.client.post("/v1/admin/config/apply", json={"documents": [document], "stack": "hosted"},
                                    headers=h.headers())
            assert applied.status_code == 422, applied.text
            with h.Factory() as s:
                assert s.query(ArgumentPolicy).count() == 0
        finally:
            h.close()

    def test_a_patch_keeps_a_stored_surface_of_the_feature_and_never_moves_to_one(self):
        from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
        from app.core.logging_system import BrutorLogger
        from app.database.models.argument_policy import ArgumentPolicy
        from tests.admin_endpoint_harness import build_admin_harness, patch_at_current_revision

        base = "/v1/admin/argument-policies"
        h = build_admin_harness([create_argument_policies_router(BrutorLogger("test-shared-vocabulary"))],
                                logger_name="shared-vocabulary-patch")
        host = HOST_VALUES[ARGUMENT_POLICY_SURFACES][0]
        try:
            with extension_registers(*the_host_feature()):
                ids = []
                for name in ("hosted", "plain"):
                    created = h.client.post(base, json={"name": name, "surface": "mcp_input", "target": "*/*",
                                                        "argument_key": "*", "analyzer": "json"}, headers=h.headers())
                    assert created.status_code == 201, created.text
                    ids.append(created.json()["id"])
                with h.Factory() as s:  # what the feature's own route writes
                    s.get(ArgumentPolicy, ids[0]).surface = host
                    s.commit()
                # The console sends the whole policy back, as it read it.
                kept = patch_at_current_revision(h.client, f"{base}/{ids[0]}", {"surface": host, "enabled": False}, h.headers())
                assert kept.status_code == 200, kept.text
                assert kept.json()["surface"] == host and kept.json()["enabled"] is False
                moved = patch_at_current_revision(h.client, f"{base}/{ids[1]}", {"surface": host}, h.headers())
                assert moved.status_code == 422, moved.text
                with h.Factory() as s:
                    assert s.get(ArgumentPolicy, ids[1]).surface == "mcp_input"
            # With nothing registered the surface is no surface at all.
            refused = patch_at_current_revision(h.client, f"{base}/{ids[0]}", {"surface": host}, h.headers())
            assert refused.status_code == 422, refused.text
        finally:
            h.close()

    def test_the_document_names_no_surface_in_the_key(self):
        schema = policy_schema.ArgumentPolicyListResponse.model_json_schema()["properties"]["severities_by_surface"]
        assert schema["type"] == "object"
        assert "propertyNames" not in schema
        assert schema["additionalProperties"]["items"]["enum"] == ["deny", "approval_required", "warn"]


# ---------------------------------------------------------------------------
# Nothing of the feature in the Community Edition
# ---------------------------------------------------------------------------


# The one Community module that spells them: the map of what is Enterprise
# data, which the schema's CHECKs, the edition guard and the reset read.
DECLARATION = "app/composition/edition.py"


def test_no_community_source_names_a_value_of_the_feature():
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, ALL_HOST_VALUES)) + r")\b")
    found = []
    for path in sorted((REPO / "app").rglob("*.py")):
        if path.relative_to(REPO).as_posix() == DECLARATION:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                found.append(f"{path.relative_to(REPO)}:{number}: {line.strip()}")
    assert found == []


def test_the_community_api_document_names_no_value_of_the_feature():
    from tests.app_factory import create_community_app

    with extension_registers(*the_host_feature()):
        document = json.dumps(create_community_app().openapi())
    for value in ALL_HOST_VALUES:
        assert value not in document, value


# ---------------------------------------------------------------------------
# The gateway's guardrail surface tokens
# ---------------------------------------------------------------------------


def test_the_gateways_guardrail_tokens_are_the_community_ones_and_the_features():
    source = core_source("services", "guardrails", "per_surface.rs").read_text(encoding="utf-8")
    body = source[source.index("pub const VALID_SURFACE_TOKENS: &[&str] = &["):]
    listed = re.findall(r'"([a-z0-9_]+)"', body[: body.index("];")])
    assert len(listed) == len(set(listed)), listed
    # The gateway's tokens are the checks' surfaces and the feature's, and no
    # other: there is no registration switch
    # (`tests/test_guardrail_surfaces_are_the_gateways.py`).
    expected = set(GUARDRAIL_CHECK_SURFACES) | set(HOST_GUARDRAIL_SURFACES)
    host = source[source.index("pub const HOST_SURFACE_TOKENS: &[&str] = &["):]
    assert tuple(re.findall(r'"([a-z0-9_]+)"', host[: host.index("];")])) == HOST_GUARDRAIL_SURFACES, core_revision()
    assert set(listed) == expected, (
        f"the gateway's guardrail surface tokens differ by {sorted(set(listed) ^ expected)} "
        f"[the gateway's source read: {core_revision()}]"
    )


# ---------------------------------------------------------------------------
# The models: what the feature writes through them, and the schema's CHECKs
# ---------------------------------------------------------------------------


class TestTheModels:
    """A model accepts a value of the feature only when the feature is
    composed (it writes through the model); a Community composition's model
    refuses it like any unknown value."""

    def test_a_grant_takes_an_action_type_of_the_feature_only_when_it_is_registered(self, composition):
        from app.database.models.agent_identity import AgentGrant

        for action_type in sorted(COMMUNITY_ACTION_TYPES):
            assert AgentGrant(action_type=action_type).action_type == action_type
        for action_type in HOST_VALUES[GRANT_ACTION_TYPES]:
            if composition == "the feature registered":
                assert AgentGrant(action_type=action_type).action_type == action_type
            else:
                with pytest.raises(ValueError, match=re.escape(repr(action_type))):
                    AgentGrant(action_type=action_type)
        with pytest.raises(ValueError, match="'bogus'"):
            AgentGrant(action_type="bogus")

    def test_a_grant_refused_lists_what_the_composition_accepts(self):
        from app.database.models.agent_identity import AgentGrant

        with pytest.raises(ValueError) as refused:
            AgentGrant(action_type="host_x")
        for host in ALL_HOST_VALUES:
            assert host not in str(refused.value)

    def test_an_argument_policy_takes_a_surface_of_the_feature_only_when_it_is_registered(self, composition):
        from app.database.models.argument_policy import ArgumentPolicy

        for surface in COMMUNITY_POLICY_SURFACES:
            assert ArgumentPolicy(surface=surface).surface == surface
        for surface in HOST_VALUES[ARGUMENT_POLICY_SURFACES]:
            if composition == "the feature registered":
                assert ArgumentPolicy(surface=surface).surface == surface
            else:
                with pytest.raises(ValueError, match=re.escape(repr(surface))):
                    ArgumentPolicy(surface=surface)
        for bogus in ("bogus", None, ""):
            with pytest.raises(ValueError):
                ArgumentPolicy(surface=bogus)

    @pytest.mark.parametrize("field", SURFACE_FIELDS + PER_SURFACE_FIELDS)
    def test_a_guardrail_column_takes_a_surface_of_the_feature_only_when_it_is_registered(self, composition, field):
        from app.database.models.guardrail_config import GuardrailConfig

        per_surface = field.endswith("_per_surface")

        def value(*surfaces):
            return {s: {"enabled": True} for s in surfaces} if per_surface else list(surfaces)

        assert getattr(GuardrailConfig(**{field: None}), field) is None
        assert getattr(GuardrailConfig(**{field: value("chat_input", "mcp_input")}), field) == value("chat_input", "mcp_input")
        for surface in HOST_GUARDRAIL_SURFACES:
            if composition == "the feature registered":
                assert getattr(GuardrailConfig(**{field: value("chat_input", surface)}), field) == value("chat_input", surface)
            else:
                with pytest.raises(ValueError, match=re.escape(repr(surface))):
                    GuardrailConfig(**{field: value("chat_input", surface)})
        with pytest.raises(ValueError, match="'bogus'"):
            GuardrailConfig(**{field: value("bogus")})
        # A list where a map belongs, and the other way round.
        wrong = ["chat_input"] if per_surface else {"chat_input": {}}
        with pytest.raises(ValueError, match=field):
            GuardrailConfig(**{field: wrong})

    def test_the_guardrail_surface_columns_are_every_surface_column_of_the_table(self):
        from app.database.models.guardrail_config import GUARDRAIL_SURFACE_COLUMNS, GuardrailConfig

        table = {
            c.name for c in GuardrailConfig.__table__.columns if c.name.endswith(("_surfaces", "_per_surface"))
        }
        assert set(GUARDRAIL_SURFACE_COLUMNS) == table == set(SURFACE_FIELDS) | set(PER_SURFACE_FIELDS)
        assert len(GUARDRAIL_SURFACE_COLUMNS) == 14
        assert list(GUARDRAIL_SURFACE_COLUMNS) == sorted(GUARDRAIL_SURFACE_COLUMNS)
        validated = set(GuardrailConfig.__mapper__.validators)
        assert set(GUARDRAIL_SURFACE_COLUMNS) <= validated

    def test_the_schemas_checks_hold_the_community_values_then_the_features(self):
        from app.database.models.agent_identity import (
            ACTION_A2A_CALL,
            ACTION_LLM_CALL,
            ACTION_MCP_TOOL,
            ACTION_SKILL_EXEC,
            AgentGrant,
        )
        from app.database.models.argument_policy import ArgumentPolicy

        def check(model, name):
            (found,) = [c for c in model.__table__.constraints if c.name == name]
            return str(found.sqltext)

        def listed(column, values):
            return f"{column} IN ({','.join(repr(v) for v in values)})"

        community_actions = (ACTION_LLM_CALL, ACTION_MCP_TOOL, ACTION_A2A_CALL, ACTION_SKILL_EXEC)
        assert set(community_actions) == set(COMMUNITY_ACTION_TYPES)
        assert check(AgentGrant, "ck_agent_grants_action_type") == listed(
            "action_type", community_actions + HOST_VALUES[GRANT_ACTION_TYPES]
        )
        assert check(ArgumentPolicy, "ck_argument_policies_surface") == listed(
            "surface", tuple(COMMUNITY_POLICY_SURFACES) + HOST_VALUES[ARGUMENT_POLICY_SURFACES]
        )

    def test_the_declaration_is_the_boundary_files_guarded_rows(self):
        from app.composition.edition import enterprise_values

        assert {subject: (feature, values) for subject, feature, values in enterprise_values()} == GUARDED_VALUES
        assert list(GUARDED_VALUES) == [
            "agent_grants.action_type", "argument_policies.surface", "guardrail_configs.surfaces", "run_event_facts.provenance",
        ]

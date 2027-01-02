# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every route of the running application, asked by tenant A about the objects of
tenant B.

The list of routes is the application's own router in the edition under test, so
a route added tomorrow is swept the day it lands, and a route the sweep has
nothing to say about fails. What a request can name (each path parameter, each
query parameter, each field of the body, nested ones included) comes from the
route's own description.

**Every route is in exactly one class** (`class_of`,
`test_every_route_with_an_id_has_a_second_tenant_case`):

* `object`: something in the request names a tenant's object. It is tried with
  B's, by `test_another_tenants_object_is_answered_as_none_at_all`: the answer
  is the one an id that does not exist gets, nothing of B changed, no value of B
  is in the answer and no row is in B's audit trail.
* `no object`: nothing in the request names one; each slot with the name of an
  id has its written reason (`NAMES_NO_OBJECT`). Its answer is still searched
  for B's values, and its slots are still tried.
* `operator`: refused to a tenant's administrator whatever its role holds, and
  not to the system administrator. (The Community Edition has one tenant, whose
  administrator operates the installation: there, the routes that ask for it.)
* `public`: answers anybody, with a written reason (`PUBLIC`).
* `another service`: takes a credential no administrator has (`ANOTHER_SERVICES`).

A case has to be live to count (`route_isolation.is_live`): a request refused
for another reason proves nothing. What a request needs to get that far is in
`tests/route_isolation_requests.py`; the objects are made by one factory for
every table, in `tests/two_tenant_world.py`.

A is asked as its administrator, as the administrator with B in `X-Tenant-ID`,
as a service account and as a CLI session.

On SQLite by default; on Postgres with BRUTOR_PG_TESTS=1, which the routes in
`ON_POSTGRES` need. BRUTOR_ISOLATION_SWEEP_PART=2/4 takes the second of four
parts, to run side by side. BRUTOR_ISOLATION_SWEEP_REPORT names a file for the
class of every route.

The checks of two routers with an administrator who lacks the permission, and
with none, are at the end.
"""

from __future__ import annotations

import json
import logging
import os
import re
from contextlib import nullcontext
from typing import Dict

import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_execution import AgentSkillExecution
from app.database.models.resource_group import ResourceGroup
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.app_factory import ENTERPRISE, edition_under_test
from tests.route_isolation import (
    Sweep,
    asks_for_the_operator,
    cases_of,
    is_live,
    join_the_enterprise_entries,
    leaks,
    problems,
    reason_for,
    request_to,
    routes_of,
)
from tests.route_isolation_requests import (
    ANOTHER_SERVICES,
    ANSWERS_500,
    BODIES,
    CREDENTIALS,
    KNOWN,
    NAMES_NO_OBJECT,
    ON_POSTGRES,
    PUBLIC,
    QUERIES,
    SLOT_BODIES,
    STATES,
)
from tests.test_admin_route_authorization_sweep import REAL_APP
from tests.two_tenant_world import A, B, NOBODY

log = BrutorLogger("test-isolation-sweep")
RG_ROUTER = create_resource_groups_router(UsageLimitEnforcer(logger=log), log)
# A group's effective-KB views are a router of their own on the resource-groups
# prefix, and the Knowledge Base feature's: the
# Enterprise suite sweeps it with the same four checks
# (`enterprise/tests/test_route_tenant_isolation_sweep.py`).
SKILL_ROUTER = create_agent_skills_admin_router(log)

# A permission no route in either router accepts.
UNRELATED = Permission.GUARDRAIL_TEST

NO_PERMISSION_NEEDED: set[tuple[str, str]] = set()


def _routes(router) -> list[tuple[str, str, APIRoute]]:
    out = []
    for route in router.routes:
        if not isinstance(route, APIRoute):
            continue
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            out.append((method, route.path, route))
    return out


def _fill(path: str, **ids) -> str:
    return re.sub(r"\{(\w+)(:\w+)?\}", lambda m: str(ids.get(m.group(1), "nope")), path)


def _sweep_id(method_path) -> str:
    return f"{method_path[0]} {method_path[1]}"


def harness_with(extra_routers=()):
    """The sweep's harness; `extra_routers` are mounted between the two."""
    harness = build_admin_harness([RG_ROUTER, *extra_routers, SKILL_ROUTER], logger_name="test-isolation-sweep")

    def seed(s):
        s.add(ResourceGroup(id="victim-group", tenant_id="t2", name="Victim", description="untouched",
                            hierarchy_level=0, inherit_resources=True, is_active=True))
        s.add(AgentSkill(id="victim-skill", tenant_id="t2", name="victim", description="untouched",
                         skill_md_content="# x", skill_md_hash="h"))
        s.flush()
        s.add(AgentSkillExecution(id="victim-exec", tenant_id="t2", skill_id="victim-skill",
                                  skill_name="victim", skill_version="1.0.0", execution_status="completed", request_id="req-victim"))

    harness.seed(seed)
    yield harness
    harness.close()


@pytest.fixture(scope="module")
def h():
    yield from harness_with()


GROUP_ROUTES = [r for r in _routes(RG_ROUTER) if "{group_id}" in r[1]]
SKILL_ROUTES = [r for r in _routes(SKILL_ROUTER) if "{skill_id}" in r[1]]
ALL_ROUTES = _routes(RG_ROUTER) + _routes(SKILL_ROUTER)


# ---------------------------------------------------------------------------
# Every route, about another tenant's objects
# ---------------------------------------------------------------------------

_ENTERPRISE = join_the_enterprise_entries()
if _ENTERPRISE is not None:
    _ENTERPRISE.mount_what_cloud_mode_adds(REAL_APP)
EVERY_ROUTE = routes_of(REAL_APP)
PART, PARTS = (int(n) for n in os.environ.get("BRUTOR_ISOLATION_SWEEP_PART", "1/1").split("/"))
SWEPT = EVERY_ROUTE[PART - 1::PARTS]
ADMINISTRATOR = "administrator"


@pytest.fixture(scope="module")
def sweep():
    # The routes log what they refuse; tens of thousands of requests, kept by
    # pytest for a failure's report, take longer than the requests.
    logging.disable(logging.CRITICAL)
    try:
        with _ENTERPRISE.what_cloud_mode_says() if _ENTERPRISE is not None else nullcontext():
            for url in throwaway_pg_database("isolation_sweep"):
                world = Sweep(REAL_APP, url)
                yield world
                world.close()
    finally:
        logging.disable(logging.NOTSET)


@pytest.fixture(scope="module")
def classes():
    """The class of every route tried, for the report."""
    found: Dict[str, str] = {}
    yield found
    if os.environ.get("BRUTOR_ISOLATION_SWEEP_REPORT"):
        with open(os.environ["BRUTOR_ISOLATION_SWEEP_REPORT"], "w") as out:
            json.dump(found, out, indent=1, sort_keys=True)


def _only_on_postgres(sweep, route) -> None:
    if route.key in ON_POSTGRES and sweep.engine.dialect.name == "sqlite":
        own = sweep.ask(request_to(route), ADMINISTRATOR)
        assert own.status == 500, f"{route} answers {own.status} on SQLite: take it out of ON_POSTGRES"
        pytest.skip("asked in Postgres's own SQL (BRUTOR_PG_TESTS=1)")


def class_of(sweep, route) -> str:
    """The one class `route` is in; fails when it is in none or in two."""
    own = sweep.ask(request_to(route), ADMINISTRATOR)
    if own.status == 500:
        assert route.key in ANSWERS_500, f"{route} answers 500 to A about its own object, which proves nothing: {own.text[:300]}"
    else:
        assert route.key not in ANSWERS_500, f"{route} answers {own.status}: take it out of ANSWERS_500"
    of = []
    if route.key in ANOTHER_SERVICES:
        assert own.status in (401, 403), f"{route} is let in as an administrator: {own.status} {own.text[:200]}"
        of.append("another service")
    elif edition_under_test() != ENTERPRISE and asks_for_the_operator(REAL_APP, route):
        of.append("operator")  # one tenant, whose administrator operates the installation
    elif own.status == 403:
        assert is_refused_to_tenants_alone(sweep, route), (
            f"{route} refuses A's administrator, who holds every permission, about A's own object: {own.text[:200]}. "
            "Give its request what it needs (tests/route_isolation_requests.py)."
        )
        of.append("operator")
    if route.key in PUBLIC:
        of.append("public")
    named, dead = [], []
    if not of:
        for case in cases_of(route):
            slot = case.slots[0]
            if len(case.slots) > 1:
                continue
            nobody = sweep.ask(case.request(NOBODY), ADMINISTRATOR, NOBODY)
            of_a = sweep.ask(case.request(A), ADMINISTRATOR, A) if slot.where != "path" else own
            if slot.names_a_tenant:
                continue  # which tenant the request is about: refused or not read, as the sweep below holds
            if is_live(route, slot, of_a, nobody) and (slot.names_an_id or nobody.looked_up):
                named.append(slot)
            elif slot.names_an_id and not reason_for(slot, route):
                dead.append(f"{slot} ({of_a.status} about A's own, {nobody.status} about none: {of_a.text[:160]})")
        assert not dead, (
            f"{route} names an id in {dead}, and the sweep has no live case for it: the answer about A's own object is "
            "the answer about none, and the id is not looked for in the database. Give the request what it needs "
            "(tests/route_isolation_requests.py), or write there why the slot names no object of a tenant."
        )
        of.append("object" if named else "no object")
    assert len(of) == 1, f"{route} is in {of or 'no class'}"
    return of[0]


def is_refused_to_tenants_alone(sweep, route) -> bool:
    """Whether the system administrator is let in where A's administrator is
    not (the Enterprise Edition has one)."""
    if edition_under_test() != ENTERPRISE:
        return False
    for named in ({}, {"tenant_id": A.tenant}):
        request = request_to(route)
        request.query.update(named)
        if sweep.ask(request, ADMINISTRATOR, headers=sweep.h.sys_headers()).status not in (401, 403):
            return True
    return False


# The sweep puts the database back after every request, and its run on Postgres
# has the real connections the detector is about.
@pytest.mark.refusal_keeps_write(reason="the sweep restores the database after each request; its Postgres run holds")
@pytest.mark.parametrize("route", SWEPT, ids=str, scope="class")
class TestEveryRoute:
    def test_every_route_with_an_id_has_a_second_tenant_case(self, sweep, classes, route):
        _only_on_postgres(sweep, route)
        classes[str(route)] = class_of(sweep, route)

    def test_another_tenants_object_is_answered_as_none_at_all(self, sweep, route):
        _only_on_postgres(sweep, route)
        if edition_under_test() != ENTERPRISE and asks_for_the_operator(REAL_APP, route):
            pytest.skip("the installation's own, which in the edition of one tenant is that tenant's administrator's")
        wrong = []
        for credential in sweep.credentials:
            own = sweep.ask(request_to(route), credential, B)
            if leaks(own) or own.touched_b or B.key in own.text:
                wrong.append(f"as {credential}, about A's own objects: {leaks(own) or own.touched_b or own.text[:300]}")
        for case in cases_of(route):
            for credential in sweep.credentials:
                nobody = sweep.ask(case.request(NOBODY), credential, NOBODY)
                if credential == ADMINISTRATOR:
                    nothing_there = not nobody.looked_up and not all(slot.names_an_id for slot in case.slots)
                other = sweep.ask(case.request(B), credential, B)
                found = problems(nobody, other)
                if any((route.path, str(slot)) in KNOWN for slot in case.slots):
                    assert found, f"{case} no longer tells B's object from none: take it out of KNOWN"
                    break
                if route.key in PUBLIC:
                    anybody = sweep.ask(case.request(B), credential, B, headers={})
                    assert other.alike == anybody.alike, f"{case} is in PUBLIC and does not answer everybody alike"
                    break
                wrong += [f"{case} as {credential}: {problem}" for problem in found]
                if nothing_there:
                    break  # a text no statement read: what the caller is makes no difference
        assert not wrong, "\n".join(wrong)


def test_what_is_written_about_the_routes_is_still_true():
    """Each entry of `tests/route_isolation_requests.py` is about a route that
    is mounted and a slot it has; in an Enterprise run, those of
    `route_isolation_enterprise.py` too."""
    join_the_enterprise_entries()
    routes = {route.key: route for route in EVERY_ROUTE}
    paths, slots = {}, set()
    for route in EVERY_ROUTE:
        paths.setdefault(route.path, set()).update(map(str, route.slots))
        slots |= {slot.name for slot in route.slots}
    gone = [key for table in (BODIES, QUERIES, STATES, CREDENTIALS, PUBLIC, ANOTHER_SERVICES, ANSWERS_500, ON_POSTGRES)
            for key in table if key not in routes]
    gone += [key for key in SLOT_BODIES if key[:2] not in routes or key[2] not in map(str, routes[key[:2]].slots)]
    gone += [key for key in (*NAMES_NO_OBJECT, *KNOWN)
             if (key not in slots if isinstance(key, str) else key[1] not in paths.get(key[0], ()))]
    assert not gone, f"entries about routes or slots that are gone: {gone}"
    assert all(reason.strip() for table in (NAMES_NO_OBJECT, PUBLIC, ANOTHER_SERVICES, ANSWERS_500, KNOWN)
               for reason in table.values())


# ---------------------------------------------------------------------------
# Two routers, without the permission and without a session
# ---------------------------------------------------------------------------


def test_the_sweep_found_the_routers():
    assert len(EVERY_ROUTE) > 800
    assert len(GROUP_ROUTES) > 60
    assert len(SKILL_ROUTES) > 20


def check_an_admin_without_a_relevant_permission_is_refused(h, method, path, route):
    if (method, path) in NO_PERMISSION_NEEDED:
        pytest.skip("public by design")
    limited = h.limited_headers("t1", [UNRELATED])
    client = TestClient(h.app, raise_server_exceptions=False)
    r = client.request(method, "/v1" + _fill(path, group_id="group-default-t1"), json={}, headers=limited)
    assert r.status_code in (403, 422), f"{method} {path}: {r.status_code} {r.text[:200]}"


def check_anonymous_is_refused(h, method, path, route):
    if (method, path) in NO_PERMISSION_NEEDED:
        pytest.skip("public by design")
    client = TestClient(h.app, raise_server_exceptions=False)
    r = client.request(method, "/v1" + _fill(path, group_id="group-default-t1"), json={})
    assert r.status_code in (401, 403, 422), f"{method} {path}: {r.status_code} {r.text[:200]}"


@pytest.mark.parametrize("method,path,route", ALL_ROUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_an_admin_without_a_relevant_permission_is_refused(h, method, path, route):
    check_an_admin_without_a_relevant_permission_is_refused(h, method, path, route)


@pytest.mark.parametrize("method,path,route", ALL_ROUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_anonymous_is_refused(h, method, path, route):
    check_anonymous_is_refused(h, method, path, route)

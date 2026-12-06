# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every operation of the Admin API's document says what its caller needs
(`x-brutor-permission`, `app/core/operation_permissions.py`), and says what
the code enforces:

* every operation of the edition under test carries a well-formed
  requirement, and no route both declares one and is guarded by a
  dependency, or neither;
* a permission requirement is the permissions the route's dependencies
  check, re-read here from the dependency tree on its own;
* a route that declares `none` or a `credential` is one that answers an
  anonymous caller, and a route that needs only `administrator` is one that
  answers an administrator holding nothing, as the route sweep
  (`tests/test_admin_route_authorization_sweep.py`) proves on the real
  routes;
* what the Enterprise Edition adds to a requirement (the permissions of
  the Enterprise configuration kinds, `x-brutor-permission-enterprise`) is
  a separate extension, so the Community requirement is the same in both
  editions: a Community composition carries none, and in the Enterprise one
  it is what the dependencies add, kind by kind;
* plants: an unguarded, undeclared route; a guarded route that also
  declares; a hand-written permission; a malformed declaration; each is
  reported, and the derivations (one permission, several, the
  administrator dependencies, an Enterprise addition) are what the document
  carries.

Runs in both editions (`BRUTOR_TEST_EDITION`): the Enterprise suite runs
`tests/` on the Enterprise composition.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.routing import APIRoute, iter_route_contexts

from app.core import operation_permissions as ops
from app.core.admin_user.dependencies import (
    get_current_admin,
    require_permission,
    require_permissions,
    require_platform_admin,
    require_system_admin,
)
from app.core.admin_user.permissions import Permission

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


@pytest.fixture(scope="module")
def app():
    from tests.app_factory import create_app

    return create_app()


@pytest.fixture(scope="module")
def document(app) -> Dict[str, Any]:
    return app.openapi()


def _operations(document: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {
        (method.upper(), path): operation
        for path, item in document["paths"].items()
        for method, operation in item.items()
        if method in METHODS
    }


def _added_permissions(dependant) -> Dict[str, List[str]]:
    """What the route's dependencies add in the Enterprise Edition, read
    here on its own: each dependency's `enterprise_permissions`."""
    out: Dict[str, List[str]] = {}
    stack = list(dependant.dependencies)
    while stack:
        dep = stack.pop()
        for kind, permissions in (getattr(dep.call, "enterprise_permissions", None) or {}).items():
            out[kind] = sorted(set(out.get(kind, [])) | set(permissions))
        stack.extend(dep.dependencies)
    return out


def _checked_permissions(dependant) -> List[Tuple[str, ...]]:
    """The permission groups the route's dependencies check, read here on
    its own: each dependency that publishes `required_permissions`."""
    out: List[Tuple[str, ...]] = []
    stack = list(dependant.dependencies)
    while stack:
        dep = stack.pop()
        found = getattr(dep.call, "required_permissions", None)
        if found is not None:
            group = tuple(sorted(set(found)))
            if group not in out:
                out.append(group)
        stack.extend(dep.dependencies)
    return sorted(out)


# ── the edition under test ───────────────────────────────────────────────


def test_every_operation_says_what_its_caller_needs(app, document):
    assert ops.problems(app.routes) == []
    operations = _operations(document)
    assert len(operations) > 400
    missing = sorted(f"{m} {p}" for (m, p), op in operations.items() if ops.EXTENSION not in op)
    assert missing == []
    bad = {f"{m} {p}": ops.malformed(op[ops.EXTENSION]) for (m, p), op in operations.items()}
    assert {k: v for k, v in bad.items() if v is not None} == {}
    added = {f"{m} {p}": ops.malformed_addition(op[ops.ENTERPRISE_EXTENSION])
             for (m, p), op in operations.items() if ops.ENTERPRISE_EXTENSION in op}
    assert {k: v for k, v in added.items() if v is not None} == {}


def test_a_permission_requirement_is_what_the_dependencies_check(app, document):
    operations = _operations(document)
    checked = 0
    for route in iter_route_contexts(app.router.routes):
        if not isinstance(route.original_route, APIRoute) or not route.include_in_schema:
            continue
        groups = _checked_permissions(route.dependant)
        added = _added_permissions(route.dependant)
        for method in route.methods:
            operation = operations[(method, route.path_format)]
            published = operation[ops.EXTENSION]
            if added:
                assert operation[ops.ENTERPRISE_EXTENSION] == {
                    "per_kind": {k: {"any_of": v} for k, v in sorted(added.items())}}, route.path_format
            else:
                assert ops.ENTERPRISE_EXTENSION not in operation, route.path_format
            if not groups:
                assert published["requires"] != "permission", (method, route.path_format, published)
                continue
            checked += 1
            if len(groups) == 1:
                assert published == {"requires": "permission", "any_of": list(groups[0])}, route.path_format
            else:
                assert published == {"requires": "permission",
                                     "all_of": [{"any_of": list(g)} for g in groups]}, route.path_format
    assert checked > 400


def test_only_the_enterprise_composition_adds_to_a_requirement(document):
    """The Community composition's document has no Enterprise addition; the
    Enterprise one adds the Enterprise configuration kinds' permissions to
    the Declarative Configuration API, and nothing else."""
    from tests.app_factory import COMMUNITY, edition_under_test

    added = sorted(f"{m} {p}" for (m, p), op in _operations(document).items() if ops.ENTERPRISE_EXTENSION in op)
    if edition_under_test() == COMMUNITY:
        assert added == []
    else:
        assert added and all(op.split(" ", 1)[1].startswith("/v1/admin/config/") for op in added), added


def test_what_a_route_declares_is_what_it_answers(document):
    """The sweep's reviewed lists are what its tests prove against the real
    routes: anonymous answered (`PUBLIC`), an administrator holding nothing
    answered (`ANY_ADMIN`). The document says the same of every admin route."""
    from tests import test_admin_route_authorization_sweep as sweep

    admin = {k: op[ops.EXTENSION]["requires"] for k, op in _operations(document).items()
             if k[1].startswith(sweep.PREFIXES)}
    anonymous = {k for k, requires in admin.items() if requires in ("none", "credential")}
    any_admin = {k for k, requires in admin.items() if requires == "administrator"}
    assert anonymous == sweep.PUBLIC & set(admin)
    assert any_admin == sweep.ANY_ADMIN & set(admin)


def test_the_document_is_annotated_once_and_kept(app):
    first = app.openapi()
    assert app.openapi() is first


# ── plants ───────────────────────────────────────────────────────────────


def _app(*routers: APIRouter) -> FastAPI:
    application = FastAPI()
    for router in routers:
        application.include_router(router, prefix="/v1")
    ops.install(application)
    return application


def _published(application: FastAPI, method: str, path: str) -> Any:
    return application.openapi()["paths"][path][method].get(ops.EXTENSION)


def test_a_route_nothing_guards_and_that_declares_nothing_is_reported():
    router = APIRouter()

    @router.get("/plant/open")
    def open_route():
        return {}

    application = _app(router)
    [problem] = ops.problems(application.routes)
    assert problem.startswith("GET /v1/plant/open: no dependency says what a caller needs")
    assert _published(application, "get", "/v1/plant/open") is None


def test_a_guarded_route_that_also_declares_is_reported():
    router = APIRouter()

    @router.get("/plant/both", openapi_extra=ops.PUBLIC)
    def both(_=Depends(require_permission(Permission.MCP_SERVER_READ))):
        return {}

    [problem] = ops.problems(_app(router).routes)
    assert "declares x-brutor-permission although its dependencies say what it requires" in problem


@pytest.mark.parametrize("declared, reason", [
    ({"requires": "permission", "any_of": ["llm:read"]}, "a route declares only credential or none"),
    ({"requires": "administrator"}, "a route declares only credential or none"),
    ({"requires": "credential"}, "names the credential"),
    ({"requires": "credential", "credential": " "}, "names the credential"),
    ({"requires": "none", "why": "x"}, "has no other member"),
    ("none", "a route declares only credential or none"),
])
def test_a_hand_written_or_malformed_declaration_is_reported(declared, reason):
    router = APIRouter()

    @router.get("/plant/declared", openapi_extra={ops.EXTENSION: declared})
    def declared_route():
        return {}

    [problem] = ops.problems(_app(router).routes)
    assert reason in problem, problem


def test_credential_refuses_to_name_nothing():
    with pytest.raises(ValueError):
        ops.credential("  ")
    with pytest.raises(ValueError):
        ops.declare(lambda: None, "none")


def test_the_derivations():
    router = APIRouter()
    one = require_permission(Permission.MCP_SERVER_READ)

    @router.get("/plant/one")
    def plant_one(_=Depends(one)):
        return {}

    @router.get("/plant/any", dependencies=[Depends(require_permissions(["llm:update", "llm:create"]))])
    def plant_any():
        return {}

    @router.get("/plant/both-groups", dependencies=[Depends(one), Depends(require_permissions(["llm:router:read"]))])
    def plant_two_groups():
        return {}

    @router.get("/plant/system", dependencies=[Depends(require_system_admin)])
    def plant_system():
        return {}

    @router.get("/plant/platform", dependencies=[Depends(require_platform_admin)])
    def plant_platform():
        return {}

    @router.get("/plant/admin")
    def plant_admin(_=Depends(get_current_admin)):
        return {}

    @router.post("/plant/sign-in", openapi_extra=ops.credential("a password"))
    def plant_sign_in():
        return {}

    @router.get("/plant/public", openapi_extra=ops.PUBLIC)
    def plant_public():
        return {}

    application = _app(router)
    assert ops.problems(application.routes) == []
    published = {p: _published(application, m, p) for p, m in (
        ("/v1/plant/one", "get"), ("/v1/plant/any", "get"), ("/v1/plant/both-groups", "get"),
        ("/v1/plant/system", "get"), ("/v1/plant/platform", "get"), ("/v1/plant/admin", "get"),
        ("/v1/plant/sign-in", "post"), ("/v1/plant/public", "get"))}
    assert published == {
        "/v1/plant/one": {"requires": "permission", "any_of": [Permission.MCP_SERVER_READ.value]},
        "/v1/plant/any": {"requires": "permission", "any_of": ["llm:create", "llm:update"]},
        "/v1/plant/both-groups": {"requires": "permission", "all_of": [
            {"any_of": ["llm:router:read"]}, {"any_of": [Permission.MCP_SERVER_READ.value]}]},
        "/v1/plant/system": {"requires": "system_administrator"},
        "/v1/plant/platform": {"requires": "platform_administrator"},
        "/v1/plant/admin": {"requires": "administrator"},
        "/v1/plant/sign-in": {"requires": "credential", "credential": "a password"},
        "/v1/plant/public": {"requires": "none"},
    }
    assert all(ops.malformed(v) is None for v in published.values())


def _adding(community, added):
    """A dependency like the Declarative Configuration API's: it checks one
    of `community`, or in the Enterprise Edition one of a kind's `added`."""
    def dependency():
        return None

    dependency.required_permissions = community
    dependency.enterprise_permissions = added
    return dependency


def test_an_enterprise_addition_is_published_beside_the_requirement():
    router = APIRouter()

    @router.get("/plant/added")
    def plant_added(_=Depends(_adding(("b:read", "a:read"), {"Zed": ("z:write", "z:read"), "Alpha": ("x:read",)}))):
        return {}

    @router.get("/plant/plain", dependencies=[Depends(_adding(("a:read",), {}))])
    def plant_plain():
        return {}

    application = _app(router)
    assert ops.problems(application.routes) == []
    document = application.openapi()
    added = document["paths"]["/v1/plant/added"]["get"]
    # The Community requirement is untouched; the addition is its own extension.
    assert added[ops.EXTENSION] == {"requires": "permission", "any_of": ["a:read", "b:read"]}
    assert added[ops.ENTERPRISE_EXTENSION] == {"per_kind": {
        "Alpha": {"any_of": ["x:read"]}, "Zed": {"any_of": ["z:read", "z:write"]}}}
    assert ops.malformed_addition(added[ops.ENTERPRISE_EXTENSION]) is None
    plain = document["paths"]["/v1/plant/plain"]["get"]
    assert plain[ops.EXTENSION] == {"requires": "permission", "any_of": ["a:read"]}
    assert ops.ENTERPRISE_EXTENSION not in plain


def test_an_addition_beside_several_permission_groups_is_refused():
    """Which group a kind's permission would join cannot be said: refused."""
    router = APIRouter()

    @router.get("/plant/ambiguous", dependencies=[
        Depends(_adding(("a:read",), {"Zed": ("z:read",)})), Depends(require_permissions(["llm:router:read"]))])
    def plant_ambiguous():
        return {}

    with pytest.raises(ValueError, match="one permission group"):
        _app(router).openapi()


@pytest.mark.parametrize("addition", [
    "x",
    {},
    {"per_kind": {}},
    {"per_kind": {"Zed": {"any_of": ["z:read"]}}, "why": "x"},
    {"per_kind": {"zed": {"any_of": ["z:read"]}}},
    {"per_kind": {"Zed": ["z:read"]}},
    {"per_kind": {"Zed": {"any_of": []}}},
    {"per_kind": {"Zed": {"any_of": ["z:write", "z:read"]}}},
    {"per_kind": {"Zed": {"any_of": ["z:read"], "all_of": []}}},
])
def test_a_malformed_addition_is_named(addition):
    assert ops.malformed_addition(addition) is not None


def test_the_console_session_is_the_narrower_administrator():
    from app.api.v1.endpoints.auth.device import require_console_session

    router = APIRouter()

    @router.get("/plant/console")
    def plant_console(_=Depends(require_console_session)):
        return {}

    application = _app(router)
    assert _published(application, "get", "/v1/plant/console") == {"requires": "administrator", "session": "console"}

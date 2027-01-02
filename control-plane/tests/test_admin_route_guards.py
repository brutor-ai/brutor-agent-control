# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Class guards over every admin route the application mounts.

Read from `create_app()` of the edition under test, so a route added
without what these ask for fails here the day it lands:

* Every route that changes something (POST, PUT, PATCH, DELETE) files an
  admin audit record (`tests/admin_route_walk.py` says how that is read
  from the code), or is listed in `CHANGES_NOTHING` with what it does
  instead. An entry that is no longer true fails too.
* Every request body is a model that lists its fields and refuses any
  other (`extra="forbid"`): a field dropped silently is how a console and
  an API drift apart (the form shows a setting, the save answers 200, and
  nothing was stored).
* Every page size a route takes is bounded above and below, and every
  offset below.

Who may call each route is held by `test_admin_route_authorization_sweep.py`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import params
from pydantic import BaseModel

from tests.admin_route_walk import MUTATING, admin_routes, reaches_audit
from tests.app_factory import create_app

APP = create_app()
ROUTES = list(admin_routes(APP))


# ── Every change is audited ──────────────────────────────────────────────

_QUERY = "a read: it answers a query over stored records in a request body, and changes nothing"
_PROBE = "a probe: it calls the target with the given or stored settings and reports what answered; it stores nothing"
_HEALTH = (
    "a probe: it calls the target and stores what answered as its health status, an observation that the "
    "next check replaces; no setting changes"
)
_PREVIEW = "a preview: it evaluates what a change would do and stores nothing"
_VERIFY = "a verification: it recomputes and compares stored hashes and signatures, and changes nothing"
_NOT_IN_RELEASE = "refused (422) in every case in this release: it changes nothing"
_DRY_RUN = (
    "a dry run: it runs the import's checks of the format on the uploaded zips and reports them; it opens no "
    "database session and stores nothing"
)

#: Routes that change nothing, with what they do instead.
_PASSKEY_QUESTION = (
    "what a browser is asked for a passkey: a sealed challenge, stored nowhere. A POST because a browser names its "
    "origin on those; the answer to it is audited where it is taken"
)

CHANGES_NOTHING = {
    ("POST", "/v1/admin/skill-admission/block-list/preview"): (
        "shows what an entry of the block list would hold for, before it is added; it writes nothing"
    ),
    ("POST", "/v1/admin/allowed-addresses/test"): (
        "says what the outbound policy answers about an address: it looks a name up, connects to nothing and "
        "stores nothing"
    ),
    ("POST", "/v1/admin/auth/device"): (
        "a sign-in's first step, anonymous: it stores a pending request (the codes' hashes, what the client "
        "said of itself) that opens nothing until a person approves it in the Console; the approval, the "
        "denial and the session taken are audited with all it holds"
    ),
    ("POST", "/v1/admin/users/login/passkey/options"): _PASSKEY_QUESTION,
    ("POST", "/v1/admin/users/login/2fa/passkey"): _PASSKEY_QUESTION,
    ("POST", "/v1/admin/users/me/passkeys/options"): _PASSKEY_QUESTION,
    ("POST", "/v1/admin/users/me/proof/passkey"): _PASSKEY_QUESTION,
    ("POST", "/v1/admin/private-networks/proof"): (
        "a second factor shown again, remembered in the caller's own session for ten minutes: it changes no "
        "object; a wrong one is audited (`fresh_proof_refused`), and so is every change it lets through"
    ),
    ("POST", "/v1/admin/users/audit-logs/facets"): _QUERY,
    ("POST", "/v1/admin/users/audit-logs/search"): _QUERY,
    ("POST", "/v1/admin/users/audit-logs/suggest"): _QUERY,
    ("POST", "/v1/admin/proxy-logs/facets"): _QUERY,
    ("POST", "/v1/admin/proxy-logs/query"): _QUERY,
    ("POST", "/v1/admin/proxy-logs/suggest"): _QUERY,
    ("POST", "/v1/admin/agent-skills/search"): _QUERY,
    ("POST", "/v1/admin/agent-skills/conformance"): _DRY_RUN,
    ("POST", "/v1/admin/mcp-servers/{server_id}/tool-pricing/resolve"): (
        "a preview: it prices one call by the stored or the given price table and stores nothing"
    ),
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/run-policies/check"): (
        "a check: it has the core compile a draft run policy and says what a save would refuse; it stores nothing"
    ),
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/run-policies/propose"): (
        "a proposal: it drafts policies from the system's baseline, each with its backtest, and returns them; "
        "saving one is `POST .../run-policies`, which is audited"
    ),
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/fact-extractors/test"): (
        "a test: it reads facts out of a pasted result or a recorded call and stores nothing"
    ),
    ("POST", "/v1/admin/llms/search"): _QUERY,
    ("POST", "/v1/admin/llms/search/with-summary"): _QUERY,
    ("POST", "/v1/admin/llms/user-access"): _QUERY,
    ("POST", "/v1/admin/video-generation-jobs/query"): _QUERY,
    ("POST", "/v1/admin/batch-jobs/query"): _QUERY,
    ("POST", "/v1/admin/batch-jobs/{batch_job_id}/requests/query"): _QUERY,
    ("POST", "/v1/admin/knowledge-base/collections/{collection_id}/search"): _QUERY,
    ("POST", "/v1/admin/mcp-registries/{registry_id}/search"): _QUERY,
    ("POST", "/v1/admin/mcp-registries/search-all"): _QUERY,
    ("POST", "/v1/admin/end-users/{user_id}/claude-desktop-config"): (
        "an export: it builds a client configuration from the user's stored access and returns it; it "
        "stores nothing and issues no credential (the key is the caller's)"
    ),
    ("POST", "/v1/admin/agent-cards/discover"): (
        "a preview: it fetches and validates a remote agent card for the create form; it stores nothing"
    ),
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/reach-rules/preview"): _PREVIEW,
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/response-policies/preview"): _PREVIEW,
    ("POST", "/v1/admin/assurance-digest/preview"): _PREVIEW,
    ("POST", "/v1/admin/config/plan"): (
        "a plan: it reads the documents' resources and answers what an apply would do; it stores nothing (the "
        "apply, `POST /config/apply`, is audited)"
    ),
    ("POST", "/v1/admin/policies/bundles/{name}/plan"): (
        "a plan of a policy bundle's next version: the configuration API's plan of its documents as the "
        "bundle's stack; it stores nothing (the apply and the rollback are audited)"
    ),
    ("POST", "/v1/admin/runtime-hooks/ai-systems/{ai_system_id}/acs-attachments/validate"): (
        "a check: it has the gateway validate an ACS manifest for the AI System and returns what a save "
        "would store or refuse; it stores nothing (saving is `POST .../acs-attachments`, which is audited)"
    ),
    ("POST", "/v1/admin/agent-identities/required-claims/check"): (
        "a check: it says what a save of these pinned claims would refuse, and stores nothing"
    ),
    ("POST", "/v1/admin/ai-systems/{ai_system_id}/liveness/learn"): (
        "a proposal: it derives a cadence from recorded runs and returns it; accepting it is "
        "`POST .../liveness/accept`, which is audited"
    ),
    ("POST", "/v1/admin/assurance-checks/compile"): (
        "a compilation: it turns a check's text into its query and returns it; saving the check is audited"
    ),
    ("POST", "/v1/admin/assurance-checks/compile-assist"): (
        "a suggestion: it asks the judge model for a check's text and returns it; it stores nothing"
    ),
    ("POST", "/v1/admin/audit/chains/{chain_id}/verify"): _VERIFY,
    ("POST", "/v1/admin/evidence/verify"): _VERIFY,
    ("POST", "/v1/admin/evidence/bundles/verify"): _VERIFY,
    ("POST", "/v1/admin/deployments/docker/preflight"): _PROBE,
    ("POST", "/v1/admin/guardrails/test"): _PROBE,
    ("POST", "/v1/admin/guardrails/providers/test"): _PROBE,
    ("POST", "/v1/admin/idps/{idp_id}/test"): _PROBE,
    ("POST", "/v1/admin/llm-router/test"): _PROBE,
    ("POST", "/v1/admin/mcp-registries/test"): _PROBE,
    ("POST", "/v1/admin/mcp-registries/{registry_id}/test"): _PROBE,
    ("POST", "/v1/admin/mcp-servers/test-connection"): _PROBE,
    ("POST", "/v1/admin/usage-import/connectors/{connector_id}/test"): _PROBE,
    ("POST", "/v1/admin/llm-runner/machines/{machine_id}/test-connection"): _HEALTH,
    ("POST", "/v1/admin/agent-cards/{card_id}/health-check"): _HEALTH,
    ("POST", "/v1/admin/agent-cards/health-check/bulk"): _HEALTH,
    ("POST", "/v1/admin/llms/{model_id}/health-check"): _HEALTH,
    ("POST", "/v1/admin/llms/health-check/bulk"): _HEALTH,
    ("POST", "/v1/admin/mcp-servers/health/bulk"): _HEALTH,
    ("PATCH", "/v1/admin/agent-skills/{skill_id}/workflow"): _NOT_IN_RELEASE,
    ("POST", "/v1/admin/agent-skills/{skill_id}/workflow/publish"): _NOT_IN_RELEASE,
    ("POST", "/v1/admin/agent-skills/{skill_id}/workflow/execute"): _NOT_IN_RELEASE,
}


def _changes():
    return [(method, path, route) for method, path, route in ROUTES if method in MUTATING]


def test_the_walk_found_the_changes():
    # The Community application mounts fewer routes than the Enterprise one.
    assert len(_changes()) > 300


def test_every_change_files_an_admin_audit_record():
    missing = [
        f"{method} {path} ({route.endpoint.__module__}.{route.endpoint.__name__})"
        for method, path, route in _changes()
        if (method, path) not in CHANGES_NOTHING and not reaches_audit(route.endpoint)
    ]
    assert missing == [], (
        "These routes change something and file no admin audit record. Call "
        "`app.services.admin_audit.record(...)` for the change, before the commit; or, for a route "
        "that changes nothing, list it in CHANGES_NOTHING with what it does instead:\n  "
        + "\n  ".join(missing)
    )


def test_every_route_said_to_change_nothing_is_one_that_files_nothing():
    """An entry is true of the route: it exists, takes a changing method,
    files no record, and says why it needs none."""
    by_key = {(method, path): route for method, path, route in _changes()}
    from tests.app_factory import edition_under_test, ENTERPRISE

    wrong = []
    for key, reason in CHANGES_NOTHING.items():
        route = by_key.get(key)
        if route is None:
            # An Enterprise route is not mounted in a Community application.
            if edition_under_test() == ENTERPRISE:
                wrong.append(f"{key}: no such changing route")
        elif reaches_audit(route.endpoint):
            wrong.append(f"{key}: it files an audit record, so it changes something; remove the entry")
        elif len(reason) < 40:
            wrong.append(f"{key}: say what the route does instead of changing something")
    assert wrong == []


# The record of a change holds the target before and after it
# (`admin_audit.record`). The routes listed in this fixture still write a
# record of their own making (`UnifiedAdminAuditLogger.log` with details that
# name the change but not the state around it). Each is moved to `record()`
# and taken off the list; the list only shrinks: a route that is not on it
# and does not record the state fails, and so does an entry whose route
# records it now. `BRUTOR_RECORD_ADMIN_AUDIT_DEBT=1` writes the list as the
# code is (review the diff: it may only remove lines).
WITHOUT_STATE = Path(__file__).resolve().parent / "fixtures" / "admin_changes_audited_without_state.json"


def test_every_change_records_the_state_before_and_after_it_or_is_listed():
    from tests.app_factory import ENTERPRISE, edition_under_test

    found = sorted(
        f"{method} {path}"
        for method, path, route in _changes()
        if (method, path) not in CHANGES_NOTHING and not reaches_audit(route.endpoint, structured=True)
    )
    if os.environ.get("BRUTOR_RECORD_ADMIN_AUDIT_DEBT") == "1" and edition_under_test() == ENTERPRISE:
        WITHOUT_STATE.write_text(json.dumps(found, indent=1) + "\n")
    listed = set(json.loads(WITHOUT_STATE.read_text()))
    new = [r for r in found if r not in listed]
    assert new == [], (
        "These routes record a change without the target's state before and after it. Write the "
        "record with `app.services.admin_audit.record(...)`:\n  " + "\n  ".join(new)
    )
    mounted = {f"{method} {path}" for method, path, _route in _changes()}
    stale = sorted(r for r in listed if r in mounted and r not in found)
    assert stale == [], "These routes record the state now: take them off the list:\n  " + "\n  ".join(stale)
    if edition_under_test() == ENTERPRISE:
        gone = sorted(listed - mounted)
        assert gone == [], "No such changing route: take it off the list:\n  " + "\n  ".join(gone)


# ── Every request body states its fields ────────────────────────────────

#: Routes whose body is not a document of fields: what it is instead.
NOT_A_DOCUMENT = {
    "/v1/admin/mcp-registries/instance/proxy/{path:path}": "forwarded to the registry as it is",
    "/v1/admin/mcp-servers/health/bulk": "a list of server ids to check, not a document of fields",
}


def _bodies():
    for method, path, route in ROUTES:
        if method not in {"POST", "PUT", "PATCH"} or path in NOT_A_DOCUMENT:
            continue
        for body in route.dependant.body_params:
            # A multipart upload (a file and its form fields) is declared
            # field by field in the signature: each is a parameter of its
            # own, typed, and there is no document to close.
            if isinstance(body.field_info, params.Form):
                continue
            yield f"{method} {path}", body.field_info.annotation


def test_every_request_body_states_its_fields_and_refuses_any_other():
    seen, wrong = 0, []
    for operation, annotation in _bodies():
        seen += 1
        models = _models_of(annotation)
        if not models:
            wrong.append(f"{operation}: the body is {annotation}, not a model that lists its fields")
        for model in models:
            if model.model_config.get("extra") != "forbid":
                wrong.append(f"{operation}: {model.__name__} does not refuse unknown fields")
    assert seen > 200
    assert wrong == []


def _models_of(annotation) -> list:
    """The models a body annotation admits: the model, the members of an
    optional or a union of models; nothing for anything else."""
    import typing

    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    args = [a for a in typing.get_args(annotation) if a is not type(None)]
    if typing.get_origin(annotation) in (typing.Union, getattr(__import__("types"), "UnionType", None)) and args:
        found = [a for a in args if isinstance(a, type) and issubclass(a, BaseModel)]
        return found if len(found) == len(args) else []
    return []


# ── Every page size is bounded ──────────────────────────────────────────

#: Query parameters that size a page, and that start one.
PAGE_SIZES = frozenset({"limit", "page_size", "per_page", "size", "max_results", "top"})
OFFSETS = frozenset({"offset", "skip", "page"})


def _bounds(param):
    """(lowest, highest) value the parameter admits; None where unbounded."""
    lower = upper = None
    for item in param.field_info.metadata:
        if getattr(item, "ge", None) is not None:
            lower = item.ge
        if getattr(item, "gt", None) is not None:
            lower = item.gt + 1
        if getattr(item, "le", None) is not None:
            upper = item.le
        if getattr(item, "lt", None) is not None:
            upper = item.lt - 1
    return lower, upper


def test_every_page_size_is_bounded_and_every_offset_is_not_negative():
    seen, wrong = 0, []
    for method, path, route in ROUTES:
        for param in route.dependant.query_params:
            name = param.alias or param.name
            if name in PAGE_SIZES:
                seen += 1
                lower, upper = _bounds(param)
                if lower is None or lower < 1 or upper is None:
                    wrong.append(f"{method} {path}: ?{name} needs Query(ge=1, le=...) (has ge={lower}, le={upper})")
            elif name in OFFSETS:
                lower, _upper = _bounds(param)
                if lower is None or lower < 0:
                    wrong.append(f"{method} {path}: ?{name} needs Query(ge=0) (has ge={lower})")
    assert seen > 50
    assert wrong == []

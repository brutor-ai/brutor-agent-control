# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's own answers to the CLI's configuration as code,
recorded for the CLI's tests, so its mock server cannot drift from this one.

Two recordings, both failing on drift:

* `cli/schemas/config/`: the kinds (`GET /v1/admin/config/kinds`), each
  kind's JSON Schema and the plan documents' (`GET /v1/admin/config/schema`)
  of the Community composition. The CLI is built with them: `brutor
  validate` checks documents offline against the schemas of the server of
  its own version, and the provider contract's `Plan` and `ApplyResult`
  schemas (`cli/schemas/provider/v1/`) are these.
* `cli/crates/brutor-cli/tests/fixtures/config_answers.json`: each exchange
  the CLI makes (plan, apply, a saved plan applied and gone stale, an
  unowned resource, refused documents (a new ancestor's identity floor
  included), `prune_only` for `brutor delete`, export, stacks, ownership,
  release), driven through the real routes with the request bodies the CLI
  sends. The CLI's tests (`tests/config.rs`) serve
  these answers and require the CLI to send these requests. Values that
  differ per run (ids, times, signatures, digests) are `{{name}}`
  placeholders; everything else is the server's, byte for byte. The JCS
  vectors hold the CLI's canonical JSON equal to the server's.

Both are the answers of the Community composition, in either edition's run:
the kinds registry is process-wide and an Enterprise application registers
its extension's kinds into it, so the recording holds the registry to the
built-in kinds while it drives the routes.

To re-record on purpose, review the diff and commit it with the change:
    BRUTOR_UPDATE_CLI_ANSWERS=1 pytest tests/test_cli_config_answers.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List

import pytest

from app.api.v1.endpoints.admin.config import create_config_router
from app.core.logging_system import BrutorLogger
from app.database.models.mcp_server import MCPServer
from app.services.config_as_code import jcs
from tests.admin_endpoint_harness import build_admin_harness

UPDATE_ENV = "BRUTOR_UPDATE_CLI_ANSWERS"
CLI = Path(__file__).resolve().parents[2] / "cli"
RECORDING = CLI / "crates" / "brutor-cli" / "tests" / "fixtures" / "config_answers.json"
SCHEMAS = CLI / "schemas" / "config"
BASE = "/v1/admin/config"
STACK = "cli-answers"
#: The secret the CLI resolves from `env:LAKERA_API_KEY` (never recorded).
SECRET = "lakera-recorded-secret-0123456789"

#: Members whose values differ per run.
VOLATILE = {
    "resource_id", "generated_at", "expires_at", "signature", "plan_digest", "live_digest", "desired_digest",
    "applied_digest", "applied_at", "last_applied_at", "fingerprint_kid", "fingerprint",
}

#: Vectors of RFC 8785: the CLI's `config::jcs` must give the same digests.
JCS_VECTORS = [
    {},
    {"b": [1, 2.5, 1e21, 1e-7, 400.0, -0.0, 0.000001], "a": "€\U0001f600 \"\\\n\x01"},
    {"€": 1, "\U0001f600": 2, "z": None, "y": True, "x": [{"b": 1, "a": 2}]},
    {"n": [9007199254740991, -9007199254740991, 1.2345678901234568e20, 5e-324, 1.7976931348623157e308]},
]


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


@pytest.fixture()
def h():
    harness = build_admin_harness([create_config_router(BrutorLogger("cli-config-answers"), encryption_service=_encryption())])
    # The MCP server an `mcp_input` policy names, by its name.
    harness.seed(lambda s: s.add_all([MCPServer(id=f"mcp-db-{t}", tenant_id=t, name="db",
                                                base_url="https://db.example.com") for t in ("t1", "t2")]))
    yield harness
    harness.close()


def _placeholders(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("{{%s}}" % k if k in VOLATILE and v is not None else _placeholders(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_placeholders(v) for v in value]
    return value


def _guardrail(enabled: bool = True) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Guardrail", "metadata": {"name": "pii-strict"},
            "spec": {"enabled": enabled, "surfaces": ["chat_input", "mcp_input"],
                     "providers": [{"provider": "lakera", "apiKey": {"secretRef": {"env": "LAKERA_API_KEY"}}}]}}


def _argpol(name: str = "no-writes") -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ArgumentPolicy", "metadata": {"name": name},
            "spec": {"surface": "mcp_input", "target": "db/query", "argumentKey": "sql", "analyzer": "sql",
                     "rules": [{"denyIf": "writes", "message": "no writes"}]}}


#: An identity policy, and one that relaxes it (below the floor it sets).
STRICT_POLICY = {"mode": "enforce", "minAssurance": "workload", "allowUserKeys": False, "allowedIssuers": None,
                 "maxTokenLifetimeS": 1800, "maxKeyTtlDays": 30, "networkFindingsIncludeWorkload": False,
                 "keyRefusedNetworkClasses": []}
LOOSE_POLICY = {**STRICT_POLICY, "minAssurance": "key", "allowUserKeys": True}


def _group(name: str, **spec) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "ResourceGroup", "metadata": {"name": name},
            "spec": {"groupType": "team", **spec}}


def _stack(prune: bool = False) -> dict:
    return {"apiVersion": "ai.brutor/config/v1", "kind": "Stack", "metadata": {"name": STACK}, "spec": {"prune": prune}}


class Recorder:
    def __init__(self, h) -> None:
        self.h = h
        self.exchanges: List[dict] = []

    def call(self, name: str, method: str, path: str, request: Any = None, params: Dict[str, Any] | None = None,
             volatile: bool = True):
        sent = json.loads(json.dumps(request).replace("{{secret}}", SECRET)) if request is not None else None
        r = self.h.client.request(method, path, json=sent, params=params, headers=self.h.headers("t1"))
        self.exchanges.append({
            "name": name, "method": method, "path": path, "query": params or {},
            "request": _placeholders(request), "status": r.status_code,
            # The schemas name members, never hold values: recorded as they are.
            "response": _placeholders(r.json()) if volatile else r.json(),
        })
        return r


def _body(documents: List[dict], stack: str = STACK, *, prune: Any = False, secrets: bool = True, **extra) -> dict:
    """A plan or apply body as the CLI sends it: the files' Stack document
    first, if they have one (without its client-only `include`), then the
    documents in the order the files hold them."""
    body: Dict[str, Any] = {"documents": documents, "stack": stack, "adopt": False, "mint_contracts": False}
    if prune is not None:
        body["prune"] = prune
    if secrets:
        body["secrets"] = {"env:LAKERA_API_KEY": "{{secret}}"}
    body.update(extra)
    return body


def _community_kinds():
    """The kinds registry held to the built-in (Community) kinds while the routes are driven."""
    from app.composition.config_kinds import CONFIG_KINDS

    return CONFIG_KINDS, {k: spec for k, spec in CONFIG_KINDS._specs.items() if spec.feature is None}


def _record(h) -> List[dict]:
    registry, community = _community_kinds()
    every = registry._specs
    registry._specs = community
    try:
        return _drive(h)
    finally:
        registry._specs = every


def _drive(h) -> List[dict]:
    rec = Recorder(h)
    docs = [_stack(), _guardrail(), _argpol()]
    rec.call("kinds", "GET", f"{BASE}/kinds", volatile=False)
    rec.call("schema", "GET", f"{BASE}/schema", volatile=False)
    plan = rec.call("plan_create", "POST", f"{BASE}/plan", _body(docs)).json()
    rec.call("apply_saved_plan", "POST", f"{BASE}/apply", _body(docs, plan=plan))
    rec.call("plan_noop", "POST", f"{BASE}/plan", _body(docs))
    changed = [_stack(), _guardrail(enabled=False), _argpol()]
    stale = rec.call("plan_update", "POST", f"{BASE}/plan", _body(changed)).json()
    # Someone else changes it meanwhile: the saved plan is stale.
    h.client.post(f"{BASE}/apply", json={"documents": [_stack(), _guardrail(), _argpol(), _argpol("other")],
                                          "secrets": {"env:LAKERA_API_KEY": SECRET}}, headers=h.headers("t1"))
    rec.call("apply_stale_plan", "POST", f"{BASE}/apply", _body(changed, plan=stale))
    rec.call("ownership", "GET", f"{BASE}/ownership", params={"kind": "ArgumentPolicy"})
    only = [{"kind": "ArgumentPolicy", "name": "other"}]
    pruned = rec.call("plan_prune_only", "POST", f"{BASE}/plan",
                      _body([], prune=None, secrets=False, prune_only=only)).json()
    rec.call("apply_prune_only", "POST", f"{BASE}/apply", _body([], prune=None, secrets=False, prune_only=only, plan=pruned))
    rec.call("plan_invalid", "POST", f"{BASE}/plan",
             _body([_stack(), {**_argpol(), "spec": {"surface": "nowhere"}}], secrets=False))
    # A new parent and a new child below it with a looser identity policy:
    # the plan refuses what the apply would (the floor a new ancestor sets).
    rec.call("plan_new_ancestor_floor", "POST", f"{BASE}/plan",
             _body([_stack(), _group("lending", parentRef={"name": "retail"}, identityPolicy=LOOSE_POLICY),
                    _group("retail", identityPolicy=STRICT_POLICY)], secrets=False))
    rec.call("export_stack", "GET", f"{BASE}/export", params={"full": "false", "generated": "all", "stack": STACK})
    rec.call("stacks", "GET", f"{BASE}/stacks")
    rec.call("stack", "GET", f"{BASE}/stacks/{STACK}")
    rec.call("stack_missing", "GET", f"{BASE}/stacks/no-such-stack")
    rec.call("release", "DELETE", f"{BASE}/stacks/{STACK}")
    # Released: the resources exist and no stack owns them. Files without a
    # Stack document (`--stack another-stack`): the CLI sends none, so the
    # stack has no stored one.
    rec.call("apply_unowned", "POST", f"{BASE}/apply", _body([_argpol()], "another-stack", prune=None, secrets=False))
    rec.call("plan_adopt", "POST", f"{BASE}/plan",
             _body([_argpol()], "another-stack", prune=None, secrets=False, adopt=True))
    return rec.exchanges


def _text(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _files(h) -> Dict[Path, str]:
    """The recorded files: the answers, and the schemas the CLI is built with."""
    exchanges = _record(h)
    files = {RECORDING: _text({
        "recorded_by": "control-plane/tests/test_cli_config_answers.py",
        "secret_placeholder": "{{secret}}",
        "jcs": [{"value": v, "canonical": jcs.canonical(v), "digest": jcs.digest(v)} for v in JCS_VECTORS],
        "exchanges": exchanges,
    })}
    kinds = next(e for e in exchanges if e["name"] == "kinds")["response"]
    schema = next(e for e in exchanges if e["name"] == "schema")["response"]
    community = [k for k in kinds["kinds"] if k.get("feature") is None]
    files[SCHEMAS / "kinds.json"] = _text({"kinds": community})
    for k in community:
        files[SCHEMAS / f"{k['kind']}.json"] = _text(schema["kinds"][k["kind"]])
    files[SCHEMAS / "contract.json"] = _text(schema["contract"])
    return files


def test_the_cli_config_fixtures_are_the_servers_own_answers(h):
    files = _files(h)
    statuses = {e["name"]: e["status"] for e in json.loads(files[RECORDING])["exchanges"]}
    assert statuses == {
        "kinds": 200, "schema": 200, "plan_create": 200, "apply_saved_plan": 200, "plan_noop": 200,
        "plan_update": 200, "apply_stale_plan": 409, "plan_prune_only": 200, "apply_prune_only": 200,
        "plan_invalid": 422, "plan_new_ancestor_floor": 422, "apply_unowned": 409, "export_stack": 200,
        "ownership": 200, "stacks": 200, "stack": 200, "stack_missing": 404, "release": 200, "plan_adopt": 200,
    }
    floor = next(e for e in json.loads(files[RECORDING])["exchanges"] if e["name"] == "plan_new_ancestor_floor")
    assert [(p["document"], p["path"], p["code"]) for p in floor["response"]["detail"]["problems"]] == [
        ("ResourceGroup/lending", "spec.identityPolicy", "identity_policy_below_floor")]
    if os.environ.get(UPDATE_ENV) == "1":
        SCHEMAS.mkdir(parents=True, exist_ok=True)
        for stale in SCHEMAS.glob("*.json"):
            if stale not in files:
                stale.unlink()
        for path, text in files.items():
            path.write_text(text, encoding="utf-8")
    recorded = {p for p in SCHEMAS.glob("*.json")} | {RECORDING}
    assert recorded == set(files), f"the recorded files differ: {UPDATE_ENV}=1 pytest {Path(__file__).name}"
    for path, text in files.items():
        assert path.read_text(encoding="utf-8") == text, (
            f"{path.name}: the server's answers to the CLI changed: {UPDATE_ENV}=1 pytest {Path(__file__).name}, "
            "then run the CLI's tests (cli/crates/brutor-cli/tests/config.rs) against the new recording"
        )


def test_the_recording_is_the_community_composition_whatever_the_process_registered(h):
    from app.composition.config_kinds import CONFIG_KINDS, ConfigKindSpec

    # An extension's kind registered by an earlier Enterprise application in this process.
    extra = ConfigKindSpec("TenantQuota", 1, handler=lambda: None, feature="multi_tenant")
    before = dict(CONFIG_KINDS._specs)
    CONFIG_KINDS._specs = {**before, extra.kind: extra} if extra.kind not in before else before
    try:
        kinds = json.loads(_files(h)[SCHEMAS / "kinds.json"])["kinds"]
        exchanges = json.loads(_files(h)[RECORDING])["exchanges"]
    finally:
        CONFIG_KINDS._specs = before
    listed = next(e for e in exchanges if e["name"] == "kinds")["response"]["kinds"]
    assert [k["feature"] for k in listed] == [None] * len(listed)
    assert [k["kind"] for k in listed] == [k["kind"] for k in kinds]


def test_the_recording_never_holds_a_secret(h):
    for text in _files(h).values():
        assert SECRET not in text


EXPANDED = CLI / "examples" / "brutor-example-provider" / "tests" / "fixtures" / "expanded.json"


def test_the_example_providers_expansion_plans_and_applies_through_agent_control(h):
    """What `brutor-example-provider` generates (recorded by its own tests)
    is what Agent Control accepts: each generated stack plans and applies,
    and each resource keeps its `generated-by`."""
    documents = json.loads(EXPANDED.read_text(encoding="utf-8"))
    stacks = [d for d in documents if d["kind"] == "Stack"]
    assert stacks
    for stack in stacks:
        name = stack["metadata"]["name"]
        generated = [d for d in documents if d["kind"] != "Stack" and d["metadata"].get("stack") == name]
        # The CLI labels an expansion's Stack document with the document the
        # stack was generated from (the stack's owner): the stack is generated.
        stack = {**stack, "metadata": {**stack["metadata"], "labels": {
            "ai.brutor/generated-by": generated[0]["metadata"]["labels"]["ai.brutor/generated-by"]}}}
        docs = [stack] + generated
        r = h.client.post(f"{BASE}/plan", json={"documents": docs}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        plan = r.json()
        # The stack's own document first (order 0), stored: the stack is generated.
        assert [(x["kind"], x["action"]) for x in plan["resources"]] == [("Stack", "create"), ("AISystem", "create")]
        assert plan["resources"][1]["generated_by"].startswith("ServiceTemplate/")
        r = h.client.post(f"{BASE}/apply", json={"documents": docs, "plan": plan}, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        again = h.client.post(f"{BASE}/plan", json={"documents": docs}, headers=h.headers("t1")).json()
        assert [x["action"] for x in again["resources"]] == ["noop", "noop"], again["resources"]

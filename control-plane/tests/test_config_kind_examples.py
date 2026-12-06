# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every configuration kind's examples (`KindHandler.examples`), published in
its JSON Schema (`GET /v1/admin/config/schema`, `examples`) and shown by the
CLI's configuration reference:

* every kind the server applies has at least one, of its own kind and API
  version;
* each is valid against the JSON Schema the server publishes for its kind
  (the schema `brutor validate` checks documents against offline), and the
  published `examples` are the handler's;
* each is accepted by the server's own parser: its metadata and spec models,
  then all the examples together through `POST /v1/admin/config/plan` on an
  empty tenant (with each Skill's bundle and each secret a `secretRef`
  names), so every reference an example makes is another kind's example and
  every check the server runs at plan time passes;
* plants: an example with an unknown member, or a wrong type, is refused by
  both the schema and the spec model.

With `BRUTOR_PG_TESTS=1` the plan runs on an empty Postgres database.
"""

from __future__ import annotations

import copy
import io
import json
import zipfile
from typing import Any, Dict, Iterator, List, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.endpoints.admin.config import create_config_router
from app.composition.config_kinds import CONFIG_KINDS
from app.core.logging_system import BrutorLogger
from app.services.config_as_code.documents import API_VERSION, ConfigMetadata
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/config"
STACK = "examples"


def _encryption():
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


class _NoDiscovery:
    """Stands for the MCP server manager: a plan discovers nothing."""

    async def discover_capabilities(self, **kw):
        return True


@pytest.fixture(scope="module")
def h():
    log = BrutorLogger("test-config-kind-examples")
    for url in throwaway_pg_database("config_kind_examples"):
        harness = build_admin_harness(
            [create_config_router(log, encryption_service=_encryption(), mcp_server_manager=_NoDiscovery())],
            database_url=url,
        )
        yield harness
        harness.close()


def _kinds() -> List[Tuple[str, Any]]:
    return [(spec.kind, CONFIG_KINDS.handler(spec.kind)) for spec in CONFIG_KINDS.applied()]


def _examples() -> List[Tuple[str, int, Dict[str, Any]]]:
    return [(kind, i, example) for kind, handler in _kinds() for i, example in enumerate(handler.examples)]


def _ids(cases) -> List[str]:
    return [f"{kind}[{i}]" for kind, i, _ in cases]


def _published(h) -> Dict[str, Any]:
    r = h.client.get(f"{BASE}/schema", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["kinds"]


def _schema_problems(schema: Dict[str, Any], example: Dict[str, Any]) -> List[str]:
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}"
            for e in Draft202012Validator(schema).iter_errors(example)]


def _model_problems(handler: Any, example: Dict[str, Any]) -> List[str]:
    out = []
    try:
        ConfigMetadata.model_validate(example.get("metadata") or {})
    except ValidationError as e:
        out += [f"metadata: {err['msg']}" for err in e.errors()]
    try:
        handler.spec_model.model_validate(example.get("spec") or {})
    except ValidationError as e:
        out += [f"spec.{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()]
    return out


def _secret_refs(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        ref = value.get("secretRef")
        if isinstance(ref, dict) and set(ref) == {"env"}:
            yield f"env:{ref['env']}"
        for v in value.values():
            yield from _secret_refs(v)
    elif isinstance(value, list):
        for v in value:
            yield from _secret_refs(v)


def _bundle(name: str) -> bytes:
    """The skill directory an example's `spec.source` names, packed as the
    CLI packs it."""
    files = {
        f"{name}/SKILL.md": f"---\nname: {name}\ndescription: The {name} skill\n---\n# {name}\n\nCheck it.\n".encode(),
        f"{name}/brutor.skill.yaml": b'format: brutor.skill/1\nversion: "1.0.0"\n',
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            z.writestr(info, files[path])
    return buf.getvalue()


# ── every kind ───────────────────────────────────────────────────────────


def test_every_kind_has_an_example_of_its_own_kind():
    kinds = _kinds()
    assert kinds
    for kind, handler in kinds:
        assert handler.examples, f"{kind} has no example"
        for example in handler.examples:
            assert example["apiVersion"] == API_VERSION and example["kind"] == kind, example
            assert set(example) == {"apiVersion", "kind", "metadata", "spec"}, example


def test_the_published_examples_are_the_handlers(h):
    published = _published(h)
    for kind, handler in _kinds():
        assert published[kind]["examples"] == list(handler.examples), kind


@pytest.mark.parametrize("kind,index,example", _examples(), ids=_ids(_examples()))
def test_each_example_is_valid_against_its_published_schema(h, kind, index, example):
    schema = copy.deepcopy(_published(h)[kind])
    Draft202012Validator.check_schema(schema)
    assert _schema_problems(schema, example) == []


@pytest.mark.parametrize("kind,index,example", _examples(), ids=_ids(_examples()))
def test_each_example_is_accepted_by_the_servers_models(kind, index, example):
    assert _model_problems(CONFIG_KINDS.handler(kind), example) == []


def _on_the_tenant(example: Dict[str, Any], tenant: str) -> Dict[str, Any]:
    """A kind whose resource is the tenant itself (`tenant_singleton`) is
    named after the tenant the plan acts on; a stack's own document after the
    stack the examples are planned in."""
    if example["kind"] == "Stack":
        example = copy.deepcopy(example)
        example["metadata"]["name"] = STACK
    elif getattr(CONFIG_KINDS.handler(example["kind"]), "tenant_singleton", False):
        example = copy.deepcopy(example)
        example["metadata"]["name"] = tenant
    return example


def test_the_examples_plan_together_on_an_empty_tenant(h):
    documents = [_on_the_tenant(example, "t1") for _, _, example in _examples()]
    secrets = {ref: f"example-secret-{i:02d}-0123456789" for i, ref in enumerate(sorted(set(_secret_refs(documents))))}
    bundles = [
        ("bundle", (f"{e['metadata']['name']}.zip", _bundle(e["metadata"]["name"]), "application/zip"))
        for e in documents if CONFIG_KINDS.handler(e["kind"]).takes_bundle
    ]
    body = {"documents": documents, "stack": STACK, "secrets": secrets}
    files = [("request", (None, json.dumps(body), "application/json")), *bundles]
    r = h.client.post(f"{BASE}/plan", files=files, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    planned = {(res["kind"], res["action"]) for res in r.json()["resources"]}
    assert {kind for kind, _ in planned} == {kind for kind, _ in _kinds()}
    # The tenant always exists: its own resource is adopted, every other created.
    singletons = {k for k, handler in _kinds() if getattr(handler, "tenant_singleton", False)}
    assert {action for kind, action in planned if kind not in singletons} == {"create"}
    assert {action for kind, action in planned if kind in singletons} <= {"adopt"}


# ── plants ───────────────────────────────────────────────────────────────


def _first(kind: str) -> Dict[str, Any]:
    return copy.deepcopy(CONFIG_KINDS.handler(kind).examples[0])


@pytest.mark.parametrize("kind", [k for k, _ in _kinds()])
def test_an_example_with_an_unknown_member_is_refused_by_both(h, kind):
    example = _first(kind)
    example["spec"]["noSuchMember"] = True
    assert _schema_problems(_published(h)[kind], example)
    assert _model_problems(CONFIG_KINDS.handler(kind), example)


def test_an_example_of_the_wrong_type_is_refused_by_both(h):
    example = _first("Model")
    example["spec"]["modelName"] = 42
    assert _schema_problems(_published(h)["Model"], example)
    assert _model_problems(CONFIG_KINDS.handler("Model"), example)

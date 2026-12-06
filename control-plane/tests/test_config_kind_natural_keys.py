# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Each configuration kind's `natural_key` (`GET /v1/admin/config/kinds`) is
the key its engine knows a resource by: a template of the document's fields
that yields the qualified name the engine computes (`qualified_name`), which
a plan answers as a resource's `name` and the stacks list. A kind whose names
are unique only within another resource (a run policy within its AI System)
says so here, so a client compares two documents as the server does.

The vectors (`cli/crates/brutor-cli/tests/fixtures/config_identity.json`)
are documents of each kind with their keys: the reported template and the
engine both hold to them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from app.api.v1.endpoints.admin.config import create_config_router
from app.composition.config_kinds import CONFIG_KINDS
from app.core.logging_system import BrutorLogger
from app.services.config_as_code.kinds.base import KindHandler
from tests.admin_endpoint_harness import build_admin_harness

VECTORS = Path(__file__).resolve().parents[2] / "cli" / "crates" / "brutor-cli" / "tests" / "fixtures" / \
    "config_identity.json"

#: The kinds whose resources are named within a scope, with their keys.
SCOPED = {
    "RunPolicy": "{spec.systemRef.name}/{metadata.name}",
    "FactExtractor": "{spec.systemRef.name}/{metadata.name}",
    "AIAsset": "external:{spec.external.assetKind}/{metadata.name} | {spec.subjectKind}/{metadata.name}",
}


def _field(document: Dict[str, Any], path: str) -> Optional[str]:
    node: Any = document
    for part in path.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node if isinstance(node, str) and node else None


def evaluate(template: str, document: Dict[str, Any]) -> Optional[str]:
    """The key `template` gives `document`: the first alternative whose
    fields the document sets, each `{path}` replaced by that field."""
    for alternative in template.split(" | "):
        values = {p: _field(document, p) for p in re.findall(r"\{([^{}]+)\}", alternative)}
        if values and all(values.values()):
            return re.sub(r"\{([^{}]+)\}", lambda m: values[m.group(1)], alternative)
    return None


def _engine_key(document: Dict[str, Any]) -> str:
    handler = CONFIG_KINDS.handler(document["kind"])
    spec = handler.spec_model.model_validate(document.get("spec") or {})
    return f"{document['kind']}/{handler.qualified_name(document['metadata']['name'], spec)}"


def _vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]


def _applied(kind: str) -> bool:
    spec = CONFIG_KINDS.get(kind)
    return spec is not None and spec.applies


@pytest.fixture(scope="module")
def reported() -> Dict[str, str]:
    from tests.test_config_kind_examples import _encryption, _NoDiscovery

    harness = build_admin_harness([create_config_router(BrutorLogger("t"), encryption_service=_encryption(),
                                                        mcp_server_manager=_NoDiscovery())])
    try:
        r = harness.client.get("/v1/admin/config/kinds", headers=harness.headers("t1"))
        assert r.status_code == 200, r.text
        return {k["kind"]: k["natural_key"] for k in r.json()["kinds"]}
    finally:
        harness.close()


def test_each_kind_reports_its_own_key(reported):
    assert set(reported) == {s.kind for s in CONFIG_KINDS.applied()}
    for kind, key in reported.items():
        assert key == SCOPED.get(kind, "{metadata.name}"), kind
        assert key == CONFIG_KINDS.handler(kind).natural_key


def test_a_kind_that_qualifies_its_names_declares_its_key():
    """A handler that overrides `qualified_name` overrides `natural_key`, and
    only such a handler: the two are one rule."""
    for spec in CONFIG_KINDS.applied():
        handler = CONFIG_KINDS.handler(spec.kind)
        qualifies = type(handler).qualified_name is not KindHandler.qualified_name
        unscoped = handler.natural_key == KindHandler.natural_key
        # An AI System's name is its own (it only refuses a '/').
        if spec.kind == "AISystem":
            assert qualifies and unscoped
            continue
        assert qualifies != unscoped, spec.kind


@pytest.mark.parametrize("vector", _vectors(), ids=lambda v: v["key"])
def test_the_reported_key_and_the_engine_agree_on_each_vector(vector, reported):
    document = vector["document"]
    if not _applied(document["kind"]):
        pytest.skip(f"{document['kind']} is not a kind of this edition")
    kind = document["kind"]
    assert f"{kind}/{evaluate(reported[kind], document)}" == vector["key"]
    assert _engine_key(document) == vector["key"]


def test_every_kinds_examples_are_keyed_as_the_engine_keys_them(reported):
    for spec in CONFIG_KINDS.applied():
        for example in CONFIG_KINDS.handler(spec.kind).examples:
            assert f"{spec.kind}/{evaluate(reported[spec.kind], example)}" == _engine_key(example), example


def test_the_vectors_cover_every_scoped_kind_and_each_scope():
    keys = [v["key"] for v in _vectors()]
    for kind in SCOPED:
        assert any(k.startswith(f"{kind}/") for k in keys), kind
    # Two run policies of one name in two systems are two resources.
    run_policies = [v for v in _vectors() if v["document"]["kind"] == "RunPolicy"]
    assert len({v["document"]["metadata"]["name"] for v in run_policies}) == 1
    assert len({v["key"] for v in run_policies}) == len(run_policies) > 1
    assert any(k.startswith("AIAsset/external:") for k in keys)
    assert {"Stack", "AgentCard", "RoutingGroupCache", "TenantQuota"} <= {v["document"]["kind"] for v in _vectors()}
    # A stack's own document is keyed by its name alone: the client-only
    # `include` and the generator are not part of it.
    assert {v["key"] for v in _vectors() if v["document"]["kind"] == "Stack"} == {
        "Stack/lending", "Stack/agents-loan-screener"}


@pytest.mark.parametrize("template, document, key", [
    ("{metadata.name}", {"metadata": {"name": "a"}}, "a"),
    ("{spec.systemRef.name}/{metadata.name}", {"metadata": {"name": "a"}, "spec": {"systemRef": {"name": "s"}}},
     "s/a"),
    ("{spec.systemRef.name}/{metadata.name}", {"metadata": {"name": "a"}, "spec": {}}, None),
    (SCOPED["AIAsset"], {"metadata": {"name": "a"}, "spec": {"subjectKind": "Model"}}, "Model/a"),
    (SCOPED["AIAsset"], {"metadata": {"name": "a"}, "spec": {"external": {"assetKind": "agent"}}},
     "external:agent/a"),
])
def test_the_template_grammar(template, document, key):
    assert evaluate(template, document) == key

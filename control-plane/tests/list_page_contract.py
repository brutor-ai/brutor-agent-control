# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Nothing is silently truncated: the rule every list route keeps.

A route that takes a size (``limit``, or a name meaning the same) hands out
one page of a longer list. A caller can only know there is more, and reach
it, when the route also takes ``offset`` and answers the ``total`` of every
row matching, with the ``limit`` and ``offset`` it applied. A route that
takes a limit and nothing else cuts the list where the limit falls and says
nothing: the screen or export reading it shows the first page as if it were
everything.

``violations`` walks an OpenAPI document and names every operation that takes
a size without the rest. The Community half (`tests/test_list_routes_page.py`)
holds the Community document to it; the Enterprise half
(`enterprise/tests/test_list_routes_page.py`) the full composition's.

Out-of-range values are refused, never clamped: the size and the offset carry
their bounds in the document (``minimum``; the size also a ``maximum``), which
FastAPI turns into a 422 before the handler runs.

``EXCEPTIONS`` names the operations that take a size and are not a page of a
list, each with the reason. A new entry needs the same: a reason a reviewer
can check against the route.
"""

from __future__ import annotations

from typing import Dict, Iterable, List

METHODS = ("get", "post", "put", "patch", "delete")

#: Query parameter names that bound how many rows a list answers.
SIZE_NAMES = frozenset({"limit", "page_size", "per_page", "max_results", "max_rows", "top", "top_n", "size"})

#: The operations that take a size and are not a page of a list, by reason.
EXCEPTIONS: Dict[str, str] = {
    "GET /v1/admin/llms/search/suggestions": (
        "type-ahead: the distinct values of one field that start with what the admin is typing, not a list to page"
    ),
    "GET /v1/admin/runs/{run_id}/events": (
        "a cursor stream: `after_seq` with the `next_after_seq` the answer carries reaches every event in seq order"
    ),
    "GET /v1/admin/ai-systems/{ai_system_id}/run-policies/backtest-jobs/{job_id}/samples": (
        "a cursor stream: `after` with the `next` cursor the answer carries (and its total) reaches every sample"
    ),
    "POST /v1/admin/audit/chains/{chain_id}/verify": (
        "a verification walk in batches, not a list: `from_seq` and `limit` bound one pass, and the report says "
        "`truncated` when the pass stopped at the limit, with the range it checked"
    ),
    "GET /v1/admin/metrics/cost/breakdown": (
        "a ranking: the top_n rows of each cost dimension, beside the period's totals over every row"
    ),
    "GET /v1/admin/metrics/cost/series": (
        "a chart: the top_n bands of the dimension, the tail folded into 'other', so every cost is in a band"
    ),
    "GET /v1/admin/metrics/governance/posture": (
        "a ranking: the top_n of each governance dimension, beside the period's totals over every row"
    ),
    "GET /v1/admin/metrics/agents/activity": (
        "a ranking: the top_n agents and tools, beside the period's action totals over every row"
    ),
    "GET /v1/admin/llm-runner/catalog/huggingface": (
        "a search of the Hugging Face Hub: the Hub ranks its best `limit` matches and gives no count of every "
        "model matching; the answer says how many it `returned` and claims no total"
    ),
    "GET /v1/admin/deployments/docker/repositories/{namespace}": (
        "a pass-through of one Docker Hub page: `page` and `page_size` are Docker Hub's, and its answer carries "
        "Docker Hub's own `count` and `next`"
    ),
    "GET /v1/admin/deployments/docker/repositories/{namespace}/{repository}/tags": (
        "a pass-through of one Docker Hub page: `page` and `page_size` are Docker Hub's, and its answer carries "
        "Docker Hub's own `count` and `next`"
    ),
}


def _schema(spec: dict, node: dict) -> dict:
    while "$ref" in node:
        node = spec["components"]["schemas"][node["$ref"].rsplit("/", 1)[-1]]
    return node


def _ok_schema(spec: dict, operation: dict) -> dict:
    for code in ("200", "201"):
        content = operation.get("responses", {}).get(code, {}).get("content", {})
        for media in content.values():
            return _schema(spec, media.get("schema", {}))
    return {}


def _integer(spec: dict, prop: dict) -> bool:
    prop = _schema(spec, prop)
    if prop.get("type") == "integer":
        return True
    return any(_schema(spec, p).get("type") == "integer" for p in prop.get("anyOf", []))


def operations(spec: dict) -> Iterable[tuple]:
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if method in METHODS:
                yield f"{method.upper()} {path}", operation


def _total(spec: dict, body: dict) -> str:
    """Where the answer carries an integer total: '' when it does not."""
    props = body.get("properties", {})
    if "total" in props and _integer(spec, props["total"]):
        return "total"
    nested = _schema(spec, props.get("pagination", {})).get("properties", {})
    if "total" in nested and _integer(spec, nested["total"]):
        return "pagination.total"
    return ""


def violations(spec: dict, exceptions: Dict[str, str] = EXCEPTIONS) -> List[str]:
    """Every operation taking a size without a bounded position and a true total.

    The position is ``offset`` (0 or more) or ``page`` (1 or more, with a
    ``page_size``); the size has a minimum and a maximum; the answer is
    declared, and carries an integer ``total`` (top level, or in its
    ``pagination`` object).
    """
    out: List[str] = []
    for key, operation in operations(spec):
        query = {
            p["name"]: p.get("schema", {})
            for p in operation.get("parameters", [])
            if p.get("in") == "query"
        }
        sizes = sorted(SIZE_NAMES & set(query))
        if not sizes or key in exceptions:
            continue
        problems = []
        if "offset" in query:
            if _schema(spec, query["offset"]).get("minimum") != 0:
                problems.append("offset not bounded at 0")
        elif "page" in query:
            if _schema(spec, query["page"]).get("minimum") != 1:
                problems.append("page not bounded at 1")
        else:
            problems.append("no offset")
        for name in sizes:
            size = _schema(spec, query[name])
            if size.get("minimum") is None or size.get("maximum") is None:
                problems.append(f"{name} without a minimum and a maximum")
        body = _ok_schema(spec, operation)
        if not body.get("properties"):
            problems.append("answer undeclared")
        elif not _total(spec, body):
            problems.append("answer has no integer total")
        if problems:
            out.append(f"{key}: {', '.join(problems)}")
    return out


#: Exceptions for operations only the Enterprise composition serves.
ENTERPRISE_ONLY_EXCEPTIONS = frozenset({
    "GET /v1/admin/llm-runner/catalog/huggingface",
    "GET /v1/admin/deployments/docker/repositories/{namespace}",
    "GET /v1/admin/deployments/docker/repositories/{namespace}/{repository}/tags",
})


def stale_exceptions(spec: dict, exceptions: Dict[str, str] = EXCEPTIONS) -> List[str]:
    """Exceptions naming an operation the document does not have."""
    keys = {key for key, _ in operations(spec)}
    return sorted(k for k in exceptions if k not in keys)

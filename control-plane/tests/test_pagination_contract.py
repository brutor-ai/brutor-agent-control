# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The pagination contract of the Admin API (`app/api/v1/pagination.py`).

Every operation of the Community document that declares
`x-brutor-pagination` keeps it: an offset list takes integer `limit`
(1 to `limit_max`) and `offset` (0 or more) and answers `total`, `limit`,
`offset` and its items; a cursor stream takes `limit` and its cursor
parameter and answers its items and the next cursor. The CLI's generator
applies the same rules to the recorded document; this test applies them to
the application, so a route that breaks one fails here first. Plants prove
the checker refuses each break.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest
from fastapi import FastAPI, Query
from pydantic import BaseModel

from app.api.v1.pagination import EXTENSION, OffsetPage, cursor_pagination, offset_pagination
from tests.app_factory import create_community_app

METHODS = ("get", "post", "put", "patch", "delete")


def _resolve(document: dict, schema: Any) -> Any:
    while isinstance(schema, dict) and "$ref" in schema:
        node: Any = document
        for part in schema["$ref"][2:].split("/"):
            node = node[part]
        schema = node
    return schema


def _non_null(document: dict, schema: Any) -> Any:
    schema = _resolve(document, schema)
    for key in ("anyOf", "oneOf"):
        if isinstance(schema, dict) and key in schema:
            rest = [b for b in schema[key] if _resolve(document, b).get("type") != "null"]
            if len(rest) == 1:
                return _non_null(document, rest[0])
    return schema


def _is_integer(document: dict, schema: Any) -> bool:
    return _non_null(document, schema).get("type") == "integer"


def _query(operation: dict, name: str) -> Optional[dict]:
    for p in operation.get("parameters", []):
        if p.get("in") == "query" and p.get("name") == name:
            return p
    return None


def pagination_problems(document: dict) -> List[str]:
    """Every break of the pagination contract in `document`."""
    problems: List[str] = []
    for path, item in document.get("paths", {}).items():
        for method, operation in item.items():
            if method not in METHODS or EXTENSION not in operation:
                continue
            op = f"{method.upper()} {path}"
            declared = operation[EXTENSION]
            style = declared.get("style")
            allowed = {"offset": {"style", "limit_max", "items"}, "cursor": {"style", "limit_max", "items", "cursor", "next"}}
            if style not in allowed:
                problems.append(f"{op}: style {style!r} is neither offset nor cursor")
                continue
            if set(declared) != allowed[style]:
                problems.append(f"{op}: {style} declares exactly {sorted(allowed[style])}, not {sorted(declared)}")
                continue
            if method != "get":
                problems.append(f"{op}: only a GET pages")
            limit_max = declared["limit_max"]
            limit = _query(operation, "limit")
            if limit is None or not _is_integer(document, limit["schema"]):
                problems.append(f"{op}: no integer query parameter `limit`")
            else:
                schema = _non_null(document, limit["schema"])
                if schema.get("maximum") != limit_max:
                    problems.append(f"{op}: `limit` is at most {schema.get('maximum')}, the declaration says {limit_max}")
                if schema.get("minimum") != 1:
                    problems.append(f"{op}: `limit` starts at {schema.get('minimum')}, not 1")
            answer = operation.get("responses", {}).get("200", {}).get("content", {}).get("application/json")
            body = _non_null(document, answer["schema"]) if answer else {}
            properties = body.get("properties", {})
            required = set(body.get("required", []))
            items = properties.get(declared["items"])
            items_schema = _non_null(document, items) if items is not None else {}
            if items is None or items_schema.get("type") not in ("array", "object"):
                problems.append(f"{op}: the answer has no array or map `{declared['items']}`")
            if style == "offset":
                offset = _query(operation, "offset")
                if offset is None or not _is_integer(document, offset["schema"]):
                    problems.append(f"{op}: no integer query parameter `offset`")
                elif _non_null(document, offset["schema"]).get("minimum") != 0:
                    problems.append(f"{op}: `offset` does not start at 0")
                for member in ("total", "limit", "offset"):
                    if member not in properties or not _is_integer(document, properties[member]):
                        problems.append(f"{op}: the answer has no integer `{member}`")
                    elif member not in required:
                        problems.append(f"{op}: the answer's `{member}` is optional")
            else:
                if _query(operation, declared["cursor"]) is None:
                    problems.append(f"{op}: no query parameter `{declared['cursor']}` (the cursor)")
                if declared["next"] not in properties:
                    problems.append(f"{op}: the answer has no `{declared['next']}` (the next cursor)")
    return problems


def test_every_declared_pagination_of_the_community_document_holds() -> None:
    document = create_community_app().openapi()
    declared = [
        f"{m.upper()} {p}" for p, item in document["paths"].items() for m, o in item.items() if m in METHODS and EXTENSION in o
    ]
    assert len(declared) >= 20
    assert pagination_problems(document) == []


def test_the_run_events_stream_is_cursor_paginated() -> None:
    document = create_community_app().openapi()
    declared = document["paths"]["/v1/admin/runs/{run_id}/events"]["get"][EXTENSION]
    assert declared == {"style": "cursor", "limit_max": declared["limit_max"], "items": "events", "cursor": "after_seq", "next": "next_after_seq"}


# -- plants: the checker refuses each break ----------------------------------


class _Item(BaseModel):
    id: str


class _Page(OffsetPage):
    items: List[_Item]


class _Stream(BaseModel):
    items: List[_Item]
    next_after: Optional[int] = None


class _Bare(BaseModel):
    items: List[_Item]
    total: int


def _document(build) -> dict:
    app = FastAPI()
    build(app)
    return app.openapi()


def test_a_correct_offset_and_cursor_declaration_passes() -> None:
    def build(app: FastAPI) -> None:
        @app.get("/items", response_model=_Page, openapi_extra=offset_pagination(items="items", limit_max=100))
        def items(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)) -> Dict[str, Any]:
            return {}

        @app.get(
            "/stream",
            response_model=_Stream,
            openapi_extra=cursor_pagination(items="items", limit_max=100, cursor="after", next="next_after"),
        )
        def stream(limit: int = Query(50, ge=1, le=100), after: Optional[int] = Query(None)) -> Dict[str, Any]:
            return {}

    assert pagination_problems(_document(build)) == []


@pytest.mark.parametrize(
    "plant, expected",
    [
        ("limit_bound", "`limit` is at most 200"),
        ("no_offset", "no integer query parameter `offset`"),
        ("no_total", "the answer has no integer `limit`"),
        ("wrong_items", "no array or map `rows`"),
        ("no_cursor", "no query parameter `after`"),
    ],
)
def test_the_checker_refuses_each_plant(plant: str, expected: str) -> None:
    def build(app: FastAPI) -> None:
        if plant == "limit_bound":

            @app.get("/x", response_model=_Page, openapi_extra=offset_pagination(items="items", limit_max=100))
            def x(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> Dict[str, Any]:
                return {}

        elif plant == "no_offset":

            @app.get("/x", response_model=_Page, openapi_extra=offset_pagination(items="items", limit_max=100))
            def x(limit: int = Query(50, ge=1, le=100)) -> Dict[str, Any]:  # type: ignore[no-redef]
                return {}

        elif plant == "no_total":

            @app.get("/x", response_model=_Bare, openapi_extra=offset_pagination(items="items", limit_max=100))
            def x(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)) -> Dict[str, Any]:  # type: ignore[no-redef]
                return {}

        elif plant == "wrong_items":

            @app.get("/x", response_model=_Page, openapi_extra=offset_pagination(items="rows", limit_max=100))
            def x(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)) -> Dict[str, Any]:  # type: ignore[no-redef]
                return {}

        else:

            @app.get(
                "/x",
                response_model=_Stream,
                openapi_extra=cursor_pagination(items="items", limit_max=100, cursor="after", next="next_after"),
            )
            def x(limit: int = Query(50, ge=1, le=100)) -> Dict[str, Any]:  # type: ignore[no-redef]
                return {}

    problems = pagination_problems(_document(build))
    assert any(expected in p for p in problems), problems


def test_the_helpers_refuse_a_limit_max_below_one() -> None:
    with pytest.raises(ValueError):
        offset_pagination(items="items", limit_max=0)
    with pytest.raises(ValueError):
        cursor_pagination(items="items", limit_max=0, cursor="c", next="n")

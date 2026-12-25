# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Proof that an operation's declared answer carries everything its handler
returns.

A response model strips every member it does not declare, silently. Two
checks, both against the real handler on the real route:

* `served_answers()` records, for each answer FastAPI serialises inside the
  block, what the handler returned and what was served;
  `assert_no_member_lost(raw, served)` fails on any member of the first the
  second lacks (the response model dropped it).
* `undeclared_members(document, schema, value)` lists the members of a JSON
  value its OpenAPI schema does not declare: for an answer the handler sends
  itself (a document it must not alter), where no model filters it, the
  declared schema must still describe every member.
  `assert_answer_declared(app, method, path, value)` takes the schema from
  the application's own document.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, List
from unittest.mock import patch

import fastapi.routing
from fastapi.encoders import jsonable_encoder


@dataclass
class ServedAnswer:
    raw: Any
    served: Any


@contextmanager
def served_answers() -> Iterator[List[ServedAnswer]]:
    records: List[ServedAnswer] = []
    original = fastapi.routing.serialize_response

    async def recording(**kwargs: Any) -> Any:
        served = await original(**kwargs)
        # FastAPI 0.141 serialises straight to JSON bytes (`dump_json`).
        decoded = json.loads(served) if isinstance(served, (str, bytes)) and kwargs.get("dump_json") else served
        records.append(
            ServedAnswer(raw=jsonable_encoder(kwargs.get("response_content")), served=jsonable_encoder(decoded))
        )
        return served

    with patch.object(fastapi.routing, "serialize_response", recording):
        yield records


def lost_members(raw: Any, served: Any, path: str = "$") -> List[str]:
    """Every member path of `raw` that `served` lacks."""
    lost: List[str] = []
    if isinstance(raw, dict):
        if not isinstance(served, dict):
            return [path]
        for key, value in raw.items():
            if key not in served:
                lost.append(f"{path}.{key}")
            else:
                lost.extend(lost_members(value, served[key], f"{path}.{key}"))
    elif isinstance(raw, list):
        if not isinstance(served, list) or len(served) != len(raw):
            return [path]
        for i, (a, b) in enumerate(zip(raw, served)):
            lost.extend(lost_members(a, b, f"{path}[{i}]"))
    return lost


def assert_no_member_lost(raw: Any, served: Any) -> None:
    lost = lost_members(raw, served)
    assert not lost, f"the response model drops what the handler returns: {lost}"


def assert_every_answer_kept(records: List[ServedAnswer]) -> None:
    assert records, "no answer was serialised through a response model"
    for record in records:
        assert_no_member_lost(record.raw, record.served)


def _resolve(document: dict, schema: Any) -> Any:
    seen = 0
    while isinstance(schema, dict) and "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/"), ref
        node: Any = document
        for part in ref[2:].split("/"):
            node = node[part]
        schema = node
        seen += 1
        assert seen < 64, f"a $ref cycle at {ref}"
    return schema


def undeclared_members(document: dict, schema: Any, value: Any, path: str = "$") -> List[str]:
    """Every member path of `value` that `schema` (resolved in `document`)
    does not declare. A branch of `anyOf`/`oneOf`/`allOf` that declares a
    member declares it; a map (`additionalProperties` a schema) declares
    every key."""
    schema = _resolve(document, schema)
    if schema is True or schema == {} or schema is None:
        return []
    if not isinstance(schema, dict):
        return []
    branches = [*schema.get("anyOf", []), *schema.get("oneOf", [])]
    if branches:
        candidates = [undeclared_members(document, b, value, path) for b in branches if _accepts(document, b, value)]
        if not candidates:
            return [f"{path} (no branch accepts a {type(value).__name__})"]
        return min(candidates, key=len)
    if "allOf" in schema:
        merged: dict = {"properties": {}}
        for part in schema["allOf"]:
            part = _resolve(document, part)
            merged["properties"].update(part.get("properties", {}))
            if "additionalProperties" in part:
                merged["additionalProperties"] = part["additionalProperties"]
            if "items" in part:
                merged["items"] = part["items"]
        return undeclared_members(document, merged, value, path)
    out: List[str] = []
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties")
        for key, member in value.items():
            if key in properties:
                out.extend(undeclared_members(document, properties[key], member, f"{path}.{key}"))
            elif isinstance(extra, dict):
                out.extend(undeclared_members(document, extra, member, f"{path}.{key}"))
            elif extra is True and not properties:
                continue
            else:
                out.append(f"{path}.{key}")
    elif isinstance(value, list):
        items = schema.get("items")
        if items is not None:
            for i, item in enumerate(value):
                out.extend(undeclared_members(document, items, item, f"{path}[{i}]"))
    return out


_JSON_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def _accepts(document: dict, schema: Any, value: Any) -> bool:
    schema = _resolve(document, schema)
    if not isinstance(schema, dict) or "type" not in schema:
        return True
    types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
    for t in types:
        if t in ("integer", "number"):
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return True
        elif isinstance(value, _JSON_TYPES.get(t, object)):
            return True
    return False


def answer_schema(app: Any, method: str, path: str, status: str = "200") -> tuple:
    """`(document, schema)` of the JSON answer `status` of `METHOD path` in
    the application's own OpenAPI document."""
    document = app.openapi()
    operation = document["paths"][path][method.lower()]
    content = operation["responses"][status]["content"]
    media = "application/json" if "application/json" in content else next(iter(content))
    return document, content[media]["schema"]


def assert_answer_declared(app: Any, method: str, path: str, value: Any, status: str = "200") -> None:
    document, schema = answer_schema(app, method, path, status)
    missing = undeclared_members(document, schema, jsonable_encoder(value))
    assert not missing, f"{method} {path} answers members its schema does not declare: {missing}"


#: What an administrator is in the installation: in every answer that starts or restores a session.
STANDING = ("installation_has_system_admin", "is_installation_operator")


def assert_says_who_operates(answer: dict, admin_type: str) -> None:
    """A sign-in answer that issued a session says who its administrator is
    in the installation, by the rule the operator's routes are guarded with;
    one that owes a second step issued none, and says nothing."""
    from app.core.admin_user.dependencies import PRINCIPALS, is_installation_operator

    said = {name: answer["admin"][name] for name in STANDING if name in answer["admin"]}
    if answer.get("temp_token") or answer.get("requires_2fa") or answer.get("requires_2fa_enrollment"):
        assert said == {}
    else:
        assert said == {
            "installation_has_system_admin": PRINCIPALS.has_platform_wide(),
            "is_installation_operator": is_installation_operator(admin_type),
        }


def assert_the_restored_session_says_the_same(browser: Any, answer: dict) -> None:
    """What the console asks for on a reload (`GET /v1/admin/session`, then
    `/v1/admin/users/me`) says what the sign-in said."""
    me = browser.get("/v1/admin/users/me")
    session = browser.get("/v1/admin/session")
    assert (me.status_code, session.status_code) == (200, 200), (me.text, session.text)
    assert {name: me.json()[name] for name in STANDING} == {name: answer["admin"][name] for name in STANDING}
    assert session.json()["is_installation_operator"] is answer["admin"]["is_installation_operator"]

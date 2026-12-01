# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A JSON body holding a number JSON has not is refused with 422, never 500.

Python's parser reads `NaN`, `Infinity` and `-Infinity`, and reads `1e999` as
an infinity. A model that refused one (`allow_inf_nan=False`) put it in the
error's `input`, and the answer could not be written: 500. A model that
accepted one carried it on. `app/core/validation_errors.py` refuses such a
body on every route whose body the framework reads as JSON, with the
framework's own refusal of a body that is not JSON, and writes any
non-finite number left in a refusal as text. The refusal is the one of
`tests/test_validation_error_values.py`: where (`loc`) and what (`type`), and
no value sent (`input` is `[redacted]`).

The guard: every operation of the edition's OpenAPI document with a JSON
request body is sent one holding NaN, as a signed-in administrator, and
answers that refusal.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

import pytest
from fastapi import Depends, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from app.core import validation_errors
from app.core.validation_errors import (
    NON_FINITE_MESSAGE, OUT_OF_RANGE_MESSAGE, REDACTED, NonFiniteNumberGuard, json_safe,
)
from tests.admin_endpoint_harness import build_admin_harness
from tests.app_factory import COMMUNITY, edition_under_test
from tests.test_validation_error_secrets import PROTOCOL_BODIES, REAL_APP, DOCUMENT, _url

JSON = {"content-type": "application/json"}


def _json_operations() -> List[Tuple[str, str]]:
    found = []
    for path, item in sorted(DOCUMENT["paths"].items()):
        if path.startswith(PROTOCOL_BODIES):
            continue
        for method, op in sorted(item.items()):
            if isinstance(op, dict) and "application/json" in (op.get("requestBody") or {}).get("content", {}):
                found.append((method.upper(), path))
    return found


OPERATIONS = _json_operations()


def _refusal(position: int, why: str = NON_FINITE_MESSAGE) -> Dict[str, Any]:
    return {"detail": [{
        "type": "json_invalid", "loc": ["body", position], "msg": "JSON decode error",
        "input": REDACTED, "ctx": {"error": why},
    }]}


@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([], logger_name="validation-error-non-finite")
    harness.app.router.routes.extend(REAL_APP.router.routes)
    # What answers an exception is the application's, as `create_app`
    # installed it; the guard sits in the stack as `create_app` places it.
    harness.app.exception_handlers.update(REAL_APP.exception_handlers)
    harness.app.add_middleware(NonFiniteNumberGuard)
    REAL_APP.dependency_overrides = harness.app.dependency_overrides
    yield harness
    harness.close()


def test_create_app_installs_the_guard():
    stack = [m.cls for m in REAL_APP.user_middleware]  # outermost first
    # Inside every BaseHTTPMiddleware, next to the innermost one: the body is
    # read in the route's own task.
    assert stack.count(NonFiniteNumberGuard) == 1 and stack[-2] is NonFiniteNumberGuard


def test_the_guard_inside_a_base_http_middleware_refuses_and_passes():
    """As in the application's stack: BaseHTTPMiddlewares outside the guard."""
    from starlette.middleware.base import BaseHTTPMiddleware

    class _Outer(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            response = await call_next(request)
            response.headers["x-outer"] = "1"
            return response

    app = FastAPI()

    @app.post("/free")
    def free(body: _Free):
        return {"value": body.value}

    validation_errors.install(app)
    app.add_middleware(NonFiniteNumberGuard)
    app.add_middleware(_Outer)
    client = TestClient(app, raise_server_exceptions=False)
    r = client.post("/free", content=b'{"value": NaN}', headers=JSON)
    assert r.status_code == 422 and r.json() == _refusal(10) and r.headers["x-outer"] == "1"
    big = {"value": ["x" * 1000] * 200}  # a body sent in more than one chunk is handed on whole
    assert client.post("/free", json=big).json() == big


def test_the_walk_found_the_operations():
    assert len(OPERATIONS) >= 200, len(OPERATIONS)
    assert ("POST", "/v1/admin/users/tenant/login") in OPERATIONS


#: Routes that read their body themselves and refuse one that is not JSON
#: with their own coded refusal: (status, code).
OWN_REFUSAL = {
    # Enterprise: the discovery collectors' ingest.
    ("POST", "/v1/discovery/events"): (400, "discovery_invalid_json"),
    ("POST", "/v1/discovery/agent-events"): (400, "discovery_invalid_json"),
}


@pytest.mark.parametrize("method,path", OPERATIONS, ids=[f"{m} {p}" for m, p in OPERATIONS])
def test_every_json_body_with_nan_is_refused(h, method, path):
    client = TestClient(h.app, raise_server_exceptions=False)
    r = client.request(method, _url(path), content=b'{"value": NaN}', headers={**h.headers("t1"), **JSON})
    status, code = OWN_REFUSAL.get((method, path), (422, None))
    assert r.status_code == status, f"{method} {path}: {r.status_code} {r.text[:300]}"
    if code is not None:
        assert r.json()["detail"]["code"] == code
    else:
        assert r.json() == _refusal(10)


def test_the_routes_with_their_own_refusal_have_a_json_body():
    """Each is walked in the edition that has it: the list names no route
    that is gone."""
    present = [op for op in OWN_REFUSAL if op in OPERATIONS]
    assert present == ([] if edition_under_test() == COMMUNITY else list(OWN_REFUSAL))


LOGIN = "/v1/admin/users/tenant/login"


@pytest.mark.parametrize("body,position,why", [
    ('{"username": NaN}', 13, NON_FINITE_MESSAGE),
    ('{"username": Infinity}', 13, NON_FINITE_MESSAGE),
    ('{"username": -Infinity}', 13, NON_FINITE_MESSAGE),
    ('{"username": "a", "x": [1, {"y": 1e999}]}', 33, OUT_OF_RANGE_MESSAGE),
    ('{"username": "a", "x": -1.5E400}', 23, OUT_OF_RANGE_MESSAGE),
    ('{"username": "a", "x": ' + "9" * 400 + ".5}", 23, OUT_OF_RANGE_MESSAGE),
    ('{"n": "NaN \\" Infinity", "username": NaN}', 37, NON_FINITE_MESSAGE),
])
def test_each_number_json_has_not_is_refused_where_it_is(h, body, position, why):
    r = h.client.post(LOGIN, content=body.encode(), headers=JSON)
    assert r.status_code == 422, r.text
    assert r.json() == _refusal(position, why)


def test_a_body_without_a_content_type_is_refused_as_the_framework_refuses_it(h):
    """The framework does not read a body without a content type as JSON
    (strict content type): neither does the guard."""
    r = h.client.post(LOGIN, content=b'{"username": NaN}', headers={"content-type": ""})
    assert r.status_code == 422, r.text
    assert r.json()["detail"][0]["type"] == "model_attributes_type"


def test_a_json_subtype_is_read_as_json_and_refused(h):
    r = h.client.post(LOGIN, content=b'{"username": NaN}', headers={"content-type": "application/merge-patch+json"})
    assert r.status_code == 422, r.text
    assert r.json() == _refusal(13)


def test_a_body_sent_in_utf16_is_read_as_the_framework_reads_it(h):
    r = h.client.post(LOGIN, content='{"username": NaN}'.encode("utf-16"), headers=JSON)
    assert r.status_code == 422, r.text
    assert r.json() == _refusal(13)


def test_a_route_that_reads_its_body_itself_refuses_nan_as_not_json():
    from app.core.validation_errors import loads

    with pytest.raises(json.JSONDecodeError) as raised:
        loads(b'{"a": [NaN]}')
    assert raised.value.pos == 7 and raised.value.msg == NON_FINITE_MESSAGE
    with pytest.raises(ValueError):
        loads('{"a": 1e400}')
    assert loads(b'{"a": "NaN", "b": 1e300}') == {"a": "NaN", "b": 1e300}
    pairs = []
    assert loads(b'{"a": 1}', object_pairs_hook=lambda p: pairs.append(p) or dict(p)) == {"a": 1}
    assert pairs == [[("a", 1)]]


def test_nan_as_text_and_large_finite_numbers_are_not_refused(h):
    r = h.client.post(LOGIN, json={"username": "NaN", "x": 1e308, "y": "Infinity 1e999"})
    # Not a refusal of the body: the sign-in is carried out (and fails).
    assert r.status_code != 422 or r.json()["detail"][0]["type"] != "json_invalid", r.text


def test_a_body_that_is_not_json_is_refused_as_before(h):
    r = h.client.post(LOGIN, content=b'{"username": nope}', headers=JSON)
    assert r.status_code == 422
    assert r.json() == {"detail": [{
        "type": "json_invalid", "loc": ["body", 13], "msg": "JSON decode error",
        "input": REDACTED, "ctx": {"error": "Expecting value"},
    }]}


def test_a_secret_next_to_the_number_is_not_echoed(h):
    r = h.client.post(LOGIN, content=b'{"password": "A-long-enough-password-1!", "username": NaN}', headers=JSON)
    assert r.status_code == 422
    assert "A-long-enough-password-1!" not in r.text


# ---------------------------------------------------------------------------
# The two layers on their own
# ---------------------------------------------------------------------------


class _Rate(BaseModel):
    rps: float = Field(..., gt=0, allow_inf_nan=False)


class _Free(BaseModel):
    value: Any = None


def _app(*, guard: bool) -> TestClient:
    app = FastAPI()

    @app.post("/rate")
    def rate(body: _Rate):
        return {"rps": body.rps}

    @app.post("/free")
    def free(body: _Free):
        return {"value": body.value}

    def _raises() -> None:
        raise RequestValidationError([{
            "type": "less_than", "loc": ("query", "limit"), "msg": "too large",
            "input": float("nan"), "ctx": {"lt": float("inf"), "ge": float("-inf")},
        }])

    @app.get("/raises", dependencies=[Depends(_raises)])
    def raises():
        return {}

    if guard:
        validation_errors.install(app)
        app.add_middleware(NonFiniteNumberGuard)
    else:
        app.add_exception_handler(RequestValidationError, validation_errors.request_validation_error_handler)
    return TestClient(app, raise_server_exceptions=False)


def test_without_the_guard_the_refusal_of_a_model_is_still_written():
    """The handler alone: the model refuses NaN, and the answer is written
    (the value sent is withheld as any other)."""
    r = _app(guard=False).post("/rate", content=b'{"rps": NaN}', headers=JSON)
    assert r.status_code == 422, r.text
    (error,) = r.json()["detail"]
    assert error["loc"] == ["body", "rps"] and error["input"] == REDACTED


def test_a_non_finite_number_anywhere_in_a_refusal_is_written_as_text():
    r = _app(guard=False).get("/raises")
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == [{
        "type": "less_than", "loc": ["query", "limit"], "msg": "too large",
        "input": REDACTED, "ctx": {"lt": "Infinity", "ge": "-Infinity"},
    }]


def test_with_the_guard_a_model_that_accepts_anything_never_sees_nan():
    client = _app(guard=True)
    r = client.post("/free", content=b'{"value": [Infinity]}', headers=JSON)
    assert r.status_code == 422, r.text
    assert r.json() == _refusal(11)
    assert client.post("/free", json={"value": [1.5, "NaN"]}).json() == {"value": [1.5, "NaN"]}
    assert client.post("/rate", content=b'{"rps": NaN}', headers=JSON).json() == _refusal(8)


def test_a_route_without_a_json_body_is_not_touched():
    client = _app(guard=True)
    r = client.request("GET", "/raises", content=b'{"x": NaN}', headers=JSON)
    assert r.status_code == 422 and r.json()["detail"][0]["type"] == "less_than"


@pytest.mark.parametrize("value,text", [
    (float("nan"), "NaN"), (float("inf"), "Infinity"), (float("-inf"), "-Infinity"), (1.5, 1.5),
])
def test_json_safe(value, text):
    assert json_safe({"a": [value, (value,)]}) == {"a": [text, [text]]}
    assert json.dumps(json_safe(value), allow_nan=False)

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A float is a finite number however it is written: the text `"nan"`,
`"inf"`, `"Infinity"` (any case, any sign) or `"1e999"` is refused as the
bare token is.

A float field in lax mode reads such text as a non-finite float, and so does a
float query parameter; `NonFiniteNumberGuard` refuses only the bare JSON
tokens. Every model of both editions is a `BrutorModel`
(`app/core/model_base.py`, `allow_inf_nan=False`) and every float parameter
says `allow_inf_nan=False` in its `Query`. The refusal is the framework's `finite_number`, at the field
(`loc`), with no value sent (`input` is `[redacted]`), as every 422 is
(`tests/test_validation_error_values.py`).

`tests/test_non_finite_request_models.py` holds it for every model and route;
this file sends the text, in every form, to real models of both editions and
to real routes.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any, Dict, List, Optional, Union

import pytest
from fastapi.testclient import TestClient
from pydantic import ConfigDict, Field, ValidationError

from app.core.validation_errors import REDACTED
from tests.admin_endpoint_harness import build_admin_harness
from tests.app_factory import COMMUNITY, edition_under_test
from tests.test_validation_error_secrets import REAL_APP

#: Every text pydantic's float parser reads as a non-finite number.
NON_FINITE_TEXT = [
    "nan", "NaN", "NAN", "-nan", "+nan",
    "inf", "INF", "Inf", "-inf", "+inf",
    "infinity", "Infinity", "INFINITY", "-Infinity", "+Infinity", "iNfInItY",
    "1e999", "-1e999", "1E400", " inf", "nan ",
]

#: The same as numbers handed to a model in Python (a route that validates
#: what it decoded itself).
NON_FINITE_NUMBERS = [math.nan, math.inf, -math.inf, float("1e999")]


def _finite_refusal(exc: ValidationError, loc: tuple) -> None:
    errors = exc.errors(include_url=False)
    assert [(e["type"], e["loc"]) for e in errors] == [("finite_number", loc)], errors


# ---------------------------------------------------------------------------
# The shared base
# ---------------------------------------------------------------------------

def _base():
    from app.core.model_base import BrutorModel

    return BrutorModel


def _models():
    BrutorModel = _base()

    class Inner(BrutorModel):
        weight: Optional[float] = None

    class Outer(BrutorModel):
        # A model's own configuration adds to the base's, never replaces it.
        model_config = ConfigDict(extra="forbid", strict=False)

        rate: float = 0
        maybe: Optional[float] = None
        items: List[float] = []
        by_name: Dict[str, float] = {}
        inner: Optional[Inner] = None
        inners: List[Inner] = []
        text_or_number: Union[str, float] = ""
        number_or_text: Union[float, str] = ""
        bounded: float = Field(0, ge=0)
        price: Decimal = Decimal(0)

    class Child(Outer):
        more: float = 0

    return Outer, Child


def test_the_base_refuses_non_finite_numbers():
    assert _base().model_config.get("allow_inf_nan") is False


@pytest.mark.parametrize("text", NON_FINITE_TEXT)
@pytest.mark.parametrize("field", ["rate", "maybe", "bounded", "price"])
def test_text_in_a_float_or_decimal_field_is_refused(text, field):
    if field == "price" and "e" in text.lower() and "n" not in text.lower():
        # A Decimal holds 1e999 exactly: a finite number, not this refusal.
        return
    Outer, _ = _models()
    with pytest.raises(ValidationError) as caught:
        Outer.model_validate_json(json.dumps({field: text}))
    _finite_refusal(caught.value, (field,))


@pytest.mark.parametrize("text", NON_FINITE_TEXT)
def test_text_in_a_list_a_dict_or_a_nested_model_is_refused_where_it_is(text):
    Outer, _ = _models()
    cases = [
        ({"items": [1.5, text]}, ("items", 1)),
        ({"by_name": {"a": 1, "b": text}}, ("by_name", "b")),
        ({"inner": {"weight": text}}, ("inner", "weight")),
        ({"inners": [{"weight": 1}, {"weight": text}]}, ("inners", 1, "weight")),
    ]
    for body, loc in cases:
        with pytest.raises(ValidationError) as caught:
            Outer.model_validate_json(json.dumps(body))
        _finite_refusal(caught.value, loc)


@pytest.mark.parametrize("text", NON_FINITE_TEXT)
def test_a_subclass_with_its_own_configuration_still_refuses(text):
    _, Child = _models()
    assert Child.model_config.get("extra") == "forbid"
    with pytest.raises(ValidationError) as caught:
        Child.model_validate_json(json.dumps({"more": text}))
    _finite_refusal(caught.value, ("more",))


@pytest.mark.parametrize("number", NON_FINITE_NUMBERS)
def test_a_non_finite_python_float_is_refused(number):
    Outer, _ = _models()
    for body, loc in (({"rate": number}, ("rate",)), ({"items": [number]}, ("items", 0)),
                      ({"inner": {"weight": number}}, ("inner", "weight"))):
        with pytest.raises(ValidationError) as caught:
            Outer.model_validate(body)
        _finite_refusal(caught.value, loc)


def test_a_union_with_text_keeps_the_text_as_text():
    Outer, _ = _models()
    m = Outer.model_validate_json('{"text_or_number": "nan", "number_or_text": "inf"}')
    # Text, as written, never a float: nothing non-finite was read.
    assert m.text_or_number == "nan" and m.number_or_text == "inf"
    assert Outer.model_validate_json('{"number_or_text": 2.5}').number_or_text == 2.5


@pytest.mark.parametrize("text", ["NaN", "sNaN", "-Infinity", "inf"])
def test_a_decimal_refuses_nan_and_infinity(text):
    Outer, _ = _models()
    with pytest.raises(ValidationError) as caught:
        Outer.model_validate_json(json.dumps({"price": text}))
    _finite_refusal(caught.value, ("price",))


@pytest.mark.parametrize("value", ["1.5", "-2", "1e308", "0", "-0.0", 1e308, 5e-324])
def test_finite_numbers_written_either_way_are_read(value):
    Outer, _ = _models()
    assert math.isfinite(Outer.model_validate_json(json.dumps({"rate": value})).rate)


# ---------------------------------------------------------------------------
# Real models of each edition
# ---------------------------------------------------------------------------

REAL_MODELS = [
    ("app.api.v1.models.admin.audit_log_query", "AuditLogSearchRequest", {"hours_ago": "{x}"}, ("hours_ago",)),
    ("app.api.v1.models.admin.guardrail", "GuardrailBuiltinConfig", {"pii_threshold": "{x}"}, ("pii_threshold",)),
    ("app.services.ai_system_composition", "DependencyAssumptions",
     {"expected_availability_pct": "{x}"}, ("expected_availability_pct",)),
]
ENTERPRISE_MODELS = [
    ("brutor_enterprise.deployment.models.docker_deploy", "ContainerDeployRequest", {"cpu_limit": "{x}"}, ("cpu_limit",)),
]


def _load(module: str, name: str):
    import importlib

    return getattr(importlib.import_module(module), name)


def _refused(model, body: Dict[str, Any], text: str, loc: tuple) -> None:
    # As text: refused as not finite (a strict field refuses text as text).
    with pytest.raises(ValidationError) as caught:
        model.model_validate_json(json.dumps(body).replace("{x}", text))
    assert {(e["type"], e["loc"]) for e in caught.value.errors()} & {
        ("finite_number", loc), ("float_type", loc)}, caught.value.errors()
    # As the number a route decoded itself: refused as not finite, before
    # any bound (a bound lets an infinity past on its open side).
    number = float(text)
    with pytest.raises(ValidationError) as caught:
        model.model_validate(json.loads(json.dumps(body).replace('"{x}"', "0")) | {loc[0]: number})
    assert ("finite_number", loc) in [(e["type"], e["loc"]) for e in caught.value.errors()], caught.value.errors()


@pytest.mark.parametrize("text", ["nan", "-Infinity", "+inf", "1e999"])
@pytest.mark.parametrize("module,name,body,loc", REAL_MODELS, ids=[c[1] for c in REAL_MODELS])
def test_a_community_model_refuses_the_text(module, name, body, loc, text):
    _refused(_load(module, name), body, text, loc)


@pytest.mark.skipif(edition_under_test() == COMMUNITY, reason="an Enterprise model")
@pytest.mark.parametrize("text", ["nan", "-Infinity", "+inf", "1e999"])
@pytest.mark.parametrize("module,name,body,loc", ENTERPRISE_MODELS, ids=[c[1] for c in ENTERPRISE_MODELS])
def test_an_enterprise_model_refuses_the_text(module, name, body, loc, text):
    _refused(_load(module, name), body, text, loc)


def test_every_product_model_is_on_the_base():
    from tests.test_non_finite_request_models import product_models

    BrutorModel = _base()
    off = sorted(f"{m.__module__}.{m.__qualname__}" for m in product_models()
                 if not issubclass(m, BrutorModel) and m is not BrutorModel)
    assert not off, "\n".join(off)


# ---------------------------------------------------------------------------
# Real routes: the refusal is the one every 422 is
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def h():
    harness = build_admin_harness([], logger_name="non-finite-number-text")
    harness.app.router.routes.extend(REAL_APP.router.routes)
    harness.app.exception_handlers.update(REAL_APP.exception_handlers)
    REAL_APP.dependency_overrides = harness.app.dependency_overrides
    yield harness
    harness.close()


def _only_finite_refusal(r, loc: List[Any]) -> None:
    assert r.status_code == 422, r.text[:300]
    detail = r.json()["detail"]
    assert [(d["type"], d["loc"], d["input"]) for d in detail] == [("finite_number", loc, REDACTED)], detail


@pytest.mark.parametrize("text", ["nan", "Infinity", "-inf", "1e999"])
def test_a_body_field_holding_the_text_is_refused(h, text):
    client = TestClient(h.app, raise_server_exceptions=False)
    r = client.post("/v1/admin/users/audit-logs/search", json={"hours_ago": text}, headers=h.headers("t1"))
    _only_finite_refusal(r, ["body", "hours_ago"])
    assert text not in r.text


@pytest.mark.parametrize("text", ["nan", "Infinity", "-inf", "1e999"])
def test_a_query_parameter_holding_the_text_is_refused(h, text):
    client = TestClient(h.app, raise_server_exceptions=False)
    r = client.get("/v1/admin/users/audit-logs/export", params={"hours_ago": text}, headers=h.headers("t1"))
    _only_finite_refusal(r, ["query", "hours_ago"])
    r = client.get("/v1/admin/llms/search/quick", params={"q": "x", "max_cost": text}, headers=h.headers("t1"))
    _only_finite_refusal(r, ["query", "max_cost"])

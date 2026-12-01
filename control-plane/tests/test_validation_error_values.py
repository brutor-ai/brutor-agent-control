# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A request that fails validation is refused without repeating ANY value it
sent, a secret or not: the answer (422) keeps each error's location (`loc`)
and kind (`type`); its `input` is `[redacted]`, and every value the request
submitted (body, query string, path, headers, cookies) is cut out of its
`msg` and `ctx`. As in the core gateway and the Portal.

One exception: a value that EXACTLY equals a member of the closed vocabulary
(`Enum`, `Literal`, `OneOf`) of the field it was sent in, and of the failing
field, is a word of the published schema and stays. A near miss, a value of a
free-text field (even one equal to a member elsewhere) and a member of a
field outside the failing one are cut as before.

Held three ways:

  * the mechanism (`app/core/validation_errors.py`), error by error;
  * an application of every kind of parameter, through the framework;
  * two guards: a walk of every operation of the edition under test, sending
    a marker in every member of the body and every parameter that can be
    refused, after which no 422 may carry a marker, and then a member, a near
    miss of a member and a member sent as free text, after which no 422 may
    carry the near miss or the free text; and a reading of the source of
    both editions, after which nothing reads a validation error but the one
    mechanism, and that with the type it validated. Each guard is shown to
    catch a plant.
"""

from __future__ import annotations

import ast
import enum
import itertools
import json
import re
import uuid
from pathlib import Path
from typing import Annotated, Any, Callable, Dict, Iterator, List, Literal, Optional, Tuple, Union

import pytest
from fastapi import Cookie, FastAPI, Header, Query
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from app.core import validation_errors
from app.core.validation_errors import (
    GENERIC_MESSAGE, REDACTED, OneOf, Submission, cut, problems, sanitize_errors,
)
from tests.test_validation_error_secrets import DOCUMENT, _send, h  # noqa: F401 — `h` is a fixture

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# The mechanism
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["ab", "a-longer-value", 0, 98765, 3.5, ["x", 1], {"k": "v"}, None, True])
def test_every_input_is_redacted(value):
    (out,) = sanitize_errors([{"type": "string_type", "loc": ["body", "name"], "msg": "m", "input": value}])
    assert out == {"type": "string_type", "loc": ["body", "name"], "msg": "m", "input": REDACTED}


def test_location_and_type_stay():
    errors = [{"type": "int_parsing", "loc": ["query", "limit"], "msg": "Input should be a valid integer",
               "input": "lots"}]
    (out,) = sanitize_errors(errors)
    assert out["loc"] == ["query", "limit"] and out["type"] == "int_parsing"
    assert out["msg"] == "Input should be a valid integer"


def test_a_number_is_cut_from_the_message_and_the_context():
    errors = [{"type": "value_error", "loc": ["body", "port"], "msg": "Value error, 98765 is not a port",
               "input": 98765, "ctx": {"error": "98765 is not a port", "given": 98765, "limit": 65535}}]
    (out,) = sanitize_errors(errors)
    assert "98765" not in json.dumps(out)
    assert out["msg"] == f"Value error, {REDACTED} is not a port"
    assert out["ctx"] == {"error": f"{REDACTED} is not a port", "given": REDACTED, "limit": 65535}


def test_an_enum_value_the_message_quotes_is_cut_and_the_choices_stay():
    errors = [
        {"type": "enum", "loc": ["body", "colour"], "msg": "Input should be 'red' or 'blue'", "input": "mauve",
         "ctx": {"expected": "'red' or 'blue'"}},
        {"type": "value_error", "loc": ["body", "shade"], "msg": "Value error, unknown shade 'ox'", "input": "ox"},
        {"type": "value_error", "loc": ["body", "tone"], "msg": 'Value error, unknown tone "pk" or `pk`',
         "input": "pk"},
    ]
    out = sanitize_errors(errors)
    assert out[0]["msg"] == "Input should be 'red' or 'blue'" and out[0]["ctx"] == {"expected": "'red' or 'blue'"}
    assert out[1]["msg"] == f"Value error, unknown shade {REDACTED}"
    assert out[2]["msg"] == f"Value error, unknown tone {REDACTED} or {REDACTED}"


def test_a_value_in_the_context_is_cut_at_any_depth():
    errors = [{"type": "custom_refusal", "loc": ["body", "items", 0, "id"], "msg": "Refused.",
               "input": "MARK-ctx-1", "ctx": {"given": "MARK-ctx-1", "near": ["see MARK-ctx-1"], "max": 3}}]
    (out,) = sanitize_errors(errors)
    assert "MARK-ctx-1" not in json.dumps(out)
    assert out["ctx"] == {"given": REDACTED, "near": [f"see {REDACTED}"], "max": 3}


def test_a_value_of_another_member_is_cut_too():
    """A model's own check may quote a member that is not where the error is."""
    errors = [{"type": "value_error", "loc": ["body", "end"], "msg": "Value error, end is before week-47-start",
               "input": "week-12-end"}]
    (out,) = sanitize_errors(errors, [{"start": "week-47-start", "end": "week-12-end"}])
    assert out["msg"] == f"Value error, end is before {REDACTED}"


def test_a_value_sent_outside_the_body_is_cut():
    errors = [{"type": "value_error", "loc": ["body"], "msg": "Value error, tenant acme-prod-7 is closed",
               "input": {}}]
    (out,) = sanitize_errors(errors, [{"x-tenant": "acme-prod-7"}])
    assert "acme-prod-7" not in out["msg"]


def test_a_body_sent_as_text_is_cut_member_by_member():
    errors = [{"type": "value_error", "loc": ["body"], "msg": "Value error, hunter-pass-9 refused", "input": "x"}]
    (out,) = sanitize_errors(errors, ['{"pw": "hunter-pass-9"}'])
    assert "hunter-pass-9" not in out["msg"]


def test_a_short_value_as_a_word_of_a_validators_sentence_replaces_it():
    errors = [{"type": "value_error", "loc": ["body", "n"], "msg": "Value error, 12 is too small", "input": 12,
               "ctx": {"error": "12 is too small"}}]
    (out,) = sanitize_errors(errors)
    assert out["msg"] == GENERIC_MESSAGE and out["ctx"] == {"error": REDACTED}


def test_a_short_value_in_the_libraries_own_sentence_is_left_alone():
    errors = [{"type": "string_too_short", "loc": ["body", "name"],
               "msg": "String should have at least 3 characters", "input": "at", "ctx": {"min_length": 3}}]
    (out,) = sanitize_errors(errors)
    assert out["msg"] == "String should have at least 3 characters" and out["ctx"] == {"min_length": 3}


def test_cut_merges_overlaps():
    assert cut("x secret-value y `ab` z ab 'ab' 12", ["secret-value", "value y", "ab"]) == (
        f"x {REDACTED} {REDACTED} z ab {REDACTED} 12"
    )


class _Window(BaseModel):
    start: str
    end: str

    @model_validator(mode="after")
    def _ordered(self):
        if self.end < self.start:
            raise ValueError(f"end {self.end} is before start {self.start}")
        return self


def test_problems_sanitizes_an_exception_against_what_it_was_given():
    sent = {"start": "slot-b-0505", "end": "slot-a-0404"}
    with pytest.raises(ValidationError) as caught:
        _Window.model_validate(sent)
    (out,) = problems(caught.value, sent, _Window)
    assert "slot-b-0505" not in json.dumps(out) and "slot-a-0404" not in json.dumps(out)
    assert out["input"] == REDACTED and out["type"] == "value_error"
    assert "url" not in out


# ---------------------------------------------------------------------------
# The words of a closed vocabulary stay; nothing else does
# ---------------------------------------------------------------------------


class Tier(str, enum.Enum):
    gold = "gold-tier"
    lead = "lead-tier"


SEVERITIES = ("deny", "warn", "approval_required")


class _Rule(BaseModel):
    """A model whose own check quotes what it holds: a member of each kind of
    closed vocabulary, and a free-text field beside them."""
    mode: Literal["strict-mode", "loose-mode", 7]
    tier: Tier
    severity: Annotated[str, OneOf(SEVERITIES, "severity")] = "deny"
    note: str = ""
    extra: Dict[str, Any] = {}

    @model_validator(mode="after")
    def _quote(self):
        raise ValueError(
            f"mode {self.mode!r} tier {self.tier.value} severity {self.severity} "
            f"note {self.note} extra {self.extra}"
        )


def _rule_problem(sent: dict) -> dict:
    with pytest.raises(ValidationError) as caught:
        _Rule.model_validate(sent)
    (out,) = problems(caught.value, sent, _Rule)
    return out


def test_a_member_of_a_closed_vocabulary_stays():
    out = _rule_problem({"mode": "strict-mode", "tier": "gold-tier", "severity": "warn", "note": "free-text-NT1"})
    assert out["msg"] == (
        "Value error, mode 'strict-mode' tier gold-tier severity warn note [redacted] extra {}"
    ), out["msg"]
    assert out["input"] == REDACTED  # the whole body: not a member
    # A number member, as a number.
    out = _rule_problem({"mode": 7, "tier": "lead-tier", "note": "nt-2"})
    assert "mode 7 tier lead-tier severity deny" in out["msg"], out["msg"]


@pytest.mark.parametrize("near", [
    "Strict-mode", "STRICT-MODE", " strict-mode", "strict-mode ", "strict-mod", "strict-mode-x",
    "strict‐mode", "strіct-mode", "strict-mode​",
])
def test_a_near_miss_of_a_member_is_cut(near):
    """Another case, a space, a prefix or a longer value, a lookalike letter:
    not a member, so cut, from the message and the input."""
    sent = {"mode": near, "tier": "gold-tier", "note": f"the note says {near}"}
    with pytest.raises(ValidationError) as caught:
        _Rule.model_validate(sent)
    out = problems(caught.value, sent, _Rule)
    assert near not in json.dumps(out, ensure_ascii=False), out
    assert all(e["input"] == REDACTED for e in out)


def test_a_number_for_a_string_member_and_a_string_for_a_number_member_are_not_members():
    class Coded(BaseModel):
        code: Literal["1234", 5678]
        other: Literal["x"] = "x"

        @model_validator(mode="before")
        @classmethod
        def _quote(cls, data):
            raise ValueError(f"code {data.get('code')} is refused")

    for value in (1234, "5678", 1234.0):
        sent = {"code": value}
        with pytest.raises(ValidationError) as caught:
            Coded.model_validate(sent)
        (out,) = problems(caught.value, sent, Coded)
        assert str(value) not in out["msg"], (value, out)
    sent = {"code": "1234"}
    with pytest.raises(ValidationError) as caught:
        Coded.model_validate(sent)
    assert problems(caught.value, sent, Coded)[0]["msg"] == "Value error, code 1234 is refused"


@pytest.mark.parametrize("where", ["note", "extra", "unknown_member"])
def test_a_member_sent_as_free_text_is_cut_everywhere(where):
    """A member's word sent in a free-text field (a text, a free mapping, a
    member the model does not declare) is cut, even where the same word is a
    member in its own closed field."""
    sent = {"mode": "strict-mode", "tier": "gold-tier", "severity": "approval_required"}
    sent[where] = {"k": "gold-tier"} if where == "extra" else "gold-tier"
    out = _rule_problem(sent)
    assert "gold-tier" not in json.dumps(out), out
    assert "mode 'strict-mode'" in out["msg"] and "severity approval_required" in out["msg"]


def test_a_member_sent_outside_the_body_is_free_text():
    sent = {"mode": "strict-mode", "tier": "gold-tier"}
    with pytest.raises(ValidationError) as caught:
        _Rule.model_validate(sent)
    errors = json.loads(json.dumps(caught.value.errors(include_url=False), default=str))
    (out,) = sanitize_errors(errors, [{"x-header": "strict-mode"}], Submission().typed(_Rule, sent))
    assert "strict-mode" not in out["msg"] and "gold-tier" in out["msg"]


def test_a_member_of_another_field_than_the_failing_one_is_cut():
    """The failing field's vocabulary: a member sent elsewhere is cut from a
    refusal of a field it is not under."""
    class Pair(BaseModel):
        first: Literal["alpha-one", "beta-two"]
        second: str

        @field_validator("second")
        @classmethod
        def _quote(cls, v):
            raise ValueError(f"second refused (first was alpha-one, beta-two) {v}")

    sent = {"first": "alpha-one", "second": "s-value-9"}
    with pytest.raises(ValidationError) as caught:
        Pair.model_validate(sent)
    (out,) = problems(caught.value, sent, Pair)
    assert out["loc"] == ["second"]
    assert "alpha-one" not in out["msg"] and "s-value-9" not in out["msg"], out["msg"]
    assert "beta-two" in out["msg"]  # never sent: the validator's own word


def test_an_input_that_is_a_member_where_it_failed_stays_and_nothing_else_does():
    class Picked(BaseModel):
        pick: Literal["one-pick", "two-pick"]
        free: str = ""

        @field_validator("pick")
        @classmethod
        def _not_two(cls, v):
            if v == "two-pick":
                raise ValueError(f"{v} is not available")
            return v

    sent = {"pick": "two-pick"}
    with pytest.raises(ValidationError) as caught:
        Picked.model_validate(sent)
    (out,) = problems(caught.value, sent, Picked)
    assert out["input"] == "two-pick" and out["msg"] == "Value error, two-pick is not available"
    sent = {"pick": "two-pick", "free": "two-pick"}
    with pytest.raises(ValidationError) as caught:
        Picked.model_validate(sent)
    (out,) = problems(caught.value, sent, Picked)
    assert out["input"] == REDACTED and "two-pick" not in out["msg"]


def test_a_value_a_validator_made_is_free_text():
    """An error whose input is not what was sent at its location (a value a
    `before` validator rewrote) proves nothing: its values are cut."""
    class Folded(BaseModel):
        level: Literal["low-level", "high-level"]
        label: str = ""

        @field_validator("label", mode="before")
        @classmethod
        def _fold(cls, v):
            return "low-level" if v == "LOW-LEVEL-free" else v

        @field_validator("label")
        @classmethod
        def _quote(cls, v):
            raise ValueError(f"{v} refused")

    sent = {"level": "low-level", "label": "LOW-LEVEL-free"}
    with pytest.raises(ValidationError) as caught:
        Folded.model_validate(sent)
    (out,) = problems(caught.value, sent, Folded)
    assert "low-level" not in out["msg"] and out["input"] == REDACTED, out


def test_a_union_is_closed_only_where_every_branch_that_fits_is():
    class A(BaseModel):
        kind: Literal["a-kind"]
        word: Literal["word-one", "word-two"]

    class B(BaseModel):
        kind: Literal["b-kind"]
        word: str

    class Holder(BaseModel):
        item: Union[A, B]
        loose: Union[Literal["word-one"], str] = "word-one"

        @model_validator(mode="after")
        def _quote(self):
            raise ValueError(f"{self.item.kind} {self.item.word} {self.loose}")

    sent = {"item": {"kind": "a-kind", "word": "word-one"}}
    with pytest.raises(ValidationError) as caught:
        Holder.model_validate(sent)
    (out,) = problems(caught.value, sent, Holder)
    assert out["msg"] == "Value error, a-kind word-one word-one", out["msg"]
    # B takes any word: there, a word is free text.
    sent = {"item": {"kind": "b-kind", "word": "word-two"}}
    with pytest.raises(ValidationError) as caught:
        Holder.model_validate(sent)
    (out,) = problems(caught.value, sent, Holder)
    assert "word-two" not in out["msg"] and "b-kind" in out["msg"], out["msg"]
    # A union with a free-text branch is free text.
    sent = {"item": {"kind": "a-kind", "word": "word-two"}, "loose": "word-two"}
    with pytest.raises(ValidationError) as caught:
        Holder.model_validate(sent)
    (out,) = problems(caught.value, sent, Holder)
    assert "word-two" not in out["msg"], out["msg"]


def test_problems_is_given_the_type_it_validated():
    with pytest.raises(ValidationError) as caught:
        _Window.model_validate({"start": "b", "end": "a"})
    with pytest.raises(TypeError):
        problems(caught.value, {"start": "b", "end": "a"})  # type: ignore[call-arg]


def test_one_of_refuses_what_is_not_a_member_in_the_words_of_a_membership_check():
    class S(BaseModel):
        severity: Annotated[str, OneOf(SEVERITIES, "severity")]

    assert S(severity="warn").severity == "warn"
    for bad in ("Warn", "warn ", "approval"):
        with pytest.raises(ValidationError, match=r"severity must be one of \['approval_required', 'deny', 'warn'\]"):
            S(severity=bad)
    with pytest.raises(ValidationError, match="valid string"):
        S(severity=5)
    with pytest.raises(TypeError):
        OneOf([], "x")


def test_without_a_typed_walk_nothing_is_a_member():
    """`sanitize_errors` with no `Submission`: every value is cut, as before."""
    errors = [{"type": "value_error", "loc": ["body", "mode"], "msg": "Value error, 'strict-mode' refused",
               "input": "strict-mode"}]
    (out,) = sanitize_errors(errors)
    assert out["input"] == REDACTED and "strict-mode" not in out["msg"]


# ---------------------------------------------------------------------------
# Through the framework: body, query, path, header, cookie, nested lists
# ---------------------------------------------------------------------------


class Colour(str, enum.Enum):
    red = "red"
    blue = "blue"


class _Item(BaseModel):
    id: int
    colour: Colour
    tags: List[int] = []


class _Order(BaseModel):
    customer: str = Field(..., min_length=20)
    quantity: int = Field(..., le=10)
    items: List[_Item]
    note: Optional[str] = None

    @field_validator("note")
    @classmethod
    def _not_rude(cls, v):
        if v and "rude" in v:
            raise ValueError(f"'{v}' is rude")
        return v


class Shade(str, enum.Enum):
    crimson = "crimson-shade"
    navy = "navy-shade"


class _Labelled(BaseModel):
    """A model-level check that quotes a closed member and a free text."""
    shade: Shade
    label: str
    count: int = 0

    @model_validator(mode="before")
    @classmethod
    def _quote(cls, data):
        if isinstance(data, dict) and isinstance(data.get("label"), str):
            raise ValueError(f"a {data.get('shade')} label cannot be {data['label']}")
        return data


def _app() -> FastAPI:
    app = FastAPI()

    @app.post("/labels")
    def label(body: _Labelled, scope: Literal["scope-one", "scope-two"] = Query("scope-one")):
        return {}

    @app.post("/orders/{shop_id}")
    def order(
        shop_id: int,
        body: _Order,
        page: int = Query(1),
        kind: Literal["a", "b"] = Query("a"),
        ref: uuid.UUID = Query(None),
        x_retries: int = Header(0),
        session_hint: int = Cookie(0),
    ):
        return {}

    validation_errors.install(app)
    return app


SENT_TEXT = [
    "cust-short-MK1", "shop-MK2", "page-MK3", "kind-MK4", "ref-MK5", "retries-MK6", "hint-MK7",
    "colour-MK8", "id-MK9", "this is rude MK10", "tagMK11",
]
SENT_NUMBERS = [987654321, 55555]


def _bad_order(client: TestClient):
    client.cookies.set("session_hint", "hint-MK7")
    return client.post(
        "/orders/shop-MK2",
        params={"page": "page-MK3", "kind": "kind-MK4", "ref": "ref-MK5"},
        headers={"x-retries": "retries-MK6"},
        json={
            "customer": "cust-short-MK1",
            "quantity": 987654321,
            "items": [{"id": "id-MK9", "colour": "colour-MK8", "tags": [55555, "tagMK11"]}],
            "note": "this is rude MK10",
        },
    )


def test_no_value_comes_back_from_any_part_of_the_request():
    r = _bad_order(TestClient(_app()))
    assert r.status_code == 422, r.text
    for value in SENT_TEXT + [str(n) for n in SENT_NUMBERS]:
        assert value not in r.text, (value, r.text)
    detail = r.json()["detail"]
    assert {tuple(e["loc"]) for e in detail} >= {
        ("path", "shop_id"), ("query", "page"), ("query", "kind"), ("query", "ref"), ("header", "x-retries"),
        ("cookie", "session_hint"), ("body", "customer"), ("body", "quantity"), ("body", "items", 0, "id"),
        ("body", "items", 0, "colour"), ("body", "items", 0, "tags", 1), ("body", "note"),
    }
    assert all(e["input"] == REDACTED for e in detail)
    by_loc = {tuple(e["loc"]): e for e in detail}
    assert by_loc[("body", "quantity")]["ctx"] == {"le": 10}
    assert by_loc[("body", "items", 0, "colour")]["msg"] == "Input should be 'red' or 'blue'"
    assert by_loc[("body", "note")]["msg"] == f"Value error, {REDACTED} is rude"


def test_the_frameworks_own_answer_would_have_echoed_them():
    """The same request, answered by the framework's handler: what the test
    above holds is not vacuous."""
    app = _app()
    app.exception_handlers[RequestValidationError] = request_validation_exception_handler
    r = _bad_order(TestClient(app))
    assert r.status_code == 422
    assert sum(value in r.text for value in SENT_TEXT) >= 8


def test_through_the_framework_a_member_stays_and_free_text_does_not():
    client = TestClient(_app())
    r = client.post("/labels", params={"scope": "scope-two"}, json={"shade": "navy-shade", "label": "lbl-MK12"})
    assert r.status_code == 422, r.text
    (e,) = r.json()["detail"]
    assert e["loc"] == ["body"] and e["msg"] == f"Value error, a navy-shade label cannot be {REDACTED}"
    assert "lbl-MK12" not in r.text
    # The same word sent as the free text, or in a header, is cut.
    r = client.post("/labels", json={"shade": "navy-shade", "label": "navy-shade"})
    assert "navy-shade" not in json.dumps(r.json()["detail"][0]["msg"]), r.text
    r = client.post("/labels", headers={"x-note": "navy-shade"}, json={"shade": "navy-shade", "label": "x"})
    assert "navy-shade" not in r.json()["detail"][0]["msg"], r.text
    # A near miss is cut.
    r = client.post("/labels", json={"shade": "Navy-shade", "label": "x"})
    assert "Navy-shade" not in r.text and all(e["input"] == REDACTED for e in r.json()["detail"])


def test_through_the_framework_a_query_member_stays_where_it_failed():
    app = FastAPI()

    @app.get("/pick")
    def pick(choice: Literal["first-choice", "second-choice"] = Query(...), page: int = Query(1)):
        return {}

    validation_errors.install(app)
    client = TestClient(app)
    r = client.get("/pick", params={"choice": "first-choice", "page": "pg-MK13"})
    assert r.status_code == 422
    (e,) = r.json()["detail"]
    assert e["loc"] == ["query", "page"] and e["input"] == REDACTED and "pg-MK13" not in r.text
    r = client.get("/pick", params={"choice": "First-choice"})
    assert "First-choice" not in r.text
    assert r.json()["detail"][0]["msg"] == "Input should be 'first-choice' or 'second-choice'"
    # A member sent as free text elsewhere is cut from the choices too.
    r = client.get("/pick", params={"choice": "third", "page": "first-choice"})
    assert "'first-choice'" not in r.text, r.text


# ---------------------------------------------------------------------------
# Guard 1: every operation of the edition, every member and parameter
# ---------------------------------------------------------------------------

_SERIAL = itertools.count()


def _alternatives(schema: dict, schemas: dict) -> List[dict]:
    while "$ref" in schema:
        schema = schemas[schema["$ref"].rsplit("/", 1)[1]]
    out = [schema]
    for word in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(word, []):
            out += _alternatives(sub, schemas)
    return out


def _text_marker() -> str:
    return f"VX{next(_SERIAL):06d}q"


def _number_marker() -> int:
    return 900_000_000 + next(_SERIAL)


def _members(alts: List[dict]) -> Optional[List[Any]]:
    """The closed vocabulary of a leaf (every alternative that says what it
    takes is an `enum` or a `const`), or `None`: free text."""
    said = [a for a in alts if a.get("type") not in (None, "null") or "enum" in a or "const" in a]
    if not said or not all("enum" in a or "const" in a for a in said):
        return None
    return [m for a in said for m in (a.get("enum") or [a.get("const")])]


def _fill(schema: dict, schemas: dict, leaf: Callable[..., Any], depth: int = 0,
          loc: Tuple[Any, ...] = ("body",), closed: Optional[Dict[Tuple[Any, ...], Any]] = None) -> Any:
    """A value of `schema` with `leaf(members)` in every member (`members`
    is the leaf's closed vocabulary, `None` for free text); `closed` gets the
    location of each closed leaf and the value put there."""
    props: Dict[str, dict] = {}
    items = None
    alts = _alternatives(schema or {}, schemas)
    for alt in alts:
        props.update(alt.get("properties") or {})
        items = items or alt.get("items")
    if depth > 4:
        return leaf(None)
    if props:
        return {name: _fill(sub, schemas, leaf, depth + 1, loc + (name,), closed) for name, sub in props.items()}
    if items is not None:
        return [_fill(items, schemas, leaf, depth + 1, loc + (0,), closed)]
    members = _members(alts)
    value = leaf(members)
    if members is not None and closed is not None:
        closed[loc] = value
    return value


def _markers_in(value: Any) -> List[str]:
    if isinstance(value, dict):
        return [m for v in value.values() for m in _markers_in(v)]
    if isinstance(value, list):
        return [m for v in value for m in _markers_in(v)]
    return [str(value)]


def _first_text(members: Optional[List[Any]]) -> Optional[str]:
    return next((m for m in members or [] if isinstance(m, str) and m), None)


_LOOKALIKE = str.maketrans("aceopxyAEOPCX", "асеорхуАЕОРСХ")


def _near_miss(member: str, serial: int) -> str:
    """A value that is not `member` but nearly: a zero-width space after it,
    or its letters swapped for lookalikes (both never in a sentence)."""
    looks = member.translate(_LOOKALIKE)
    return looks if serial % 2 and looks != member else member + "\u200b"


def _bodies(schema: dict, schemas: dict) -> List[Tuple[str, Any, List[str], Dict[Tuple[Any, ...], Any]]]:
    """(what, body, what may not come back, where a member may stand)."""
    out = []
    for what, leaf in (
        ("text", lambda m: _text_marker()),
        ("numbers", lambda m: _number_marker()),
        ("listed", lambda m: [_text_marker()]),
    ):
        body = _fill(schema, schemas, leaf)
        if isinstance(body, dict):
            body["zz_unknown_member"] = _text_marker()
        out.append((what, body, _markers_in(body), {}))
    # A member in every closed member, a marker in every other: the members
    # may stay, where they were sent; the markers may not.
    closed: Dict[Tuple[Any, ...], Any] = {}
    markers: List[str] = []

    def member_or_marker(members):
        first = _first_text(members)
        if first is not None:
            return first
        markers.append(_text_marker())
        return markers[-1]

    body = _fill(schema, schemas, member_or_marker, closed=closed)
    if closed:
        out.append(("members", body, list(markers), dict(closed)))
        # A near miss of each member: none may come back.
        misses: List[str] = []

        def near_or_marker(members):
            first = _first_text(members)
            misses.append(_near_miss(first, next(_SERIAL)) if first is not None else _text_marker())
            return misses[-1]

        out.append(("near-miss", _fill(schema, schemas, near_or_marker), misses, {}))
        # A member's word in every free-text member too: the word may not
        # come back from anywhere (it was sent as free text).
        word = next((v for v in closed.values() if isinstance(v, str) and len(v) >= 4), None)
        if word is not None:
            body = _fill(schema, schemas, lambda m: _first_text(m) or word)
            if isinstance(body, dict):
                body["zz_unknown_member"] = word
            out.append(("member as text", body, [word], {}))
    return out


def _bad_value(schema: dict, schemas: dict) -> Optional[str]:
    """A marker that a parameter of `schema` refuses, if one can be made."""
    mark = _text_marker()
    for alt in _alternatives(schema or {}, schemas):
        if alt.get("type") in ("integer", "number", "boolean") or alt.get("enum") or alt.get("format") in (
            "uuid", "date-time", "date"
        ):
            return mark
        if "maxLength" in alt:
            return mark * (alt["maxLength"] // len(mark) + 2)
        if "pattern" in alt and not re.search(alt["pattern"], mark):
            return mark
    return None


def _check(r, marks: List[str], where: str, leaks: List[str],
           members: Optional[Dict[Tuple[Any, ...], Any]] = None, in_entries: bool = False) -> bool:
    """Whether `r` is a 422; any mark in it (with `in_entries`, in an entry's
    `msg`, `ctx` or `input`), or an `input` that is not `[redacted]` (or the
    member sent where the error is, per `members`), goes into `leaks`."""
    if r.status_code != 422:
        return False
    try:
        detail = r.json().get("detail")
    except ValueError:
        detail = None
    entries = [e for e in detail if isinstance(e, dict)] if isinstance(detail, list) else []
    if in_entries:
        texts = [json.dumps([e.get("msg"), e.get("ctx"), e.get("input")], ensure_ascii=False) for e in entries]
        if not isinstance(detail, list):
            texts = [r.text]
    else:
        texts = [r.text]
    for mark in marks:
        # A member's word is held as a word: it may be part of a longer
        # fixed name (`tool` of `tool_pricing`) that is no echo.
        found = (lambda t: re.search(r"(?<![0-9A-Za-z_])" + re.escape(mark) + r"(?![0-9A-Za-z_])", t)) \
            if in_entries else (lambda t: mark in t)
        if any(found(text) for text in texts):
            leaks.append(f"{where}: {mark} in {r.text[:300]}")
    for entry in entries:
        if "input" in entry and entry["input"] != REDACTED:
            loc = tuple(entry.get("loc") or ())
            if members and loc in members and entry["input"] == members[loc]:
                continue
            leaks.append(f"{where}: input {entry['input']!r:.80}")
    return True


Send = Callable[..., Iterator[Any]]


def walk(document: dict, send: Send, skip: Tuple[str, ...] = ()) -> Tuple[List[str], int]:
    """Every operation of `document`, sent a marker in every member of its
    body and in every parameter it refuses: (what came back, how many 422s)."""
    leaks: List[str] = []
    reached = 0
    schemas = document.get("components", {}).get("schemas", {})
    for path, item in sorted(document["paths"].items()):
        if path.startswith(skip):
            continue
        for method, op in sorted(item.items()):
            if not isinstance(op, dict):
                continue
            method = method.upper()
            params = op.get("parameters", [])
            url = re.sub(r"\{(\w+)(:\w+)?\}", "nope", path)
            for content in (op.get("requestBody") or {}).get("content", {}).values():
                for what, body, marks, members in _bodies(content.get("schema") or {}, schemas):
                    for r in send(method, url, json=body):
                        reached += _check(r, marks, f"{method} {path} body ({what})", leaks, members,
                                          in_entries=what == "member as text")
            for param in params:
                value = _bad_value(param.get("schema") or {}, schemas)
                if value is None:
                    continue
                where = f"{method} {path} {param['in']} {param['name']}"
                if param["in"] == "path":
                    target = re.sub(r"\{" + re.escape(param["name"]) + r"(:\w+)?\}", value, path)
                    target = re.sub(r"\{(\w+)(:\w+)?\}", "nope", target)
                    sent = send(method, target)
                else:
                    kwarg = {"query": "params", "header": "headers", "cookie": "cookies"}[param["in"]]
                    sent = send(method, url, **{kwarg: {param["name"]: value}})
                for r in sent:
                    reached += _check(r, [value[:9]], where, leaks)
                # A near miss of a member of a closed parameter.
                word = _first_text(_members(_alternatives(param.get("schema") or {}, schemas)))
                if word is None or param["in"] not in ("query", "path"):
                    continue
                miss = _near_miss(word, next(_SERIAL))
                if param["in"] == "path":
                    target = re.sub(r"\{" + re.escape(param["name"]) + r"(:\w+)?\}", miss, path)
                    sent = send(method, re.sub(r"\{(\w+)(:\w+)?\}", "nope", target))
                else:
                    sent = send(method, url, params={param["name"]: miss})
                for r in sent:
                    reached += _check(r, [miss], f"{where} (near-miss)", leaks)
    return leaks, reached


#: Protocol endpoints that read their body themselves and answer a refusal
#: in their protocol's own shape, never a 422 (see the secret walk).
PROTOCOL_BODIES = ("/v1/auth/dcr/", "/v1/integrations/", "/v1/internal/integrations/")


def test_no_422_of_the_edition_repeats_a_submitted_value(h):
    def send(method, url, **kwargs):
        cookies = kwargs.pop("cookies", None)
        if cookies:
            kwargs.setdefault("headers", {})["cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return _send(h, method, url, **kwargs)

    leaks, reached = walk(DOCUMENT, send, PROTOCOL_BODIES)
    assert not leaks, "\n".join(leaks[:40])
    assert reached >= 300, reached


def _sender(app: FastAPI) -> Send:
    client = TestClient(app)

    def send(method, url, **kwargs):
        cookies = kwargs.pop("cookies", None)
        if cookies:
            client.cookies.update(cookies)
        yield client.request(method, url, **kwargs)
        client.cookies.clear()

    return send


def test_the_walk_catches_a_plant():
    """The framework's own handler on a small application: the walk finds
    what it echoes, from every part of the request."""
    planted = _app()
    planted.exception_handlers[RequestValidationError] = request_validation_exception_handler
    leaks, reached = walk(planted.openapi(), _sender(planted))
    assert reached and leaks
    where = " ".join(leaks)
    for part in ("body (text)", "body (numbers)", "body (listed)", "body (members)", "body (near-miss)",
                 "body (member as text)", "query page", "path shop_id", "header x-retries",
                 "cookie session_hint", "query scope (near-miss)"):
        assert part in where, part
    # ... and the same application, answered by the mechanism, passes.
    clean = _app()
    assert walk(clean.openapi(), _sender(clean)) == ([], reached)


def _scope_words(self: Submission, loc) -> set:
    loc = tuple(loc)
    return {validation_errors._text(v) for at, _, vocab in self.positions if vocab and at[: len(loc)] == loc
            for _, v in vocab}


#: Mechanisms that get the exception wrong, each a way to echo what is not a
#: member: (what is wrong, `visible_to`, `visible_input`, what the walk names).
EXEMPTION_PLANTS = {
    "a value in a closed field, member or not": (
        lambda self, loc: {validation_errors._text(v) for at, v, vocab in self.positions if vocab},
        lambda self, loc, value: any(at == tuple(loc) and vocab for at, _, vocab in self.positions),
        "body (near-miss)",
    ),
    "a member's word, wherever it was sent": (
        _scope_words,
        lambda self, loc, value: False,
        "body (member as text)",
    ),
    "a member, even one also sent as free text": (
        lambda self, loc: {validation_errors._text(v) for at, v, vocab in self.positions
                           if vocab and validation_errors._member(v) in vocab} & _scope_words(self, loc),
        lambda self, loc, value: False,
        "body (member as text)",
    ),
}


@pytest.mark.parametrize("name", sorted(EXEMPTION_PLANTS))
def test_the_walk_catches_an_exemption_that_echoes(name, monkeypatch):
    visible_to, visible_input, caught_by = EXEMPTION_PLANTS[name]
    monkeypatch.setattr(Submission, "visible_to", visible_to)
    monkeypatch.setattr(Submission, "visible_input", visible_input)
    planted = _app()
    leaks, reached = walk(planted.openapi(), _sender(planted))
    assert reached and any(caught_by in leak for leak in leaks), (name, leaks)


# ---------------------------------------------------------------------------
# Guard 2: nothing else reads a validation error
# ---------------------------------------------------------------------------

SOURCES = [ROOT / "app", ROOT / "enterprise" / "brutor_enterprise"]
MECHANISM = ROOT / "app" / "core" / "validation_errors.py"
_PYDANTIC_ERRORS = {("pydantic", "ValidationError"), ("pydantic_core", "ValidationError"),
                    ("fastapi.exceptions", "RequestValidationError"), ("fastapi", "RequestValidationError"),
                    ("pydantic.v1", "ValidationError"), ("pydantic_core._pydantic_core", "ValidationError")}


def _aliases(tree: ast.AST) -> Tuple[set, set]:
    """(names bound to a validation error class, names bound to its module)."""
    names, modules = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                if (node.module, a.name) in _PYDANTIC_ERRORS:
                    names.add(a.asname or a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name in {m for m, _ in _PYDANTIC_ERRORS}:
                    modules.add(a.asname or a.name)
    return names, modules


def _is_validation_error(node: ast.AST, names: set, modules: set) -> bool:
    if isinstance(node, ast.Tuple):
        return any(_is_validation_error(e, names, modules) for e in node.elts)
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.Attribute):
        return node.attr in {"ValidationError", "RequestValidationError"} and isinstance(node.value, ast.Name) \
            and node.value.id in modules
    return False


def _calls_problems(call: ast.Call) -> bool:
    f = call.func
    return (isinstance(f, ast.Name) and f.id == "problems") or (isinstance(f, ast.Attribute) and f.attr == "problems")


def _calls_the_mechanisms_problems(call: ast.Call) -> bool:
    """`problems(...)` or `validation_errors.problems(...)` (not another
    object's method of that name)."""
    f = call.func
    return (isinstance(f, ast.Name) and f.id == "problems") or (
        isinstance(f, ast.Attribute) and f.attr == "problems" and isinstance(f.value, ast.Name)
        and f.value.id == "validation_errors")


#: What decides which words stay: only the mechanism uses it.
_MECHANISM_PARTS = {"sanitize_errors", "Submission", "visible_to", "visible_input"}


def _called(call: ast.Call) -> Optional[str]:
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _reads_loc(node: ast.AST) -> bool:
    """`e["loc"]` or `e.get("loc")`: an error's location."""
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == "loc":
        return True
    return isinstance(node, ast.Call) and _called(node) == "get" and bool(node.args) \
        and isinstance(node.args[0], ast.Constant) and node.args[0].value == "loc"


def _narrowed_away(node: ast.AST, name: str, parents: Dict[ast.AST, ast.AST], names: set, modules: set) -> bool:
    """Whether `node` is only reached where `isinstance(name, T)` holds for
    a `T` that is not a validation error (`str(e) if isinstance(e, Other)`)."""
    child, parent = node, parents.get(node)
    while parent is not None:
        if isinstance(parent, (ast.If, ast.IfExp)):
            test = parent.test
            inside = child in (parent.body if isinstance(parent, ast.If) else [parent.body])
            if inside and isinstance(test, ast.Call) and isinstance(test.func, ast.Name) \
                    and test.func.id == "isinstance" and len(test.args) == 2 \
                    and isinstance(test.args[0], ast.Name) and test.args[0].id == name \
                    and not _is_validation_error(test.args[1], names, modules):
                return True
        child, parent = parent, parents.get(parent)
    return False


def findings(source: str, where: str) -> List[str]:
    """What in `source` reads a validation error other than through the
    mechanism: an `.errors()` call; a caught validation error turned into
    text, passed on, or read for anything but its count; a validation error
    built or answered by hand; a hand-built error entry with an `input`."""
    tree = ast.parse(source)
    names, modules = _aliases(tree)
    out: List[str] = []
    parents: Dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    caught = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.name and node.type is not None \
                and _is_validation_error(node.type, names, modules):
            caught.add((node.name, node))
    handler_of = {}
    for name, handler in caught:
        for inner in ast.walk(handler):
            if isinstance(inner, ast.Name) and inner.id == name and isinstance(inner.ctx, ast.Load):
                handler_of[inner] = handler
    for node in ast.walk(tree):
        line = f"{where}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "errors":
            out.append(f"{line}: .errors() read outside the mechanism")
        if isinstance(node, ast.Call) and _is_validation_error(node.func, names, modules):
            out.append(f"{line}: a validation error built by hand")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("add_exception_handler", "exception_handler") \
                and any(_is_validation_error(a, names, modules) for a in node.args):
            out.append(f"{line}: a validation error answered by another handler")
        if isinstance(node, ast.Dict):
            keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
            if {"loc", "input"} <= keys:
                out.append(f"{line}: an error entry with an input built by hand")
        if isinstance(node, ast.Call) and _calls_the_mechanisms_problems(node) \
                and len(node.args) < 3 and not any(k.arg == "schema" for k in node.keywords):
            out.append(f"{line}: problems() without the type it validated")
        if isinstance(node, ast.Call) and _called(node) in _MECHANISM_PARTS:
            out.append(f"{line}: the mechanism's exception built by hand")
        if isinstance(node, ast.Subscript) and any(_reads_loc(n) for n in ast.walk(node.slice)):
            out.append(f"{line}: a sent value looked up by an error's location")
        if node in handler_of:
            parent = parents.get(node)
            allowed = (
                (isinstance(parent, ast.Call) and _calls_problems(parent) and parent.args and parent.args[0] is node)
                or (isinstance(parent, ast.Raise) and parent.cause is node)
                or (isinstance(parent, ast.Attribute) and parent.attr == "error_count")
                or (isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name)
                    and parent.func.id == "isinstance")
                or (isinstance(parent, ast.Assign) and all(
                    isinstance(t, ast.Attribute) and t.attr == "__cause__" for t in parent.targets))
                or _narrowed_away(node, node.id, parents, names, modules)
            )
            if not allowed:
                out.append(f"{line}: a caught validation error read outside the mechanism")
    return out


def test_nothing_reads_a_validation_error_but_the_mechanism():
    found: List[str] = []
    count = 0
    for base in SOURCES:
        for path in sorted(base.rglob("*.py")):
            if path == MECHANISM or "tests" in path.relative_to(ROOT).parts:
                continue
            count += 1
            found += findings(path.read_text(encoding="utf-8"), str(path.relative_to(ROOT)))
    assert count > 300, count
    assert not found, "\n".join(found)


PLANTS = {
    "errors() in an answer": (
        "from pydantic import ValidationError\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except ValidationError as e:\n        return {'detail': e.errors()}\n"
    ),
    "the error as text": (
        "import pydantic\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except (ValueError, pydantic.ValidationError) as exc:\n        raise Refusal(422, 'x', str(exc))\n"
    ),
    "the error in an f-string": (
        "from pydantic import ValidationError as PVE\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except PVE as e:\n        log.error(f'bad: {e}')\n"
    ),
    "the error passed on": (
        "from pydantic import ValidationError\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except ValidationError as e:\n        return render(e)\n"
    ),
    "a validation error by hand": (
        "from fastapi.exceptions import RequestValidationError\n"
        "def f(v):\n    raise RequestValidationError([{'type': 'x', 'loc': ['body'], 'msg': 'm'}])\n"
    ),
    "another handler": (
        "from fastapi.exceptions import RequestValidationError\n"
        "def f(app, h):\n    app.add_exception_handler(RequestValidationError, h)\n"
    ),
    "an entry by hand": "def f(v):\n    return {'detail': [{'loc': ['body', 'x'], 'msg': 'bad', 'input': v}]}\n",
    "problems without the type": (
        "from pydantic import ValidationError\nfrom app.core import validation_errors\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except ValidationError as e:\n        return validation_errors.problems(e, b)\n"
    ),
    "an exemption by hand": (
        "from app.core.validation_errors import Submission, sanitize_errors\n"
        "def f(errors, m, b):\n    return sanitize_errors(errors, (), Submission().typed(m, b))\n"
    ),
    "a member echoed by its location": (
        "from pydantic import ValidationError\nfrom app.core import validation_errors\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n    except ValidationError as e:\n"
        "        return [p['msg'] + ' ' + str(b[p['loc'][-1]]) for p in validation_errors.problems(e, b, m)]\n"
    ),
    "a free text echoed by its location": (
        "def f(found, b):\n    return [b.get(p.get('loc')[0]) for p in found] + [b[str(p.get('loc'))] for p in found]\n"
    ),
}


@pytest.mark.parametrize("name", sorted(PLANTS))
def test_the_reading_catches_a_plant(name):
    assert findings(PLANTS[name], name), name


def test_the_reading_lets_the_mechanism_be_used():
    source = (
        "from pydantic import ValidationError\n"
        "from app.core.validation_errors import problems\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except ValidationError as e:\n"
        "        log.warning('%s error(s)', e.error_count())\n"
        "        raise Refused('; '.join(p['msg'] for p in problems(e, b, m))) from e\n"
    )
    assert findings(source, "ok") == []


def test_the_reading_lets_another_exception_of_the_same_clause_be_read():
    narrowed = (
        "from pydantic import ValidationError\n"
        "def f(m, b):\n    try:\n        m.model_validate(b)\n"
        "    except (Unavailable, ValidationError) as e:\n"
        "        reason = str(e) if isinstance(e, Unavailable) else 'not a result'\n"
    )
    assert findings(narrowed, "ok") == []
    # ... but not the validation error itself, nor outside the narrowing.
    assert findings(narrowed.replace("isinstance(e, Unavailable)", "isinstance(e, ValidationError)"), "plant")
    assert findings(narrowed.replace("if isinstance(e, Unavailable) else", "or"), "plant")

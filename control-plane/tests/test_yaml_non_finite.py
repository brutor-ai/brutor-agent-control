# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A YAML document holding a number JSON has not is refused, as a JSON body is.

PyYAML's safe loader reads `.nan`, `.inf` and `-.inf` (in any of the cases
YAML 1.1 allows) as floats, reads `1.0e+999` as an infinity, and reads an
integer of any length. None of them can be stored as JSON or read by the
gateway, which reads every policy as JSON: a threshold of NaN compares with
nothing, and an integer past a double's range does not parse. Every YAML
import reads its document with `validation_errors.yaml_load`, which refuses
such a number with the messages of the JSON refusal
(`NON_FINITE_MESSAGE`, `OUT_OF_RANGE_MESSAGE`) at the number's position, so
the import refuses it as it refuses any document that is not YAML.

The argument-policy import (`POST /v1/admin/argument-policies/import.yaml`)
answers such a document with 422 in the shape of the JSON refusal, and
writes nothing.

A JSON integer past a double's range is refused as out of range too: the
JSON refusal and the YAML one are the same rule.
"""

from __future__ import annotations

import json
import sys

import pytest
import yaml

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.core import validation_errors
from app.core.logging_system import BrutorLogger
from app.core.validation_errors import (
    NON_FINITE_MESSAGE, OUT_OF_RANGE_MESSAGE, REDACTED, NonFiniteYAMLNumber, non_finite_number, yaml_load,
)
from app.database.models.argument_policy import ArgumentPolicy
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

#: A double's range, written out: 309 digits.
PAST_A_DOUBLE = "1" + "0" * 400
AT_A_DOUBLE = str(int(sys.float_info.max))


def _refused(text: str) -> NonFiniteYAMLNumber:
    with pytest.raises(NonFiniteYAMLNumber) as refused:
        yaml_load(text)
    return refused.value


# ---------------------------------------------------------------------------
# The reader
# ---------------------------------------------------------------------------

NON_FINITE = [
    ".nan", ".NaN", ".NAN", ".inf", ".Inf", ".INF", "+.inf", "+.Inf", "-.inf", "-.Inf", "-.INF",
    "!!float .nan", "!!float '.inf'", '!!float "-.inf"', "!!float nan", "!!float inf",
]
OUT_OF_RANGE = [
    "1.0e+999", "-1.0e+999", "1.5E+400", PAST_A_DOUBLE + ".0", "-" + PAST_A_DOUBLE + ".5",
    "!!float 1e999", "!!float '-1e999'",
    PAST_A_DOUBLE, "-" + PAST_A_DOUBLE, "+" + PAST_A_DOUBLE, "1_" + PAST_A_DOUBLE,
    "0x" + "f" * 300, "-0b1" + "0" * 1100, "07" + "7" * 400, "!!int '" + PAST_A_DOUBLE + "'",
    # Past Python's digit limit for int(): a ValueError, not a YAMLError.
    "1" * 5000, "!!int " + "9" * 5000,
]


@pytest.mark.parametrize("number", NON_FINITE)
def test_a_non_finite_number_is_refused(number):
    refused = _refused(f"threshold: {number}\n")
    assert refused.why == NON_FINITE_MESSAGE
    assert refused.path == ("threshold",)
    assert refused.position == len("threshold: ") and (refused.line, refused.column) == (1, 12)


@pytest.mark.parametrize("number", OUT_OF_RANGE)
def test_a_number_out_of_a_doubles_range_is_refused(number):
    refused = _refused(f"threshold: {number}\n")
    assert refused.why == OUT_OF_RANGE_MESSAGE
    assert refused.path == ("threshold",)


def test_the_refusal_is_a_yaml_error_that_never_repeats_the_document():
    """Every import refuses a document that is not YAML (`yaml.YAMLError`);
    the refusal names where, never what is there."""
    refused = _refused("secret: hunter2-value\nthreshold: .nan\n")
    assert isinstance(refused, yaml.YAMLError)
    assert "hunter2" not in str(refused) and "nan" not in str(refused).replace(NON_FINITE_MESSAGE, "")
    assert str(refused) == f"{NON_FINITE_MESSAGE} (line 2, column 12)"


@pytest.mark.parametrize("text, path", [
    ("a:\n  b:\n    - 1\n    - {c: [0.5, .inf]}\n", ("a", "b", 1, "c", 1)),
    ("rules:\n- deny_if: field_gt\n  value: -.Inf\n", ("rules", 0, "value")),
    ("[1, [2, [3, [4, .NaN]]]]", (1, 1, 1, 1)),
    (".nan: a key\n", (".nan",)),
    # A key that is not a scalar is named "?".
    ("? [1, .inf]\n: complex key\n", ("?", 1)),
    ("base: &b {limit: .inf}\nuse: *b\n", ("base", "limit")),
    ("base: &b {limit: 1}\nuse:\n  <<: {limit: .nan}\n", ("use", "<<", "limit")),
    ("spec:\n  llm:\n    daily: 1.0e+999\n", ("spec", "llm", "daily")),
])
def test_a_number_is_found_however_deep_and_wherever_it_stands(text, path):
    refused = _refused(text)
    assert refused.path == path
    assert refused.why in (NON_FINITE_MESSAGE, OUT_OF_RANGE_MESSAGE)


@pytest.mark.parametrize("text, value", [
    # Quoted, a number is text: it stays the text it is written as.
    ("v: '.nan'", ".nan"), ('v: ".inf"', ".inf"), ("v: '1.0e+999'", "1.0e+999"),
    ("v: '" + PAST_A_DOUBLE + "'", PAST_A_DOUBLE), ("v: !!str .inf", ".inf"),
    # Plain scalars YAML 1.1 does not read as numbers stay text too.
    ("v: nan", "nan"), ("v: inf", "inf"), ("v: NaN", "NaN"), ("v: .nAn", ".nAn"), ("v: Infinity", "Infinity"),
    ("v: 1e999", "1e999"), ("v: -1.5s", "-1.5s"),
    # Finite numbers, the edges of a double's range included.
    ("v: -0.0", -0.0), ("v: 0", 0), ("v: 1.7976931348623157e+308", sys.float_info.max),
    ("v: -1.7976931348623157e+308", -sys.float_info.max), ("v: 4.9e-324", 5e-324), ("v: 1.0e-999", 0.0),
    ("v: " + AT_A_DOUBLE, int(sys.float_info.max)), ("v: 0x" + "f" * 255, int("f" * 255, 16)),
    ("v: 190:20:30.15", 685230.15), ("v: 1_000", 1000),
])
def test_text_and_finite_numbers_are_read_as_written(text, value):
    read = yaml_load(text)["v"]
    assert read == value and type(read) is type(value)
    if value == 0.0 and isinstance(value, float):
        assert str(read) == str(value)  # negative zero keeps its sign, as in JSON


def test_the_reader_is_a_safe_loader_and_keeps_its_other_refusals():
    with pytest.raises(yaml.YAMLError):
        yaml_load("!!python/object/apply:os.system ['true']")
    with pytest.raises(yaml.YAMLError) as refused:
        yaml_load("a: [1, 2")
    assert not isinstance(refused.value, NonFiniteYAMLNumber)
    assert yaml_load("") is None


@pytest.mark.parametrize("text", ["v: !!int abc", "v: !!float abc", "v: 2026-13-45", "v: !!int ''"])
def test_a_value_a_constructor_cannot_read_is_a_yaml_error_never_another_kind(text):
    """PyYAML's constructors raise `ValueError` for these: every import
    catches `yaml.YAMLError` only, so that was a 500."""
    with pytest.raises(yaml.YAMLError) as refused:
        yaml_load(text)
    assert not isinstance(refused.value, NonFiniteYAMLNumber)


def test_an_alias_bomb_is_walked_once_per_node():
    """The walk visits each node once: a document of nested aliases (a
    billion laughs) costs its size, not its expansion."""
    lines = ["a0: &a0 [1, 2, 3, 4, 5, 6, 7, 8, 9]"]
    for i in range(1, 30):
        lines.append(f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * 9) + "]")
    lines.append("bad: .nan")
    loader = validation_errors.FiniteSafeLoader("\n".join(lines))
    try:
        node = loader.get_single_node()
        with pytest.raises(NonFiniteYAMLNumber) as refused:
            loader.check_numbers(node)
        assert refused.value.path == ("bad",)
    finally:
        loader.dispose()


def test_the_yaml_refusal_has_the_shape_of_the_json_refusal():
    refused = _refused("x: [1, .inf]")
    assert validation_errors.yaml_refusal(refused) == {
        "type": "yaml_invalid", "loc": ["body", 7], "msg": "YAML decode error",
        "input": REDACTED, "ctx": {"error": NON_FINITE_MESSAGE},
    }


# ---------------------------------------------------------------------------
# JSON: an integer past a double's range is the same refusal
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("body, position", [
    ('{"v": ' + PAST_A_DOUBLE + "}", 6),
    ('{"v": [1, -' + PAST_A_DOUBLE + "]}", 10),
    ('{"a": {"b": "x", "v": ' + PAST_A_DOUBLE + "}}", 22),
])
def test_a_json_integer_past_a_doubles_range_is_refused(body, position):
    assert non_finite_number(body.encode()) == (position, OUT_OF_RANGE_MESSAGE, body)
    with pytest.raises(json.JSONDecodeError) as refused:
        validation_errors.loads(body)
    assert refused.value.msg == OUT_OF_RANGE_MESSAGE and refused.value.pos == position


@pytest.mark.parametrize("body", [
    '{"v": ' + AT_A_DOUBLE + "}", '{"v": -' + AT_A_DOUBLE + "}", '{"v": "' + PAST_A_DOUBLE + '"}',
    '{"v": -0.0}', '{"v": 1e-999}',
])
def test_a_json_integer_within_a_doubles_range_is_read(body):
    assert non_finite_number(body.encode()) is None
    assert validation_errors.loads(body) == json.loads(body)


# ---------------------------------------------------------------------------
# The argument-policy import
# ---------------------------------------------------------------------------

BASE = "/v1/admin/argument-policies"
PRESENT = {"allow_only_if": "field_present", "values": ["amount"]}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("arg_policy_non_finite"):
        harness = build_admin_harness(
            [create_argument_policies_router(BrutorLogger("test-arg-policy-non-finite"))], database_url=url
        )
        yield harness
        harness.close()


def _document(name: str, value: str, analyzer_config: str = "") -> str:
    return (
        "policies:\n"
        f"- name: {name}\n"
        "  surface: mcp_input\n"
        "  target: '*/transfer_funds'\n"
        "  argument_key: '*'\n"
        "  analyzer: json\n"
        f"{analyzer_config}"
        "  rules:\n"
        "  - allow_only_if: field_present\n"
        "    values: [amount]\n"
        "  - deny_if: field_gt\n"
        "    field: amount\n"
        f"    value: {value}\n"
    )


def _import(h, text: str):
    return h.client.post(
        f"{BASE}/import.yaml", content=text.encode(), headers={**h.headers("t1"), "content-type": "application/x-yaml"}
    )


def _stored(h, name: str):
    s = h.Factory()
    try:
        return s.query(ArgumentPolicy).filter_by(tenant_id="t1", name=name).first()
    finally:
        s.close()


@pytest.mark.parametrize("value, why", [
    (".nan", NON_FINITE_MESSAGE), (".Inf", NON_FINITE_MESSAGE), ("-.INF", NON_FINITE_MESSAGE),
    ("!!float nan", NON_FINITE_MESSAGE), ("1.0e+999", OUT_OF_RANGE_MESSAGE), (PAST_A_DOUBLE, OUT_OF_RANGE_MESSAGE),
    ("-" + PAST_A_DOUBLE + ".0", OUT_OF_RANGE_MESSAGE), ("1" * 5000, OUT_OF_RANGE_MESSAGE),
])
def test_an_import_with_a_threshold_json_has_not_is_refused_and_writes_nothing(h, value, why):
    name = f"nf-{abs(hash(value)) % 10**8}"
    text = _document(name, value)
    r = _import(h, text)
    assert r.status_code == 422, r.text
    assert r.json() == {"detail": [{
        "type": "yaml_invalid", "loc": ["body", text.index("value: ") + len("value: ")],
        "msg": "YAML decode error", "input": REDACTED, "ctx": {"error": why},
    }]}
    assert _stored(h, name) is None


def test_a_number_json_has_not_anywhere_in_the_document_refuses_the_whole_import(h):
    """Nothing in the document is written: the first entry is valid, the
    second holds an infinity deep in its analyzer configuration."""
    first = _document("nf-whole-a", "1000")
    second = _document("nf-whole-b", "1000", "  analyzer_config:\n    schema: {properties: {amount: {maximum: .inf}}}\n")
    text = first + second[len("policies:\n"):]
    r = _import(h, text)
    assert r.status_code == 422, r.text
    assert r.json()["detail"][0]["ctx"] == {"error": NON_FINITE_MESSAGE}
    assert _stored(h, "nf-whole-a") is None and _stored(h, "nf-whole-b") is None


@pytest.mark.parametrize("value", ["'.nan'", "nan", "inf", '"Infinity"', "1e999", "'-1.5s'"])
def test_a_threshold_written_as_text_is_not_a_number_and_is_refused_as_one(h, value):
    """Quoted, or a plain scalar YAML does not read as a number: text, which
    a numeric comparison refuses (the entry's error), never a NaN."""
    name = f"nf-text-{abs(hash(value)) % 10**8}"
    r = _import(h, _document(name, value))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == [] and "requires a numeric 'value'" in body["errors"][0]["error"]
    assert _stored(h, name) is None


def test_text_that_looks_like_a_non_finite_number_is_an_equality_operand_as_written(h):
    text = _document("nf-eq", "1").replace("deny_if: field_gt", "deny_if: field_eq").replace("value: 1", "value: '.nan'")
    r = _import(h, text)
    assert r.status_code == 200, r.text
    assert r.json()["created"] == ["nf-eq"]
    assert _stored(h, "nf-eq").rules[1]["value"] == ".nan"


@pytest.mark.parametrize("value, stored", [("-0.0", -0.0), ("1.7976931348623157e+308", sys.float_info.max),
                                           (AT_A_DOUBLE, int(sys.float_info.max)), ("1_000", 1000)])
def test_a_finite_threshold_is_imported(h, value, stored):
    name = f"nf-ok-{abs(hash(value)) % 10**8}"
    r = _import(h, _document(name, value))
    assert r.status_code == 200 and r.json()["created"] == [name], r.text
    assert _stored(h, name).rules[1]["value"] == stored

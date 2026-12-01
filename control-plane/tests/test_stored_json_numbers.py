# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A number stored in a JSON column reads back as the number it was, on
Postgres and on SQLite, and the gateway reads the same double from the row.

Postgres keeps a jsonb number as a `numeric`, which has no exponent and no
signed zero: `1e+20` comes back as `100000000000000000000`, an integer, and
the largest double as an integer of 309 digits. Python's `json.dumps`
writes every float of 1e16 or more with an exponent, so such a float (a
threshold, a schema bound, a budget) came back from Postgres as an `int`
that is not equal to it. A `numeric` written with a decimal point keeps
it, so the control plane writes every JSON value it stores with
`app.database.stored_json.dumps`: a float keeps its decimal point (its
shortest digits, written out in full), negative zero is written as zero
(numeric has no signed zero, and no comparison tells the two apart), an
integer is written as it is, and a number JSON has not (NaN, an infinity,
an integer past a double's range) is refused, never stored.

The engine binds every JSON and JSONB value with it (`json_serializer`), so
every column, cast and bound parameter of a JSON type is written the same
way. The cases are the core's `tests/fixtures/stored_json_numbers.json`,
which the gateway's DB test reads from the same rows.
"""

from __future__ import annotations

import ast
import json
import math
import os
import struct
import sys
from pathlib import Path

import pytest
from sqlalchemy import JSON, Column, MetaData, String, Table, cast, create_engine, literal, select, text, type_coerce
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.pool import StaticPool

from app.api.v1.endpoints.admin.argument_policies import create_argument_policies_router
from app.core.logging_system import BrutorLogger
from app.core.validation_errors import NON_FINITE_MESSAGE, OUT_OF_RANGE_MESSAGE
from app.database import stored_json
from app.database.database_config import DatabaseConfig
from app.database.models.argument_policy import ArgumentPolicy
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.core_repo import core_repo_path

CONTROL_PLANE = Path(__file__).resolve().parents[1]


def _cases() -> list:
    return json.loads(core_repo_path().joinpath("tests", "fixtures", "stored_json_numbers.json").read_text())["cases"]


def _value(case: dict):
    return float(case["written"]) if case["python"] == "float" else int(case["written"])


def _bits(number) -> str:
    return "0x%016x" % struct.unpack("<Q", struct.pack("<d", float(number)))[0]


def _read_back(case: dict):
    """What the control plane reads from the row: the float of the gateway's
    bits, or the integer as written."""
    if case["python"] == "float":
        return struct.unpack("<d", struct.pack("<Q", int(case["f64_bits"], 16)))[0]
    return int(case["written"])


def _same(read, expected) -> bool:
    if type(read) is not type(expected):
        return False
    if isinstance(expected, float):
        return _bits(read) == _bits(expected)
    return read == expected


CASES = _cases()
IDS = [c["case"] for c in CASES]


# ---------------------------------------------------------------------------
# The writer
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_a_number_is_written_as_the_fixture_states(case):
    assert stored_json.dumps(_value(case)) == case["stored"]
    assert stored_json.dumps([{"value": _value(case)}]) == '[{"value": ' + case["stored"] + "}]"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_stored_text_reads_back_as_the_same_number(case):
    read = json.loads(case["stored"])
    assert _same(read, _read_back(case)), (read, case)
    # The gateway reads every number as a double: the fixture's bits are the
    # double of the number as written (zero for negative zero).
    assert case["f64_bits"] == _bits(0.0 if _value(case) == 0 else _value(case))


def test_a_float_keeps_its_decimal_point_and_an_integer_never_gains_one():
    assert stored_json.dumps(1e20) == "100000000000000000000.0"
    assert stored_json.dumps(10**20) == "100000000000000000000"
    assert stored_json.dumps(sys.float_info.max) == str(int(sys.float_info.max))[:17] + "0" * 292 + ".0"
    assert stored_json.dumps(int(sys.float_info.max)) == str(int(sys.float_info.max))
    for big in (1e16, -1e16, 1.5e300, 1e308, sys.float_info.max, -sys.float_info.max):
        stored = stored_json.dumps(big)
        assert "e" not in stored and stored.endswith(".0") and float(stored) == big


def test_negative_zero_is_written_as_zero_and_nothing_else_is_touched():
    assert stored_json.dumps(-0.0) == "0.0"
    assert stored_json.dumps({"a": [-0.0, -0.05, -0.0e0, 0.0]}) == '{"a": [0.0, -0.05, 0.0, 0.0]}'
    assert math.copysign(1.0, json.loads(stored_json.dumps(-0.0))) == 1.0


@pytest.mark.parametrize("value", [
    "1e+20", "-0.0", "x 1e+20 y", '"1e+20"', "\\\"1e+20", "é 1e+20", "1" + "0" * 400,
])
def test_text_is_never_rewritten(value):
    """A number inside a string is text: the writer rewrites number tokens only."""
    doc = {value: value, "n": [value, 1e20]}
    assert stored_json.dumps(doc) == json.dumps(doc).replace("1e+20]", "100000000000000000000.0]")
    assert json.loads(stored_json.dumps(doc)) == doc


@pytest.mark.parametrize("doc", [
    {}, [], None, True, "text", 0, 1.5, {"a": 1, "b": [True, None, "x", 0.25]},
    {"nested": {"deep": [[[1, 2.5, -3]]]}}, {"☃": "é"}, {1: "int key"},
])
def test_a_document_without_such_numbers_is_what_json_dumps_writes(doc):
    assert stored_json.dumps(doc) == json.dumps(doc)


def test_a_float_key_is_text_and_stays_as_json_writes_it():
    assert stored_json.dumps({1e20: 1e20}) == '{"1e+20": 100000000000000000000.0}'


@pytest.mark.parametrize("value, why", [
    (float("nan"), NON_FINITE_MESSAGE), (float("inf"), NON_FINITE_MESSAGE), (-float("inf"), NON_FINITE_MESSAGE),
    ({"a": [1, float("nan")]}, NON_FINITE_MESSAGE),
    (10**400, OUT_OF_RANGE_MESSAGE), (-(10**400), OUT_OF_RANGE_MESSAGE), ({"a": [int("9" * 309)]}, OUT_OF_RANGE_MESSAGE),
])
def test_a_number_json_has_not_is_refused_never_stored(value, why):
    """Postgres refuses NaN and the infinities in jsonb but SQLite stored
    them; an integer past a double's range is a row the gateway cannot read."""
    with pytest.raises(ValueError) as refused:
        stored_json.dumps(value)
    assert str(refused.value) == why


def test_an_integer_of_309_digits_within_a_doubles_range_is_kept():
    assert stored_json.dumps(int(sys.float_info.max)) == str(int(sys.float_info.max))
    assert stored_json.dumps(-int(sys.float_info.max)) == str(-int(sys.float_info.max))


# ---------------------------------------------------------------------------
# The engine binds every JSON value with the writer
# ---------------------------------------------------------------------------

def test_the_control_plane_engine_binds_json_with_the_writer():
    config = DatabaseConfig(url="postgresql+psycopg2://u:p@127.0.0.1:1/db", pool_size=1, command_timeout=0)
    assert config.get_engine_config()["json_serializer"] is stored_json.dumps
    assert stored_json.ENGINE_OPTIONS == {"json_serializer": stored_json.dumps}


def _create_engine_calls(root: Path) -> list:
    """`(file, line)` of every `create_engine(...)` call under `root` that
    does not bind JSON with the writer: neither `json_serializer=` nor a
    `**` of the engine options (`get_engine_config()`, `ENGINE_OPTIONS`)."""
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
            if name not in ("create_engine", "create_async_engine", "engine_from_config"):
                continue
            keywords = {k.arg for k in node.keywords}
            spread = [k.value for k in node.keywords if k.arg is None]
            if "json_serializer" in keywords or any(
                ast.unparse(v).endswith(("get_engine_config()", "ENGINE_OPTIONS")) for v in spread
            ):
                continue
            found.append((str(path.relative_to(root)), node.lineno))
    return found


PRODUCT_TREES = ["app", "enterprise/brutor_enterprise", "alembic"]


def test_every_engine_the_product_makes_binds_json_with_the_writer():
    for tree in PRODUCT_TREES:
        root = CONTROL_PLANE / tree
        if root.is_dir():
            assert _create_engine_calls(root) == [], tree


def test_the_engine_guard_catches_a_planted_engine(tmp_path):
    (tmp_path / "planted.py").write_text(
        "from sqlalchemy import create_engine\n"
        "import sqlalchemy\n"
        "a = create_engine('postgresql://x')\n"
        "b = sqlalchemy.create_engine('postgresql://x', pool_size=1)\n"
        "c = create_engine('postgresql://x', **other())\n"
        "ok1 = create_engine('postgresql://x', json_serializer=dumps)\n"
        "ok2 = create_engine(url, **db_config.get_engine_config())\n"
        "ok3 = create_engine(url, **stored_json.ENGINE_OPTIONS)\n"
    )
    assert _create_engine_calls(tmp_path) == [("planted.py", 3), ("planted.py", 4), ("planted.py", 5)]


# ---------------------------------------------------------------------------
# The round trip: SQLite and Postgres
# ---------------------------------------------------------------------------

BACKENDS = ["sqlite"] + (["postgres"] if os.environ.get("BRUTOR_PG_TESTS") == "1" else [])


@pytest.fixture(scope="module", params=BACKENDS)
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([create_argument_policies_router(BrutorLogger("test-stored-json"))])
        yield harness
        harness.close()
        return
    for url in throwaway_pg_database("stored_json_numbers"):
        harness = build_admin_harness(
            [create_argument_policies_router(BrutorLogger("test-stored-json")), ], database_url=url
        )
        yield harness
        harness.close()


def _policy(name: str, threshold, bound) -> ArgumentPolicy:
    return ArgumentPolicy(
        id=f"ap-{name}", tenant_id="t1", name=name, surface="mcp_input", target="*/transfer_funds",
        argument_key="*", analyzer="json",
        analyzer_config={"schema": {"properties": {"amount": {"maximum": bound}}}},
        rules=[{"allow_only_if": "field_present", "values": ["amount"]},
               {"deny_if": "field_gt", "field": "amount", "value": threshold}],
        enabled=True, severity="deny",
    )


@pytest.mark.parametrize("index", range(len(CASES)), ids=IDS)
def test_a_stored_number_reads_back_as_it_was_written(h, index):
    case = CASES[index]
    name = f"sj-{index}"
    s = h.Factory()
    try:
        s.add(_policy(name, _value(case), _value(case)))
        s.commit()
    finally:
        s.close()
    s = h.Factory()
    try:
        row = s.query(ArgumentPolicy).filter_by(tenant_id="t1", name=name).one()
        assert _same(row.rules[1]["value"], _read_back(case)), (row.rules[1]["value"], case)
        assert _same(row.analyzer_config["schema"]["properties"]["amount"]["maximum"], _read_back(case))
        # The row's own text: on Postgres jsonb's, which the gateway reads.
        stored = s.execute(text("SELECT rules FROM argument_policies WHERE id = :id"), {"id": f"ap-{name}"}).scalar()
        stored = json.loads(stored) if isinstance(stored, str) else stored  # SQLite: the text itself
        assert _same(stored[1]["value"], _read_back(case))
    finally:
        s.close()


@pytest.mark.parametrize("index", range(len(CASES)), ids=IDS)
def test_a_json_cast_and_a_json_column_bind_with_the_writer_too(h, index):
    """Not only a model's column: every bound value of a JSON type."""
    case = CASES[index]
    with h.Factory() as s:
        value = s.execute(select(type_coerce(literal([_value(case)], JSON), JSON))).scalar()
        assert _same(value[0], _read_back(case))
        if s.bind.dialect.name == "postgresql":
            value = s.execute(select(cast(literal([_value(case)], JSONB), JSONB))).scalar()
            assert _same(value[0], _read_back(case))


def test_a_json_column_of_a_table_that_is_not_a_model_reads_back_as_written(h):
    meta = MetaData()
    table = Table("stored_json_probe", meta, Column("id", String(8), primary_key=True), Column("doc", JSON))
    engine = h.Factory.kw["bind"]
    # The harness's own database (in-memory SQLite, or the scratch Postgres
    # database `throwaway_pg_database` made for this module), never the
    # configured one: the probe table goes with it, so nothing is dropped here.
    if engine.dialect.name == "sqlite":
        assert engine.url.database in (None, "", ":memory:"), engine.url
    else:
        assert engine.url.database.startswith("stored_json_numbers_"), engine.url.database
    table.create(engine)
    doc = [1e20, 10**20, sys.float_info.max, -0.0, 5e-324, 0.1]
    with engine.begin() as c:
        c.execute(table.insert().values(id="a", doc=doc))
    with engine.connect() as c:
        read = c.execute(select(table.c.doc)).scalar()
    assert [type(v) for v in read] == [float, int, float, float, float, float]
    assert read == [1e20, 10**20, sys.float_info.max, 0.0, 5e-324, 0.1]
    assert math.copysign(1.0, read[3]) == 1.0


def test_an_engine_made_without_the_writer_shows_the_defect(h):
    """The plant: the default serializer, on the same database, is what went
    wrong. Postgres reads a float of 1e16 or more back as an integer (the
    largest double as 309 digits) and drops the sign of zero; SQLite keeps
    the sign, so the two backends held different values."""
    url = h.Factory.kw["bind"].url
    plain = create_engine(url, future=True, **({"poolclass": StaticPool} if url.get_backend_name() == "sqlite" else {}))
    probe = type_coerce(literal([1e20, sys.float_info.max, -0.0], JSON), JSON)
    if url.get_backend_name() == "postgresql":
        probe = cast(literal([1e20, sys.float_info.max, -0.0], JSONB), JSONB)
    try:
        with plain.connect() as c:
            read = c.execute(select(probe)).scalar()
        if url.get_backend_name() == "postgresql":
            assert [type(v) for v in read] == [int, int, float]
            assert read[0] == 10**20 and read[1] == int("17976931348623157" + "0" * 292) != sys.float_info.max
            assert math.copysign(1.0, read[2]) == 1.0
        else:
            assert read[:2] == [1e20, sys.float_info.max] and math.copysign(1.0, read[2]) == -1.0
    finally:
        plain.dispose()

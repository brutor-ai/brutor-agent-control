# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The JSON text the control plane stores: every number reads back as written.

Postgres keeps a jsonb number as a `numeric`. A numeric has no exponent and
no signed zero, and it keeps the digits after a decimal point only when the
text has one: `1e+20` is stored and read back as `100000000000000000000`,
an integer, and `1.7976931348623157e+308` as an integer of 309 digits.
Python's `json.dumps` writes every float of magnitude 1e16 or more with an
exponent, so such a float came back from Postgres as an `int` (and from
SQLite as the float it was): a threshold, a schema bound or a budget
changed its type, and a large one its value as Python compares it.

`dumps` writes what `json.dumps` writes, except:

- a float written with a positive exponent is written out in full with a
  decimal point (`1e+20` -> `100000000000000000000.0`): the float's own
  shortest digits, so the text reads back as the same double, and a numeric
  keeps the point, so it reads back as a float;
- negative zero is written as zero: a numeric cannot hold it, and no
  comparison tells the two apart. One spelling, so both backends hold the
  same value;
- NaN, an infinity and an integer past a double's range are refused
  (`ValueError`, with the message of the JSON refusal): Postgres refuses
  the first two in jsonb while SQLite stored them, and the gateway, which
  reads every number of a row as a double, cannot read the third. The API
  refuses all three before they get here (`app.core.validation_errors`).

A negative exponent needs nothing: a numeric keeps every digit of `5e-324`
and prints it after a decimal point, which reads back as the same float.

The engine binds every JSON and JSONB value with `dumps`
(`ENGINE_OPTIONS`, in `DatabaseConfig.get_engine_config`): every model
column, cast and bound parameter of a JSON type. A raw statement binds a
string, which the engine does not serialize: one that writes JSON binds
`dumps(value)` itself (`tests/test_stored_json_raw_sql.py` guards it). The
gateway reads the
same rows: `core-gateway/tests/fixtures/stored_json_numbers.json` is the
contract both sides test.
"""

from __future__ import annotations

import json
import re
from decimal import Decimal
from typing import Any, Dict, Optional, Tuple

from app.core.validation_errors import (
    JSON_TOKEN, NON_FINITE_MESSAGE, OUT_OF_RANGE_MESSAGE, within_a_doubles_range,
)

# What `json.dumps` writes that a numeric would not read back as written
# (or that JSON has not): the common document has none, and is returned as
# `json.dumps` wrote it.
_REWRITE = re.compile(r"e\+|-0\.0|NaN|Infinity|[0-9]{309}")


def _number(match: "re.Match[str]") -> str:
    if match.group(1):
        raise ValueError(NON_FINITE_MESSAGE)
    number = match.group(2)
    if number is None:
        return match.group(0)  # a string: text, never rewritten
    if "e+" in number:
        return format(Decimal(number), "f") + ".0"
    if number == "-0.0":
        return "0.0"
    if len(number.lstrip("-")) > 308 and number.lstrip("-").isdigit() and not within_a_doubles_range(int(number)):
        raise ValueError(OUT_OF_RANGE_MESSAGE)
    return number


def dumps(value: Any, *, separators: Optional[Tuple[str, str]] = None) -> str:
    """`value` as the JSON text to store (see the module's docstring).
    `separators` as `json.dumps` takes them (a column default is written
    compact)."""
    text = json.dumps(value, separators=separators)
    if not _REWRITE.search(text):
        return text
    return JSON_TOKEN.sub(_number, text)


#: The engine options that bind every JSON value with `dumps`.
ENGINE_OPTIONS: Dict[str, Any] = {"json_serializer": dumps}

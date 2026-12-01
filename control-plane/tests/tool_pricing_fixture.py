# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The declared-price cases both planes run (`tool_pricing_cases.json`).

The file lives in the core (`core-gateway/tests/fixtures/`), which runs the
same cases through its resolver, its admission and its listings; this plane
reads the core's copy (`tests/core_repo.py`) and fails when it is absent, so
the two resolvers cannot drift apart unnoticed.
"""

from __future__ import annotations

import json
from decimal import Decimal
from functools import lru_cache
from typing import Any, Dict

from tests import core_repo

SCHEMA = "brutor/tool-pricing-cases/1"


@lru_cache(maxsize=1)
def cases() -> Dict[str, Any]:
    path = core_repo.core_repo_path() / "tests" / "fixtures" / "tool_pricing_cases.json"
    assert path.is_file(), (
        f"the declared-price cases are not in the core ({core_repo.core_revision()}): "
        f"{path} is missing, so this plane's resolver cannot be compared with the core's"
    )
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc.get("schema") == SCHEMA, f"{path} is {doc.get('schema')!r}, not {SCHEMA}"
    return doc


def section(name: str):
    return cases()[name]


def case_input(case: Dict[str, Any]) -> Any:
    """A case's request body: `input`, or `input_text` read the way the API
    reads a body (Python's JSON accepts NaN and Infinity, so the normaliser
    must refuse them itself)."""
    if "input_text" in case:
        return json.loads(case["input_text"])
    return case["input"]


def case_rates(case: Dict[str, Any], member: str = "rates"):
    """The exchange rates a case normalises with (none: only USD), under the
    case's price limit."""
    from datetime import datetime

    from app.services.pricing import _numbers as n

    rates = case.get(member) or {}
    return n.Rates(
        {
            cur: n.FxRate(cur, Decimal(r["usd_per_unit"]), r["id"],
                          datetime.fromisoformat(r["effective_at"].replace("Z", "+00:00")))
            for cur, r in rates.items()
        },
        limit=case_limit(case),
    )


def case_limit(case: Dict[str, Any]):
    """The tenant's maximum price per call and the installation ceiling a
    case is read under (the defaults when it names neither)."""
    from app.services.pricing import _numbers as n

    return n.PriceLimit(
        case.get("price_limit_micros", n.DEFAULT_PRICE_LIMIT_MICROS),
        case.get("ceiling_micros", n.DEFAULT_CEILING_MICROS),
    )


def as_micros(value: Any) -> Any:
    """`value` with every number a Decimal of its micro-USD value and every
    object a list of (key, value) pairs, so key order and price are compared
    and float spelling is not."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, dict) and "currency" in value and "rate" in value and "usd_per_unit" in (value["rate"] or {}):
        # A `declared` member: its amounts and rate are decimal strings, compared as they are.
        return [(k, v) for k, v in value.items()]
    if isinstance(value, (int, float)):
        return Decimal(repr(value)) * 1_000_000
    if isinstance(value, dict):
        return [(k, as_micros(v)) for k, v in value.items()]
    if isinstance(value, list):
        return [as_micros(v) for v in value]
    raise TypeError(type(value))

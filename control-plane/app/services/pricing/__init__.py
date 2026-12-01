# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Declared prices: the price tables of MCP servers (`mcp_pricing`), skills
(`skill_pricing`) and agent cards (`task_pricing`), one validator for the
three (`_numbers`), and the resolution rules the gateway charges by.

Every module answers a refusal as `PricingRefused(field, problem, message)`;
`refusal(...)` turns it into the 422 every price-carrying route answers:
`{"detail": {"code", "message", "field", "problem"}}`.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from app.core.refusal import Refusal
from app.services.pricing._numbers import (
    NOT_AN_OBJECT,
    ListPrice,
    Price,
    PricingRefused,
    decimal_text,
)


def refusal(code: str, refused: PricingRefused) -> Refusal:
    """The 422 for a refused price table."""
    return Refusal(422, code, refused.message, field=refused.field, problem=refused.problem)


def object_or_none(value: Any, code: str, what: str) -> Optional[Dict[str, Any]]:
    """What a request model checks of a price table: null or an object. The
    rest (rules 2 to 14, and the conversion at the tenant's rate) is checked
    by the route, which knows the tenant (`currency_rates.normalise_table`)."""
    if value is None or isinstance(value, dict):
        return value
    raise refusal(code, PricingRefused("", NOT_AN_OBJECT, f"{what} is a JSON object"))


def table_fields(column: str, stored: Any, declared_view: Callable[[Any], Any]) -> Dict[str, Any]:
    """A price table in a response: as it was declared (`<column>`: its
    currency and amounts, the form an operator edits), and as it is stored
    and charged (`<column>_normalised`: US dollars, with `declared`)."""
    return {column: declared_view(stored), f"{column}_normalised": stored}


__all__ = ["ListPrice", "Price", "PricingRefused", "decimal_text", "object_or_none", "refusal", "table_fields"]

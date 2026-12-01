# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An exact decimal column: NUMERIC on Postgres, exact everywhere.

Exchange rates and declared list prices are exact decimals (`1.0823`, a rate
with up to 18 decimal places): on Postgres they are NUMERIC(p, s) and read
back exactly. SQLite (the test suites' in-memory database) has no exact
decimal storage and would read them back through a binary float
(`1.08230000000000004`), so there the value is kept as its decimal text.
Reads answer a `Decimal` on either.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import Numeric, String
from sqlalchemy.types import TypeDecorator


class ExactNumeric(TypeDecorator):
    """NUMERIC(precision, scale) on Postgres; the exact decimal text elsewhere."""

    impl = Numeric
    cache_ok = True

    def __init__(self, precision: int, scale: int) -> None:
        super().__init__(precision, scale)
        self.precision = precision
        self.scale = scale

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Numeric(self.precision, self.scale))
        return dialect.type_descriptor(String(self.precision + 2))

    def process_bind_param(self, value: Any, dialect) -> Any:
        if value is None:
            return None
        exact = Decimal(str(value)) if not isinstance(value, Decimal) else value
        if dialect.name == "postgresql":
            return exact
        # The shortest exact text ("1", "0.37"), so SQLite compares it with a
        # number the way the CHECKs mean (`fx_rate = 1`).
        return format(exact.normalize(), "f")

    def process_result_value(self, value: Any, dialect) -> Optional[Decimal]:
        if value is None:
            return None
        return value if isinstance(value, Decimal) else Decimal(str(value))


__all__ = ["ExactNumeric"]

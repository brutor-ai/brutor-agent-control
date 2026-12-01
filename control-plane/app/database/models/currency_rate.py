# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's exchange rates for declared prices.

A price table (an MCP server's, a skill's, an agent card's) may be declared in
any ISO 4217 currency. The gateway charges, budgets and records in US dollars,
so the control plane converts every declared amount when the table is saved,
at the tenant's rate in effect for that currency. The tenant sets its rates;
nothing is fetched from outside.

`currency_rates` keeps every rate ever set: one row per tenant, currency and
instant it took effect. The rate in effect is the latest. Rows are never
updated or deleted (a new rate is a new row), so a stored table always names
the row it was converted with.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Numeric,
    String,
    UniqueConstraint,
)

from app.database import Base
from app.database.models.exact_numeric import ExactNumeric


class CurrencyRate(Base):
    """One exchange rate a tenant set: US dollars per unit of a currency, from an instant on."""

    __tablename__ = "currency_rates"

    id = Column(String(36), primary_key=True, comment="Rate id, named by the price tables converted with it")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant whose price tables use the rate",
    )
    currency = Column(String(3), nullable=False, comment="ISO 4217 code of the currency; never USD")
    usd_per_unit = Column(
        ExactNumeric(30, 18),
        nullable=False,
        comment="US dollars per one unit of the currency, exact; greater than 0",
    )
    effective_at = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="When the rate took effect (when it was set); the latest per currency is in effect",
    )
    created_by = Column(String(255), nullable=False, comment="Administrator who set the rate")
    source = Column(String(500), nullable=True, comment="Where the rate comes from, as the administrator noted it")

    __table_args__ = (
        UniqueConstraint("tenant_id", "currency", "effective_at", name="uq_currency_rates_effective"),
        CheckConstraint(
            "length(currency) = 3 AND upper(currency) = currency AND currency <> 'USD'",
            name="ck_currency_rates_currency",
        ),
        CheckConstraint("usd_per_unit > 0", name="ck_currency_rates_positive"),
        CheckConstraint(
            "source IS NULL OR length(source) BETWEEN 1 AND 500",
            name="ck_currency_rates_source",
        ),
        {"comment": "Exchange rates a tenant set for prices declared in a currency other than USD; history kept"},
    )

    def to_dict(self) -> Dict[str, Any]:
        from decimal import Decimal

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "currency": self.currency,
            "usd_per_unit": (
                format(Decimal(self.usd_per_unit).normalize(), "f") if self.usd_per_unit is not None else None
            ),
            "effective_at": self.effective_at.isoformat() if self.effective_at else None,
            "created_by": self.created_by,
            "source": self.source,
        }


__all__ = ["CurrencyRate"]

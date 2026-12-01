# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The daily cost roll-up of the audit log.

The governed plane of every cost view (Mission Control's breakdown, series
and monthly figures, the FOCUS export) reads the audit log, so it counts the
same calls at the same prices as the run ledger. Audit rows are pruned by
retention, so a closed UTC day is rolled up first and the prune waits for it:

* `cost_rollup_daily`: one row per tenant, UTC day and grain (cost kind,
  model provider and name, target and item, resource group, user, and for a
  declared price the list price behind it: the currency it was declared in,
  the declared amount and the exchange rate), with the dispatched calls, the
  failed and the unpriced ones, the cost and, for model rows, the tokens.
  NULLs are not distinct in the grain, so a grain with no user is one row.
* `cost_rollup_days`: one row per tenant and closed day, with when it closed,
  how many audit rows it read and the last row it read in the order the
  writer inserted them (`created_at`, then `id`), so a row that lands for a
  closed day is found and the day re-closed; and, once retention pruned some
  of the day's audit rows, the instant it pruned them before and how many,
  so the day is never aggregated again from what is left.

Neither table is in the audit chain; both are Community.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    PrimaryKeyConstraint,
    String,
    UniqueConstraint,
)

from sqlalchemy.orm import declared_attr

from app.constants.pricing import COST_KIND_MODEL, COST_KINDS
from app.database import Base
from app.database.models.exact_numeric import ExactNumeric

#: The grain of a roll-up row, in the order of the unique constraint.
GRAIN_COLUMNS = (
    "tenant_id",
    "day",
    "cost_kind",
    "provider",
    "model_name",
    "target_id",
    "target_name",
    "capability_name",
    "group_id",
    "user_id",
    "list_currency",
    "list_unit_price",
    "fx_rate",
)

_COST_KINDS_SQL = ", ".join(f"'{k}'" for k in COST_KINDS)


def _exact(value) -> Any:
    """An exact decimal as its shortest text, never a float; None stays None."""
    if value is None:
        return None
    from decimal import Decimal

    return format(Decimal(value).normalize(), "f")


class _CostRows:
    """The columns of a cost row: a tenant, a UTC day and grain, and the measures."""

    # BIGINT on Postgres; SQLite numbers only an INTEGER primary key itself.
    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)

    @declared_attr
    def tenant_id(cls):
        return Column(
            String(255),
            ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
            comment="Tenant of the audit rows",
        )

    day = Column(Date, nullable=False, comment="UTC day of the audit rows")
    cost_kind = Column(
        String(16),
        nullable=False,
        comment="model, tool, resource, prompt, skill or a2a_task",
    )
    provider = Column(String(100), nullable=True, comment="Model provider (model rows)")
    model_name = Column(String(200), nullable=True, comment="Model used (model rows)")
    target_id = Column(
        String(255),
        nullable=True,
        comment="MCP server, skill or agent card id (priced kinds)",
    )
    target_name = Column(String(255), nullable=True, comment="Its display name at roll-up time")
    capability_name = Column(
        String(1024),
        nullable=True,
        comment="Tool, resource URI pattern match, prompt or card skill",
    )
    group_id = Column(String(255), nullable=True, comment="Resource group of the rows")
    user_id = Column(String(255), nullable=True, comment="End user of the rows")
    list_currency = Column(
        String(3),
        nullable=True,
        comment="ISO 4217 currency the declared price was listed in (priced kinds); NULL otherwise",
    )
    list_unit_price = Column(
        ExactNumeric(24, 8),
        nullable=True,
        comment="Declared price per call in list_currency (priced kinds); NULL otherwise",
    )
    fx_rate = Column(
        ExactNumeric(30, 18),
        nullable=True,
        comment="US dollars per unit of list_currency the price was charged at; NULL otherwise",
    )
    calls = Column(BigInteger, nullable=False, comment="Dispatched calls")
    failed_calls = Column(
        BigInteger,
        nullable=False,
        comment=(
            "Dispatched calls with a non-2xx or error answer (charged unless their price "
            "entry charges on success)"
        ),
    )
    unpriced_calls = Column(
        BigInteger,
        nullable=False,
        comment="Dispatched priceable calls with no declared price",
    )
    cost_usd = Column(
        Numeric(18, 8),
        nullable=False,
        comment="Sum of llm_estimated_cost_usd (model) or tool_cost_usd (priced kinds)",
    )
    total_tokens = Column(BigInteger, nullable=False, comment="Model rows only; 0 otherwise")


def _row_constraints(table: str, comment: str):
    """The table arguments of a cost-row table: the same grain, checks and index under its own names."""
    return (
        UniqueConstraint(
            *GRAIN_COLUMNS,
            name=f"uq_{table}_grain",
            postgresql_nulls_not_distinct=True,
        ),
        Index(f"ix_{table}_tenant_day", "tenant_id", "day"),
        CheckConstraint(
            f"cost_kind IN ({_COST_KINDS_SQL})",
            name=f"ck_{table}_cost_kind",
        ),
        # Counts are never negative and never exceed the dispatched calls; a
        # cost is never negative; tokens and unpriced calls each belong to one
        # side of the split (model rows carry tokens, priced kinds can be
        # unpriced).
        CheckConstraint(
            "calls >= 0 AND failed_calls >= 0 AND failed_calls <= calls "
            "AND unpriced_calls >= 0 AND unpriced_calls <= calls "
            "AND cost_usd >= 0 AND total_tokens >= 0",
            name=f"ck_{table}_counts",
        ),
        CheckConstraint(
            f"(cost_kind = '{COST_KIND_MODEL}' AND unpriced_calls = 0) "
            f"OR (cost_kind <> '{COST_KIND_MODEL}' AND total_tokens = 0)",
            name=f"ck_{table}_kind_measures",
        ),
        # A list price is the three together, never on a model row; a
        # US-dollar list price is at rate 1.
        CheckConstraint(
            "(list_currency IS NULL) = (list_unit_price IS NULL) "
            "AND (list_currency IS NULL) = (fx_rate IS NULL) "
            f"AND (list_currency IS NULL OR cost_kind <> '{COST_KIND_MODEL}') "
            "AND (list_currency IS NULL OR (length(list_currency) = 3 "
            "AND upper(list_currency) = list_currency AND list_unit_price >= 0 AND fx_rate > 0 "
            "AND (list_currency <> 'USD' OR fx_rate = 1)))",
            name=f"ck_{table}_list_price",
        ),
        {"comment": comment},
    )


class CostRollupDaily(_CostRows, Base):
    """One tenant, UTC day and grain of the governed cost."""

    __tablename__ = "cost_rollup_daily"
    __table_args__ = _row_constraints(
        "cost_rollup_daily", "Governed cost per tenant, UTC day and grain, rolled up from the audit log"
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "day": self.day.isoformat() if self.day else None,
            "cost_kind": self.cost_kind,
            "provider": self.provider,
            "model_name": self.model_name,
            "target_id": self.target_id,
            "target_name": self.target_name,
            "capability_name": self.capability_name,
            "group_id": self.group_id,
            "user_id": self.user_id,
            "list_currency": self.list_currency,
            "list_unit_price": _exact(self.list_unit_price),
            "fx_rate": _exact(self.fx_rate),
            "calls": int(self.calls or 0),
            "failed_calls": int(self.failed_calls or 0),
            "unpriced_calls": int(self.unpriced_calls or 0),
            "cost_usd": float(self.cost_usd or 0),
            "total_tokens": int(self.total_tokens or 0),
        }


class CostRollupPruned(_CostRows, Base):
    """What retention deleted of a closed day, rolled up in the same grain as the day.

    The prune adds the rows it deletes here, in the same transaction, from
    the very rows it deletes. A day that is partly pruned and later gains a
    row it never read (one that appears behind the close) is rebuilt as this
    plus the rows that are left, so the day's roll-up keeps everything that
    was pruned and counts every row once."""

    __tablename__ = "cost_rollup_pruned_daily"
    __table_args__ = _row_constraints(
        "cost_rollup_pruned_daily",
        "The part of a cost roll-up day whose audit rows retention deleted, per tenant, UTC day and grain",
    )

    to_dict = CostRollupDaily.to_dict


class CostRollupDay(Base):
    """A tenant's closed UTC day: the roll-up holds it, and its audit rows may be pruned."""

    __tablename__ = "cost_rollup_days"

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant of the closed day",
    )
    day = Column(Date, nullable=False, comment="The closed UTC day")
    closed_at = Column(DateTime(timezone=True), nullable=False, comment="When the day was (last) closed")
    row_count = Column(
        BigInteger,
        nullable=False,
        comment="Audit rows of the day the roll-up read",
    )
    source_max_created_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="created_at of the last audit row read, in writer order; NULL = no rows",
    )
    source_max_id = Column(
        String(255),
        nullable=True,
        comment="id of the last audit row read, in writer order (created_at, id); NULL = no rows",
    )
    pruned_before = Column(
        DateTime(timezone=True),
        nullable=True,
        comment=(
            "Retention deleted the day's rolled-up audit rows before this instant; the day is "
            "never aggregated again from what is left. NULL = nothing pruned"
        ),
    )
    pruned_rows = Column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
        comment="Audit rows of the day retention deleted after they were rolled up",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "day", name="pk_cost_rollup_days"),
        # The writer-order position is a pair, set exactly when rows were read.
        CheckConstraint(
            "row_count >= 0 "
            "AND (source_max_id IS NULL) = (source_max_created_at IS NULL) "
            "AND (row_count = 0) = (source_max_id IS NULL)",
            name="ck_cost_rollup_days_source",
        ),
        # Only rows the roll-up read are pruned, and the marker says when.
        CheckConstraint(
            "pruned_rows >= 0 AND pruned_rows <= row_count "
            "AND (pruned_before IS NULL) = (pruned_rows = 0)",
            name="ck_cost_rollup_days_pruned",
        ),
        # The instant lies in the day (after its start, at most its end).
        CheckConstraint(
            "pruned_before IS NULL OR (pruned_before > (day::timestamp AT TIME ZONE 'UTC') "
            "AND pruned_before <= ((day + 1)::timestamp AT TIME ZONE 'UTC'))",
            name="ck_cost_rollup_days_pruned_in_day",
        ).ddl_if(dialect="postgresql"),
        {"comment": "Closed UTC days of the cost roll-up; the audit prune waits for a day's row"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "day": self.day.isoformat() if self.day else None,
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "row_count": int(self.row_count or 0),
            "source_max_created_at": (
                self.source_max_created_at.isoformat() if self.source_max_created_at else None
            ),
            "source_max_id": self.source_max_id,
            "pruned_before": self.pruned_before.isoformat() if self.pruned_before else None,
            "pruned_rows": int(self.pruned_rows or 0),
        }


__all__ = ["CostRollupDaily", "CostRollupDay", "GRAIN_COLUMNS"]

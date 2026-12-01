# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Exchange rates for declared prices (Community Edition).

* `GET /admin/currency-rates`: the rate in effect per currency and how many
  price tables are declared in each currency.
* `GET /admin/currency-rates/currencies`: the ISO 4217 currencies a price
  may be declared in, with their minor units.
* `GET /admin/currency-rates/{currency}/history`: every rate set for it.
* `PUT /admin/currency-rates/{currency}`: set a new rate. Every price table
  declared in the currency is converted again in the same transaction,
  audited, and the gateways are told; a rate that a table's prices cannot
  take is refused (422 `currency_rate_refused`).
* `PUT /admin/currency-rates/{currency}?dry_run=true`: the same conversion,
  run and rolled back: per price table the stored prices before and after,
  and every table the rate would refuse. Nothing is written, audited or
  announced. Needs `currency_rate:read` as well as `currency_rate:manage`.

The service is `app/services/currency_rates.py`. No rate is ever fetched from
outside.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Optional, Union

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.models.admin.currency_rate import (
    CurrenciesResponse,
    CurrencyRateHistoryResponse,
    CurrencyRateDryRunRefusal,
    CurrencyRateDryRunResponse,
    CurrencyRateDryRunTable,
    CurrencyRateInUse,
    CurrencyRateItem,
    CurrencyRateSet,
    CurrencyRateSetResponse,
    CurrencyRatesResponse,
    RenormalisedTable,
)
from app.core.admin_user.dependencies import (
    acting_tenant_id,
    get_audit_logger,
    get_current_admin,
    require_permission,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.currency_rate import CurrencyRate
from app.services import admin_audit
from app.services import currency_rates as rates
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.pricing import currencies

AUDIT_ACTION = "currency_rate.set"


def _item(row: Optional[CurrencyRate]) -> Optional[CurrencyRateItem]:
    if row is None:
        return None
    data = row.to_dict()
    return CurrencyRateItem(
        id=data["id"], currency=data["currency"], usd_per_unit=data["usd_per_unit"],
        effective_at=data["effective_at"], created_by=data["created_by"], source=data["source"],
    )


def _actor(admin) -> str:
    return str(getattr(admin, "username", None) or getattr(admin, "id", None) or "unknown")


def create_currency_rates_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(prefix="/admin/currency-rates", tags=["Currency Rates"])

    _may_read = require_permission(Permission.CURRENCY_RATE_READ)

    def _dry_run(db: Session, tenant_id: str, currency: str, body: CurrencyRateSet, admin) -> CurrencyRateDryRunResponse:
        try:
            result = rates.set_rate(
                db, tenant_id, currency, body.usd_per_unit, source=body.source, actor=_actor(admin), dry_run=True,
            )
            converted = {t.id: t for t in result.renormalised}
            refused = {t.id: t for t in result.refused}
            tables = []
            for kind, row in rates.tables_using(db, tenant_id, currency):
                if row.id in refused:
                    r = refused[row.id]
                    tables.append(CurrencyRateDryRunTable(
                        kind=r.kind, id=r.id, name=r.name, status="refused", before=r.before, after=None,
                        refusal=CurrencyRateDryRunRefusal(message=r.message, field=r.field, problem=r.problem),
                    ))
                else:
                    c = converted[row.id]
                    tables.append(CurrencyRateDryRunTable(
                        kind=c.kind, id=c.id, name=c.name, status="converted", before=c.before, after=c.after,
                    ))
            return CurrencyRateDryRunResponse(
                currency=currency,
                usd_per_unit=rates.n.decimal_of(Decimal(str(result.rate.usd_per_unit))),
                previous=_item(result.previous),
                tables=tables,
                refused=len(result.refused),
                would_apply=not result.refused,
            )
        finally:
            # The conversion ran for real; none of it stays.
            db.rollback()

    def _managing_tenant(
        request: Request, admin=Depends(require_permission(Permission.CURRENCY_RATE_MANAGE))
    ) -> str:
        """The tenant a write acts on, resolved before the body is read."""
        return acting_tenant_id(request, admin)

    @router.get(
        "",
        response_model=CurrencyRatesResponse,
        summary="List the exchange rates in effect",
        description=(
            "The rate in effect per currency (the latest set), in US dollars per unit, and per "
            "currency (USD included) how many MCP server, skill and agent card price tables are "
            "declared in it. Every price is charged in US dollars; a table declared in another "
            "currency was converted at the rate its stored form names."
        ),
    )
    def list_rates(
        request: Request,
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.CURRENCY_RATE_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        return CurrencyRatesResponse(
            rates=[_item(r) for r in rates.current(db, tenant_id)],
            in_use={cur: CurrencyRateInUse(**counts) for cur, counts in sorted(rates.in_use(db, tenant_id).items())},
        )

    @router.get(
        "/currencies",
        response_model=CurrenciesResponse,
        summary="List the currencies a price may be declared in",
        description=(
            "ISO 4217 currencies with a minor unit, sorted by code: `minor_unit` is the number of "
            "decimal places of the currency's minor unit, `max_decimals` the most a declared price "
            "may carry (four more: a micro-dollar is a ten-thousandth of a cent)."
        ),
    )
    def list_currencies(
        admin=Depends(require_permission(Permission.CURRENCY_RATE_READ)),
    ):
        return CurrenciesResponse(currencies=currencies.listed())

    @router.get(
        "/{currency}/history",
        response_model=CurrencyRateHistoryResponse,
        summary="Every rate set for a currency",
        description="Every rate ever set for the currency, newest first. Rates are never changed or deleted.",
    )
    def rate_history(
        currency: str,
        request: Request,
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.CURRENCY_RATE_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        rates.check_currency_code(currency)
        return CurrencyRateHistoryResponse(
            currency=currency, rates=[_item(r) for r in rates.history(db, tenant_id, currency)],
        )

    @router.put(
        "/{currency}",
        response_model=Union[CurrencyRateSetResponse, CurrencyRateDryRunResponse],
        summary="Set the exchange rate of a currency",
        description=(
            "Records a new rate for the currency, in US dollars per unit, effective now (the "
            "previous rates are kept). In the same transaction every MCP server, skill and agent "
            "card price table declared in the currency is converted again at the new rate "
            "(round half to even, to the micro-dollar): their US-dollar prices change, and so do "
            "the contracts of the AI Systems bound to them. Refused with 422 "
            "`currency_rate_invalid` (not an ISO 4217 code, USD, or a rate that is not above 0 "
            "with at most 18 decimals) or `currency_rate_refused` (a price of a table declared in "
            "the currency would exceed 1000 US dollars or round to 0; the table and field are "
            "named and nothing changes). Audited.\n\n"
            "With `dry_run=true` the same conversion runs in a transaction that is rolled back: "
            "the answer lists every price table declared in the currency with its stored prices "
            "before and after, and every table the rate would refuse (`status: refused`, with "
            "the field and the problem), still as 200; `would_apply` says whether the real "
            "change would succeed. Nothing is written, audited or announced to the gateways. "
            "The dry run needs `currency_rate:read` as well as `currency_rate:manage`."
        ),
    )
    def set_rate(
        currency: str,
        body: CurrencyRateSet,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin=Depends(require_permission(Permission.CURRENCY_RATE_MANAGE)),
        tenant_id: str = Depends(_managing_tenant),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        dry_run: bool = Query(
            False, description="Run the conversion and roll it back: nothing is written, audited or announced."
        ),
    ):
        _, admin_type = admin_and_type
        if dry_run:
            # Reading the rates is part of asking what a rate would do.
            _may_read(request, admin_and_type, audit, db)
            return _dry_run(db, tenant_id, currency, body, admin)
        result = rates.set_rate(
            db, tenant_id, currency, body.usd_per_unit, source=body.source, actor=_actor(admin),
        )
        # Tell the gateways, as an edit of each table would.
        for table in result.renormalised:
            if table.kind == rates.KIND_MCP_SERVER:
                block_on(invalidate_proxy_cache(request, "mcp_server", tenant_id, table.id, action="update"))
            elif table.kind == rates.KIND_SKILL:
                block_on(invalidate_proxy_cache(request, "skill", tenant_id, table.id, action="update"))
            else:
                block_on(invalidate_proxy_cache(request, "agent_card", tenant_id, table.id, action="update"))
        rate = result.rate.to_dict()
        previous = result.previous.to_dict() if result.previous is not None else None
        # The rate is a new row; the one it replaces (the rate in effect
        # until now) is the state before, the new one the state after.
        admin_audit.record(
            request, db, admin, admin_type,
            action=AUDIT_ACTION,
            resource_type="currency_rate",
            before=previous,
            after=rate,
            resource_id=result.rate.id,
            tenant_id=tenant_id,
            details={
                "currency": currency,
                "usd_per_unit": rate["usd_per_unit"],
                "previous_usd_per_unit": previous["usd_per_unit"] if previous else None,
                "previous_rate_id": previous["id"] if previous else None,
                "source": rate["source"],
                "renormalised": [
                    {**t.summary(), "old": t.before, "new": t.after} for t in result.renormalised
                ],
            },
        )
        logger.info(
            "Exchange rate set",
            context={"currency": currency, "tables": len(result.renormalised)},
        )
        return CurrencyRateSetResponse(
            rate=_item(result.rate),
            previous=_item(result.previous),
            renormalised=[RenormalisedTable(**t.summary()) for t in result.renormalised],
        )

    return router


__all__ = ["AUDIT_ACTION", "create_currency_rates_router"]

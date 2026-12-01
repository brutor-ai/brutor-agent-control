# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Exchange rates for declared prices: request and response models."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel


class CurrencyRateItem(BrutorModel):
    """One rate a tenant set."""

    id: str = Field(..., description="The rate's id; a stored price table names the rate it was converted at.")
    currency: str = Field(..., description="ISO 4217 code of the currency.")
    usd_per_unit: str = Field(..., description="US dollars per one unit of the currency, as an exact decimal string.")
    effective_at: str = Field(..., description="When the rate took effect (when it was set), RFC 3339.")
    created_by: str = Field(..., description="The administrator who set it.")
    source: Optional[str] = Field(None, description="Where the rate comes from, as the administrator noted it.")


class CurrencyRateInUse(BrutorModel):
    """How many price tables of each kind are declared in one currency."""

    mcp_server: int = 0
    skill: int = 0
    agent_card: int = 0


class CurrencyRatesResponse(BrutorModel):
    billing_currency: str = Field(
        "USD", description="The currency every price is charged, budgeted and recorded in; its rate is always 1."
    )
    rates: List[CurrencyRateItem] = Field(
        default_factory=list, description="The rate in effect per currency, sorted by currency."
    )
    in_use: Dict[str, CurrencyRateInUse] = Field(
        default_factory=dict,
        description="Per currency (USD included), the price tables declared in it: MCP servers, skills, agent cards.",
    )


class CurrencyRateHistoryResponse(BrutorModel):
    currency: str
    rates: List[CurrencyRateItem] = Field(default_factory=list, description="Every rate set for it, newest first.")


class CurrencyItem(BrutorModel):
    code: str = Field(..., description="ISO 4217 code.")
    minor_unit: int = Field(..., description="Decimal places of the currency's minor unit (USD 2, JPY 0, KWD 3).")
    max_decimals: int = Field(..., description="Most decimal places a price declared in it may carry (minor unit + 4).")


class CurrenciesResponse(BrutorModel):
    currencies: List[CurrencyItem]


class CurrencyRateSet(BrutorModel):
    """A new rate for one currency."""

    model_config = ConfigDict(extra="forbid")

    usd_per_unit: Union[str, float, int] = Field(
        ...,
        description=(
            "US dollars per one unit of the currency: above 0, at most 1000000, at most 18 decimal "
            "places. Best sent as a decimal string (\"1.0823\"), which is kept exactly."
        ),
    )
    source: Optional[str] = Field(
        None, description="Where the rate comes from (1 to 500 characters), for example a reference rate and its date."
    )


class RenormalisedTable(BrutorModel):
    kind: str = Field(..., description="mcp_server, skill or agent_card.")
    id: str
    name: Optional[str] = None


class CurrencyRateSetResponse(BrutorModel):
    rate: CurrencyRateItem = Field(..., description="The rate now in effect.")
    previous: Optional[CurrencyRateItem] = Field(None, description="The rate it replaced; null for the first.")
    renormalised: List[RenormalisedTable] = Field(
        default_factory=list,
        description=(
            "Every price table declared in the currency, converted again at the new rate in the "
            "same transaction (their US-dollar prices, and the contracts of the AI Systems bound "
            "to them, change with it)."
        ),
    )


class CurrencyRateDryRunRefusal(BrutorModel):
    message: str
    field: Optional[str] = Field(None, description="The price field that would break.")
    problem: Optional[str] = Field(None, description="out_of_range or rounds_to_zero.")


class CurrencyRateDryRunTable(BrutorModel):
    kind: str = Field(..., description="mcp_server, skill or agent_card.")
    id: str
    name: Optional[str] = None
    status: str = Field(..., description="`converted`: the rate would convert it; `refused`: it would refuse it.")
    before: Dict[str, Any] = Field(..., description="The stored (normalised, US-dollar) price table now.")
    after: Optional[Dict[str, Any]] = Field(
        None, description="The stored price table at the new rate; null for a table the rate would refuse."
    )
    refusal: Optional[CurrencyRateDryRunRefusal] = None


class CurrencyRateDryRunResponse(BrutorModel):
    """What setting a rate would do: nothing was written, audited or announced."""

    dry_run: bool = Field(True, description="Always true: the conversion ran and was rolled back.")
    currency: str
    usd_per_unit: str = Field(..., description="The rate, as it would be recorded.")
    previous: Optional[CurrencyRateItem] = Field(None, description="The rate in effect now; null when none was set.")
    tables: List[CurrencyRateDryRunTable] = Field(
        default_factory=list, description="Every price table declared in the currency, converted or refused."
    )
    refused: int = Field(0, description="How many tables the rate would refuse.")
    would_apply: bool = Field(..., description="True when the real change would succeed (no table refuses).")

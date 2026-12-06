# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The price tables as documents: one closed model per table as it is
declared (an MCP server's `tool_pricing`, an agent card's `task_pricing`,
a skill's `pricing`),
for the configuration kinds that carry them and the schemas they publish.

The models state the members and types of a declared table, the members
the readers take (`mcp_pricing.read`, `task_pricing.read`,
`skill_pricing.MEMBERS`, and the
gateway's readers of the stored table, `services/tool_pricing.rs`); the
rules that need the tenant (its exchange rates, its maximum price) or that
compare entries (one pattern per shape) stay the readers', which run when a
table is saved. `tests/test_price_table_documents.py` holds the models to
the readers on every member.

A stored table also carries `declared` (the currency it was declared in and
its amounts): the product writes it, a declared table never states it.
"""

from __future__ import annotations

from typing import Annotated, Dict, List, Literal, Union

from pydantic import ConfigDict, Field, StrictFloat, StrictInt, StrictStr
from app.core.model_base import BrutorModel

from app.services.pricing import _numbers as n

#: A price: a JSON number of the table's currency (never a string or a
#: boolean), at least 0; its precision and range are the reader's rules.
Price = Annotated[Union[Annotated[StrictInt, Field(ge=0)], Annotated[StrictFloat, Field(ge=0)]],
                  Field(description="A JSON number of the table's currency, 0 or more")]
ChargeOn = Literal["dispatch", "success"]
Currency = Annotated[StrictStr, Field(pattern=r"^[A-Z]{3}$", description="An ISO 4217 currency code in upper case")]
Source = Annotated[StrictStr, Field(max_length=n.MAX_SOURCE_LENGTH, description="Where the prices come from")]
Name = Annotated[StrictStr, Field(min_length=1, max_length=n.MAX_NAME_LENGTH)]

_CHARGE_ON = ("When the price is charged: dispatch (the default: when the call is sent upstream) or success "
              "(only when it answers without an error); only with a price")


class _Closed(BrutorModel):
    model_config = ConfigDict(extra="forbid")


class ToolPrice(_Closed):
    """A tool's price; an entry without one marks the tool unpriced."""

    per_call: Price = Field(None, description="The price of one call")
    charge_on: ChargeOn = Field(None, description=_CHARGE_ON)


class ResourceUriPrice(_Closed):
    """The price of a read of the resources a URI or URI template matches."""

    pattern: StrictStr = Field(..., min_length=1, max_length=1024,
                               description="An absolute URI or a URI template ({name} or {+name} expressions)")
    per_read: Price = Field(None, description="The price of one read")
    charge_on: ChargeOn = Field(None, description=_CHARGE_ON)


class ResourcePrices(_Closed):
    default_per_read: Price = Field(None, description="The price of a read no pattern prices")
    uris: List[ResourceUriPrice] = Field(None, max_length=n.MAX_ENTRIES, description="Prices per URI pattern")


class PromptPrice(_Closed):
    per_get: Price = Field(None, description="The price of one get")
    charge_on: ChargeOn = Field(None, description=_CHARGE_ON)


class PromptPrices(_Closed):
    default_per_get: Price = Field(None, description="The price of a get of a prompt not named")
    names: Dict[Name, PromptPrice] = Field(None, max_length=n.MAX_ENTRIES, description="Prices per prompt name")


class McpToolPricingDocument(_Closed):
    """An MCP server's price table as declared: what a tool call, a resource
    read and a prompt get on the server cost, in one currency."""

    currency: Currency
    default_per_call: Price = Field(None, description="The price of a call of a tool not named")
    tools: Dict[Name, ToolPrice] = Field(None, max_length=n.MAX_ENTRIES, description="Prices per tool name")
    resources: ResourcePrices = Field(None, description="Prices of resource reads")
    prompts: PromptPrices = Field(None, description="Prices of prompt gets")
    source: Source = Field(None)


class TaskPrice(_Closed):
    per_task: Price = Field(None, description="The price of one task")
    charge_on: ChargeOn = Field(None, description=_CHARGE_ON)


class TaskPricingDocument(_Closed):
    """An agent card's task prices as declared: what one A2A task created
    at the agent costs, per card skill or by default, in one currency."""

    currency: Currency
    default_per_task: Price = Field(None, description="The price of a task of a skill not named")
    skills: Dict[Name, TaskPrice] = Field(None, max_length=n.MAX_ENTRIES, description="Prices per card skill id")
    source: Source = Field(None)


class SkillPricingDocument(_Closed):
    """A skill's price as declared: what one invocation of the skill costs,
    whatever the number of scripts it runs, in one currency."""

    currency: Currency
    per_invocation: Price = Field(None, description="The price of one invocation; omitted: the skill is unpriced")
    charge_on: ChargeOn = Field(None, description=("When the price is charged: dispatch (the default: when the "
                                                   "skill runs) or success (only when it succeeds); only with a "
                                                   "price"))
    source: Source = Field(None)


#: The members of each table whose own keys are identifiers (a tool's name,
#: a prompt's name, a card skill's id), never renamed.
MCP_IDENTIFIER_MAPS = frozenset({"tools", "names"})
TASK_IDENTIFIER_MAPS = frozenset({"skills"})

__all__ = ["MCP_IDENTIFIER_MAPS", "McpToolPricingDocument", "SkillPricingDocument", "TASK_IDENTIFIER_MAPS",
           "TaskPricingDocument"]


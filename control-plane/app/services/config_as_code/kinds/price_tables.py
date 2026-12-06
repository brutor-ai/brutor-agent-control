# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A price table in a configuration file: an MCP server's `toolPricing`, an
agent card's `taskPricing`, a skill's `pricing`.

A file writes the table as declared (its currency and amounts), its member
names in camelCase (`defaultPerCall`, `perCall`, `chargeOn`) and its
identifiers as they are (a tool's or a prompt's name, a card skill's id).
The block is the closed model of the declared table
(`app.services.pricing.documents`); the kind sends the product's form to
the reader that saves it (`currency_rates.normalise_table`) and writes the
stored table back as declared, in the file's form. A refusal of the reader
(a price too precise, a currency without a rate, two patterns of one shape)
names the member as the file writes it.
"""

from __future__ import annotations

from typing import Any, FrozenSet, List, Optional, Type

from pydantic import BaseModel

from app.services.config_as_code.kinds import closed, doc_case
from app.services.config_as_code.kinds.base import Problem
from app.services.pricing import documents


def _vocabulary(model: Type[BaseModel]) -> FrozenSet[str]:
    """Every member name of a table, at every depth, as the product names it."""
    out = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "properties" and isinstance(value, dict):
                    out.update(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(model.model_json_schema())
    return frozenset(out)


class Table:
    """One kind of price table as a file writes it."""

    def __init__(self, model: Type[BaseModel], identifier_maps: FrozenSet[str], description: str) -> None:
        self.model = model
        self.verbatim = identifier_maps
        self.vocabulary = _vocabulary(model)
        self.annotation = closed.block(model, description, camel=True, verbatim=identifier_maps)

    def to_product(self, value: Any) -> Any:
        return doc_case.to_product(value, self.verbatim) if value is not None else None

    def to_file(self, value: Any) -> Any:
        return doc_case.to_file(value, self.verbatim) if value is not None else None

    def file_path(self, field: str) -> str:
        """A reader's path (`tools.screen_entity.per_call`, `resources.uris[0].per_read`)
        as the file names it: member names in camelCase, identifiers as they are."""
        out: List[str] = []
        under_map = False
        for segment in field.split(".") if field else []:
            name, _, index = segment.partition("[")
            if not under_map and name in self.vocabulary:
                name = doc_case.camel(name)
            out.append(name + (f"[{index}" if index else ""))
            under_map = not under_map and segment in self.verbatim
        return ".".join(out)

    def file_message(self, message: str) -> str:
        """A reader's sentence with every member it names as the file writes it."""
        return doc_case.file_message(message, self.vocabulary)

    def problem(self, document: str, path: str, detail: Any) -> Optional[Problem]:
        """The plan's problem for a reader's refusal (`{code, message, field, problem}`),
        at the file's path; None for a refusal that is not the table's."""
        if not isinstance(detail, dict) or "field" not in detail:
            return None
        field = str(detail.get("field") or "")
        where = f"{path}.{self.file_path(field)}" if field else path
        return Problem(document, where, self.file_message(str(detail.get("message") or "")),
                       str(detail.get("code") or "invalid"))


MCP_TOOL_PRICING = Table(
    documents.McpToolPricingDocument, documents.MCP_IDENTIFIER_MAPS,
    "The server's price table as declared (camelCase; tool and prompt names as they are): currency (ISO 4217), "
    "defaultPerCall, tools (by tool name: perCall, chargeOn), resources (defaultPerRead, uris: pattern, perRead, "
    "chargeOn), prompts (defaultPerGet, names: by prompt name, perGet, chargeOn) and source. A price is a JSON "
    "number of the currency; the tenant's rate converts it to US dollars when it is saved.",
)

TASK_PRICING = Table(
    documents.TaskPricingDocument, documents.TASK_IDENTIFIER_MAPS,
    "The card's task prices as declared (camelCase; card skill ids as they are): currency (ISO 4217), "
    "defaultPerTask, skills (by card skill id: perTask, chargeOn) and source. A price is a JSON number of the "
    "currency; the tenant's rate converts it to US dollars when it is saved.",
)

SKILL_PRICING = Table(
    documents.SkillPricingDocument, frozenset(),
    "The skill's price as declared (camelCase): currency (ISO 4217), perInvocation (what one invocation costs, "
    "whatever the number of scripts it runs), chargeOn (dispatch, the default, or success) and source. A price "
    "is a JSON number of the currency; the tenant's rate converts it to US dollars when it is saved. Omitted: "
    "the skill is unpriced. A price change never republishes the skill.",
)

__all__ = ["MCP_TOOL_PRICING", "SKILL_PRICING", "TASK_PRICING", "Table"]


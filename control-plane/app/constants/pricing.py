# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Declared prices — the wire vocabulary

The core writes `proxy_logs.priced_kind` on every dispatched priceable call
and the run ledger counts unpriced calls per kind; the control plane reads
both, rolls the audit log up per day and kind, and grades the cost claims.
The literals cross the repository boundary, so they are listed once here and
in the core's `tool_pricing::PriceKind`.

* **Price kinds**: what a priceable call is. `tool` (`tools/call`),
  `resource` (`resources/read`), `prompt` (`prompts/get`), `skill` (one
  skill invocation), `a2a_task` (an A2A request that creates a task).
* **Cost kinds**: the rows of the daily cost roll-up: `model` (rows that
  carry a model cost) and every price kind.
"""

from __future__ import annotations

from typing import Tuple

PRICE_KIND_TOOL = "tool"
PRICE_KIND_RESOURCE = "resource"
PRICE_KIND_PROMPT = "prompt"
PRICE_KIND_SKILL = "skill"
PRICE_KIND_A2A_TASK = "a2a_task"

#: `proxy_logs.priced_kind`, in the order the core declares them.
PRICE_KINDS: Tuple[str, ...] = (
    PRICE_KIND_TOOL,
    PRICE_KIND_RESOURCE,
    PRICE_KIND_PROMPT,
    PRICE_KIND_SKILL,
    PRICE_KIND_A2A_TASK,
)

COST_KIND_MODEL = "model"

#: `cost_rollup_daily.cost_kind`.
COST_KINDS: Tuple[str, ...] = (COST_KIND_MODEL, *PRICE_KINDS)

__all__ = [
    "COST_KINDS",
    "COST_KIND_MODEL",
    "PRICE_KINDS",
    "PRICE_KIND_A2A_TASK",
    "PRICE_KIND_PROMPT",
    "PRICE_KIND_RESOURCE",
    "PRICE_KIND_SKILL",
    "PRICE_KIND_TOOL",
]

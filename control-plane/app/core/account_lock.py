# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The answer to a caller whose account cannot be used: 423, a coded refusal
(`app/core/refusal.py`).

    {"detail": {"code": "deactivated", "message": "<text>"}}

An administrator's account has one state that stops it: deactivated (an
administrator deactivates it, and reactivates it). Wrong answers never lock
an account (`app/core/admin_user/lockout.py`: a backoff, a proof of work and
rate limits instead), and there is no other lock.

A route refuses with `raise refusal(row)`, and declares the answer with
`responses=RESPONSES`.
"""

from __future__ import annotations

from typing import Any, Dict, Literal, Optional

from pydantic import Field
from app.core.model_base import BrutorModel

from app.core.refusal import Refusal

DEACTIVATED = "deactivated"
REASONS = (DEACTIVATED,)


class AccountLockedDetail(BrutorModel):
    """The detail of a 423."""

    code: Literal["deactivated"] = Field(..., description="`deactivated`: the account is deactivated")
    message: str = Field(..., description="What happened and what ends it, in words")


class AccountLockedResponse(BrutorModel):
    """The body of a 423."""

    detail: AccountLockedDetail


#: For `responses=` on a route that can answer 423.
RESPONSES: Dict[int | str, Dict[str, Any]] = {
    423: {
        "model": AccountLockedResponse,
        "description": "The account is deactivated",
    }
}


class AccountLocked(Refusal):
    """423, coded with the reason."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            raise ValueError(f"unknown reason: {reason!r}")
        self.reason = reason
        super().__init__(423, reason, "This account is deactivated. An administrator must reactivate it.")


def reason_for(row: Any) -> Optional[str]:
    """Why `row`'s account cannot be used right now, or None. Reads only."""
    return None if row.is_active else DEACTIVATED


def refusal(row: Any) -> AccountLocked:
    """The 423 for an account that cannot be used."""
    return AccountLocked(DEACTIVATED)

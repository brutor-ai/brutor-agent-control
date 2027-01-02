# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A gateway's refusal of a tenant that has its share of something in use, passed
on to the administrator who asked: with the code and the sentence the gateway
gave, which say what is in use and what to do."""

from __future__ import annotations

from typing import Optional

import httpx

from app.core.refusal import Refusal

CODES = frozenset({"plan_capacity_in_use", "plan_calls_exhausted"})


def refusal_in(response: httpx.Response) -> Optional[Refusal]:
    """The refusal in a 429 of the gateway; None when it is another's."""
    if response.status_code != 429:
        return None
    try:
        error = response.json()["error"]
        code, message = error["code"], error["message"]
        seconds = int(response.headers.get("Retry-After", "5"))
    except (ValueError, KeyError, TypeError):
        return None
    if code not in CODES or not isinstance(message, str) or not message:
        return None
    return Refusal(429, code, message, headers={"Retry-After": str(max(1, seconds))})

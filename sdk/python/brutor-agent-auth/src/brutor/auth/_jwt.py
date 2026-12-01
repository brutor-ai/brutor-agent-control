# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Reading a JWT's claims without verifying it: the SDK is a client, the gateway verifies."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from brutor.auth._errors import WorkloadTokenError


def claims(token: str, what: str) -> dict[str, Any]:
    """The payload of a compact JWT. ``what`` names the token in the error, never its value."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        raise WorkloadTokenError(f"the {what} is not a JWT")
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError):
        raise WorkloadTokenError(f"the {what} is not a JWT") from None
    if not isinstance(payload, dict):
        raise WorkloadTokenError(f"the {what} is not a JWT")
    return payload


def expiry(payload: dict[str, Any], what: str) -> float:
    """The ``exp`` claim, in epoch seconds."""
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        raise WorkloadTokenError(f"the {what} has no exp claim")
    return float(exp)

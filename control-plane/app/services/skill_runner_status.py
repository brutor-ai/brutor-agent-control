# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The skill runner's state, as the Core Gateway sees it.

The control plane cannot reach the skill runner: the runner sits on a
network whose only other member is the Core Gateway. The gateway asks the
runner's `/health` live and answers it on its own `GET /health` to the
platform service key (`components.skill_runner`): `ready`, `unavailable`
(the runner's sandbox self-test fails, so every Agent Skill script is
refused, `sandbox_unavailable`; the `detail` names each failing check's
reason once, which names its remedy), `unreachable` or `not_configured`.
This module transports that answer, with the platform service key
(`BRUTOR_GATEWAY_SERVICE_API_KEY`), to `BRUTOR_GATEWAY_INTERNAL_URL`, the
pattern of `core_identity_client`.

With it comes, for each skill scanner, whether it works where the runner is
(`scanners`): the runner tries each once after its start. A scanner that does
not work leaves the state as it is, because scripts run without one; what stops
is the publishing of a version whose admission needs it.

A gateway that does not answer, or answers something that is not the
runner's state, is `unknown`, never a guess. The answer is kept per process
for `TTL_S` seconds, answer or failure alike, so a page that polls does not
make each read wait on the gateway.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.constants.proxy import gateway_service_api_key, proxy_internal_url
from app.services.first_party_http import first_party_client

HEALTH_PATH = "/health"
#: The gateway asks the runner within 1.5 s; this leaves it room to answer.
TIMEOUT_S = 3.0
#: How long one answer (or the failure to get one) is kept.
TTL_S = 10.0

#: The states the gateway answers, and the one this module adds.
STATES = ("ready", "unavailable", "unreachable", "not_configured", "unknown")

#: Tests replace the transport with a stub of the core.
_TRANSPORT: Optional[httpx.BaseTransport] = None

_lock = threading.Lock()
_kept: Optional[Tuple[float, Dict[str, Any]]] = None

#: What the gateway says of a scanner.
SCANNER_STATES = ("works", "broken", "not_checked", "not_installed")

GATEWAY_SILENT = (
    "Unknown: the Core Gateway, which is the only service that reaches the skill runner, "
    "did not answer."
)


def _unknown(detail: str) -> Dict[str, Any]:
    return {
        "state": "unknown",
        "detail": detail,
        "effect": GATEWAY_SILENT,
        "backend": None,
        "failed_checks": {},
        "checked_at": None,
        "scanners": [],
    }


def _scanners(listed: Any) -> List[Dict[str, Any]]:
    """The scanners in the gateway's answer; one that does not read is left out."""
    return [
        {
            "id": s["id"],
            "state": s["state"],
            "detail": s["detail"],
            "checked_at": s.get("checked_at") if isinstance(s.get("checked_at"), str) else None,
        }
        for s in (listed if isinstance(listed, list) else [])
        if isinstance(s, dict) and s.get("state") in SCANNER_STATES
        and isinstance(s.get("id"), str) and isinstance(s.get("detail"), str)
    ]


def _read(body: Any) -> Dict[str, Any]:
    """The runner's state from the gateway's health detail, or `unknown`."""
    status = body.get("components", {}).get("skill_runner") if isinstance(body, dict) else None
    if not isinstance(status, dict):
        return _unknown("the Core Gateway's health detail has no skill runner state")
    state = status.get("state")
    detail = status.get("detail")
    effect = status.get("effect")
    if state not in STATES[:4] or not isinstance(detail, str) or not isinstance(effect, str):
        return _unknown("the Core Gateway's skill runner state cannot be read")
    failed = status.get("failed_checks")
    return {
        "state": state,
        "detail": detail,
        "effect": effect,
        "backend": status.get("backend") if isinstance(status.get("backend"), str) else None,
        "failed_checks": {
            str(k): str(v) for k, v in failed.items() if isinstance(v, str)
        } if isinstance(failed, dict) else {},
        "checked_at": status.get("checked_at") if isinstance(status.get("checked_at"), str) else None,
        "scanners": _scanners(status.get("scanners")),
    }


def _ask() -> Dict[str, Any]:
    try:
        base = proxy_internal_url()
    except Exception:  # noqa: BLE001 - not configured: nothing to reach
        return _unknown("BRUTOR_GATEWAY_INTERNAL_URL is not set")
    key = gateway_service_api_key()
    if not key:
        return _unknown("BRUTOR_GATEWAY_SERVICE_API_KEY is not set")
    try:
        with first_party_client(
            "core-gateway", transport=_TRANSPORT, timeout=TIMEOUT_S, follow_redirects=False
        ) as client:
            response = client.get(f"{base}{HEALTH_PATH}", headers={"Authorization": f"Bearer {key}"})
    except httpx.HTTPError as exc:
        return _unknown(f"the Core Gateway could not be reached ({exc.__class__.__name__})")
    if response.status_code != 200:
        return _unknown(f"the Core Gateway answered {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        return _unknown("the Core Gateway's answer is not JSON")
    return _read(body)


def skill_runner_status() -> Dict[str, Any]:
    """`state`, `detail`, `effect`, `backend`, `failed_checks`, `checked_at`,
    `scanners`.
    Never raises: a gateway that cannot say is `unknown`."""
    global _kept
    now = time.monotonic()
    with _lock:
        kept = _kept
    if kept is not None and now - kept[0] < TTL_S:
        return dict(kept[1])
    answer = _ask()
    with _lock:
        _kept = (now, answer)
    return dict(answer)


def forget() -> None:
    """Drop the kept answer (the next call asks the gateway)."""
    global _kept
    with _lock:
        _kept = None

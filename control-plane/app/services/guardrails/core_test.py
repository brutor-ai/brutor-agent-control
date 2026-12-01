# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The guardrail Test: one saved configuration run by the gateway's own
orchestrator (`POST /v1/internal/guardrails/test`).

The verdict an operator reads in the console is the verdict production
would give: the same detectors, providers (Bedrock, Presidio, Lakera,
OpenAI moderation, a custom webhook), per-surface overrides, timeouts,
`fail_open` and placeholders, because it is the same code. The control
plane evaluates nothing itself; a second implementation here drifted from
the gateway (a provider it did not implement passed every test). This
module only transports, with the platform service key
(`BRUTOR_GATEWAY_SERVICE_API_KEY`) and `X-Tenant-ID`, to
`BRUTOR_GATEWAY_INTERNAL_URL`.

The test content can carry personal data. It is sent in the request body
and nowhere else, and this module never logs it and never puts it in an
exception message.

The gateway's answer (200):

    {"action": "allow" | "warn" | "redact" | "block",
     "violations": [{"config_id", "config_name", "check", "action",
                     "message", "surface"}],
     "redacted_content": str | null,     # set when action is "redact"
     "notes": [{"kind": "build_warning" | "degraded" | "skipped"
                        | "surface_off",
                "check": str | null, "message": str}],
     "duration_ms": float}

Its refusals are coded (`{"error": {"code", "message", ...}}`) and are
handed on as they are: an unknown provider (`guardrail_provider_unknown`),
a configuration that does not exist (`guardrail_config_not_found`), a
surface that is not one (`guardrail_surface_unknown`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from app.constants.proxy import gateway_service_api_key, proxy_internal_url
from app.services.first_party_http import first_party_client

TEST_PATH = "/v1/internal/guardrails/test"

#: The gateway's own budget is the configuration's per-check timeout times
#: its checks; this bounds the wait for one test as a whole.
TIMEOUT_S = 60.0

ACTIONS = ("allow", "warn", "redact", "block")
NOTE_KINDS = ("build_warning", "degraded", "skipped", "surface_off")

#: Tests replace the transport with a stub of the gateway.
_TRANSPORT: Optional[httpx.BaseTransport] = None


class CoreUnavailable(Exception):
    """The gateway could not run the test: unreachable, or no readable
    answer. The message names what happened and never the content."""


class CoreRefused(Exception):
    """The gateway refused the test with a coded refusal."""

    def __init__(self, status_code: int, code: str, message: str, context: Dict[str, Any]):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.context = context


def _headers(tenant_id: str) -> Dict[str, str]:
    headers = {"Content-Type": "application/json", "X-Tenant-ID": tenant_id}
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers


def _refusal(response: httpx.Response) -> Optional[CoreRefused]:
    try:
        body = response.json()
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return None
    code, message = error.get("code"), error.get("message")
    if not isinstance(code, str) or not isinstance(message, str):
        return None
    context = {k: v for k, v in error.items() if k not in ("code", "message")}
    return CoreRefused(response.status_code, code, message, context)


def _verdict(body: Any) -> Dict[str, Any]:
    """The answer, checked member by member: a verdict this module cannot
    read is not reported as one."""
    if not isinstance(body, dict):
        raise CoreUnavailable("the gateway's answer is not an object")
    action = body.get("action")
    if action not in ACTIONS:
        raise CoreUnavailable("the gateway's answer has no readable action")
    violations = body.get("violations")
    notes = body.get("notes")
    if not isinstance(violations, list) or not isinstance(notes, list):
        raise CoreUnavailable("the gateway's answer has no readable violations or notes")
    out_violations: List[Dict[str, Any]] = []
    for v in violations:
        if not isinstance(v, dict) or v.get("action") not in ACTIONS or not isinstance(v.get("check"), str):
            raise CoreUnavailable("the gateway's answer has an unreadable violation")
        out_violations.append({
            "check": v["check"],
            "action": v["action"],
            "message": v.get("message") if isinstance(v.get("message"), str) else None,
            "config_id": v.get("config_id") if isinstance(v.get("config_id"), str) else None,
            "config_name": v.get("config_name") if isinstance(v.get("config_name"), str) else None,
            "surface": v.get("surface") if isinstance(v.get("surface"), str) else None,
        })
    out_notes: List[Dict[str, Any]] = []
    for n in notes:
        if not isinstance(n, dict) or n.get("kind") not in NOTE_KINDS or not isinstance(n.get("message"), str):
            raise CoreUnavailable("the gateway's answer has an unreadable note")
        out_notes.append({
            "kind": n["kind"],
            "check": n.get("check") if isinstance(n.get("check"), str) else None,
            "message": n["message"],
        })
    redacted = body.get("redacted_content")
    if action == "redact" and not isinstance(redacted, str):
        raise CoreUnavailable("the gateway redacted but returned no content")
    duration = body.get("duration_ms")
    return {
        "action": action,
        "violations": out_violations,
        "redacted_content": redacted if action == "redact" else None,
        "notes": out_notes,
        "duration_ms": float(duration) if isinstance(duration, (int, float)) else 0.0,
    }


def run_test(tenant_id: str, config_id: str, surface: str, content: str) -> Dict[str, Any]:
    """The gateway's verdict on `content` under configuration `config_id`
    of `tenant_id`, on check surface `surface`. Raises `CoreRefused` for a
    coded refusal and `CoreUnavailable` otherwise."""
    try:
        base = proxy_internal_url()
    except Exception:  # noqa: BLE001 - not configured: nothing to reach
        raise CoreUnavailable("BRUTOR_GATEWAY_INTERNAL_URL is not set") from None
    try:
        with first_party_client("core-gateway", transport=_TRANSPORT, timeout=TIMEOUT_S, follow_redirects=False) as client:
            response = client.post(
                f"{base}{TEST_PATH}",
                json={"config_id": config_id, "surface": surface, "content": content},
                headers=_headers(tenant_id),
            )
    except httpx.HTTPError as exc:
        raise CoreUnavailable(f"the gateway could not be reached ({exc.__class__.__name__})") from None
    if response.status_code != 200:
        refused = _refusal(response)
        if refused is not None and 400 <= response.status_code < 500:
            raise refused
        raise CoreUnavailable(f"the gateway answered {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        raise CoreUnavailable("the gateway's answer is not JSON") from None
    return _verdict(body)

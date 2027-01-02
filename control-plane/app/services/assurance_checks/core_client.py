# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Client for the Rust core's expression evaluator (`/v1/assurance/*`).

One engine: the core compiles and evaluates the bounded CEL profile;
this module only transports. Two families of routes use it:

| Call | Core route |
|---|---|
| `compile_expression` | `POST /v1/assurance/checks/compile` |
| `backtest` | `POST /v1/assurance/checks/backtest` |
| `compile_condition` | `POST /v1/assurance/conditions/compile` |
| `condition_schema` | `GET /v1/assurance/conditions/schema` |

Service-to-service auth is the same `BRUTOR_GATEWAY_SERVICE_API_KEY` +
`X-Tenant-ID` pair the model health probes use. Authoring fails CLOSED: if
the core is unreachable an expression cannot be validated, so it cannot be
saved — an expression that was never compile-checked must never reach the
runtime.
"""

from typing import Any, Dict, Optional

import httpx

from app.services.first_party_http import first_party_request
from app.services.tenant import share
from app.constants.proxy import proxy_internal_url, gateway_service_api_key

#: How long an author-time call may take (compile, schema).
COMPILE_TIMEOUT_SECONDS = 15
#: A backtest reads a window of recorded runs.
BACKTEST_TIMEOUT_SECONDS = 120


class CoreUnavailable(Exception):
    """The evaluator could not be reached — authoring must stop."""


def _base_url() -> str:
    return proxy_internal_url()


def _headers(tenant_id: str) -> Dict[str, str]:
    headers = {"Content-Type": "application/json", "X-Tenant-ID": tenant_id}
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers


def request(
    tenant_id: str,
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = COMPILE_TIMEOUT_SECONDS,
    pass_statuses: tuple = (),
) -> Dict[str, Any]:
    """The transport: one call to `path` under `/v1/assurance/`, the core's
    JSON object back.

    A status in `pass_statuses` returns its body as the answer (the core's
    own refusal); any other non-2xx, a transport failure, or a body that is
    not a JSON object raises :class:`CoreUnavailable`. The message names
    the route and the failure's class only, never a body or the key.
    """
    if not path.startswith("/v1/assurance/"):
        raise ValueError(f"not an evaluator route: {path!r}")
    try:
        resp = first_party_request(
            "core-gateway",
            method,
            f"{_base_url()}{path}",
            json=body,
            headers=_headers(tenant_id),
            timeout=timeout,
        )
        in_use = share.refusal_in(resp)
        if in_use is not None:
            raise in_use
        if resp.status_code not in pass_statuses:
            resp.raise_for_status()
        answer = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise CoreUnavailable(
            f"evaluator unreachable at {path} ({exc.__class__.__name__}); "
            "the expression cannot be validated, so it cannot be saved"
        ) from exc
    if not isinstance(answer, dict):
        raise CoreUnavailable(f"evaluator at {path} answered something other than an object")
    return answer


def compile_expression(
    tenant_id: str, expression: str, output: Optional[str] = None
) -> Dict[str, Any]:
    """Compile + profile-check + sample-evaluate a check expression.

    Returns the core's verdict: ``{ok, errors, sample_value,
    context_version}``. Raises :class:`CoreUnavailable` on transport
    failure.
    """
    return request(
        tenant_id, "POST", "/v1/assurance/checks/compile",
        body={"expression": expression, "output": output},
    )


def backtest(
    tenant_id: str, check_id: str, version: int, window_days: int
) -> Dict[str, Any]:
    """Evaluate a published spec version against recorded runs.

    Returns ``{ok, evaluated, breaches, errors, window_days, samples}``.
    Raises :class:`CoreUnavailable` on transport failure; a 422 from the
    core (unknown version, non-deterministic tier) comes back as
    ``{ok: False, error}``.
    """
    return request(
        tenant_id, "POST", "/v1/assurance/checks/backtest",
        body={"check_id": check_id, "version": version, "window_days": window_days},
        timeout=BACKTEST_TIMEOUT_SECONDS,
        pass_statuses=(422,),
    )


def compile_condition(tenant_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """Compile one run-policy condition under its profile. `body` is the
    route's request (`profile`, `expression`, `matcher`, `facts`,
    `sensitive_args`, `arg_schema`). A bad expression is the core's `200`
    with `ok: false`; a `422` (a malformed request) comes back as its body.
    Raises :class:`CoreUnavailable` on transport failure."""
    return request(tenant_id, "POST", "/v1/assurance/conditions/compile", body=body, pass_statuses=(422,))


def condition_schema(tenant_id: str) -> Dict[str, Any]:
    """The run-policy condition profiles: variables, members, functions,
    limits. Raises :class:`CoreUnavailable` on transport failure."""
    return request(tenant_id, "GET", "/v1/assurance/conditions/schema")

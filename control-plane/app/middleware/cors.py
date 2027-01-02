# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Control Plane's cross-origin policy.

The browser origins that may call the admin API are listed in
`BRUTOR_CORS_ORIGINS` (required, no default, never a wildcard). A response
to a listed origin names that origin and allows credentials, because the
Admin Console's session is a cookie; a response to any other origin, or to
a request that names none, carries no CORS header at all. Every response
carries `Vary: Origin`: the answer to one origin is not the answer to
another, and a shared cache must not hand one to the other.

A preflight from an origin that is not listed is refused with 403.
"""

from __future__ import annotations

import ipaddress
import time
from typing import TYPE_CHECKING, List, Optional
from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.logging_system import BrutorLogger
from app.services.tenant import address

if TYPE_CHECKING:
    from app.services.config_manager import ConfigManager


#: The request headers a browser page may send.
ALLOW_HEADERS = (
    "Authorization, Content-Type, Accept, X-Tenant-ID, X-CSRF-Token, X-Gateway-Authorization, "
    "mcp-protocol-version, mcp-session-id, x-requested-with, x-api-key, x-correlation-id, x-request-id"
)
#: The response headers a browser page may read (OAuth discovery reads `WWW-Authenticate`).
EXPOSE_HEADERS = (
    "WWW-Authenticate, Content-Type, Content-Length, Content-Disposition, X-Gateway-Request-Id, "
    "X-Request-ID, X-Auth-Type, X-User-Authenticated, X-Request-Type, MCP-Session-Id, X-Gateway-Mode"
)
ALLOW_METHODS = "GET, POST, OPTIONS, PUT, PATCH, DELETE"


def origin_mismatch(value: str) -> Optional[str]:
    """Why `value` is not an origin a browser sends (`scheme://host[:port]`,
    http or https, no path, query, user or wildcard); None when it is one."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return f"{value!r} is not an origin"
    if parts.scheme not in ("http", "https"):
        return f"{value!r}: the scheme must be http or https"
    if not parts.hostname or "*" in value:
        return f"{value!r}: name one host, no wildcard"
    if parts.username is not None or parts.password is not None:
        return f"{value!r}: an origin has no user"
    if parts.path or parts.query or parts.fragment or value.endswith("?") or value.endswith("#"):
        return f"{value!r}: an origin has no path (not even a trailing /)"
    if (port is not None and not 1 <= port <= 65535) or parts.netloc.endswith(":"):
        return f"{value!r}: the port must be 1 to 65535"
    if ":" in parts.hostname:
        try:
            ipaddress.IPv6Address(parts.hostname)
        except ValueError:
            return f"{value!r} is not an origin"
    return None


def add_vary(headers: MutableHeaders, *names: str) -> None:
    """Add `names` to the response's `Vary`, keeping what is there."""
    present = [part.strip() for part in headers.get("vary", "").split(",") if part.strip()]
    lowered = {part.lower() for part in present}
    for name in names:
        if name.lower() not in lowered:
            present.append(name)
            lowered.add(name.lower())
    headers["Vary"] = ", ".join(present)


class CORSMiddleware(BaseHTTPMiddleware):
    """Allows the listed origins and only them, and says so in `Vary`."""

    def __init__(self, app, config_manager: "ConfigManager", logger: Optional[BrutorLogger] = None):
        super().__init__(app)
        self.logger = logger or BrutorLogger("cors-middleware")
        self.allowed_origins: List[str] = list(config_manager.get_cors_origins())

    def is_allowed(self, origin: Optional[str]) -> bool:
        # An address of a tenant's own has one origin, its own.
        allowed = self.allowed_origins if address.current() is None else address.origins()
        return bool(origin) and origin in allowed

    def _cors_headers(self, origin: str) -> dict:
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": ALLOW_METHODS,
            "Access-Control-Allow-Headers": ALLOW_HEADERS,
            "Access-Control-Expose-Headers": EXPOSE_HEADERS,
            "Access-Control-Max-Age": "3600",
        }

    async def dispatch(self, request: Request, call_next):
        start = time.time()
        origin = request.headers.get("origin")
        path = request.url.path

        if request.method == "OPTIONS" and request.headers.get("access-control-request-method"):
            if not self.is_allowed(origin):
                self.logger.warning("CORS preflight refused", context={
                    "operation": "cors_preflight", "origin": origin, "path": path,
                    "reason": "origin_not_allowed",
                })
                response: Response = JSONResponse({"error": "Origin not allowed"}, status_code=403)
            else:
                response = Response(status_code=204, headers=self._cors_headers(origin))
            add_vary(response.headers, "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers")
            return response

        response = await call_next(request)
        if self.is_allowed(origin):
            for key, value in self._cors_headers(origin).items():
                response.headers[key] = value
        elif origin:
            self.logger.debug("CORS headers not added: origin not listed", context={
                "operation": "cors_dispatch", "method": request.method, "path": path, "origin": origin,
                "duration_ms": (time.time() - start) * 1000,
            })
        add_vary(response.headers, "Origin")
        return response

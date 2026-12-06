# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Where the Admin Console's Content-Security-Policy reports violations.

`POST /v1/csp-reports` takes what a browser sends there: a `report-uri`
report (`application/csp-report`, `{"csp-report": {...}}`) or a Reporting API
batch (`application/reports+json`, a list whose `csp-violation` entries are
taken). Each violation of a page of an origin listed in `BRUTOR_CORS_ORIGINS`
is written to the log as one warning: the directive, the disposition
(`enforce`, or `report` while the console runs its policy report-only), the
page (origin and path), the blocked resource (its origin, or `inline` /
`eval` / ...) and the script it came from (origin and path). A query string,
the path of a blocked resource and a sample are never written: any of them
may carry a secret. Anything else is answered 204 and dropped. Requests are
limited per address (`csp_report`), and a body over 64 KiB is refused.

Unauthenticated by necessity: a browser sends reports without credentials.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response

from app.core.operation_permissions import PUBLIC
from app.core import validation_errors
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.env_vars import BRUTOR_CORS_ORIGINS
from app.middleware import rate_limit

REPORT_PATH = "/csp-reports"
MAX_BODY_BYTES = 64 * 1024
CONTENT_TYPES = ("application/csp-report", "application/reports+json", "application/json")
#: What a `blocked-uri` may say instead of a URL.
KEYWORDS = frozenset({"inline", "eval", "wasm-eval", "self", "data", "blob", "trusted-types-policy", "trusted-types-sink"})

logger = BrutorLogger("csp-reports")


def _origin(url: str) -> Optional[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme in ("http", "https", "ws", "wss") and parts.hostname:
        return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}"
    return None


def _page(url: str) -> Optional[str]:
    origin = _origin(url)
    if origin is None:
        return None
    return origin + (urlsplit(url).path or "/")


def _blocked(value: str) -> str:
    if value in KEYWORDS:
        return value
    origin = _origin(value)
    if origin:
        return origin
    scheme = value.split(":", 1)[0].lower()
    return scheme if scheme.isalnum() and len(scheme) <= 20 else "other"


def _text(value: Any, limit: int = 120) -> Optional[str]:
    return value[:limit] if isinstance(value, str) and value else None


def _violation(report: Dict[str, Any], *, legacy: bool) -> Optional[Dict[str, Any]]:
    """The fields written of one report, or None when it is not a violation
    of a page of a listed origin."""
    get = (lambda a, b: report.get(a)) if legacy else (lambda a, b: report.get(b))
    document = _text(get("document-uri", "documentURL"), 2048)
    if not document or _origin(document) not in BRUTOR_CORS_ORIGINS.items():
        return None
    directive = _text(get("effective-directive", "effectiveDirective")) or _text(report.get("violated-directive"))
    if not directive:
        return None
    source = _text(get("source-file", "sourceFile"), 2048)
    line = get("line-number", "lineNumber")
    return {
        "directive": directive.split(" ", 1)[0],
        "disposition": "report" if get("disposition", "disposition") == "report" else "enforce",
        "document": _page(document),
        "blocked": _blocked(_text(get("blocked-uri", "blockedURL"), 2048) or "inline"),
        "source": _page(source) if source else None,
        "line": line if isinstance(line, int) else None,
    }


def violations(body: Any) -> List[Dict[str, Any]]:
    """The violations in a report body of either format."""
    found: Iterable[Optional[Dict[str, Any]]] = ()
    if isinstance(body, dict) and isinstance(body.get("csp-report"), dict):
        found = [_violation(body["csp-report"], legacy=True)]
    elif isinstance(body, list):
        found = [
            _violation(entry["body"], legacy=False)
            for entry in body
            if isinstance(entry, dict) and entry.get("type") == "csp-violation" and isinstance(entry.get("body"), dict)
        ]
    return [violation for violation in found if violation]


def create_csp_report_router() -> APIRouter:
    router = APIRouter(tags=["Security"])

    @router.post(
        REPORT_PATH,
        status_code=204,
        summary="Report a Content-Security-Policy violation",
        description=(
            "Where the Admin Console's Content-Security-Policy sends its reports (`report-uri` "
            "and `report-to`). Takes `application/csp-report` and `application/reports+json`; "
            "answers 204 whatever it does with them. Each violation of a page of an origin "
            "listed in `BRUTOR_CORS_ORIGINS` is written to the Control Plane's log as a "
            "warning (`Content-Security-Policy violation`) with the directive, the disposition, "
            "the page and the blocked resource's origin; never a query string or a sample. "
            "Limited per address; a body over 64 KiB is refused with 413."
        ),
        responses={413: {"description": "The body is over 64 KiB"}, 415: {"description": "Not a report"}},
        openapi_extra=PUBLIC,
    )
    async def report(request: Request) -> Response:
        rate_limit.enforce(request, "csp_report")
        content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if content_type not in CONTENT_TYPES:
            raise Refusal(415, "unsupported_report_type", "A report is application/csp-report or application/reports+json.")
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise Refusal(413, "report_too_large", "A report is at most 64 KiB.")
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_BODY_BYTES:
                raise Refusal(413, "report_too_large", "A report is at most 64 KiB.")
        try:
            body = validation_errors.loads(raw)
        except ValueError:
            return Response(status_code=204)
        for violation in violations(body):
            logger.warning("Content-Security-Policy violation", context=violation)
        return Response(status_code=204)

    return router

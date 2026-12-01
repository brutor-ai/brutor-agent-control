# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every refusal the test suites provoke has the one shape of `app/core/refusal.py`.

`tests/conftest.py` installs the guard before any test module is imported, so
it watches both suites in both editions, and every application a test builds
(the full one of `create_app`, and the small ones that mount a router or two):

* an `HTTPException` (FastAPI's or Starlette's) built with a detail that is
  neither a sentence, a validation list nor a coded refusal;
* a `JSONResponse` of status 400 or more whose body has a `detail` and is not
  exactly `{"detail": <one of those>}`

is recorded in `MALFORMED` with the place that built it. The one exception is
an OAuth error (`{"error", "error_description"}`) built by a protocol endpoint
of `PROTOCOL_SOURCES`, whose body a standard fixes. The test that built
it fails (`tests/conftest.py::pytest_runtest_call`). It records, and
never raises where the refusal is built, so that a route that turns every
exception into a 500 cannot hide one.

`tests/test_refusal_envelope.py` proves the guard catches a planted refusal of
each older shape.
"""

from __future__ import annotations

import os
import traceback
from typing import Any, Dict, List, Mapping

from app.core.refusal import detail_problems

MALFORMED: List[str] = []

#: The protocol endpoints whose error a standard fixes, `{"error",
#: "error_description"}` (RFC 6749 section 5.2, RFC 7591 section 3.2.2):
#: such a detail built there is not judged, nor the answer that carries it.
PROTOCOL_SOURCES = ("app/api/v1/endpoints/auth/dcr.py",)
OAUTH_ERROR_MEMBERS = frozenset({"error", "error_description"})
#: id -> the detail itself, kept so that its id is never reused for another object.
_PROTOCOL_DETAILS: Dict[int, Any] = {}

_INSTALLED = False
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _is_oauth_error(detail: Any) -> bool:
    return isinstance(detail, Mapping) and set(detail) <= OAUTH_ERROR_MEMBERS and isinstance(detail.get("error"), str)


#: The repository's own source: a frame anywhere else (an installed library,
#: a virtual environment created inside the repository) is never where a
#: refusal was built.
SOURCE_ROOTS = (
    "app",
    "tests",
    "alembic",
    "scripts",
    os.path.join("enterprise", "brutor_enterprise"),
    os.path.join("enterprise", "tests"),
)
_GUARD = os.path.join(_HERE, "tests", "refusal_guard.py")


def is_source(path: str) -> bool:
    """Whether `path` is a file of the repository's own source roots (not the
    guard itself, and never a file under a `site-packages` directory)."""
    path = os.path.abspath(path)
    if path == _GUARD or "site-packages" in path.split(os.sep):
        return False
    return any(path.startswith(os.path.join(_HERE, root) + os.sep) for root in SOURCE_ROOTS)


def _where() -> str:
    """The innermost frame of the repository's own source that is not the guard."""
    for frame in reversed(traceback.extract_stack()[:-2]):
        if is_source(frame.filename):
            return f"{os.path.relpath(os.path.abspath(frame.filename), _HERE)}:{frame.lineno}"
    return "outside the repository"


def _record(kind: str, problems: List[str], detail: Any) -> None:
    MALFORMED.append(f"{_where()}: {kind} {'; '.join(problems)}: {detail!r:.200}")


def body_problems(content: Any) -> List[str]:
    """What is wrong with a refusal's whole body; empty when nothing is, or
    when the body is no refusal of the Control Plane's (it has no `detail`)."""
    if not isinstance(content, Mapping) or "detail" not in content:
        return []
    extra = sorted(set(content) - {"detail"})
    problems = [f"the body has members beside `detail`: {extra}"] if extra else []
    return problems + detail_problems(content["detail"])


def install() -> None:
    """Watch every HTTPException and every refusing JSONResponse built from now on."""
    global _INSTALLED
    if _INSTALLED:
        return
    from starlette.exceptions import HTTPException as StarletteHTTPException
    from starlette.responses import JSONResponse

    http_init = StarletteHTTPException.__init__
    json_init = JSONResponse.__init__

    def guarded_http_init(self, status_code: int, detail: Any = None, *args: Any, **kwargs: Any) -> None:
        http_init(self, status_code, detail, *args, **kwargs)
        if _is_oauth_error(self.detail) and _where().split(":")[0] in PROTOCOL_SOURCES:
            _PROTOCOL_DETAILS[id(self.detail)] = self.detail
            return
        problems = detail_problems(self.detail)
        if problems:
            _record(f"HTTPException {status_code}:", problems, self.detail)

    def guarded_json_init(self, content: Any = None, status_code: int = 200, *args: Any, **kwargs: Any) -> None:
        json_init(self, content, status_code, *args, **kwargs)
        if status_code >= 400:
            if isinstance(content, Mapping) and id(content.get("detail")) in _PROTOCOL_DETAILS:
                return
            problems = body_problems(content)
            if problems:
                _record(f"JSONResponse {status_code}:", problems, content)

    StarletteHTTPException.__init__ = guarded_http_init  # type: ignore[method-assign]
    JSONResponse.__init__ = guarded_json_init  # type: ignore[method-assign]
    _INSTALLED = True


def installed() -> bool:
    return _INSTALLED

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The one shape of a coded refusal, for every route of the Control Plane.

A refusal is answered in one of three bodies:

    {"detail": "<a sentence>"}                      a refusal without a code
    {"detail": {"code": "<code>", "message": "<a sentence>", ...context}}
                                                    a coded refusal
    {"detail": [{"loc": [...], "msg": "...", "type": "..."}, ...]}
                                                    a request that does not validate:
                                                    FastAPI's validation answer
                                                    (`app/core/validation_errors.py`),
                                                    or a route's own check of a
                                                    document in the same items
                                                    (each with `loc` and `msg`)

In a coded refusal, `code` is for programs: lower-case words joined by `_`
(`identity_policy_below_floor`, `enterprise_edition_feature`). `message` is
the sentence for the person, never empty. Every other member says what the
refusal is about (`problems`, `used_by`, `feature`, `retry_after_seconds`, ...); a
member is never named `code` or `message`, and never `error` or `detail`,
the names older answers gave the code and the sentence.

A route refuses with `raise Refusal(status, code, message, **context)`; a
handler that answers with its own `JSONResponse` builds the body with
`refusal_body`. Nothing builds a refusal's dictionary by hand:
`tests/test_refusal_envelope.py` checks the source of both editions for it,
and `tests/refusal_guard.py` checks every refusal the suites provoke.

The one other body is a protocol's own: an OAuth 2.0 endpoint answers
`{"error", "error_description"}` because RFC 6749 and RFC 7591 say so, and
the clients that call it are OAuth clients, not the console.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional

from fastapi import HTTPException

#: A code: lower-case words of letters and digits, joined by `_`.
CODE_PATTERN = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")

#: The members a coded refusal's context may not use: its own two, and the
#: two names older answers gave them.
RESERVED_MEMBERS = frozenset({"code", "message", "error", "detail"})


class MalformedRefusal(ValueError):
    """A refusal was built that does not have the one shape."""


def detail_problems(detail: Any) -> List[str]:
    """What is wrong with `detail` as the detail of a refusal; empty when
    nothing is. A sentence is not coded and so not judged; a list must be a
    validation answer, every item with a `loc` list and a `msg` sentence.
    Anything else must be a coded refusal."""
    if isinstance(detail, str):
        return []
    if isinstance(detail, list):
        bad = [
            item for item in detail
            if not (isinstance(item, Mapping) and isinstance(item.get("loc"), (list, tuple)) and isinstance(item.get("msg"), str))
        ]
        return [f"the detail is a list whose items are not validation items (`loc`, `msg`): {bad[:1]!r}"] if bad else []
    if not isinstance(detail, Mapping):
        return [f"the detail is a {type(detail).__name__}, not a sentence or a coded refusal"]
    problems: List[str] = []
    code = detail.get("code")
    if not isinstance(code, str) or not CODE_PATTERN.fullmatch(code):
        problems.append(f"`code` is {code!r}, not lower-case words joined by _")
    message = detail.get("message")
    if not isinstance(message, str) or not message.strip():
        problems.append(f"`message` is {message!r}, not a sentence")
    for name in sorted(set(detail) & (RESERVED_MEMBERS - {"code", "message"})):
        problems.append(f"the member `{name}` is reserved: the code is `code`, the sentence `message`")
    return problems


def coded(code: str, message: str, **context: Any) -> Dict[str, Any]:
    """The detail of a coded refusal. Raises `MalformedRefusal` for a code
    that is not lower-case words, an empty message or a reserved member."""
    clash = sorted(set(context) & RESERVED_MEMBERS)
    if clash:
        raise MalformedRefusal(f"a refusal's context may not use the members {clash}")
    detail: Dict[str, Any] = {"code": code, "message": message, **context}
    problems = detail_problems(detail)
    if problems:
        raise MalformedRefusal("; ".join(problems))
    return detail


def refusal_body(code: str, message: str, **context: Any) -> Dict[str, Any]:
    """The whole body of a coded refusal, for a handler that answers with
    its own `JSONResponse`."""
    return {"detail": coded(code, message, **context)}


class Refusal(HTTPException):
    """A coded refusal: `raise Refusal(409, "agent_identity_in_use", "…", runs=[…])`."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        **context: Any,
    ) -> None:
        super().__init__(status_code=status_code, detail=coded(code, message, **context), headers=headers)
        self.code = code
        self.message = message


def code_of(exc: BaseException) -> Optional[str]:
    """The code of a refusal (any `HTTPException` with a coded detail), or None."""
    detail = getattr(exc, "detail", None)
    if isinstance(detail, Mapping) and isinstance(detail.get("code"), str):
        return detail["code"]
    return None

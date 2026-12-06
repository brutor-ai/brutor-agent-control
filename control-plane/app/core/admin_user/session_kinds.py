# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The kinds of an administrator's session

A person signs in to the admin API through a client, and the session the
server issues is of that client's **kind**. The kind decides how the session
is presented, how long it lives and what a decision made with it must also
prove. It is chosen at sign-in (`client_kind` in the password sign-in's body,
or the device authorization flow) and stored on the session row; nothing a
request sends later changes it.

| Kind | Token | Idle | Absolute | A decision needs |
|---|---|---|---|---|
| `console` | the session JWT (the Admin Console's cookie, or a bearer token) | none | the session issuer's lifetime | nothing more |
| `cli` | an opaque `bcs_...` bearer token, never a cookie | 8 hours | 30 days | a fresh TOTP code (`X-Brutor-Step-Up`) when the person has one |

The set is enumerated and extensible: a new kind (an `app` session behind an
authorization code with PKCE, for one) is a member of `ClientKind` and a row
of `SESSION_KINDS`, and every rule below reads the row, never the name. The
database accepts the members only (`ck_*_admin_sessions_kind`).

This module imports nothing of the application: the models read it.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import timedelta
from typing import Dict, Optional


class ClientKind(str, enum.Enum):
    """The kind of an administrator's session (the session rows' `kind`)."""

    CONSOLE = "console"
    CLI = "cli"


@dataclass(frozen=True)
class SessionKindSpec:
    """What a session kind is.

    `token_prefix`: the prefix of the kind's opaque bearer token, or None for
    a kind whose token is the session JWT. `idle_timeout` and
    `absolute_lifetime`: how long the session lives without a request, and at
    most; None for the JWT's own lifetime. `step_up_for_decisions`: a decision
    (an approval's, a contract's) made with the session needs a fresh second
    factor. `browser`: may be delivered to a browser page as a cookie.
    `password_sign_in` and `device_sign_in`: the sign-ins that may issue it.
    """

    kind: ClientKind
    token_prefix: Optional[str]
    idle_timeout: Optional[timedelta]
    absolute_lifetime: Optional[timedelta]
    step_up_for_decisions: bool
    browser: bool
    password_sign_in: bool
    device_sign_in: bool
    description: str


#: The prefix of a CLI session's token (`bcs_` + 43 URL-safe characters).
CLI_TOKEN_PREFIX = "bcs_"

SESSION_KINDS: Dict[ClientKind, SessionKindSpec] = {
    ClientKind.CONSOLE: SessionKindSpec(
        kind=ClientKind.CONSOLE,
        token_prefix=None,
        idle_timeout=None,
        absolute_lifetime=None,
        step_up_for_decisions=False,
        browser=True,
        password_sign_in=True,
        device_sign_in=False,
        description="The Admin Console's session, or a script's bearer session from the password sign-in",
    ),
    ClientKind.CLI: SessionKindSpec(
        kind=ClientKind.CLI,
        token_prefix=CLI_TOKEN_PREFIX,
        idle_timeout=timedelta(hours=8),
        absolute_lifetime=timedelta(days=30),
        step_up_for_decisions=True,
        browser=False,
        password_sign_in=True,
        device_sign_in=True,
        description="The Brutor CLI's session: an opaque bearer token, kept in the OS keychain",
    ),
}

#: Every kind's word, as the database accepts them.
KINDS = frozenset(k.value for k in ClientKind)

#: The kinds whose sessions are an opaque bearer token, by prefix.
OPAQUE_PREFIXES = {spec.token_prefix: spec for spec in SESSION_KINDS.values() if spec.token_prefix}

#: The column comment of the session rows' `kind`.
KIND_COMMENT = (
    "The session's kind, chosen at sign-in: console (the session JWT) or cli (an opaque bcs_ token, "
    "8 hours idle, 30 days absolute, step-up on decisions)"
)


def spec_of(kind: object) -> Optional[SessionKindSpec]:
    """The kind's row, from a member or its word; None for anything else."""
    try:
        return SESSION_KINDS[ClientKind(getattr(kind, "value", kind))]
    except (ValueError, KeyError):
        return None


def opaque_kind_of(token: object) -> Optional[SessionKindSpec]:
    """The kind whose opaque token `token` looks like, or None (a JWT, or
    nothing a session kind issues)."""
    if not isinstance(token, str):
        return None
    for prefix, spec in OPAQUE_PREFIXES.items():
        if token.startswith(prefix):
            return spec
    return None


def kind_check() -> str:
    """The SQL of the check constraint on a session table's `kind`."""
    allowed = ", ".join(f"'{k}'" for k in sorted(KINDS))
    return f"kind IN ({allowed})"


__all__ = [
    "CLI_TOKEN_PREFIX",
    "ClientKind",
    "KINDS",
    "KIND_COMMENT",
    "OPAQUE_PREFIXES",
    "SESSION_KINDS",
    "SessionKindSpec",
    "kind_check",
    "opaque_kind_of",
    "spec_of",
]

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The attribution of an admin audit row: channel, client, user agent

Every row of the two admin audit trails (`tenant_admin_audit_logs`,
`system_admin_audit_logs`) says through which channel and which client the
action came, beside who acted (the actor columns) and from where (the IP
address):

* `channel`, **verified**: one of `CHANNELS`, decided by the server from the
  credential the request presented, never from a header.

  | Channel | Credential |
  |---|---|
  | `console` | the Admin Console's session cookie |
  | `cli` | a session of kind `cli` presented as a bearer token |
  | `api_token` | any other session presented as a bearer token, and a partner's integration credential |
  | `service_account` | a service account's token (`bsa_...`) |
  | `system` | none: the platform itself (a scheduler, a sweep, a command on the server) |

  One more value is stored and never decided: `unrecorded`, the channel of
  a row an earlier release wrote before the channel was recorded (the
  revision `aud1_audit_attribution` marks an upgraded installation's rows
  so). The trail shows it and filters by it; no new row has it.

  A sign-in has no credential yet: its rows name the session it issues (a
  cookie to a browser page, `console`; a CLI session, `cli`, whether a
  password sign-in or the device sign-in's poll issues it; any other bearer
  token, `api_token`). `confirm_sign_in` names it once the sign-in knows
  which session it issues: the request's body (`client_kind: cli`), the
  signed challenge of its second step, or the device code's request.

* `client`, **self-reported**: the caller's own label (`X-Brutor-Client`,
  for example `brutor/0.12.0 (darwin-arm64; agent=claude-code)`). A
  label, never an identity: anyone can send any label. Kept only within
  `MAX_CLIENT_LEN` characters of a product token and its comment; anything
  else is dropped, never cut (a cut label is a different label).

* `user_agent`, self-reported: the `User-Agent` header as sent, without
  control characters, at most `MAX_USER_AGENT_LEN` characters.

None of the three decides anything: no permission, no tenant, no actor and no
limit reads them. They are descriptive columns of the trail.

## The request's slot

`AuditAttributionMiddleware` (`app/middleware/audit_attribution.py`) opens a
mutable slot in the request's own context before any dependency runs, with
the client, the user agent and the channel of the credential as presented.
`get_current_admin` confirms the channel once it has verified the credential.
It writes into the slot *object*, so the confirmation made in the threadpool
copy a sync dependency runs in reaches the handler and the audit logger (the
pattern of the authorship slot, `app/database/models/resource_mixins.py`).
Outside a request there is no slot, and a row is the system's.

This module imports nothing of the application: the models read it for their
column defaults.
"""

from __future__ import annotations

import enum
import re
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Optional, Union


class Channel(str, enum.Enum):
    """The channel of an admin audit row (the `channel` column)."""

    CONSOLE = "console"
    CLI = "cli"
    API_TOKEN = "api_token"
    SERVICE_ACCOUNT = "service_account"
    SYSTEM = "system"
    #: A row written before the channel was recorded (an upgraded
    #: installation's earlier rows). Never decided for a new row.
    UNRECORDED = "unrecorded"


#: What a row's `channel` may hold.
CHANNELS = frozenset(c.value for c in Channel)
#: What the server decides for a new row: every channel but `unrecorded`.
RECORDED_CHANNELS = CHANNELS - {Channel.UNRECORDED.value}

#: The header a client names itself in. The same header the core reads for
#: the runtime's client label.
CLIENT_HEADER = "X-Brutor-Client"

#: The session kind whose bearer token is the `cli` channel.
CLI_SESSION_KIND = "cli"

#: The longest client label kept (the `client` column's length).
MAX_CLIENT_LEN = 128

#: The longest user agent kept.
MAX_USER_AGENT_LEN = 512

#: What an export of the trail says of the two columns: which is verified
#: and which is self-reported.
ATTRIBUTION_STATEMENT = {
    "channel": (
        "verified: decided by the server from the credential the action came through "
        "(console, cli, api_token, service_account, system); no header names it"
    ),
    "client": (
        "self-reported: the label the client sent in X-Brutor-Client, bounded; "
        "a label, never an identity"
    ),
}

#: A product token and its comment (`name/version (platform; key=value)`):
#: words of letters, digits and `._:/;=()+,-`, one space apart. No quote, no
#: angle bracket, no control character, nothing outside ASCII. The database
#: holds the same rule (`ck_*_admin_audit_logs_client`, Postgres).
CLIENT_PATTERN = r"^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$"
_CLIENT = re.compile(CLIENT_PATTERN)
_SPACES = re.compile(r" +")
# C0 controls, DEL and C1 controls.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def normalise_client(raw: Optional[str]) -> Optional[str]:
    """The label `raw` as kept, or None: absent, blank, or outside the bound
    (too long, or a character a label does not have)."""
    if raw is None:
        return None
    # Refused before it is scanned: a header can be large.
    if len(raw) > 4 * MAX_CLIENT_LEN:
        return None
    if _CONTROL.search(raw):
        return None
    value = _SPACES.sub(" ", raw).strip(" ")
    if not value or len(value) > MAX_CLIENT_LEN or not _CLIENT.match(value):
        return None
    return value


def bound_user_agent(raw: Optional[str]) -> Optional[str]:
    """`raw` without control characters and at most `MAX_USER_AGENT_LEN`
    characters, or None when nothing is left."""
    if raw is None:
        return None
    value = _CONTROL.sub("", raw[: 4 * MAX_USER_AGENT_LEN]).strip()[:MAX_USER_AGENT_LEN]
    return value or None


def _channel(value: Union[Channel, str]) -> str:
    """The channel's code; ValueError for a word that is not a channel."""
    code = value.value if isinstance(value, Channel) else value
    if code not in RECORDED_CHANNELS:
        raise ValueError(f"not an audit channel: {value!r}")
    return code


def session_channel(*, via_cookie: bool, session_kind: Optional[str] = None) -> str:
    """The channel of a person's session: the Admin Console's cookie is
    `console`; a bearer token is `cli` for a session of kind `cli` and
    `api_token` for any other."""
    if via_cookie:
        return Channel.CONSOLE.value
    if session_kind == CLI_SESSION_KIND:
        return Channel.CLI.value
    return Channel.API_TOKEN.value


@dataclass
class Attribution:
    """The attribution of the request being served. Mutable: the slot is
    shared by every copy of the request's context."""

    channel: str
    client: Optional[str]
    user_agent: Optional[str]


_slot: ContextVar[Optional[Attribution]] = ContextVar("brutor_audit_attribution", default=None)


def open_scope(
    *, channel: Union[Channel, str], client: Optional[str], user_agent: Optional[str]
) -> Token[Optional[Attribution]]:
    """Open the request's slot. Must run in the request's own context (ASGI
    middleware), before any dependency. `client` and `user_agent` are
    already normalised. Returns the token `close_scope` takes."""
    return _slot.set(Attribution(channel=_channel(channel), client=client, user_agent=user_agent))


def close_scope(token: Token[Optional[Attribution]]) -> None:
    """Close the slot `open_scope` opened."""
    _slot.reset(token)


def current() -> Optional[Attribution]:
    """The request's attribution, or None outside a request."""
    return _slot.get()


def confirm_channel(channel: Union[Channel, str]) -> None:
    """The channel of the credential the request was verified with. Refuses
    a word that is not a channel; outside a request there is nothing to
    confirm."""
    code = _channel(channel)
    attribution = _slot.get()
    if attribution is not None:
        attribution.channel = code


def confirm_sign_in(session_kind: str) -> None:
    """The channel of a sign-in's request: the session it issues, or would
    issue, as a bearer token (`session_channel`). A sign-in presents no
    credential, so the middleware could only tell a browser page's request
    (`console`) from anyone else's (`api_token`); what is issued decides.
    A CLI session is never a cookie, so a sign-in that asks for one is
    `cli` whichever page sent it."""
    confirm_channel(session_channel(via_cookie=False, session_kind=session_kind))


def current_channel() -> str:
    """The request's channel; `system` outside a request."""
    attribution = _slot.get()
    return attribution.channel if attribution is not None else Channel.SYSTEM.value


def current_client() -> Optional[str]:
    """The request's client label; None outside a request."""
    attribution = _slot.get()
    return attribution.client if attribution is not None else None


def current_user_agent(given: Optional[str]) -> Optional[str]:
    """The request's user agent; outside a request, `given`, bounded."""
    attribution = _slot.get()
    if attribution is not None:
        return attribution.user_agent
    return bound_user_agent(given)


__all__ = [
    "ATTRIBUTION_STATEMENT",
    "Attribution",
    "CHANNELS",
    "CLIENT_HEADER",
    "CLIENT_PATTERN",
    "CLI_SESSION_KIND",
    "Channel",
    "MAX_CLIENT_LEN",
    "MAX_USER_AGENT_LEN",
    "RECORDED_CHANNELS",
    "bound_user_agent",
    "close_scope",
    "confirm_channel",
    "confirm_sign_in",
    "current",
    "current_channel",
    "current_client",
    "current_user_agent",
    "normalise_client",
    "open_scope",
    "session_channel",
]

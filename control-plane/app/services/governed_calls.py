# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which rows of `proxy_logs` are governed calls.

Nearly every row is one: a model call, a tool call, a skill run, an
agent-to-agent hop. The opening of a run (`proxy_type = 'run'`, written by
`POST /v1/runs` or an extension that opens a run) is not: it records who
opened the run and when, in the sealed log and the run's timeline, and it
is no call, cost, token or step. Every query that counts calls, sums what
they cost or took, or numbers a run's steps keeps to calls through one of
these two predicates; `tests/test_run_open_row_excluded.py` holds each such
query to it with a seeded database, with and without an opening.

A credential exchange writes a row of its own too, an authentication event
that records the minting of a credential, issued or refused: a token
exchange (`POST /v1/auth/token`), and the MCP OAuth proxy's grants
(authorization code and refresh on `POST /v1/proxy/oauth/{server}/{idp}/token`,
client credentials for an MCP server's service token). The identity views
count the calls an AI System made with its credentials, so they leave out
these rows (`not_a_credential_exchange_sql`, the one predicate of the
summary, the credentials list and the assurance report). The row is told by
its type and subtype as the core writes them (type `oauth`, subtype the
grant: `CREDENTIAL_EXCHANGE_SUBTYPES`), never by its path: another spelling
of the path changes nothing, and a real call to a path that only looks like
it counts, as do an MCP call made with a service token and an `oauth`-typed
refusal of a call. An interrupted exchange (the client disconnected, the
request was dropped, or the gateway stopped before it finished) is left out
the same way: the core gives an exchange its subtype when it classifies the
request's route, not when the exchange completes, so the row of an
interrupted one carries it too (`token_request` for the MCP OAuth proxy's
token endpoint before its grant was read).
"""

from __future__ import annotations

from typing import Any

from app.constants.proxy import CREDENTIAL_EXCHANGE_SUBTYPES, NOT_A_CALL_PROXY_TYPES, ProxyType


def is_call(proxy_type_column: Any):
    """The ORM predicate: the row is a governed call."""
    return proxy_type_column.notin_(NOT_A_CALL_PROXY_TYPES)


def is_call_sql(alias: str = "") -> str:
    """The same predicate as SQL text, for a raw statement (`alias` is the
    table's alias in it, or empty). The values are constants of this code,
    never input."""
    column = f"{alias}.proxy_type" if alias else "proxy_type"
    values = ", ".join(f"'{v}'" for v in NOT_A_CALL_PROXY_TYPES)
    return f"{column} NOT IN ({values})"


def not_a_credential_exchange_sql(alias: str = "") -> str:
    """SQL text: the row is not a credential exchange's audit row (type
    `oauth`, subtype one of `CREDENTIAL_EXCHANGE_SUBTYPES`). A row with no
    subtype is kept (`COALESCE`: a NULL subtype must not turn the condition
    NULL and drop the row). The values are constants of this code, never
    input."""
    prefix = f"{alias}." if alias else ""
    subtypes = ", ".join(f"'{s.value}'" for s in CREDENTIAL_EXCHANGE_SUBTYPES)
    return (
        f"NOT ({prefix}proxy_type = '{ProxyType.OAUTH.value}' "
        f"AND COALESCE({prefix}proxy_subtype, '') IN ({subtypes}))"
    )


def is_identity_call_sql(alias: str = "") -> str:
    """SQL text: the row is a call an AI System made with a credential, as
    the identity views count them: a governed call, and not a credential
    exchange."""
    return f"{is_call_sql(alias)} AND {not_a_credential_exchange_sql(alias)}"


__all__ = ["is_call", "is_call_sql", "is_identity_call_sql", "not_a_credential_exchange_sql"]

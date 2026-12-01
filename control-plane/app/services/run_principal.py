# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The principal of a run step: who acted, as the gateway names it.

A principal is the stable caller behind a step, the same across every
credential refresh: `agent:<agent id>` for an agent identity (a workload
token, a Brutor token, an X.509-SVID or an agent-bound API key all name
one), `api_key:<api key id>` for a plain API key, `session:<token type>:<user
id>` for a person's session. A platform service and an anonymous caller have
none: they cannot hold a run handle, and nothing is held for them.

The gateway computes it from the request (`run_identity::principal_ref`) and,
for recorded steps, from the sealed columns of a `proxy_logs` row
(`run_identity::principal_of_row`). This is the control plane's copy of the
second: the abort that holds a principal reads the run's first row with it,
so the principal it holds is the one the gateway refuses. Both are pinned by
the shared run-identity cases (`row_principal_cases`).
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

#: `proxy_logs.credential_kind` values the rules below name.
KIND_PLATFORM_SERVICE = "platform_service"
KIND_ANONYMOUS = "anonymous"
KIND_API_KEY = "api_key"
KIND_HUMAN_SESSION = "human_session"

#: The longest principal reference (`run_interventions.held_principal_ref`).
MAX_PRINCIPAL_LEN = 512

#: Kinds that never carry a principal, whatever else the row names.
_NO_PRINCIPAL_KINDS = frozenset({KIND_PLATFORM_SERVICE, KIND_ANONYMOUS})
#: Kinds whose credential reference is the principal itself.
_REF_IS_PRINCIPAL_KINDS = frozenset({KIND_API_KEY, KIND_HUMAN_SESSION})


def principal_of_row(
    actor_agent_id: Optional[str],
    credential_kind: Optional[str],
    credential_ref: Optional[str],
) -> Optional[str]:
    """The principal of a recorded step, from its sealed columns.

    `agent:<actor_agent_id>` when the row names an agent and its credential
    is neither a platform service nor anonymous; else the credential
    reference of an API key (`api_key:<id>`) or a person's session; else
    none."""
    if credential_kind in _NO_PRINCIPAL_KINDS:
        return None
    if actor_agent_id:
        return f"agent:{actor_agent_id}"
    if credential_kind in _REF_IS_PRINCIPAL_KINDS and credential_ref:
        return credential_ref
    return None


_FIRST_STEP_SQL = text(
    "SELECT actor_agent_id, credential_kind, credential_ref FROM proxy_logs "
    "WHERE tenant_id = :tenant_id AND root_task_id = :root_task_id "
    "ORDER BY timestamp, id LIMIT 1"
)


def first_principal(db: Session, tenant_id: str, root_task_id: str) -> Optional[str]:
    """The principal of the run's first row: its opening (`POST /v1/runs`)
    where it was opened before its first step, else its first step. None
    when the run has no row or its first caller has no principal."""
    row = db.execute(_FIRST_STEP_SQL, {"tenant_id": tenant_id, "root_task_id": root_task_id}).first()
    if row is None:
        return None
    principal = principal_of_row(row[0], row[1], row[2])
    if principal is not None and len(principal) > MAX_PRINCIPAL_LEN:
        # The gateway never names a longer one; a row that does is not a
        # principal the gateway would refuse, so nothing is held for it.
        return None
    return principal


__all__ = ["principal_of_row", "first_principal", "MAX_PRINCIPAL_LEN"]

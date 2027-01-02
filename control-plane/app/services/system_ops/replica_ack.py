# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Acknowledged System Operations actions — the control plane's side.

An action that changes state the gateway replicas hold (a counter reset, a
cooldown release, a Redis recycle) is not done when its NOTIFY is sent: it is
done when the replicas say so. So:

1. **Count the live replicas.** A gateway-core replica is live while its
   System Operations listener holds its connection to Postgres, and that
   connection carries the application name ``brutor-core/<instance id>``
   (``usage_state::store`` in the core). The distinct names in
   ``pg_stat_activity`` are the replicas that must answer. A dead process's
   session ends with it, so the count needs no heartbeat, and it does not
   depend on Redis, which a recycle is often pressed for.
2. **LISTEN** on ``brutor:system:ack``, then **NOTIFY** the action with a
   fresh ``correlation_id``.
3. **Collect** the answers carrying that id until every counted replica
   answered or the deadline passed. An answer from a replica that started
   after the count is kept too.
4. The caller writes the action's audit row **after** this returns, with the
   result: how many replicas there were, how many answered, how many applied
   it, and which did not answer.

The collection runs on its own psycopg2 connection (LISTEN keeps a connection
for itself), in a worker thread, as the cache-statistics collector does.
"""

from __future__ import annotations

import json
import secrets
import select as select_module
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import psycopg2
import psycopg2.extensions

from app.core.logging_system import BrutorLogger
from app.env_vars import DATABASE_URL
from app.services.system_ops.notify import (
    CHANNEL_SYSTEM_ACK,
    SystemAckPayload,
    serialise_system_notify,
)

logger = BrutorLogger("system-ops-replica-ack")

#: What the application name of every gateway replica's listener connection
#: starts with (the core's `APPLICATION_NAME_PREFIX`).
APPLICATION_NAME_PREFIX = "brutor-core/"

#: How long the replicas have to answer. A healthy replica answers in
#: milliseconds; the deadline bounds how long an operator waits for a
#: replica that is wedged, and the answer then names it.
DEFAULT_DEADLINE_MS = 5000

CENSUS_SQL = (
    "SELECT DISTINCT application_name FROM pg_stat_activity "
    "WHERE datname = current_database() AND application_name LIKE %s"
)


class AcknowledgementUnavailable(Exception):
    """The action could not be sent: no connection to Postgres."""


@dataclass
class AckResult:
    """What one acknowledged action gave."""

    correlation_id: str
    #: The instance ids of the replicas counted live before the action.
    expected: List[str]
    #: instance id → that replica's answer.
    answers: Dict[str, SystemAckPayload] = field(default_factory=dict)
    deadline_ms: int = DEFAULT_DEADLINE_MS

    def summary(self) -> Dict[str, Any]:
        """The `acknowledgement` member of the answer and the audit row."""
        live = sorted(set(self.expected) | set(self.answers))
        applied = [i for i in live if i in self.answers and self.answers[i].applied]
        missing = [i for i in live if i not in self.answers]
        failed = [i for i in live if i in self.answers and not self.answers[i].applied]
        if live and len(applied) == len(live):
            outcome = "applied"
        elif applied:
            outcome = "partial"
        else:
            outcome = "not_applied"
        return {
            "correlation_id": self.correlation_id,
            "outcome": outcome,
            "replicas": len(live),
            "acknowledged": len(self.answers),
            "applied": len(applied),
            "missing": missing,
            "deadline_ms": self.deadline_ms,
            "replica_answers": [
                {
                    "instance_id": i,
                    "answered": i in self.answers,
                    "applied": i in self.answers and self.answers[i].applied,
                    "shared": (
                        self.answers[i].shared.model_dump(exclude_none=True)
                        if i in self.answers and self.answers[i].shared
                        else None
                    ),
                    "local_removed": self.answers[i].local_removed if i in self.answers else None,
                    "recycle": (
                        self.answers[i].recycle.model_dump()
                        if i in self.answers and self.answers[i].recycle
                        else None
                    ),
                    "error": self.answers[i].error if i in self.answers else None,
                }
                for i in live
            ],
            "failed": failed,
        }


def without_names(summary: Dict[str, Any]) -> Dict[str, Any]:
    """An acknowledgement (`AckResult.summary`) for who does not operate the
    installation: how many replicas there were and what each did, as
    `instance-1`, `instance-2`. Their names, and what one says of its failure
    (which can name a host), are the operator's."""
    missing, failed, answers = (list(summary.get(member) or ()) for member in ("missing", "failed", "replica_answers"))
    numbers: Dict[str, str] = {}
    for name in (*missing, *failed, *(answer.get("instance_id") for answer in answers)):
        numbers.setdefault(name, f"instance-{len(numbers) + 1}")
    return {
        **summary,
        "missing": [numbers[name] for name in missing],
        "failed": [numbers[name] for name in failed],
        "replica_answers": sorted((
            {**answer, "instance_id": numbers[answer.get("instance_id")], "recycle": None,
             "shared": {**answer["shared"], "error": None} if answer.get("shared") else None,
             "error": "not carried out" if answer.get("error") else None}
            for answer in answers
        ), key=lambda answer: int(answer["instance_id"].rsplit("-", 1)[1])),
    }


def new_correlation_id() -> str:
    return secrets.token_hex(8)


def accept_answer(raw: str, correlation_id: str, answers: Dict[str, SystemAckPayload]) -> bool:
    """Keep one answer if it is this action's, well formed, and the first
    of its replica."""
    try:
        ack = SystemAckPayload.model_validate(json.loads(raw))
    except Exception as exc:  # noqa: BLE001 — a malformed answer is dropped, not fatal
        logger.warning("acknowledgement dropped: malformed", context={"error": str(exc)})
        return False
    if ack.correlation_id != correlation_id or ack.instance_id in answers:
        return False
    answers[ack.instance_id] = ack
    return True


def collect_sync(
    channel: str,
    payload: Dict[str, Any],
    *,
    deadline_ms: int = DEFAULT_DEADLINE_MS,
    database_url: Optional[str] = None,
) -> AckResult:
    """Send `payload` (with a fresh `correlation_id`) on `channel` and
    collect the replicas' answers. Blocking: call from a worker thread."""
    url = database_url or DATABASE_URL.exact()
    if not url:
        raise AcknowledgementUnavailable("DATABASE_URL is not set")
    correlation_id = new_correlation_id()
    wire = serialise_system_notify(channel, {**payload, "correlation_id": correlation_id})
    try:
        conn = psycopg2.connect(url)
    except psycopg2.Error as exc:
        raise AcknowledgementUnavailable(str(exc)) from exc
    result: Optional[AckResult] = None
    try:
        conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
        with conn.cursor() as cur:
            cur.execute(f'LISTEN "{CHANNEL_SYSTEM_ACK}"')
            cur.execute(CENSUS_SQL, (APPLICATION_NAME_PREFIX + "%",))
            expected = sorted(
                row[0][len(APPLICATION_NAME_PREFIX):] for row in cur.fetchall()
            )
            cur.execute("SELECT pg_notify(%s, %s)", (channel, wire))
        result = AckResult(correlation_id=correlation_id, expected=expected, deadline_ms=deadline_ms)
        until = time.monotonic() + deadline_ms / 1000.0
        while not set(expected) <= set(result.answers):
            remaining = until - time.monotonic()
            if remaining <= 0:
                break
            if select_module.select([conn], [], [], remaining) == ([], [], []):
                break
            conn.poll()
            while conn.notifies:
                n = conn.notifies.pop(0)
                if n.channel == CHANNEL_SYSTEM_ACK:
                    accept_answer(n.payload, correlation_id, result.answers)
        return result
    except psycopg2.Error as exc:
        if result is None:
            # Nothing was sent: the action did not happen.
            raise AcknowledgementUnavailable(str(exc)) from exc
        # Sent, and the connection was lost while answers came in: what
        # arrived is the result, the rest are missing.
        logger.warning(
            "acknowledgement collection cut short",
            context={"correlation_id": correlation_id, "error": str(exc)},
        )
        return result
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass

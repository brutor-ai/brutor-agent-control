# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Key events: every key operation of the control plane produces one, with the
names the core gives them (`crates/brutor-keyring/src/audit.rs`). An event
never carries key material, a plaintext or a ciphertext: key ids, states,
backend names and key references, counts and reasons.

Events go to the structured log as one line each on the logger
`brutor.key_audit` (`level`: warning for a failure, info otherwise, and
debug for a re-encryption pass that had nothing to report: the job passes
over every sealed column every few minutes, and the run's summary line says
so at info, `reencrypt.run_all`), then to every added sink, which receives
every event whatever its level. Nothing here is stored. A change made
through the rotation API or the command line is also an admin audit event
(`app/services/keyring/service.py`), with the actor.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Callable, Dict, List

LOGGER_NAME = "brutor.key_audit"

FAILURES = frozenset({
    "keyring_load_failed", "keyring_change_refused", "backend_failed", "open_refused",
    "reencryption_value_failed",
})

#: Every event name, as the core names them.
EVENTS = frozenset({
    "keyring_loaded", "keyring_load_failed", "keyring_change_refused", "version_created",
    "version_activated", "asserted_ids_split", "state_changed", "root_rewrapped", "backend_failed", "open_refused",
    "reencryption_pass", "reencryption_value_failed",
})

Sink = Callable[[str, Dict[str, Any]], None]

_log = logging.getLogger(LOGGER_NAME)
_sinks: List[Sink] = []
_lock = threading.Lock()


#: The counts of a re-encryption pass that report something done or left.
PASS_COUNTS = ("rewrapped", "conflicts", "failed", "remaining")


def level(event: str, fields: Dict[str, Any]) -> int:
    """The level of an event's log line: warning for a failure (a pass
    included, when a value failed), debug for a re-encryption pass that
    re-encrypted nothing and left nothing, info otherwise."""
    if event in FAILURES:
        return logging.WARNING
    if event == "reencryption_pass":
        if fields.get("failed"):
            return logging.WARNING
        if not any(fields.get(count) for count in PASS_COUNTS):
            return logging.DEBUG
    return logging.INFO


def record(event: str, **fields: Any) -> None:
    """Record a key event: the log line, then every added sink."""
    if event not in EVENTS:
        raise ValueError(f"unknown key event {event}")
    detail = json.dumps({"event": event, **fields}, sort_keys=True, default=str)
    _log.log(level(event, fields), "key operation %s %s", event, detail)
    with _lock:
        sinks = list(_sinks)
    for sink in sinks:
        sink(event, dict(fields))


def add_sink(sink: Sink) -> Callable[[], None]:
    """Send events to `sink` too (tests); returns its removal."""
    with _lock:
        _sinks.append(sink)

    def remove() -> None:
        with _lock:
            if sink in _sinks:
                _sinks.remove(sink)

    return remove

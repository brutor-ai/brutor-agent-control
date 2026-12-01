# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring's background loops in each control plane process:

* **reload**: read the key table every `BRUTOR_KEYRING_RELOAD_SECS`, so a
  staged version is known long before it activates (`runtime.py`);
* **re-encryption**: every `BRUTOR_KEYRING_REENCRYPT_SECS`, under the
  installation's one advisory lock, record a staged version's activation
  once its time has passed, then a pass over every sealed column
  (`reencrypt.py`).
"""

from __future__ import annotations

import asyncio
import logging
from typing import List

from app import env_vars

log = logging.getLogger("brutor.keyring")


def tick(engine, service) -> None:
    """One re-encryption tick: the activation when it is due, then the
    passes, all under the lock (`run_locked` takes it; the activation is
    serialised by the key table's own lock)."""
    from app.services.keyring import reencrypt, service as rotation

    rotation.activate_due(engine)
    results = reencrypt.run_locked(engine, service)
    for column, report, error in results or []:
        if error is not None:
            log.warning("keyring: the re-encryption pass over %s stopped (%s); the next one carries on",
                        column.name, error)


async def _reload_loop(every: int) -> None:
    from app.services.keyring.runtime import runtime

    while True:
        await asyncio.sleep(every)
        await asyncio.to_thread(runtime().refresh)


async def _reencrypt_loop(every: int, service) -> None:
    from app.database import engine

    while True:
        await asyncio.sleep(every)
        try:
            await asyncio.to_thread(tick, engine, service)
        except Exception:  # noqa: BLE001 - a tick that fails is retried by the next one
            log.warning("keyring: a re-encryption tick failed; the next one carries on", exc_info=True)


def start(service) -> List[asyncio.Task]:
    """Start both loops; returns their tasks."""
    from app.services.keyring.runtime import runtime

    reload_every = env_vars.BRUTOR_KEYRING_RELOAD_SECS.integer() or 30
    runtime().reload_every = reload_every
    return [
        asyncio.create_task(_reload_loop(reload_every), name="keyring_reload"),
        asyncio.create_task(
            _reencrypt_loop(env_vars.BRUTOR_KEYRING_REENCRYPT_SECS.integer() or 300, service),
            name="keyring_reencrypt",
        ),
    ]

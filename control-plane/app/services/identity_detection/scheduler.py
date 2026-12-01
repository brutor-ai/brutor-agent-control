# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity detector's loop: one tick a minute, under a leader lease so
that one worker of one instance reads each tenant's sightings per tick. The
expiry task of integration credentials (`app/services/integrations/expiry.py`)
runs on the same loop, hourly, under its own lease.

There is deliberately no switch: the loop starts with the application and
the network findings cannot be turned off.
"""

from __future__ import annotations

import asyncio
import logging

from app.services.identity_detection import detector
from app.services.integrations import expiry as integration_expiry
from app.services.scheduler_leader import run_as_leader

log = logging.getLogger("brutor.identity-detection")

#: Seconds between ticks.
TICK_INTERVAL_SECONDS = 60


async def identity_detection_loop() -> None:
    while True:
        try:
            totals = await asyncio.to_thread(run_as_leader, detector.LEASE_NAME, detector.run_once)
            if totals and (totals.get("raised") or totals.get("refused") or totals.get("failed")):
                log.info("identity detection tick: %s", totals)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — the loop must outlive a bad tick
            log.exception("identity detection: tick crashed")
        try:
            # Integration credentials: rotation reminders and expiry, hourly.
            await asyncio.to_thread(run_as_leader, integration_expiry.LEASE_NAME, integration_expiry.run_if_due)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — the loop must outlive a bad run
            log.exception("integration credential expiry: run crashed")
        await asyncio.sleep(TICK_INTERVAL_SECONDS)


def start_identity_detection_scheduler() -> asyncio.Task:
    """Spawn the loop. Call once at startup."""
    return asyncio.create_task(identity_detection_loop(), name="identity-detection-scheduler")


__all__ = ["TICK_INTERVAL_SECONDS", "identity_detection_loop", "start_identity_detection_scheduler"]

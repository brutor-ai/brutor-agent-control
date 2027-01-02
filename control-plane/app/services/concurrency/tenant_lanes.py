# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Lanes: scheduled work where one tenant's slow address delays nobody else.

A scheduler that does everybody's due work in one loop makes every tenant wait
for the slowest webhook, sink or vendor of any. Here each tenant with due work
gets a lane of its own, a thread of this scheduler's pool. A tick starts the
lanes and is over; a lane that is still busy at the next tick is left to it.

The lease of a tick (`scheduler_leader.py`) ends with the tick, so a lane has a
lease of its own, named after the scheduler and the tenant: no other worker or
replica does the same tenant's work at the same time.

What a lane calls out to is judged by its tenant's own outbound list
(`outbound_policy.as_tenant`).
"""

from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterable, List

from app.core.logging_system import BrutorLogger
from app.services import outbound_policy
from app.services.scheduler_leader import scheduler_lease

log = BrutorLogger("tenant-lanes")

#: How many tenants one scheduler serves at the same time, in one process.
PLACES = 8


class TenantLanes:
    """The lanes of one scheduler in this process."""

    def __init__(self, scheduler: str, places: int = PLACES, *, lease: Callable[..., Any] = scheduler_lease) -> None:
        self.scheduler = scheduler
        self._lease = lease
        self._pool = ThreadPoolExecutor(max_workers=places, thread_name_prefix=f"lane-{scheduler}")
        self._lock = threading.Lock()
        self._open: Dict[str, "Future[None]"] = {}

    def open(self) -> List[str]:
        """The tenants that have a lane now."""
        with self._lock:
            return sorted(self._open)

    def drive(self, tenants: Iterable[str], work: Callable[[str], Any]) -> int:
        """See that each of `tenants` has a lane doing `work(tenant_id)`.
        Returns at once: how many lanes were started."""
        started = 0
        for tenant_id in dict.fromkeys(tenants):
            with self._lock:
                if tenant_id in self._open:
                    continue
                lane = self._pool.submit(self._run, tenant_id, work)
                self._open[tenant_id] = lane
            lane.add_done_callback(lambda _done, tenant_id=tenant_id: self._leave(tenant_id))
            started += 1
        return started

    def wait(self, seconds: float) -> bool:
        """Whether every lane that is open now ended within `seconds`. For
        tests and a stop, never a tick."""
        from concurrent.futures import wait

        with self._lock:
            open_now = list(self._open.values())
        return not wait(open_now, timeout=seconds).not_done

    def _leave(self, tenant_id: str) -> None:
        with self._lock:
            self._open.pop(tenant_id, None)

    def _run(self, tenant_id: str, work: Callable[[str], Any]) -> None:
        try:
            with self._lease(f"{self.scheduler}:{tenant_id}") as mine:
                if mine:
                    with outbound_policy.as_tenant(tenant_id):
                        work(tenant_id)
        except Exception:
            log.exception("The scheduled work of a tenant failed", context={
                "scheduler": self.scheduler, "tenant_id": tenant_id})

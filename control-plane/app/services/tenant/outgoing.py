# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Calls to an address that somebody of a tenant typed: a connection test, a
discovery, an import. Where many tenants that nobody knows share one address
to the outside, each has a number of them (the hook point `TENANT_OUTGOING`);
everywhere else nothing here does anything.

A route that is nothing but such a call is counted and held as a whole, by the
table beside the hook. A route whose work must be done without the call too
uses `place()` around the call, and goes on without it.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator, Optional

from app.composition.hooks import HOOKS, TENANT_OUTGOING

#: The place that the work in this context has; set by who counts.
PLACE: ContextVar[Optional[Any]] = ContextVar("brutor_outgoing_place", default=None)


def more(addresses: int, *, typed_now: bool = False) -> None:
    """The work calls so many addresses, not one. Raises the refusal when that
    is too much now. `typed_now`: they were in the request; else they are
    saved, and several count as one."""
    place = PLACE.get()
    if place is not None:
        place.more(addresses, typed_now=typed_now)


@contextmanager
def place(addresses: int = 1, *, of: Optional[str] = None) -> Iterator[Optional[str]]:
    """Around a call without which the route goes on. Gives None: call; or
    the sentence that says why not to. `of`: the tenant, where a stranger
    asks and nobody of the tenant is signed in; those have a number of their
    own, so that a stranger uses up none of the tenant's."""
    hook = HOOKS.one(TENANT_OUTGOING)
    counts = hook() if hook is not None and PLACE.get() is None else None
    if counts is None:
        yield None
        return
    with counts.place(addresses, of=of) as refused:
        yield refused


def goes_on(task: "asyncio.Future[Any]") -> None:
    """`task` makes the calls after the request was answered: its place is
    given back when it ends."""
    place = PLACE.get()
    if place is not None:
        place.goes_on(task)


__all__ = ["PLACE", "goes_on", "more", "place"]

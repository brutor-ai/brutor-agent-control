# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""TOTP codes of successive time steps, for tests that sign in or confirm
with a second factor more than once.

A TOTP code is good once (`totp_service.accept_totp_step`): a test that
used `pyotp.TOTP(secret).now()` twice within one 30-second step would be
replaying its own code. `next_code` moves the clock the Control Plane checks
codes against one step forward and answers that step's code, as a person
reads a new code off an authenticator a little later. The replay guard
stays on: `tests/test_admin_totp_replay.py` tests it.
"""

from __future__ import annotations

import time

import pyotp
import pytest

from app.services.mfa import totp_service

_clock = {"at": None}


@pytest.fixture(autouse=True)
def totp_steps(monkeypatch):
    """The Control Plane's TOTP clock, moved by `next_code` (autouse where it is imported)."""
    _clock["at"] = time.time()
    monkeypatch.setattr(totp_service, "_now", lambda: _clock["at"])
    yield
    _clock["at"] = None


def next_code(secret: str) -> str:
    """The code of the next time step, the clock moved to it."""
    if _clock["at"] is None:
        raise RuntimeError("next_code needs the totp_steps fixture (import it into the test module)")
    _clock["at"] += totp_service.pyotp.TOTP(secret).interval
    return pyotp.TOTP(secret).at(_clock["at"])

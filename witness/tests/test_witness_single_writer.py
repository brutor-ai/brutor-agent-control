# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
One witness replica writes the log; the others wait and take over.

**What was true.** The chart ran the witness at one replica with `Recreate`:
a node drain or a crash left the evidence heads unwitnessed until the pod
was back, and a second replica would have appended to the same log beside
the first.

**What holds** (`entrypoint.py`): every replica takes a PostgreSQL session
advisory lock of the witness's database before it serves. A waiting replica
holds the port with a server that answers 503 (not Ready, alive on the
port) and takes over when the holder's session ends; the holder stops when
the connection holding the lock is gone.

The first tests drive the functions with stand-ins (standard library and
pytest only). The last two take the lock on a real PostgreSQL:
`WITNESS_TEST_DATABASE_URL`, a database the test may lock; without it they
are skipped.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ENTRYPOINT = Path(__file__).resolve().parents[1] / "entrypoint.py"


@pytest.fixture(scope="module")
def entry():
    spec = importlib.util.spec_from_file_location("brutor_witness_entrypoint", ENTRYPOINT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Locks:
    """A database of advisory locks: `holder` holds the writer's lock."""

    def __init__(self):
        self.holder = None
        self.asked = 0

    def connect(self, url):
        return Session(self)


class Session:
    def __init__(self, db):
        self.db, self.closed, self.broken = db, False, False

    def execute(self, sql, params=()):
        if self.broken:
            raise OSError("server closed the connection unexpectedly")
        if "pg_try_advisory_lock" in sql:
            self.db.asked += 1
            got = self.db.holder is None
            if got:
                self.db.holder = self
            return Row(got)
        return Row(1)

    def close(self):
        self.closed = True
        if self.db.holder is self:
            self.db.holder = None


class Row:
    def __init__(self, value):
        self.value = value

    def fetchone(self):
        return (self.value,)


def test_the_first_replica_takes_the_lock_and_the_second_waits_until_it_is_free(entry):
    db = Locks()
    first = entry._acquire_leadership("postgresql://x", poll_s=0.01, connect=db.connect)
    assert db.holder is first
    taken = []
    waiter = threading.Thread(target=lambda: taken.append(
        entry._acquire_leadership("postgresql://x", poll_s=0.01, connect=db.connect)), daemon=True)
    waiter.start()
    time.sleep(0.2)
    assert not taken and db.asked > 3, "the second replica took the lock beside the first"
    first.close()
    waiter.join(timeout=5)
    assert taken and db.holder is taken[0]


def test_a_database_that_is_not_there_yet_is_waited_for(entry):
    db, attempts = Locks(), []

    def connect(url):
        attempts.append(url)
        if len(attempts) < 3:
            raise OSError("connection refused")
        return db.connect(url)

    assert entry._acquire_leadership("postgresql://x", poll_s=0.01, connect=connect) is db.holder
    assert len(attempts) == 3


def test_the_writer_stops_when_the_connection_holding_the_lock_is_gone(entry):
    db = Locks()
    lock = entry._acquire_leadership("postgresql://x", poll_s=0.01, connect=db.connect)
    stopped = []
    entry._watch_leadership(lock, interval_s=0.01, on_lost=stopped.append)
    time.sleep(0.1)
    assert stopped == [], "stopped while it held the lock"
    lock.broken = True
    deadline = time.monotonic() + 5
    while not stopped and time.monotonic() < deadline:
        time.sleep(0.01)
    assert stopped == [1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_a_standby_answers_503_on_the_port_and_frees_it_when_it_takes_over(entry):
    port = _free_port()
    server = entry._standby_server("127.0.0.1", port)
    try:
        with pytest.raises(urllib.error.HTTPError) as answer:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5)
        assert answer.value.code == 503
        assert b'"standby"' in answer.value.read()
    finally:
        server.shutdown()
        server.server_close()
    # The port is the app's now.
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))


def test_main_serves_the_standby_until_the_lock_is_taken(entry, monkeypatch):
    port, order = _free_port(), []
    monkeypatch.setenv("CAPSULE_ANCHOR_HOST", "127.0.0.1")
    monkeypatch.setenv("CAPSULE_ANCHOR_PORT", str(port))

    def acquire(url):
        # While it waits, the port answers 503.
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5)
        except urllib.error.HTTPError as answer:
            order.append(("waiting", answer.code))
        return "lock"

    monkeypatch.setattr(entry, "_acquire_leadership", acquire)
    monkeypatch.setattr(entry, "_watch_leadership", lambda lock: order.append(("watching", lock)))
    entry._become_the_writer("postgresql://x")
    assert order == [("waiting", 503), ("watching", "lock")]
    with pytest.raises(urllib.error.URLError):
        urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2)


DATABASE = os.environ.get("WITNESS_TEST_DATABASE_URL")
needs_database = pytest.mark.skipif(not DATABASE, reason="WITNESS_TEST_DATABASE_URL is not set")


@needs_database
def test_on_postgresql_one_replica_holds_the_lock_and_the_next_takes_it_when_the_first_session_ends(entry):
    first = entry._acquire_leadership(DATABASE, poll_s=0.05)
    taken = []
    waiter = threading.Thread(target=lambda: taken.append(entry._acquire_leadership(DATABASE, poll_s=0.05)),
                              daemon=True)
    waiter.start()
    time.sleep(0.5)
    assert not taken, "two replicas hold the writer's lock"
    first.close()
    waiter.join(timeout=10)
    assert taken
    taken[0].close()


@needs_database
def test_on_postgresql_the_writer_notices_its_session_terminated(entry):
    lock = entry._acquire_leadership(DATABASE, poll_s=0.05)
    pid = lock.execute("SELECT pg_backend_pid()").fetchone()[0]
    stopped = []
    entry._watch_leadership(lock, interval_s=0.05, on_lost=stopped.append)
    admin = entry._connect(DATABASE)
    admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
    deadline = time.monotonic() + 10
    while not stopped and time.monotonic() < deadline:
        time.sleep(0.05)
    admin.close()
    assert stopped == [1]

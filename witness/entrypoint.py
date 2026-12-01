# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Entrypoint of the Brutor Agent Control Witness image.

Makes sure the witness's own Postgres database exists, then runs the
unmodified upstream ``capsule-anchor`` app.

Why this exists: the package's Postgres runs its init scripts only on a
brand-new data volume, so an install upgraded in place would never get the
witness database from an init script. Creating it here (idempotently, as the
package's own DB user) works for fresh and existing volumes alike. The witness
keeps its CT log in its own database — never in the gateway's own database
(``brutor`` by default), which Alembic owns.

Successful ``GET /health`` requests are not logged: the container
healthcheck makes one every 15 s, and four identical "200 OK" lines a minute
bury the lines that matter. A health check that FAILS is still logged, and
every other request is logged as uvicorn logs it. The filter is added to uvicorn's
default logging configuration (pinned uvicorn, see ``constraints.txt``);
capsule-anchor itself is not modified.

One writer: the log is appended to by one process. Every replica takes a
PostgreSQL session advisory lock of the witness's database before it serves
(``_acquire_leadership``). The holder runs the app; another replica waits as
a hot standby, holding the port with a server that answers 503 to every
request (so a Service sends it nothing and a liveness check on the port
passes), and takes over within seconds of the holder's session ending: a
crashed or deleted holder's connection closes and PostgreSQL releases its
lock. The holder checks the connection that holds the lock every few
seconds and stops when it is gone (``_watch_leadership``), so that it never
writes beside a successor.

Everything else is upstream configuration (``CAPSULE_ANCHOR_*``); see
``Dockerfile`` for provenance. Set ``BRUTOR_WITNESS_CREATE_DATABASE=0`` to skip
the step when the database is provisioned elsewhere (a managed Postgres whose
application role may not create databases).
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

# The writer's lock: one 64-bit key of the witness's own database ("bwitness").
LEADER_LOCK_KEY = 0x6277_6974_6E65_7373


def _log(msg: str) -> None:
    print(f"brutor-witness: {msg}", file=sys.stderr, flush=True)


def _ensure_database(url: str, deadline_s: float = 120.0) -> None:
    import psycopg
    from psycopg import sql

    parts = urlsplit(url)
    dbname = parts.path.lstrip("/")
    if not dbname:
        return
    # Connect to the maintenance database on the same server with the same
    # credentials; CREATE DATABASE cannot run inside the target database.
    admin_url = urlunsplit(parts._replace(path="/postgres"))
    started = time.monotonic()
    while True:
        try:
            with psycopg.connect(admin_url, autocommit=True, connect_timeout=5) as conn:
                exists = conn.execute(
                    "SELECT 1 FROM pg_database WHERE datname = %s", (dbname,)
                ).fetchone()
                if exists:
                    return
                try:
                    conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(dbname)))
                    _log(f"created database {dbname!r}")
                except psycopg.errors.DuplicateDatabase:
                    pass  # a concurrent replica won the race
                return
        except psycopg.OperationalError as exc:
            if time.monotonic() - started > deadline_s:
                _log(f"database server not reachable after {deadline_s:.0f}s: {exc}")
                raise
            time.sleep(2)


class _SkipSuccessfulHealthChecks(logging.Filter):
    """Drop uvicorn access lines for a 2xx ``/health``; keep everything else.

    uvicorn logs access as ``(client_addr, method, path, http_version,
    status_code)``. A record of any other shape is kept.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if not isinstance(args, tuple) or len(args) != 5:
            return True
        path, status = args[2], args[4]
        if not isinstance(path, str) or not isinstance(status, int):
            return True
        return not (path.split("?", 1)[0] == "/health" and 200 <= status < 300)


def _quiet_health_checks() -> None:
    from uvicorn.config import LOGGING_CONFIG

    # `uvicorn.run(log_config=LOGGING_CONFIG)` takes this dict by default.
    LOGGING_CONFIG.setdefault("filters", {})["skip_health"] = {
        "()": _SkipSuccessfulHealthChecks
    }
    LOGGING_CONFIG["handlers"]["access"].setdefault("filters", []).append("skip_health")


class _Standby(BaseHTTPRequestHandler):
    """What a waiting replica answers: 503 to everything, never logged."""

    def _answer(self) -> None:
        body = b'{"status":"standby","detail":"another replica writes the log"}'
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _answer

    def log_message(self, *args: Any) -> None:
        pass


def _standby_server(host: str, port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), _Standby)
    threading.Thread(target=server.serve_forever, name="standby", daemon=True).start()
    return server


def _connect(url: str) -> Any:
    import psycopg

    # Keepalives: a holder whose peer is gone is noticed by both sides.
    return psycopg.connect(
        url, autocommit=True, connect_timeout=5,
        keepalives=1, keepalives_idle=10, keepalives_interval=5, keepalives_count=3,
    )


def _acquire_leadership(url: str, *, poll_s: float = 2.0, connect: Callable[[str], Any] = _connect) -> Any:
    """The connection holding the writer's lock, once this replica has it;
    until then it waits (a database it cannot reach included)."""
    announced = False
    while True:
        try:
            conn = connect(url)
        except Exception as exc:  # noqa: BLE001 — the database comes and goes; waiting is the answer
            _log(f"database not reachable for the writer's lock: {exc}")
            time.sleep(poll_s)
            continue
        if conn.execute("SELECT pg_try_advisory_lock(%s)", (LEADER_LOCK_KEY,)).fetchone()[0]:
            return conn
        conn.close()
        if not announced:
            _log("another replica writes the log: waiting as a standby")
            announced = True
        time.sleep(poll_s)


def _watch_leadership(conn: Any, *, interval_s: float = 5.0, on_lost: Callable[[int], Any] = os._exit) -> threading.Thread:
    """Stop the process when the connection that holds the lock is gone: a
    successor may hold it then."""

    def watch() -> None:
        while True:
            time.sleep(interval_s)
            try:
                conn.execute("SELECT 1")
            except Exception as exc:  # noqa: BLE001 — any failure is a lost lock
                _log(f"lost the connection that holds the writer's lock ({exc}): stopping")
                on_lost(1)
                return

    thread = threading.Thread(target=watch, name="writer-lock", daemon=True)
    thread.start()
    return thread


def _become_the_writer(url: str) -> None:
    host = os.environ.get("CAPSULE_ANCHOR_HOST", "0.0.0.0")
    port = int(os.environ.get("CAPSULE_ANCHOR_PORT", "8000"))
    standby = _standby_server(host, port)
    try:
        lock = _acquire_leadership(url)
    finally:
        standby.shutdown()
        standby.server_close()
    _watch_leadership(lock)
    _log("this replica writes the log")


def main() -> None:
    url = (os.environ.get("CAPSULE_ANCHOR_DATABASE_URL") or "").strip()
    if url and os.environ.get("BRUTOR_WITNESS_CREATE_DATABASE", "1") != "0":
        _ensure_database(url)
    if url.startswith(("postgresql://", "postgres://")):
        _become_the_writer(url)
    _quiet_health_checks()
    from capsule_anchor.app import main as capsule_anchor_main

    sys.exit(capsule_anchor_main())


if __name__ == "__main__":
    main()

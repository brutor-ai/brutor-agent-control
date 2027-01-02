# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Pytest conftest — sets the environment required by `app.database.__init__`
at import time so tests that touch any app module don't have to stub the
env themselves. The DATABASE_URL does not have to point at a real DB; we
only need `create_engine` to build a dialect without opening a connection.

Why the unconditional override on DATABASE_URL (not setdefault):
    A developer running gateway-control natively will have
    ``DATABASE_URL`` exported in their shell pointing at the live local
    Postgres. With ``setdefault`` that real URL bleeds into pytest, so
    any test that happens to grab a fresh ``SessionLocal()`` (instead of
    going through the overridden ``get_db`` dependency) hits the live
    DB — which may already be saturated by the running ``python main.py``
    worker, producing a psycopg2 ``select()`` hang. Unit tests that need
    a DB build their own in-memory SQLite engine; nothing in
    ``tests/test_*.py`` legitimately needs the live URL. The
    ``tests/live/`` suite is HTTP-only and never imports SQLAlchemy
    against this engine, so forcing a fake URL is safe everywhere.
"""

import os

# Port 1 refuses connections at once: an accidental connect fails fast instead
# of reaching whatever Postgres listens on localhost:5432 — on a dev machine
# that is the LIVE stack (a trial stack's Postgres has logged "password
# authentication failed for user test" during a pytest run). Pinned by test_test_db_placeholder_is_unreachable.
os.environ["DATABASE_URL"] = "postgresql://test:test@127.0.0.1:1/test_brutor"
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

# The keyring: the unit tests' database is nothing to read a key table from,
# so the process's keyring is the bootstrap version of the test master secret
# (an empty key table). A test of the keyring itself points the runtime at a
# table of its own (`app.services.keyring.runtime.configure`).
from app.services.keyring import runtime as _keyring_runtime  # noqa: E402

_keyring_runtime.configure(reader=lambda: [], reload_every=30, source="tests: an empty key table")
# Needed by `app.core.admin_user.dependencies`, which refuses to build an
# admin dependency without it. Several suites set this themselves at import
# time, which meant modules that *don't* — tests/traffic_import — only passed
# when one of those happened to be collected first. That is an ordering
# accident, not a pass: the same suite fails on its own, and would fail in CI
# the moment selection or sharding changed. `setdefault`, so any module that
# wants a different algorithm still wins.
# The accounts a first start creates have no default password: the install seed refuses to run without the administrator's, and the
# Enterprise Edition's tenant creation without one. The suite sets what it
# needs here, to values of its own (never a stock password, which the rule refuses); a test of the
# refusal takes them out again (`tests/test_initial_passwords.py`).
os.environ.setdefault("BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD", "suite-tenant-admin-password")
# The browser origins the admin API answers: required, with no default.
os.environ.setdefault("BRUTOR_CORS_ORIGINS", "https://admin.suite.test")
os.environ.setdefault("BRUTOR_SYSTEM_ADMIN_PASSWORD", "suite-system-admin-password")
os.environ.setdefault("BRUTOR_TRIAL_USER_PASSWORD", "Trial123!")


def pytest_configure(config):
    """The edition under test (`tests/app_factory.py`). An
    Enterprise run registers the Enterprise extension once, as an Enterprise
    server does at start, so that what a test calls without building an
    application sees the Enterprise composition. A Community run
    (`BRUTOR_TEST_EDITION=community`) registers nothing."""
    from tests import app_factory

    if app_factory.edition_under_test() == app_factory.ENTERPRISE:
        app_factory.become_enterprise_process()

    # The coverage floor of each package measured, for the edition under test.
    from tests import coverage_floors

    coverage_floors.register(config)


import pytest as _pytest  # noqa: E402

from tests import utc_clock as _utc_clock  # noqa: E402

# The UTC day the product reads (`availability._today()`) is the suite's own,
# not the calendar's (tests/utc_clock.py SUITE_DAY): installed once, before
# any fixture seeds anything.
_utc_clock.pin_the_suite_day()


@_pytest.fixture(autouse=True)
def _the_live_day_only_where_a_test_asks_for_it(request):
    """A test marked `live_api`, `live_e2e` or `wall_clock_day` reads the
    calendar's UTC day; every other one reads `utc_clock.SUITE_DAY`."""
    _utc_clock.live_day(any(request.node.get_closest_marker(m) for m in _utc_clock.LIVE_DAY_MARKERS))
    yield
    _utc_clock.live_day(False)


@_pytest.fixture(autouse=True, scope="module")
def _a_community_run_stays_community():
    """In a Community run no test file may leave the Enterprise extension
    registered: every later test would run as the Enterprise Edition and say
    nothing (the registries are process-wide). The file that did it gets an
    error, and the registries are put back so that the rest of the run is
    still a Community run. A test that composes the extension itself does it
    inside `tests.community_process.fresh_registries()`."""
    yield
    from tests import app_factory

    if app_factory.edition_under_test() != app_factory.COMMUNITY:
        return
    from app.composition.edition import composed_enterprise_features

    leaked = sorted(composed_enterprise_features())
    if leaked:
        from tests.community_process import become_community_process, let_enterprise_in

        for owner, attr, value in become_community_process():
            if attr == "register":
                let_enterprise_in(owner)
        raise AssertionError(f"this test file left Enterprise features registered in a Community run: {leaked}")


# Make postgres-specific JSONB columns round-trip as JSON when tests
# run against the in-memory SQLite engine. Production uses
# `from sqlalchemy.dialects.postgresql import JSONB` on columns like
# `tenants.data_residency`, `tenants.compliance_profile`, and the
# per-check surface lists on `guardrail_configs`. SQLite's compiler
# rejects JSONB outright, and a plain TEXT fallback would force tests
# to JSON-encode/decode by hand. Borrowing the JSON type's
# bind/result processors gives JSONB dict-in / dict-out behaviour on
# SQLite without changing production behaviour.
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy import JSON as _JSON


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(type_, compiler, **kw):
    return "TEXT"


# On any other dialect the ORIGINAL processors run. Returning None there (as
# this shim once did) made every JSONB dict unbindable on Postgres
# ("can't adapt type 'dict'") in the BRUTOR_PG_TESTS runs, so a Postgres-only
# route could not be smoke-tested against a row carrying a JSONB value.
_JSONB_BIND_PROCESSOR = JSONB.bind_processor
_JSONB_RESULT_PROCESSOR = JSONB.result_processor


def _jsonb_bind_processor(self, dialect):
    if dialect.name == "sqlite":
        # Honour none_as_null, so a column declared that way stores SQL NULL
        # here as it does on Postgres.
        return _JSON(none_as_null=self.none_as_null).bind_processor(dialect)
    return _JSONB_BIND_PROCESSOR(self, dialect)


def _jsonb_result_processor(self, dialect, coltype):
    if dialect.name == "sqlite":
        return _JSON().result_processor(dialect, coltype)
    return _JSONB_RESULT_PROCESSOR(self, dialect, coltype)


JSONB.bind_processor = _jsonb_bind_processor
JSONB.result_processor = _jsonb_result_processor


# Postgres ARRAY columns (`run_policy_decisions.relied_on_seqs`) round-trip
# as a JSON list under SQLite, the way JSONB does; Postgres keeps its own.
from sqlalchemy.dialects.postgresql import ARRAY as _PG_ARRAY


@compiles(_PG_ARRAY, "sqlite")
def _compile_array_sqlite(type_, compiler, **kw):
    return "TEXT"


_ARRAY_BIND_PROCESSOR = _PG_ARRAY.bind_processor
_ARRAY_RESULT_PROCESSOR = _PG_ARRAY.result_processor


def _array_bind_processor(self, dialect):
    if dialect.name == "sqlite":
        return _JSON().bind_processor(dialect)
    return _ARRAY_BIND_PROCESSOR(self, dialect)


def _array_result_processor(self, dialect, coltype):
    if dialect.name == "sqlite":
        return _JSON().result_processor(dialect, coltype)
    return _ARRAY_RESULT_PROCESSOR(self, dialect, coltype)


_PG_ARRAY.bind_processor = _array_bind_processor
_PG_ARRAY.result_processor = _array_result_processor


# Register a no-op `pg_notify(channel, payload)` on every SQLite test
# connection. Production fires Postgres LISTEN/NOTIFY via
# `SELECT pg_notify(:channel, :payload)` (see
# app/services/system_ops/notify.py) from session-revoke, cache
# invalidation, etc. The in-memory SQLite engine the unit tests use has
# no such function, so those code paths raise
# `OperationalError: no such function: pg_notify`. A no-op shim lets the
# tests exercise the surrounding logic (the NOTIFY itself is
# fire-and-forget and has no return value to assert on). Same spirit as
# the JSONB->JSON shim above: make Postgres-specific SQL behave under the
# SQLite test dialect without changing production behaviour. Scoped to
# pytest only — conftest is never imported by the running app.
from sqlalchemy import event as _sa_event
from sqlalchemy.engine import Engine as _SAEngine


@_sa_event.listens_for(_SAEngine, "connect")
def _register_sqlite_pg_notify_shim(dbapi_connection, connection_record):
    # Only pysqlite connections expose `create_function`; psycopg2 / real
    # Postgres connections don't, so this is a SQLite-only no-op.
    create_function = getattr(dbapi_connection, "create_function", None)
    if create_function is not None:
        create_function("pg_notify", 2, lambda _channel, _payload: None)


# The one sequence in which the shared SQLite connection keeps a
# write a server would lose (`tests/refusal_write_detector.py`). A test in
# which it happens has seen a state no server would be in, so it fails —
# unless it carries the `refusal_keeps_write` marker, which says the case is
# known, why the test still means something, and where it is held on a
# database with real connections.
from tests import refusal_write_detector as _kept  # noqa: E402

_kept.install()

# Every refusal a test provokes has the one shape of `app/core/refusal.py`
# (`tests/refusal_guard.py`). A test that built one of another shape fails.
from tests import refusal_guard as _refusals  # noqa: E402

_refusals.install()

# Every query of the product on a tenant's table names a tenant
# (`tests/tenant_query_guard.py`). A test whose product code ran one that does
# not fails.
from tests import tenant_query_guard as _queries  # noqa: E402

_queries.install()


def pytest_runtest_setup(item):
    _kept.EVENTS.clear()
    _refusals.MALFORMED.clear()
    _queries.EVENTS.clear()


# A run with BRUTOR_PG_TESTS=1 says Postgres is there. A test that skips there
# for want of it has not run where it was meant to: the run fails it, so no
# Postgres test passes a Postgres run by not running
# (`tests/test_pg_runs_do_not_skip.py`).
import re as _re  # noqa: E402

_WANTS_POSTGRES = _re.compile(r"postgres|BRUTOR_PG_TEST", _re.IGNORECASE)


def wants_postgres(reason: str) -> bool:
    """Whether a skip's reason is the want of Postgres."""
    return bool(_WANTS_POSTGRES.search(reason))


def wants_tls_fixture(reason: str) -> bool:
    """Whether a skip's reason is the want of the TLS fixture (`tests/tls_fixture.py`)."""
    from tests import tls_fixture

    return tls_fixture.SKIP_MARK in reason or any(name in reason for name in tls_fixture.NAMES)


# Likewise a run with BRUTOR_TEST_TLS=required says the TLS fixture is
# there: a skip for want of it fails (`tests/test_tls_fixture.py`).
@_pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if not report.skipped or hasattr(report, "wasxfail"):
        return
    from tests import tls_fixture

    reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
    if os.environ.get("BRUTOR_PG_TESTS") == "1" and wants_postgres(reason):
        report.outcome = "failed"
        report.longrepr = f"BRUTOR_PG_TESTS=1 and the test skipped for want of Postgres: {reason}"
    elif tls_fixture.required() and wants_tls_fixture(reason):
        report.outcome = "failed"
        report.longrepr = (f"{tls_fixture.REQUIRED_ENV}=required and the test skipped for want of the TLS "
                           f"fixture: {reason}")


@_pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    outcome = yield
    malformed = list(dict.fromkeys(_refusals.MALFORMED))
    _refusals.MALFORMED.clear()
    if malformed and outcome.excinfo is None and item.get_closest_marker("builds_malformed_refusal") is None:
        outcome.force_exception(
            AssertionError(
                "a refusal was built that does not have the one shape "
                '({"detail": {"code", "message", ...}}, app/core/refusal.py):\n'
                + "\n".join(f"  {line}" for line in malformed)
            )
        )
        return
    unheld = list({(e.place, e.tables): e for e in _queries.EVENTS}.values())
    _queries.EVENTS.clear()
    if unheld and _queries.reported(item.nodeid, unheld) is False and outcome.excinfo is None:
        outcome.force_exception(AssertionError(
            "a query of the product reaches rows of any tenant:\n" + "\n".join(f"  {e}" for e in unheld)
            + "\nWrite the tenant into it. If it reaches every tenant on purpose, its place and the reason "
              "belong in tests/tenant_query_places.py."
        ))
        return
    events = list(dict.fromkeys(_kept.EVENTS))
    _kept.EVENTS.clear()
    if not events:
        return
    log = os.environ.get("BRUTOR_KEPT_WRITE_LOG")
    if log:
        with open(log, "a") as fh:
            for e in events:
                fh.write(f"{item.nodeid}\t{e.request}\t{','.join(e.tables)}\n")
        return
    if item.get_closest_marker("refusal_keeps_write") is not None or outcome.excinfo is not None:
        return
    lines = "\n".join(f"  {e}" for e in events)
    outcome.force_exception(
        AssertionError(
            "a request flushed a change, another session committed on the suite's shared "
            "SQLite connection, and the request then ended without committing: the change "
            "was KEPT here and a server would have LOST it.\n"
            f"{lines}\n"
            "Either the route must not write before it refuses (or must commit what has to "
            "survive, as `lockout.count_failure` does), or the test declares the case with "
            "@pytest.mark.refusal_keeps_write(reason=...) and "
            "tests/test_refusal_write_semantics.py holds it on a database with real connections."
        )
    )


class FakePruneSealer:
    """The Core Gateway's prune sealing as the tests see it: every request
    is recorded and answered with a sealed record (or, with `mode`, the
    gateway's other answers). Install with the `fake_prune_sealer` fixture."""

    def __init__(self):
        self.requests: list = []
        self.mode = "sealed"  # "sealed" | "no_key" | "refused"

    def __call__(self, *, chain_id, tenant_id, runs, reason, actor, timeout=None):
        from datetime import datetime, timezone

        from app.services.proxy_signing import PRUNE_UNSEALED, PruneSealError

        self.requests.append({"chain_id": chain_id, "tenant_id": tenant_id, "runs": runs, "reason": reason, "actor": actor})
        if self.mode == "no_key":
            return PRUNE_UNSEALED
        if self.mode == "refused":
            raise PruneSealError("the Core Gateway refused to seal the prune (409): prune_rows_do_not_match")
        n = len(self.requests)
        return {
            "record": {
                "id": f"prune-sealed-{n:04d}",
                "chain_id": chain_id,
                "tenant_id": tenant_id,
                "runs": runs,
                "reason": reason,
                "actor": actor,
                "pruned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            },
            "signature": f"{n:02x}" * 64,
            "public_key": "ab" * 32,
        }


@_pytest.fixture()
def fake_prune_sealer(monkeypatch):
    import app.services.proxy_signing as proxy_signing

    sealer = FakePruneSealer()
    monkeypatch.setattr(proxy_signing, "seal_prune", sealer)
    return sealer

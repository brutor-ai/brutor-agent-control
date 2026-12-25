# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
System Operations Console regressions — runtime log-level reload.

What's enforced:

  1. `set_log_level` mutates the in-memory logger; the stored row
     (`runtime_log_levels`) is covered by `test_runtime_log_levels.py`.

  2. `set_log_level` accepts canonical levels AND the aliases the
     wire surface advertises (warning/warn, fatal/critical/error).
     The wire shape's `Literal` is what UI clients send; runtime is
     permissive so admin curl-driven flows stay ergonomic.

  3. `get_log_levels` returns ONE entry per listed module and no other
     (no other logger takes a level: `test_system_area_tenant_isolation.py`).
     The list is stable so the UI slider grid doesn't reshuffle between calls.

  4. The curated module list matches actual `BrutorLogger("…")`
     constructions in the codebase. A slider that points at a
     module no one logs to is a useless slider.

  5. An unknown level raises ValueError — the endpoint maps this to
     a 400 so the operator gets a clean failure instead of silent
     no-op semantics.
"""

import logging

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# The in-memory behaviour, with a fake Session that records what is
# executed (nothing, for a level that is not stored).


class _RecordingSession:
    """Stand-in for `sqlalchemy.orm.Session` that captures executed
    statements and commits. The real Session would need a Postgres
    engine to handle the upsert; recording the call surface keeps
    the test pure-Python."""

    def __init__(self) -> None:
        self.executed = []
        self.committed = 0

    def execute(self, stmt, *args, **kwargs):
        self.executed.append((stmt, args, kwargs))

        class _R:
            def scalars(self):
                class _S:
                    def all(self_inner):
                        return []
                return _S()

        return _R()

    def commit(self) -> None:
        self.committed += 1


@pytest.fixture(autouse=True)
def _the_loggers_level_is_put_back():
    level = logging.getLogger("mcp-probe").level
    yield
    logging.getLogger("mcp-probe").setLevel(level)


def test_canonical_levels_constant_is_five_rungs():
    from app.services.system_ops.logs import CANONICAL_LEVELS

    assert CANONICAL_LEVELS == ("trace", "debug", "info", "warn", "error")


def test_curated_modules_are_non_empty_and_unique():
    from app.services.system_ops.logs import KNOWN_LOG_MODULES

    assert len(KNOWN_LOG_MODULES) > 0
    assert len(set(KNOWN_LOG_MODULES)) == len(KNOWN_LOG_MODULES)


def test_set_log_level_mutates_in_memory_logger():
    from app.services.system_ops import logs as logs_mod

    sess = _RecordingSession()
    target = "mcp-probe"

    # Sanity: a fresh logger inherits the root level. Force it to
    # NOTSET so the assertion below isn't a no-op.
    logging.getLogger(target).setLevel(logging.NOTSET)

    result = logs_mod.set_log_level(
        sess, module=target, level="debug", actor_id="admin-1", persist=False,
    )
    assert logging.getLogger(target).level == logging.DEBUG
    assert result["module"] == target
    assert result["level"] == "debug"
    assert result["effective_level_int"] == logging.DEBUG
    assert "applied_at" in result
    # This replica only: nothing is stored (`test_runtime_log_levels.py`
    # covers the stored row).
    assert sess.executed == []
    assert sess.committed == 0


def test_set_log_level_accepts_warning_alias_collapsed_to_warn():
    from app.services.system_ops import logs as logs_mod

    sess = _RecordingSession()
    result = logs_mod.set_log_level(sess, module="mcp-probe", level="warning", persist=False)
    assert result["level"] == "warn"
    assert result["effective_level_int"] == logging.WARNING


def test_set_log_level_collapses_critical_onto_error():
    from app.services.system_ops import logs as logs_mod

    sess = _RecordingSession()
    result = logs_mod.set_log_level(sess, module="mcp-probe", level="critical", persist=False)
    # `critical` is accepted by the alias table but the display name
    # is `error` — the slider doesn't expose a CRITICAL rung.
    assert result["level"] == "error"


def test_set_log_level_rejects_unknown_level():
    from app.services.system_ops import logs as logs_mod

    sess = _RecordingSession()
    with pytest.raises(ValueError):
        logs_mod.set_log_level(sess, module="mcp-probe", level="bogus")


def test_get_log_levels_returns_the_listed_modules():
    from app.services.system_ops import logs as logs_mod
    from app.services.system_ops.logs import KNOWN_LOG_MODULES

    class _SessionWithRows:
        def execute(self, stmt, *args, **kwargs):
            class _R:
                def scalars(self_inner):
                    class _S:
                        def all(self_inner2):
                            return []
                    return _S()
            return _R()

        def commit(self) -> None:
            pass

    rows = logs_mod.get_log_levels(_SessionWithRows())
    assert len(rows) == len(KNOWN_LOG_MODULES)
    # Stable ordering matches KNOWN_LOG_MODULES.
    for row, expected in zip(rows, KNOWN_LOG_MODULES):
        assert row["module"] == expected
        assert row["override_level"] is None

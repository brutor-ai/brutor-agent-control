# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime log-level reload for the gateway-control Python process

Why this exists at all:
    On-call's most common ask is "dial guardrails to DEBUG for five
    minutes". Without runtime reload the answer is "ssh in, edit env,
    rolling-restart, lose mid-flight requests". The cost of that
    workflow is what justifies a small, surgical, single-process log-
    level mutation helper: we accept the risk of a stuck override
    surviving a restart bug in exchange for "click a slider, see
    fresh DEBUG inside three seconds".

How persistence works:
    A level set for every replica (`scope: all`) is stored in
    `runtime_log_levels`: the logger name, the level, who set it and when.
    Every replica applies the stored levels when it starts
    (`apply_persisted_log_levels`, a startup step) and then every
    `SYNC_INTERVAL_SECONDS` applies a stored level that changed since it
    last looked (`sync_loop`), so a change made on another replica reaches
    this one within seconds. A level set for this replica only
    (`scope: self`) changes this process and is not stored: stored, a
    restart would spread it to every replica. It holds until a level for
    the same logger is stored again.

How runtime mutation works:
    `set_log_level(module, level)` calls `logging.getLogger(module)
    .setLevel(level)` and persists the override row. Subsequent calls
    to `get_log_levels()` reflect the current effective level — read
    straight from the logger objects in memory, not the DB — so the
    UI never gets confused if a row is stale relative to live state
    (e.g. someone hand-edited the row out of band).

Multi-replica scope:
    A single call mutates the logger only on the replica that
    executed the endpoint. The matching NOTIFY publish on
    `brutor:log_level` (handled at the endpoint layer, not here) is
    what fans the mutation out to peer Python replicas; this module
    is the local mutator that the NOTIFY listener will also call when
    it receives a payload from another replica.

Module curation:
    `KNOWN_LOG_MODULES` is the list the UI surfaces as sliders, and the
    only loggers a level is set for: this product's own. A library's logger
    is refused, because some write what no log may hold (`sqlalchemy.engine`
    writes statements and rows). A level stored for any other logger is not
    applied.
    The curated list was built by grepping `BrutorLogger("…")` calls
    in `app/` and bucketing them under five high-traffic prefixes
    that on-call reaches for most often.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.core.logging_system import BrutorLogger
from app.database.models.runtime_log_level import RuntimeLogLevel


logger = BrutorLogger(__name__)


# ---------------------------------------------------------------------------
# Allowed levels
# ---------------------------------------------------------------------------
# We accept TRACE as a synonym for DEBUG because the Rust side has a
# real TRACE; the Python UI sliders are aligned across both runtimes
# for operator clarity, and squashing TRACE → DEBUG on the Python
# side keeps the contract symmetrical without paying a logging-stdlib
# fight to add TRACE.

_LEVEL_ALIASES: Dict[str, int] = {
    "trace": logging.DEBUG,
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warn": logging.WARNING,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
    "fatal": logging.CRITICAL,
}

# UI-visible canonical names — what we display, what tests assert on,
# and what the NOTIFY payload carries. Always lowercase on the wire.
LEVEL_TRACE = "trace"
LEVEL_DEBUG = "debug"
LEVEL_INFO = "info"
LEVEL_WARN = "warn"
LEVEL_ERROR = "error"

CANONICAL_LEVELS: Tuple[str, ...] = (
    LEVEL_TRACE,
    LEVEL_DEBUG,
    LEVEL_INFO,
    LEVEL_WARN,
    LEVEL_ERROR,
)


# ---------------------------------------------------------------------------
# Curated module allowlist
# ---------------------------------------------------------------------------
# Sliders the UI renders by default. Adding a module here requires a
# matching `BrutorLogger("<name>")` call somewhere in app/, otherwise
# the slider points at a logger nobody emits to.
#
# Grouping rationale (kept loose so on-call doesn't have to learn a
# taxonomy): guardrails / mcp / llm / auth / cache cover ~90% of
# triage asks; the rest fall under the catch-all gateway logger
# defined in core/logging_system.init_logger.

KNOWN_LOG_MODULES: Tuple[str, ...] = (
    # Root Brutor logger — wide-net dial used when on-call doesn't
    # know which sub-component to target yet.
    "brutor-ai-gateway",
    # High-traffic feature loggers that map onto product domains
    # surfaced in the admin UI. Each must exist as a BrutorLogger
    # construction in `app/` — verified by test_system_ops_logs.
    "guardrails-service",
    "mcp-server-client",
    "mcp-probe",
    "mcp-auto-create",
    "semantic-cache-service",
    "unified-auth",
    "end-user-auth",
    "tenant_middleware",
    "tenant_context",
    "database",
    "config-manager",
    "registry-admin",
    "knowledge-base-service",
    "encryption-service",
    "admin-audit",
)


_UPSERT = {"postgresql": pg_insert, "sqlite": sqlite_insert}

#: How often a replica looks for a stored level another replica changed.
SYNC_INTERVAL_SECONDS = 5.0

# The stored rows this process has applied: module -> (level, set_at).
_applied_rows: Dict[str, Tuple[str, Any]] = {}


def require_known_module(module: str) -> None:
    """Refuse (ValueError) a logger that is not one of `KNOWN_LOG_MODULES`."""
    if module not in KNOWN_LOG_MODULES:
        raise ValueError(f"Unknown log module {module!r}. Accepted: {sorted(KNOWN_LOG_MODULES)}")


def _normalise_level(level: str) -> Tuple[str, int]:
    """Canonical (display_name, stdlib_int) for a wire-format level.

    Raises ValueError when the input is outside the alias table —
    the caller is expected to surface this as a 400.
    """
    lowered = (level or "").strip().lower()
    if lowered not in _LEVEL_ALIASES:
        raise ValueError(
            f"Unknown log level {level!r}. Accepted: {sorted(_LEVEL_ALIASES)}"
        )
    # Display-name canonicalisation: alias `warning` → `warn` so the
    # NOTIFY wire carries one shape only.
    display = lowered
    if display == "warning":
        display = "warn"
    if display == "critical" or display == "fatal":
        # We don't surface CRITICAL on the slider — collapse onto
        # ERROR so the UI shows a consistent rung.
        display = "error"
    return display, _LEVEL_ALIASES[lowered]


def _level_to_display(level_int: int) -> str:
    """Inverse map — what `logging.getLogger(...).level` numerically
    means in slider terms. NOTSET (0) maps to "info" because that's
    the effective default before any override has been applied; the
    UI never shows a blank rung.
    """
    if level_int >= logging.CRITICAL:
        return LEVEL_ERROR
    if level_int >= logging.ERROR:
        return LEVEL_ERROR
    if level_int >= logging.WARNING:
        return LEVEL_WARN
    if level_int >= logging.INFO:
        return LEVEL_INFO
    if level_int > 0:
        return LEVEL_DEBUG
    # NOTSET — root chain hasn't been overridden. Reading the
    # effective level off the logger walks ancestors, so we report
    # the effective dispatch, not the raw level.
    return LEVEL_INFO


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def set_log_level(
    db: Session,
    *,
    module: str,
    level: str,
    actor_id: Optional[str] = None,
    persist: bool = True,
) -> Dict[str, Any]:
    """Set the Python logger `module` to `level` in this process and, with
    `persist`, store it for every replica.

    Args:
        db: Open SQLAlchemy session; the stored row commits here.
        module: Python logger name: one of `KNOWN_LOG_MODULES`.
        level: One of `CANONICAL_LEVELS` or an alias of `_LEVEL_ALIASES`.
        actor_id: Id of the administrator; stored as `set_by`.
        persist: Store the level (`scope: all`). False: this process only.

    Returns:
        `{module, level, effective_level_int, applied_at}`, after alias
        normalisation. An unknown module or level raises ValueError before
        anything changes.
    """
    require_known_module(module)
    display, level_int = _normalise_level(level)

    now = datetime.now(timezone.utc)
    if persist:
        insert = _UPSERT[db.get_bind().dialect.name]
        values = {"module": module, "level": display, "set_by": actor_id, "set_at": now}
        stmt = insert(RuntimeLogLevel).values(**values)
        stmt = stmt.on_conflict_do_update(
            index_elements=[RuntimeLogLevel.module],
            set_={"level": display, "set_by": actor_id, "set_at": now},
        )
        db.execute(stmt)
        db.commit()

    logging.getLogger(module).setLevel(level_int)
    if persist:
        row = db.get(RuntimeLogLevel, module)
        if row is not None:
            _applied_rows[module] = (row.level, row.set_at)

    logger.info(
        "runtime log level applied",
        context={
            "module": module,
            "level": display,
            "level_int": level_int,
            "actor_id": actor_id,
            "stored": persist,
        },
    )

    return {
        "module": module,
        "level": display,
        "effective_level_int": level_int,
        "applied_at": now.isoformat(),
    }


def apply_persisted_log_levels(db: Session, *, changed_only: bool = False) -> Dict[str, str]:
    """Apply stored levels to this process's loggers: all of them (at
    start), or with `changed_only` those whose level or time changed since
    this process last applied them (the sync loop). Returns
    `{module: level}` of what was applied; a row whose logger is not one of
    `KNOWN_LOG_MODULES`, or whose value is not a level, is logged and
    skipped."""
    applied: Dict[str, str] = {}
    for row in db.execute(select(RuntimeLogLevel)).scalars().all():
        stamp = (row.level, row.set_at)
        if changed_only and _applied_rows.get(row.module) == stamp:
            continue
        _applied_rows[row.module] = stamp
        if row.module not in KNOWN_LOG_MODULES:
            logger.warning("a level is stored for a logger that takes none; skipped", context={"module": row.module})
            continue
        try:
            display, level_int = _normalise_level(row.level)
        except ValueError:
            logger.warning(
                "stored log level is not a level; skipped",
                context={"module": row.module, "level": str(row.level)[:16]},
            )
            continue
        logging.getLogger(row.module).setLevel(level_int)
        applied[row.module] = display
    return applied


async def sync_loop(session_factory, every: float = SYNC_INTERVAL_SECONDS) -> None:
    """Apply, every `every` seconds, the stored levels that changed: a
    level stored by another replica reaches this one. A failed look is
    logged and the next one carries on."""
    import asyncio

    def once() -> Dict[str, str]:
        db = session_factory()
        try:
            return apply_persisted_log_levels(db, changed_only=True)
        finally:
            db.close()

    while True:
        await asyncio.sleep(every)
        try:
            applied = await asyncio.to_thread(once)
        except Exception as exc:  # noqa: BLE001 - the next look carries on
            logger.warning("stored log levels could not be read", context={"error": type(exc).__name__})
            continue
        if applied:
            logger.info("stored log levels applied", context={"levels": applied})


def get_log_levels(db: Session) -> List[Dict[str, Any]]:
    """Effective log level for every module in `KNOWN_LOG_MODULES`.

    `level` is read from the logger (`getEffectiveLevel()`): what the next
    log call dispatches against. `override_level`, `override_at` and
    `override_by` are the stored row's (None without one); the console
    marks a module whose live level differs from its stored one.
    """
    persisted: Dict[str, RuntimeLogLevel] = {
        row.module: row for row in db.execute(select(RuntimeLogLevel)).scalars().all()
    }

    result: List[Dict[str, Any]] = []
    for name in KNOWN_LOG_MODULES:
        effective_int = logging.getLogger(name).getEffectiveLevel()
        row = persisted.get(name)
        result.append({
            "module": name,
            "level": _level_to_display(effective_int),
            "effective_level_int": effective_int,
            "override_level": row.level if row is not None else None,
            "override_at": row.set_at.isoformat() if row is not None and row.set_at else None,
            "override_by": row.set_by if row is not None else None,
        })
    return result

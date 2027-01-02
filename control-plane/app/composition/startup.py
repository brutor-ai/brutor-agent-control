# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Startup and shutdown of the control plane, as ordered lists of named steps.

`STARTUP` is everything the application does before it serves requests, in
order: configuration and database first, then the background schedulers, then
the Redis publisher. `SHUTDOWN` is what it does on the way out. The lifespan
in `app/app.py` runs the two lists; it holds no step of its own.

A step is a function of the `StartupContext`. Each step keeps its own error
handling, because the steps differ on purpose:

  - the configuration check and the database must succeed, so they raise and
    the application does not start;
  - a preflight only informs the operator, so its failure is logged quietly;
  - a scheduler that fails to start is logged as an error naming what will not
    run until restart, and startup continues.

A step that raises stops the startup.

These are the Community Edition's steps: none names a
feature. The Enterprise Edition's steps are its extension's, each tagged with
its feature (`LifecycleStep.feature`); they run after these at start-up and
before these at shutdown.

Note on horizontal scaling: every process starts its own copy of each
scheduler loop, but the ticks are gated by a per-scheduler Postgres advisory
lock (`app/services/scheduler_leader.py`), so exactly one worker does the work
per tick. That matters within a single container too, not only across
replicas: `gunicorn.conf.py` defaults to 2 workers and each one runs the
lifespan. No dedicated scheduler container is needed.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import Awaitable, Callable, FrozenSet, Optional, Sequence, Tuple

from fastapi import FastAPI

from app.composition.services import Services
from app.core.logging_system import BrutorLogger
from app.database import SessionLocal, init_database
from app.env_vars import REDIS_URL


@dataclass(frozen=True)
class StartupContext:
    """What a startup or shutdown step works with.

    `enterprise_features` is the Enterprise Edition features the application
    was composed of: empty for a Community composition, None
    when the caller did not compose one (the process-wide composition is
    read then).
    """

    app: FastAPI
    services: Services
    logger: BrutorLogger
    enterprise_features: Optional[FrozenSet[str]] = None


@dataclass(frozen=True)
class LifecycleStep:
    """One named step of startup or shutdown.

    `run` may be a plain function or a coroutine function. `feature` is the
    Enterprise Edition feature the step belongs to, or None for Community.
    """

    name: str
    run: Callable[[StartupContext], Optional[Awaitable[None]]]
    feature: Optional[str] = None


async def run_steps(context: StartupContext, steps: Sequence[LifecycleStep]) -> None:
    """Run the steps in order. A step that raises stops the run."""
    for step in steps:
        result = step.run(context)
        if inspect.isawaitable(result):
            await result


def _init_database(context: StartupContext) -> None:
    logger = context.logger

    # Initialize database tables and seed initial data. The edition check
    # runs in there, between the schema and the seed: an
    # Enterprise composition writes the edition marker, a Community one
    # refuses a database Enterprise has used, and the refusal stops the start
    # here like any other database failure.
    init_database(enterprise_features=context.enterprise_features)
    logger.info("Database initialized")


def _keyring(context: StartupContext) -> None:
    """The installation keyring from the key table: its key backends must
    be configured correctly and answer (`providers.check_at_start`), and it
    must load (every root unwraps), or the application does not start, as
    the core gateway does not. Then the loops that keep it current and
    re-encrypt what is under an older version (`app/services/keyring/`)."""
    from app.services.keyring import providers, scheduler
    from app.services.keyring.runtime import runtime

    encryption_service = context.services.encryption_service
    checked = providers.configured().check_at_start()
    context.logger.info(f"Keyring backend {providers.configured().active}; providers checked: "
                        f"{', '.join(f'{h.backend} ({h.protection})' for h in checked) or 'none'}")
    runtime().keyring(encryption_service.master, sealing=True)
    # Erasure by record recomputes record-id hashes from the same keyring.
    from app.services import record_id

    record_id.configure(record_id.KeyringRecordIdKeys(lambda: encryption_service.master))
    context.app.state.keyring_tasks = scheduler.start(encryption_service)
    context.logger.info("Keyring loaded; reload and re-encryption loops started")


def _check_extra_ca(context: StartupContext) -> None:
    """BRUTOR_EXTRA_CA_FILE, read once before anything connects: a file
    that cannot be read or holds no certificate refuses the start."""
    from app.services.extra_ca import ca_file

    path = ca_file()
    if path:
        context.logger.info("Trusting the installation's CA besides the system's roots (BRUTOR_EXTRA_CA_FILE)")


def _check_egress_proxy(context: StartupContext) -> None:
    """The egress proxy of administrator destinations (BRUTOR_OUTBOUND_PROXY,
    its credentials file and BRUTOR_OUTBOUND_NO_PROXY) and the environment's
    HTTP(S)_PROXY, ALL_PROXY and NO_PROXY, checked before anything connects:
    a rule broken, or an environment variable that disagrees, refuses the
    start, by name (`app/services/egress_proxy.py`)."""
    from app.services.egress_proxy import check_configuration

    proxy = check_configuration()
    if proxy is not None:
        context.logger.info(
            "Administrator destinations over https go through the egress proxy (BRUTOR_OUTBOUND_PROXY)",
            context={"proxy": proxy.url, "credentials": proxy.credentials is not None,
                     "no_proxy_entries": len(proxy.no_proxy)},
        )


def _secret_preflight(context: StartupContext) -> None:
    logger = context.logger
    encryption_service = context.services.encryption_service

    # Secret-consistency preflight — non-fatal. Catches the
    # "reused an old Postgres volume with a new trial download"
    # trap: each download mints unique ENCRYPTION_KEY /
    # BRUTOR_GATEWAY_SERVICE_API_KEY, so data encrypted/hashed under
    # the old secrets stops validating (HMAC failures + opaque
    # 401s). Surface the real cause + fix on the first page of
    # logs instead of leaving the operator to decode per-request
    # errors.
    try:
        from app.services.secret_preflight import (
            run_secret_consistency_preflight,
        )
        _pf_db = SessionLocal()
        try:
            run_secret_consistency_preflight(_pf_db, encryption_service, logger)
        finally:
            _pf_db.close()
    except Exception as e:  # noqa: BLE001 — preflight must never crash startup
        logger.debug(
            "Secret-consistency preflight failed — continuing",
            context={"error": str(e)},
        )



def _apply_log_levels(context: StartupContext) -> None:
    """The log levels an administrator stored for every replica
    (System → Logs), applied to this process's loggers."""
    from app.services.system_ops.logs import apply_persisted_log_levels

    db = SessionLocal()
    try:
        applied = apply_persisted_log_levels(db)
    finally:
        db.close()
    if applied:
        context.logger.info("Stored log levels applied", context={"levels": applied})
    import asyncio

    from app.services.system_ops.logs import sync_loop

    context.app.state.log_level_sync = asyncio.get_running_loop().create_task(sync_loop(SessionLocal))


def _stop_log_level_sync(context: StartupContext) -> None:
    task = getattr(context.app.state, "log_level_sync", None)
    if task is not None:
        task.cancel()


def _log_ready(context: StartupContext) -> None:
    logger = context.logger
    config_manager = context.services.config_manager

    logger.info("Control plane ready", context={
        "server": config_manager.get_listen_addr(),
        "database": config_manager.get_database_url().split('@')[-1] if '@' in config_manager.get_database_url() else "local",
    })


def _start_audit_export(context: StartupContext) -> None:
    logger = context.logger
    encryption_service = context.services.encryption_service

    # Audit-export scheduler. Background loop that ticks every
    # minute, exporting proxy_logs to whatever sinks each
    # tenant has configured. Started after the application is
    # ready, so a misbehaving destination can't block the
    # control plane from coming up (the loop itself catches
    # broadly per destination — see scheduler.py for the
    # error-isolation rationale).
    try:
        from app.services.audit_export import (
            start_audit_export_scheduler,
        )
        start_audit_export_scheduler(encryption_service)
        logger.info("Audit-export scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start audit-export scheduler — "
            "configured destinations will NOT run until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_ai_system_response(context: StartupContext) -> None:
    logger = context.logger

    # The closed loop. Detection runs in
    # gateway-core next to the traffic; the *response* runs here
    # because it writes configuration, and config writes belong to
    # the control plane where the ORM owns column constraints.
    try:
        from app.services.ai_system_response.scheduler import (
            start_response_scheduler,
        )
        start_response_scheduler()
        logger.info("AI System response scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start AI System response scheduler — drift "
            "findings will be recorded but NOT acted on until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_assurance(context: StartupContext) -> None:
    logger = context.logger
    encryption_service = context.services.encryption_service

    # Scheduled assurance capture. Continuous
    # post-market monitoring evidence, produced automatically rather
    # than by an operator remembering to click. Off unless the tenant
    # sets an interval.
    try:
        from app.services.ai_system_response.assurance_scheduler import (
            start_assurance_scheduler,
        )
        start_assurance_scheduler()
        # Assurance notification dispatcher: tails
        # assurance_inbox_events and delivers real-time alerts to the
        # tenant's Slack/webhook channels. Alerts are a projection of
        # the inbox; the loop is fail-open by construction.
        from app.services.notification_dispatcher import (
            start_notification_dispatcher,
        )
        start_notification_dispatcher(encryption_service)
        logger.info("Assurance notification dispatcher started")
        # Pending approval holds remind their approvers and escalate to the
        # system's owner, into the inbox the dispatcher carries.
        from app.services.approval_reminders import start_reminders

        start_reminders()
        logger.info("Approval reminders started")
        logger.info("AI System assurance scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start AI System assurance scheduler — health "
            "tiles and scheduled evidence will be stale until restart: "
            f"{e}"
        )


def _start_assurance_checks(context: StartupContext) -> None:
    logger = context.logger

    # Batch worker for Continuous Assurance
    # Checks: windowed rate thresholds + tier-B judge batches.
    # Separate try block: a checks-worker failure must not take the
    # assurance scheduler down with it (or vice versa).
    try:
        from app.services.assurance_checks.scheduler import (
            start_assurance_checks_scheduler,
        )
        start_assurance_checks_scheduler(logger)
        logger.info("Assurance checks scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start assurance checks scheduler — windowed "
            "thresholds and semantic checks will not run until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_identity_detection(context: StartupContext) -> None:
    logger = context.logger

    # The network findings of API keys (a key on a new network, on two
    # networks at once, used by a new client). There is no switch: for a
    # network-bound key of a production AI System they must always run.
    try:
        from app.services.identity_detection.scheduler import (
            start_identity_detection_scheduler,
        )
        start_identity_detection_scheduler()
        logger.info("Identity detection scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start the identity detection scheduler — network "
            "findings will not be raised until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_compliance(context: StartupContext) -> None:
    logger = context.logger

    # Incident deadlines, evidence findings
    # (unwitnessed heads, capture gaps), judged-evidence sampling and
    # calibration, and the daily/weekly/monthly Evidence Reports.
    try:
        from app.services.compliance.scheduler import (
            start_compliance_scheduler,
        )
        start_compliance_scheduler()
        logger.info("Compliance evidence scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start compliance evidence scheduler — reports, "
            "incident deadlines and evidence findings will not run until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_assurance_digest(context: StartupContext) -> None:
    logger = context.logger
    encryption_service = context.services.encryption_service

    # Weekly digest generation + channel delivery.
    try:
        from app.services.assurance_digest_scheduler import (
            start_assurance_digest_scheduler,
        )
        start_assurance_digest_scheduler(encryption_service)
        logger.info("Assurance digest scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start assurance digest scheduler — weekly "
            "digests will not be generated until restart",
            context={"error": str(e)},
            exc_info=True,
        )



def _start_data_retention(context: StartupContext) -> None:
    logger = context.logger
    app = context.app

    # Data retention sweeper. Hourly; per-tenant policy on
    # tenants.data_retention. Deletions are declared to the audit
    # chain, so a failure here costs nothing but delay.
    try:
        from app.services.data_retention.scheduler import (
            start_retention_scheduler,
        )
        app.state.retention_task = start_retention_scheduler()
        logger.info("Data-retention scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start data-retention scheduler — retention "
            "policies will NOT be enforced until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_cost_rollup(context: StartupContext) -> None:
    logger = context.logger
    app = context.app

    # The daily cost roll-up of the audit log. Every 15 minutes; closes
    # the UTC days that have ended, so the governed cost views read a
    # closed day from the roll-up and the audit prune may remove its rows.
    try:
        from app.services.cost_rollup import start_cost_rollup_scheduler

        app.state.cost_rollup_task = start_cost_rollup_scheduler()
        logger.info("Cost roll-up scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start the cost roll-up scheduler — closed days will not be "
            "rolled up, and the audit prune waits for them, until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_retirement_warner(context: StartupContext) -> None:
    logger = context.logger

    # LLM model retirement warner. Background loop that ticks
    # every minute, finds enabled `llm_model` rows whose
    # `retirement_reminder_date <= today` or `retire_date <=
    # today`, and emits operator-facing system_alerts.
    # No-op when no models have a retirement schedule —
    # the query filters on `retire_date IS NOT NULL` (which
    # is backed by a partial index from migration `a050_llm_model_retirement_columns`).
    try:
        from app.services.llm.retirement_warner import (
            start_retirement_warner_scheduler,
        )
        start_retirement_warner_scheduler(db_factory=SessionLocal)
        logger.info("LLM retirement warner started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start LLM retirement warner — "
            "operators will NOT see proactive retirement "
            "warnings until restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_issuer_key_lifecycle(context: StartupContext) -> None:
    logger = context.logger

    # The token issuers' keys: a staged key's activation is written down,
    # and a replaced key is retired and its private half erased once its
    # overlap has passed (`app/services/issuer_keys.py`). The times decide
    # what signs and verifies whether or not this runs.
    try:
        from app.services.issuer_keys import start_issuer_key_lifecycle_scheduler

        context.app.state.issuer_key_lifecycle_task = start_issuer_key_lifecycle_scheduler(SessionLocal)
        logger.info("Issuer key lifecycle scheduler started")
    except Exception as e:  # noqa: BLE001 - must not crash boot
        logger.error(
            "Failed to start the issuer key lifecycle scheduler: replaced issuer keys keep their sealed "
            "private halves until restart (they verify nothing past their end)",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_card_key_lifecycle(context: StartupContext) -> None:
    logger = context.logger

    # The tenants' Agent Card keys: a staged key's activation is written
    # down, a replaced key retired once its overlap has passed, and the
    # tenant's signed cards re-signed (`app/services/a2a/card_keys.py`).
    try:
        from app.services.a2a.card_keys import start_card_key_lifecycle_scheduler

        context.app.state.card_key_lifecycle_task = start_card_key_lifecycle_scheduler(SessionLocal)
        logger.info("Card key lifecycle scheduler started")
    except Exception as e:  # noqa: BLE001 - must not crash boot
        logger.error(
            "Failed to start the card key lifecycle scheduler: a staged card key signs from its time on, "
            "and cards are re-signed with it at the next key change or restart",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_skill_source_sync(context: StartupContext) -> None:
    logger = context.logger

    # Skill source sync scheduler. Background loop that
    # polls SkillSource rows for due syncs, walks their
    # configured GitHub repos, and feeds discovered
    # SKILL.md / scripts/ / references/ / assets/ into the
    # `_ingest_discovered_skills` reconciler. The legacy
    # Rust implementation in gateway-core has been retired —
    # config writes belong in the control plane so the
    # SQLAlchemy ORM owns column constraints (enums,
    # defaults, varchar caps) rather than being re-derived
    # by hand in raw SQL.
    try:
        from app.services.skill_source_sync import (
            start_skill_source_sync_scheduler,
        )
        start_skill_source_sync_scheduler()
        logger.info("Skill source sync scheduler started")
    except Exception as e:  # noqa: BLE001 — must not crash boot
        logger.error(
            "Failed to start skill source sync scheduler — "
            "configured SkillSource rows will NOT auto-sync "
            "until restart",
            context={"error": str(e)},
            exc_info=True,
        )



async def _connect_cache_invalidation_publisher(context: StartupContext) -> None:
    logger = context.logger
    app = context.app

    # Redis pub/sub client for cross-process cache invalidation.
    # The control plane PUBLISHES invalidation messages on
    # `brutor:cache:invalidate`; every gateway-core replica
    # subscribes and evicts the matching entries — config caches
    # AND the LLM response/semantic cache. Without this client,
    # `publish_invalidation` (app/services/cache_invalidation.py)
    # reads `app.state.redis` as None and silently no-ops, so admin
    # actions like the resource-group "Clear Cache" button return
    # 204 success while the proxy keeps serving cached responses
    # until their TTL. Non-fatal: when REDIS_URL is unset or Redis
    # is unreachable, push invalidation degrades to the proxy's
    # TTL-based refresh (config ~30s; response cache hours).
    #
    # The client is created lazily and kept even when Redis is not
    # reachable yet: redis.asyncio connects on first command and each
    # publish reconnects (bounded timeouts, see
    # create_invalidation_publisher). Gating `app.state.redis` on a
    # boot-time ping made a transient startup race (0.11.25 trial:
    # CP up before Redis) disable push invalidation until restart.
    # The ping below is for the boot log line only.
    app.state.redis = None
    try:
        redis_url = REDIS_URL.exact()
        if redis_url:
            from app.services.cache_invalidation import (
                create_invalidation_publisher,
                probe_invalidation_publisher,
            )
            app.state.redis = create_invalidation_publisher(redis_url)
            probe_error = await probe_invalidation_publisher(app.state.redis)
            if probe_error is None:
                logger.info("Redis cache-invalidation publisher connected")
            else:
                # Expected, handled degradation — a clean one-liner,
                # NOT a stack trace (exc_info=False; the structured
                # logger would otherwise auto-capture). Logged once
                # for this outage; recovery is logged at INFO by the
                # publisher on the first successful publish.
                logger.warning(
                    "Redis cache-invalidation publisher not reachable "
                    "at startup — will reconnect on next publish; "
                    "until then proxy TTL refresh applies",
                    context={"error": probe_error},
                    exc_info=False,
                )
        else:
            logger.info(
                "REDIS_URL unset — cache invalidation degrades to "
                "proxy TTL refresh (no instant push)"
            )
    except Exception as e:  # noqa: BLE001 — must not crash boot
        # Only a malformed REDIS_URL / missing redis package lands
        # here (client construction does no I/O) — that one is a
        # configuration error, not a transient outage.
        logger.warning(
            "Redis cache-invalidation publisher could not be created — "
            "admin cache-clear / config-change push disabled; proxy "
            "TTL refresh still applies",
            context={"error": str(e)},
            exc_info=False,
        )


async def _close_cache_invalidation_publisher(context: StartupContext) -> None:
    app = context.app

    _redis_client = getattr(app.state, "redis", None)
    if _redis_client is not None:
        try:
            await _redis_client.aclose()
        except Exception:  # noqa: BLE001 — best-effort close
            pass


def _start_skill_clearance_sweep(context: StartupContext) -> None:
    logger = context.logger

    # Standard distribution of Agent Skills: a clearance the database
    # forgot (above all on a scan the Core Gateway's worker settled) is
    # decided again by admission within the sweep's interval
    # (`app/services/agent_skill_clearance_sweep.py`). Until then the
    # version is not distributed (fail-closed).
    try:
        from app.services.agent_skill_clearance_sweep import start_distribution_clearance_scheduler

        context.app.state.skill_clearance_sweep_task = start_distribution_clearance_scheduler(SessionLocal)
        logger.info("Skill distribution clearance sweep started")
    except Exception as e:  # noqa: BLE001 - must not crash boot
        logger.error(
            "Failed to start the skill distribution clearance sweep: a clearance forgotten by a scan the "
            "Core Gateway settled is decided again only when an administrator reads or evaluates the "
            "version's distribution, until restart (it is not distributed meanwhile)",
            context={"error": str(e)},
            exc_info=True,
        )


def _start_skill_rescan_sweep(context: StartupContext) -> None:
    logger = context.logger
    app = context.app

    # Published skill versions are scanned again when their evidence is old,
    # and a result that would no longer admit one alerts, or switches it off
    # (`app/services/agent_skill_rescan_sweep.py`).
    try:
        from app.services.agent_skill_rescan_sweep import start_skill_rescan_scheduler

        app.state.skill_rescan_sweep_task = start_skill_rescan_scheduler(
            SessionLocal, redis=lambda: getattr(app.state, "redis", None))
        logger.info("Skill rescan sweep started")
    except Exception as e:  # noqa: BLE001 - must not crash boot
        logger.error(
            "Failed to start the skill rescan sweep: published skill versions are not scanned again by "
            "themselves, and a scan that finds something in one raises no alert, until restart",
            context={"error": str(e)},
            exc_info=True,
        )


STARTUP: Tuple[LifecycleStep, ...] = (
    LifecycleStep("extra_ca", _check_extra_ca),
    LifecycleStep("egress_proxy", _check_egress_proxy),
    LifecycleStep("database", _init_database),
    LifecycleStep("keyring", _keyring),
    LifecycleStep("secret_preflight", _secret_preflight),
    LifecycleStep("log_levels", _apply_log_levels),
    LifecycleStep("ready", _log_ready),
    LifecycleStep("audit_export_scheduler", _start_audit_export),
    LifecycleStep("ai_system_response_scheduler", _start_ai_system_response),
    LifecycleStep("assurance_scheduler", _start_assurance),
    LifecycleStep("assurance_checks_scheduler", _start_assurance_checks),
    LifecycleStep("identity_detection_scheduler", _start_identity_detection),
    LifecycleStep("compliance_scheduler", _start_compliance),
    LifecycleStep("assurance_digest_scheduler", _start_assurance_digest),
    LifecycleStep("cost_rollup_scheduler", _start_cost_rollup),
    LifecycleStep("data_retention_scheduler", _start_data_retention),
    LifecycleStep("llm_retirement_warner", _start_retirement_warner),
    LifecycleStep("issuer_key_lifecycle_scheduler", _start_issuer_key_lifecycle),
    LifecycleStep("card_key_lifecycle_scheduler", _start_card_key_lifecycle),
    LifecycleStep("skill_source_sync_scheduler", _start_skill_source_sync),
    LifecycleStep("skill_clearance_sweep", _start_skill_clearance_sweep),
    LifecycleStep("skill_rescan_sweep", _start_skill_rescan_sweep),
    LifecycleStep("cache_invalidation_publisher", _connect_cache_invalidation_publisher),
)

def _stop_keyring(context: StartupContext) -> None:
    for task in getattr(context.app.state, "keyring_tasks", None) or []:
        task.cancel()
    for name in ("issuer_key_lifecycle_task", "card_key_lifecycle_task"):
        task = getattr(context.app.state, name, None)
        if task is not None:
            task.cancel()


SHUTDOWN: Tuple[LifecycleStep, ...] = (
    LifecycleStep("cache_invalidation_publisher", _close_cache_invalidation_publisher),
    LifecycleStep("keyring", _stop_keyring),
    LifecycleStep("log_levels", _stop_log_level_sync),
)

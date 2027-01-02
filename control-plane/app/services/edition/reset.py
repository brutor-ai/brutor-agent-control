# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The edition reset: delete the Enterprise Edition's data from a database, so
that the Community Edition starts on it.

An operator command and nothing else. It is reached from the command line
(`python main.py edition-reset`, `app/services/edition/cli.py`); no route, no
start-up step and no seed step calls it, it reads no environment variable,
and it never asks a question. Without `confirm=True` it reads and changes
nothing.

With it, in ONE transaction (all of it or none of it):

1. every row of the Enterprise-only tables (`ENTERPRISE_ONLY_TABLES`);
2. every tenant but the one kept, with everything it owns. Their rows of the
   audit hash chain are declared first (`audit_chain_prunes`, reason
   `manual`, actor `edition-reset`): a writer chain interleaves the tenants,
   and an undeclared hole reads as tampering in the kept tenant's evidence.
   Declarations made earlier are kept for the same reason;
3. the Enterprise feature flags: switched off on the kept tenant;
4. the values of the shared vocabulary only an Enterprise feature writes
   (`ENTERPRISE_VALUES`): a grant or an argument policy that holds one is
   deleted (with its group links), and so is a run event the Enterprise
   host reported (the gateway's and a delegate's events of the same run
   stay); a guardrail configuration loses those surfaces from its lists and
   its per-surface overrides, and stays;
   the rows whose action is of a family only an Enterprise feature writes
   (`ENTERPRISE_ACTION_PREFIXES`: a host tool's fact extractor) are deleted;
5. the edition marker;
6. a record of all this in the kept tenant's admin audit log.

After it, `guard.enforce_edition` finds nothing, and the Community Edition
starts. Running it again finds nothing to do and writes nothing.

What it does not touch: the kept tenant's Community data, its audit log, its
rows of the audit hash chain and its evidence log (rows that record traffic
of an Enterprise feature included: they are sealed evidence); and anything
outside the database (vector collections, deployed containers and models,
stored files).

What the edition rules do not decide, it refuses instead of guessing:

* which tenant survives when there are several: `keep_tenant` must be given;
* a tenant other than the default one as the survivor: the Community Edition
  runs on the default tenant, and turning another tenant into it is a
  migration nobody has specified.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.composition.edition import (
    ENTERPRISE_TENANT_FEATURE_FLAGS,
    enterprise_action_prefixes,
    enterprise_only_tables,
    enterprise_values,
)
from app.services.edition import guard

COMMAND = guard.RESET_COMMAND
CONFIRM_FLAG = guard.RESET_CONFIRM_FLAG
KEEP_TENANT_OPTION = "--keep-tenant"
AUDIT_ACTION = "edition_reset"
PRUNE_ACTOR = "edition-reset"

# Tables of a removed tenant that are kept: declarations about the audit hash
# chain, which is shared between tenants.
KEPT_TABLES_OF_A_REMOVED_TENANT = frozenset({"audit_chain_prunes"})

# The lock `init_database` holds while an instance starts.
INIT_ADVISORY_LOCK = 8742


@dataclass
class ResetPlan:
    """What a reset would delete: kinds and counts, read from the database."""

    marker: Optional[dict] = None
    tables: Dict[str, int] = field(default_factory=dict)
    tenants: List[dict] = field(default_factory=list)
    keep_tenant: Optional[str] = None
    remove_tenants: List[str] = field(default_factory=list)
    removed_tenant_rows: Dict[str, Dict[str, int]] = field(default_factory=dict)
    feature_flags: Dict[str, int] = field(default_factory=dict)
    # value-check subject -> rows of the tenants that stay that hold one of
    # its Enterprise-only values
    values: Dict[str, int] = field(default_factory=dict)
    # `<table>.<column>` -> rows of the tenants that stay whose action is of
    # an Enterprise-only family
    prefixes: Dict[str, int] = field(default_factory=dict)
    blockers: List[str] = field(default_factory=list)

    @property
    def nothing_to_do(self) -> bool:
        return not (
            self.marker is not None
            or any(self.tables.values())
            or len(self.tenants) > 1
            or any(self.feature_flags.values())
            or any(self.values.values())
            or any(self.prefixes.values())
        )


@dataclass
class ResetOutcome:
    plan: ResetPlan
    executed: bool = False
    audit_id: Optional[str] = None


def _tables():
    import app.database.models  # noqa: F401  (registers every model)
    from app.database import Base

    return Base.metadata.tables


def _count(db: Session, table, *where) -> int:
    return int(db.execute(select(func.count()).select_from(table).where(*where)).scalar() or 0)


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------


def plan_reset(db: Session, keep_tenant: Optional[str] = None) -> ResetPlan:
    """Read what a reset would delete. Changes nothing."""
    tables = _tables()
    tenants = tables["tenants"]
    enterprise = [name for name, _ in enterprise_only_tables()]

    plan = ResetPlan()
    plan.marker = guard.read_marker(db.connection())
    plan.tables = {name: _count(db, tables[name]) for name in enterprise}
    rows = db.execute(select(tenants.c.id, tenants.c.is_default, tenants.c.features).order_by(tenants.c.id)).all()
    plan.tenants = [{"id": row.id, "is_default": bool(row.is_default)} for row in rows]
    ids = [row.id for row in rows]

    # Which tenant is kept.
    blockers: List[str] = []
    kept = None
    listing = ", ".join(f"{t['id']}{' (the default tenant)' if t['is_default'] else ''}" for t in plan.tenants)
    if keep_tenant is not None:
        if keep_tenant not in ids:
            blockers.append(f"{KEEP_TENANT_OPTION} {keep_tenant}: there is no such tenant. Tenants: {listing}.")
        else:
            kept = keep_tenant
    elif len(ids) == 1:
        kept = ids[0]
    elif len(ids) > 1:
        blockers.append(
            f"There are {len(ids)} tenants and the Community Edition runs one. Every tenant but one is "
            f"deleted with everything it owns, and the command does not choose: name the tenant to keep "
            f"with {KEEP_TENANT_OPTION} <id>. Tenants: {listing}."
        )
    else:
        blockers.append(
            "There is no tenant, so there is no admin audit log to record the reset in. Start the "
            "Enterprise Edition once (it creates the default tenant), then run the command again."
        )
    if kept is not None and not next(t for t in plan.tenants if t["id"] == kept)["is_default"]:
        blockers.append(
            f"Tenant {kept} is not the default tenant. The Community Edition runs on the default tenant, "
            f"and the command does not turn another tenant into it. Keep the default tenant, or move the "
            f"data in the Enterprise Edition first. Tenants: {listing}."
        )
        kept = None
    plan.keep_tenant = kept
    plan.remove_tenants = [tenant_id for tenant_id in ids if tenant_id != kept] if kept is not None else []

    # What goes with the tenants that are removed (the Enterprise-only tables
    # are counted once, above).
    for tenant_id in plan.remove_tenants:
        counts = {}
        for name, table in tables.items():
            if "tenant_id" not in table.columns or name in enterprise or name == "tenants":
                continue
            if name in KEPT_TABLES_OF_A_REMOVED_TENANT:
                continue
            n = _count(db, table, table.c.tenant_id == tenant_id)
            if n:
                counts[name] = n
        plan.removed_tenant_rows[tenant_id] = counts

    # What is left to clear in the tenants that stay.
    staying = [tenant_id for tenant_id in ids if tenant_id not in plan.remove_tenants]
    plan.feature_flags = {
        flag: sum(1 for row in rows if row.id in staying and _is_on((row.features or {}).get(flag)))
        for flag in ENTERPRISE_TENANT_FEATURE_FLAGS
    }

    plan.values = {
        subject: len(_rows_holding(db, subject, values, staying)) for subject, _feature, values in enterprise_values()
    }
    plan.prefixes = {
        subject: _count(db, *_prefixed(subject, prefixes, staying))
        for subject, _feature, prefixes in enterprise_action_prefixes()
    }

    if not plan.nothing_to_do:
        plan.blockers = blockers
    return plan


def _holds(subject: str, row, values) -> bool:
    """Whether a row of the subject's table holds one of `values`: in its
    column, or (guardrail surfaces) as an element of a surface list or a key
    of a per-surface map."""
    _table, columns = guard.value_columns(subject)
    wanted = set(values)
    for column in columns:
        held = row._mapping[column]
        if subject == guard.GUARDRAIL_SURFACES_SUBJECT:
            if isinstance(held, (list, dict)) and any(isinstance(v, str) and v in wanted for v in held):
                return True
        elif held in wanted:
            return True
    return False


def _rows_holding(db: Session, subject: str, values, tenant_ids) -> List:
    """The rows, of the given tenants, that hold one of the subject's
    values: each row's primary key (whatever its columns: a run event's is
    its tenant, run and place) and the columns read. Read in Python: the
    same answer on every database the command runs on."""
    name, columns = guard.value_columns(subject)
    table = _tables()[name]
    keys = list(table.primary_key.columns)
    read = [table.c[c] for c in columns if c not in {key.name for key in keys}]
    query = select(*keys, *read).where(table.c.tenant_id.in_(list(tenant_ids)))
    return [row for row in db.execute(query).all() if _holds(subject, row, values)]


def _prefixed(subject: str, prefixes, tenant_ids):
    """The table of a prefix subject and the condition on its rows of the
    given tenants whose action starts with one of `prefixes`."""
    from sqlalchemy import or_

    name, column = subject.split(".", 1)
    table = _tables()[name]
    starts = or_(*(table.c[column].startswith(p, autoescape=True) for p in prefixes))
    return table, table.c.tenant_id.in_(list(tenant_ids)), starts


def _is_on(value) -> bool:
    return value is True or value == "true"


# ---------------------------------------------------------------------------
# The plan, printed
# ---------------------------------------------------------------------------


def _n_rows(n: int) -> str:
    return "1 row" if n == 1 else f"{n} rows"


def format_plan(plan: ResetPlan, done: bool = False) -> str:
    """The plan as text: kinds and counts, nothing of the rows."""
    lines: List[str] = []
    features = dict(enterprise_only_tables())
    lines.append("Deleted:" if done else "It would delete:")
    if plan.marker is not None:
        lines.append(
            f"  - the edition marker (the Enterprise Edition first started here at "
            f"{plan.marker['enterprise_first_started_at']}, last at {plan.marker['enterprise_last_started_at']})"
        )
    filled = {name: n for name, n in plan.tables.items() if n}
    if filled:
        lines.append(
            f"  - every row of the Enterprise tables: {_n_rows(sum(filled.values()))} in "
            f"{len(filled)} of {len(plan.tables)} tables"
        )
        width = max(len(name) for name in filled)
        for name, n in filled.items():
            lines.append(f"      {name.ljust(width)} ({features[name]}): {_n_rows(n)}")
    for tenant_id in plan.remove_tenants:
        counts = plan.removed_tenant_rows.get(tenant_id, {})
        lines.append(
            f"  - tenant {tenant_id}, with everything it owns: {_n_rows(sum(counts.values()))} in "
            f"{len(counts)} tables, besides its rows of the Enterprise tables"
        )
        width = max((len(name) for name in counts), default=0)
        for name in sorted(counts):
            lines.append(f"      {name.ljust(width)}: {_n_rows(counts[name])}")
    on = {flag: n for flag, n in plan.feature_flags.items() if n}
    if on:
        lines.append(
            "  - Enterprise feature flags, switched off (not deleted): "
            + ", ".join(f"{flag} ({ENTERPRISE_TENANT_FEATURE_FLAGS[flag]})" for flag in on)
        )
    held = {subject: n for subject, n in plan.values.items() if n}
    if held:
        lines.append("  - rows that hold a value only an Enterprise feature writes:")
        features = {subject: feature for subject, feature, _values in enterprise_values()}
        width = max(len(subject) for subject in held)
        for subject, n in held.items():
            what = (
                "its Enterprise-only surfaces removed, the configuration kept"
                if subject == guard.GUARDRAIL_SURFACES_SUBJECT
                else "deleted"
            )
            lines.append(f"      {subject.ljust(width)} ({features[subject]}): {_n_rows(n)}, {what}")
    prefixed = {subject: n for subject, n in plan.prefixes.items() if n}
    if prefixed:
        lines.append("  - rows whose action is of a family only an Enterprise feature writes, deleted:")
        families = {subject: (feature, prefixes) for subject, feature, prefixes in enterprise_action_prefixes()}
        width = max(len(subject) for subject in prefixed)
        for subject, n in prefixed.items():
            feature, prefixes = families[subject]
            lines.append(f"      {subject.ljust(width)} ({feature}, {', '.join(prefixes)}): {_n_rows(n)}")
    if plan.keep_tenant is not None:
        lines.append(
            f"Kept: tenant {plan.keep_tenant} and its Community Edition data, its admin audit log, its rows "
            f"of the audit hash chain and its evidence log."
        )
        lines.append(
            f"Recorded: the reset, in the admin audit log of tenant {plan.keep_tenant}"
            + (
                "; the removed tenants' rows of the audit hash chain are declared, so the kept "
                "tenant's evidence still verifies."
                if plan.remove_tenants
                else "."
            )
        )
    lines.append(
        "Not touched: anything outside the database (vector collections, deployed containers and "
        "models, stored files)."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# The reset
# ---------------------------------------------------------------------------


def _delete_enterprise_tables(db: Session, plan: ResetPlan) -> None:
    from app.database import Base

    enterprise = {name for name, _ in enterprise_only_tables()}
    for table in reversed(Base.metadata.sorted_tables):
        if table.name in enterprise:
            db.execute(table.delete())


def _remove_tenants(db: Session, plan: ResetPlan) -> None:
    from app.database.models.audit_chain_prune import REASON_MANUAL
    from app.services.data_retention.sweeper import declare_prune
    from app.services.tenant.tenant_purge import purge_tenant_data

    tables = _tables()
    logs = tables["proxy_logs"]
    for tenant_id in plan.remove_tenants:
        doomed = db.execute(
            select(logs.c.chain_id, logs.c.chain_seq, logs.c.row_hash).where(logs.c.tenant_id == tenant_id)
        ).all()
        declare_prune(
            db,
            tenant_id=tenant_id,
            doomed=[(row[0], row[1], row[2]) for row in doomed],
            reason=REASON_MANUAL,
            actor=PRUNE_ACTOR,
        )
        db.flush()
        purge_tenant_data(db, tenant_id, keep_tables=KEPT_TABLES_OF_A_REMOVED_TENANT)
        db.execute(tables["tenants"].delete().where(tables["tenants"].c.id == tenant_id))


def _switch_feature_flags_off(db: Session, plan: ResetPlan) -> None:
    tenants = _tables()["tenants"]
    # What a plan gave of the features goes with them: an Enterprise Edition
    # that uses this database again finds no plan, not an old one.
    db.execute(tenants.update().values(plan_features=None, plan_features_seeded=None, plan_limits=None, cloud_state=None))
    # And what a plan held back: the mark would go on holding without a plan.
    groups = _tables()["resource_groups"]
    db.execute(groups.update().where(groups.c.paused_by_plan.isnot(None) | groups.c.plan_keep_order.isnot(None)).values(
        paused_by_plan=None, plan_keep_order=None))
    for row in db.execute(select(tenants.c.id, tenants.c.features)).all():
        features = dict(row.features or {})
        on = [flag for flag in ENTERPRISE_TENANT_FEATURE_FLAGS if _is_on(features.get(flag))]
        if not on:
            continue
        for flag in on:
            features[flag] = False
        db.execute(tenants.update().where(tenants.c.id == row.id).values(features=features))


def _clear_enterprise_values(db: Session, plan: ResetPlan) -> None:
    """Delete the rows that hold an Enterprise-only value in a column of
    their own (grants, argument policies with their group links, run events
    the host reported), keyed by tenant and value, and take those surfaces
    out of every guardrail configuration (each list loses the elements, each
    per-surface map the keys; the configuration stays). Only the tenants that
    stay are left by now."""
    tables = _tables()
    tenant_ids = [row[0] for row in db.execute(select(tables["tenants"].c.id)).all()]
    links = tables["resource_group_argument_policies"]
    for subject, _feature, values in enterprise_values():
        name, columns = guard.value_columns(subject)
        table = tables[name]
        if subject != guard.GUARDRAIL_SURFACES_SUBJECT:
            (column,) = columns
            holding = (table.c.tenant_id.in_(tenant_ids), table.c[column].in_(list(values)))
            if name == "argument_policies":
                db.execute(links.delete().where(links.c.argument_policy_id.in_(select(table.c.id).where(*holding))))
            db.execute(table.delete().where(*holding))
            continue
        rows = _rows_holding(db, subject, values, tenant_ids)
        wanted = set(values)
        for row in rows:
            stripped = {}
            for column in columns:
                held = row._mapping[column]
                if isinstance(held, list):
                    stripped[column] = [v for v in held if not (isinstance(v, str) and v in wanted)]
                elif isinstance(held, dict):
                    stripped[column] = {k: v for k, v in held.items() if k not in wanted}
            db.execute(table.update().where(table.c.id == row.id).values(**stripped))


def _clear_enterprise_prefixes(db: Session, plan: ResetPlan) -> None:
    """Delete the rows whose action is of a family only an Enterprise feature
    writes (a host tool's fact extractor: a Community gateway cannot read
    it, and would refuse every policy of its AI System). Only the tenants
    that stay are left by now."""
    tenant_ids = [row[0] for row in db.execute(select(_tables()["tenants"].c.id)).all()]
    for subject, _feature, prefixes in enterprise_action_prefixes():
        table, *where = _prefixed(subject, prefixes, tenant_ids)
        db.execute(table.delete().where(*where))


def _delete_marker(db: Session) -> None:
    db.execute(_tables()["edition_marker"].delete())


def _record_in_audit_log(db: Session, plan: ResetPlan, operator: Optional[str]) -> str:
    audit_id = str(uuid.uuid4())
    db.execute(
        _tables()["tenant_admin_audit_logs"]
        .insert()
        .values(
            id=audit_id,
            tenant_id=plan.keep_tenant,
            admin_id=None,
            action=AUDIT_ACTION,
            resource_type="edition",
            resource_id="enterprise",
            request_method="CLI",
            request_path=COMMAND,
            success=True,
            details={
                "reset": "the Enterprise Edition's data was deleted so that the Community Edition can start",
                "operator": operator,
                "marker": plan.marker,
                "enterprise_tables": {name: n for name, n in plan.tables.items() if n},
                "removed_tenants": list(plan.remove_tenants),
                "removed_tenant_rows": plan.removed_tenant_rows,
                "feature_flags_switched_off": sorted(flag for flag, n in plan.feature_flags.items() if n),
                "enterprise_values": {subject: n for subject, n in plan.values.items() if n},
                "enterprise_action_prefixes": {subject: n for subject, n in plan.prefixes.items() if n},
            },
            timestamp=datetime.now(timezone.utc),
        )
    )
    return audit_id


def reset_enterprise_data(
    engine: Engine,
    *,
    confirm: bool = False,
    keep_tenant: Optional[str] = None,
    operator: Optional[str] = None,
) -> ResetOutcome:
    """Plan the reset and, only with `confirm=True`, carry it out.

    Returns the plan and whether anything was done. Nothing is done without
    `confirm`, when the plan has blockers, or when there is nothing to
    reset. A failure part way rolls everything back and is raised.
    """
    with Session(bind=engine, autoflush=False, expire_on_commit=False) as db:
        try:
            if confirm is True and db.get_bind().dialect.name == "postgresql":
                # Wait for an instance that is starting on this database.
                db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": INIT_ADVISORY_LOCK})
            plan = plan_reset(db, keep_tenant)
            if confirm is not True or plan.blockers or plan.nothing_to_do:
                db.rollback()
                return ResetOutcome(plan=plan, executed=False)
            _delete_enterprise_tables(db, plan)
            _remove_tenants(db, plan)
            _switch_feature_flags_off(db, plan)
            _clear_enterprise_values(db, plan)
            _clear_enterprise_prefixes(db, plan)
            _delete_marker(db)
            audit_id = _record_in_audit_log(db, plan, operator)
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return ResetOutcome(plan=plan, executed=True, audit_id=audit_id)

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What provisioning a tenant from outside keeps.

* `tenants.plan_limits`, `tenants.cloud_state`: the limits without a column of
  their own, and the state, as the tenant's document says.
* `cloud_tenants`, `tenant_addresses`, `cloud_jobs`, `cloud_token_uses`,
  `cloud_idempotency_keys`, `cloud_usage_days`: see
  `app/database/models/cloud.py`.

Only additions: new tables, and two columns that may be NULL with no default.
The release before this one runs on the changed schema, so old and new
replicas can run side by side. Everything is empty until a tenant is
provisioned from outside; no data migration.

Revision ID: cld2_provisioning
Revises: cld1_plan_features
Create Date: 2026-12-23
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "cld2_provisioning"
down_revision: Union[str, None] = "cld1_plan_features"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("tenants", sa.Column(
        "plan_limits", postgresql.JSONB(), nullable=True,
        comment="The plan's limits that have no column of their own: name -> whole number or "
                "\"unlimited\". NULL where tenants have no plan",
    ))
    op.add_column("tenants", sa.Column(
        "cloud_state", sa.String(20), nullable=True,
        comment="active, read_only, suspended or closing, as the tenant's provisioned document says. "
                "NULL where tenants are not provisioned from outside",
    ))
    op.create_check_constraint(
        "ck_tenants_cloud_state", "tenants",
        "cloud_state IS NULL OR cloud_state IN ('active', 'read_only', 'suspended', 'closing')",
    )

    op.create_table(
        "cloud_tenants",
        sa.Column("customer_id", sa.String(40), primary_key=True,
                  comment="The customer's id, made by whoever provisions it"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True,
                  unique=True, comment="Its tenant here. NULL once the tenant is deleted"),
        sa.Column("presence", sa.String(20), nullable=False, server_default="present"),
        sa.Column("document", postgresql.JSONB(), nullable=False, comment="The accepted document, as received"),
        sa.Column("document_sha256", sa.String(64), nullable=False,
                  comment="SHA-256 of its canonical JSON (RFC 8785)"),
        sa.Column("revision", sa.BigInteger(), nullable=False, comment="Its revision; only rises"),
        sa.Column("accepted_at", _WHEN, nullable=False),
        sa.Column("applied_revision", sa.BigInteger(), nullable=True,
                  comment="The highest revision whose steps are all done"),
        sa.Column("closing_since", _WHEN, nullable=True, comment="When `closing` was first accepted"),
        sa.Column("over_plan_since", _WHEN, nullable=True, comment="When `over_plan_data` was first accepted"),
        sa.Column("log_days_kept", sa.Integer(), nullable=True,
                  comment="The ceiling of the log days that still holds, because the lower one of the document "
                          "may delete nothing before its date. NULL: the document's"),
        sa.Column("steps", postgresql.JSONB(), nullable=False,
                  comment="[{name, status, attempts, error_code}], in their order"),
        sa.Column("steps_due_at", _WHEN, nullable=True, comment="When an open step is tried next. NULL: none"),
        sa.Column("steps_claim", sa.String(40), nullable=True, comment="Who works on the steps"),
        sa.Column("steps_claimed_until", _WHEN, nullable=True, comment="Until when; then anybody may"),
        sa.Column("administrator_since", _WHEN, nullable=True,
                  comment="When the tenant first had an administrator. Set once: an invitation is refused for ever after"),
        sa.Column("first_call_at", _WHEN, nullable=True, comment="The tenant's first governed call"),
        sa.Column("created_at", _WHEN, server_default=sa.func.now(), nullable=False),
        sa.Column("deleted_at", _WHEN, nullable=True),
        sa.Column("deletion_job_id", sa.String(40), nullable=True, comment="The job that deleted it"),
        sa.CheckConstraint("presence IN ('present', 'deleting', 'deleted')", name="ck_cloud_tenants_presence"),
        sa.CheckConstraint("revision >= 1", name="ck_cloud_tenants_revision"),
        sa.CheckConstraint("applied_revision IS NULL OR applied_revision <= revision",
                           name="ck_cloud_tenants_applied_revision"),
        sa.CheckConstraint("(presence = 'deleted') = (deleted_at IS NOT NULL)", name="ck_cloud_tenants_deleted_at"),
        comment="The customers of an installation that is provisioned from outside; empty elsewhere",
    )
    op.create_index("ix_cloud_tenants_steps_due_at", "cloud_tenants", ["steps_due_at"])

    op.create_table(
        "tenant_addresses",
        sa.Column("name", sa.String(40), primary_key=True),
        sa.Column("customer_id", sa.String(40), nullable=False,
                  comment="Never changes: a name has one customer for ever"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True,
                  comment="NULL once the tenant is deleted"),
        sa.Column("role", sa.String(20), nullable=False,
                  comment="main, kept (still works) or retired (works no more)"),
        sa.Column("fold", sa.String(40), nullable=False, comment="The name with look-alike characters made equal"),
        sa.Column("fold_version", sa.Integer(), nullable=False),
        sa.Column("similar_allowed", sa.Boolean(), nullable=False, server_default="false",
                  comment="Not held to the unique fold: allowed beside a look-alike, or beside its own customer's"),
        sa.Column("created_at", _WHEN, server_default=sa.func.now(), nullable=False),
        sa.Column("retired_at", _WHEN, nullable=True),
        sa.CheckConstraint("role IN ('main', 'kept', 'retired')", name="ck_tenant_addresses_role"),
        sa.CheckConstraint("(role = 'retired') = (retired_at IS NOT NULL)", name="ck_tenant_addresses_retired_at"),
        comment="The address names of provisioned tenants, for ever; empty elsewhere",
    )
    op.create_index("uq_tenant_addresses_main", "tenant_addresses", ["customer_id"], unique=True,
                    postgresql_where=sa.text("role = 'main'"))
    op.create_index("uq_tenant_addresses_fold", "tenant_addresses", ["fold"], unique=True,
                    postgresql_where=sa.text("NOT similar_allowed"))
    op.create_index("ix_tenant_addresses_customer", "tenant_addresses", ["customer_id"])
    op.create_index("ix_tenant_addresses_tenant", "tenant_addresses", ["tenant_id"])

    op.create_table(
        "cloud_jobs",
        sa.Column("id", sa.String(40), primary_key=True, comment="cjob- and a ULID"),
        sa.Column("customer_id", sa.String(40), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False, comment="export, deletion or recovery"),
        sa.Column("scope", sa.String(20), nullable=True, comment="Of a deletion: tenant or over_plan_data"),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=True,
                  comment="Of a deletion: the accepted revision that asked for it"),
        sa.Column("period_since", _WHEN, nullable=True, comment="Of a deletion: the period it belongs to"),
        sa.Column("requested_at", _WHEN, nullable=False),
        sa.Column("started_at", _WHEN, nullable=True),
        sa.Column("finished_at", _WHEN, nullable=True),
        sa.Column("report", postgresql.JSONB(), nullable=True, comment="Ids, codes, counts and dates; never a name"),
        sa.Column("error_code", sa.String(100), nullable=True),
        sa.Column("claim", sa.String(40), nullable=True, comment="Who works on it"),
        sa.Column("claimed_until", _WHEN, nullable=True, comment="Until when; then anybody may"),
        sa.CheckConstraint("kind IN ('export', 'deletion', 'recovery')", name="ck_cloud_jobs_kind"),
        sa.CheckConstraint(
            "(kind = 'deletion') = (scope IS NOT NULL) AND (scope IS NULL OR scope IN ('tenant', 'over_plan_data'))",
            name="ck_cloud_jobs_scope"),
        comment="Exports, deletions and recoveries of provisioned tenants; empty elsewhere",
    )
    op.create_index("uq_cloud_jobs_deletion_period", "cloud_jobs", ["customer_id", "scope", "period_since"], unique=True,
                    postgresql_where=sa.text("kind = 'deletion' AND status <> 'superseded'"))
    op.create_index("uq_cloud_jobs_export_open", "cloud_jobs", ["customer_id"], unique=True,
                    postgresql_where=sa.text("kind = 'export' AND status IN ('waiting', 'running')"))
    op.create_index("ix_cloud_jobs_customer", "cloud_jobs", ["customer_id", "kind", "requested_at"])
    op.create_index("ix_cloud_jobs_status", "cloud_jobs", ["status", "claimed_until"])

    op.create_table(
        "cloud_token_uses",
        sa.Column("jti", sa.String(64), primary_key=True),
        sa.Column("expires_at", _WHEN, nullable=False, comment="When nobody would accept the token anyway"),
        comment="Tokens of the provisioning credential that were used, until they expire; empty elsewhere",
    )
    op.create_index("ix_cloud_token_uses_expires_at", "cloud_token_uses", ["expires_at"])

    op.create_table(
        "cloud_idempotency_keys",
        sa.Column("key", sa.String(26), primary_key=True, comment="The caller's id of its own job, a ULID"),
        sa.Column("customer_id", sa.String(40), nullable=False),
        sa.Column("operation", sa.String(60), nullable=False),
        sa.Column("request_sha256", sa.String(64), nullable=False, comment="Of method, path and body"),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("answer", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", _WHEN, nullable=False),
        comment="Requests of the provisioning API and their answers, for seven days; empty elsewhere",
    )
    op.create_index("ix_cloud_idempotency_keys_created_at", "cloud_idempotency_keys", ["created_at"])
    op.create_index("ix_cloud_idempotency_keys_customer", "cloud_idempotency_keys",
                    ["customer_id", "operation", "created_at"])

    op.create_table(
        "cloud_usage_days",
        sa.Column("customer_id", sa.String(40), primary_key=True),
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("ai_systems_in_production_peak", sa.BigInteger(), nullable=False),
        sa.Column("governed_calls", sa.BigInteger(), nullable=False),
        sa.Column("test_calls", sa.BigInteger(), nullable=False, comment="Also in governed_calls"),
        sa.Column("calls_refused_by_plan", sa.BigInteger(), nullable=False),
        sa.Column("administrators", sa.BigInteger(), nullable=False),
        sa.Column("end_users", sa.BigInteger(), nullable=False),
        sa.Column("media_storage_bytes", sa.BigInteger(), nullable=False),
        sa.Column("skill_runs", sa.BigInteger(), nullable=False),
        sa.Column("counted_at", _WHEN, nullable=False),
        sa.Column("final", sa.Boolean(), nullable=False, server_default="false", comment="Never changes again"),
        comment="Counts of provisioned tenants by day, without any name; empty elsewhere",
    )
    op.create_index("ix_cloud_usage_days_day", "cloud_usage_days", ["day", "customer_id"])


def downgrade() -> None:
    for table in ("cloud_usage_days", "cloud_idempotency_keys", "cloud_token_uses", "cloud_jobs", "tenant_addresses",
                  "cloud_tenants"):
        op.drop_table(table)
    op.drop_constraint("ck_tenants_cloud_state", "tenants", type_="check")
    op.drop_column("tenants", "cloud_state")
    op.drop_column("tenants", "plan_limits")

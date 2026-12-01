# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Traffic Data Import connectors: a provider imports each of its vendor's usage APIs.

* `usage_import_connectors` holds one import of one vendor API into one
  tenant's provider: the adapter, its sealed credential, its scope, its
  identity-mapping policy and its schedule. A provider carries at most one
  connector per adapter (`uq_usage_import_connectors_provider_api`), so an
  Anthropic organisation's Admin API usage and its Enterprise analytics, or
  Azure cost and Microsoft 365 Copilot activity, are imported side by side.
* The import settings leave `llm_providers` (`import_enabled`,
  `import_credentials_encrypted`, `import_endpoint_override`, `import_scope`,
  `import_mapping_policy`, `import_schedule_cron`, `import_next_run_at`,
  `import_backfill_through` and the `ix_llm_providers_import_due` index): a
  provider row is no longer the connector.
* `llm_provider_catalog` keeps `supports_usage_import`; `import_api`,
  `import_endpoint_tmpl` and `import_capabilities` are dropped. Which
  adapters serve a provider, and what each accepts, is the adapter registry's
  declaration, not a copy on the row.
* `usage_import_checkpoints` is keyed by the connector.
* `usage_import_run_logs.connector_id` names the connector of a run (SET
  NULL when the connector is deleted: the history stays with the ledger rows
  it wrote).

No data is migrated: import settings and checkpoints of the provider rows
are dropped, and a connector is configured afresh.

Revision ID: fxb_imports_live_connectors
Revises: fxb_skills_risk_classes
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_imports_live_connectors"
down_revision: Union[str, None] = "fxb_skills_risk_classes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PROVIDER_IMPORT_COLUMNS = (
    "import_enabled",
    "import_credentials_encrypted",
    "import_endpoint_override",
    "import_scope",
    "import_mapping_policy",
    "import_schedule_cron",
    "import_next_run_at",
    "import_backfill_through",
)
_CATALOG_IMPORT_COLUMNS = ("import_api", "import_endpoint_tmpl", "import_capabilities")


def upgrade() -> None:
    op.create_table(
        "usage_import_connectors",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("provider_id", sa.String(length=64), nullable=False,
                  comment="The tenant's provider the imported usage is attributed to"),
        sa.Column("import_api", sa.String(length=64), nullable=False,
                  comment="The adapter (registry import_api), e.g. anthropic_admin_usage"),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False,
                  comment="Whether the scheduled import runs"),
        sa.Column("credentials_encrypted", sa.Text(), nullable=True,
                  comment="The vendor admin/analytics credential, sealed with the installation keyring (write-only)"),
        sa.Column("endpoint_override", sa.String(length=512), nullable=True,
                  comment="Base URL in place of the adapter's default (an operator's own API gateway)"),
        sa.Column("scope", sa.JSON(), nullable=True,
                  comment="The adapter's declared scope keys only; checked before it is stored"),
        sa.Column("mapping_policy", sa.JSON(), nullable=True,
                  comment="Identity reconciliation policy (auto_create|quarantine, maps)"),
        sa.Column("schedule_cron", sa.String(length=128), nullable=True,
                  comment="Cron expression for the scheduled import (NULL = daily)"),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Next due time; the scheduler claims rows where this <= now()"),
        sa.Column("backfill_through", sa.Date(), nullable=True,
                  comment="Oldest date the first run and a backfill read from"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["provider_id"], ["llm_providers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("provider_id", "import_api", name="uq_usage_import_connectors_provider_api"),
    )
    op.create_index("ix_usage_import_connectors_tenant", "usage_import_connectors", ["tenant_id"])
    op.create_index(
        "ix_usage_import_connectors_due", "usage_import_connectors", ["next_run_at"],
        postgresql_where=sa.text("enabled"),
    )

    # The cursor belongs to a connector now.
    op.drop_index("ix_usage_import_checkpoints_tenant", table_name="usage_import_checkpoints")
    op.drop_table("usage_import_checkpoints")
    op.create_table(
        "usage_import_checkpoints",
        sa.Column("connector_id", sa.String(length=64), nullable=False,
                  comment="The connector this cursor belongs to"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("last_imported_through", sa.DateTime(timezone=True), nullable=True,
                  comment="End of the last window the vendor's data was complete for (the resume point)"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["connector_id"], ["usage_import_connectors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("connector_id"),
    )
    op.create_index("ix_usage_import_checkpoints_tenant", "usage_import_checkpoints", ["tenant_id"])

    op.add_column("usage_import_run_logs", sa.Column("connector_id", sa.String(length=64), nullable=True))
    op.create_foreign_key(
        "usage_import_run_logs_connector_id_fkey", "usage_import_run_logs", "usage_import_connectors",
        ["connector_id"], ["id"], ondelete="SET NULL",
    )
    op.create_index("ix_usage_import_runs_connector", "usage_import_run_logs", ["connector_id", "started_at"])

    op.drop_index("ix_llm_providers_import_due", table_name="llm_providers")
    for column in _PROVIDER_IMPORT_COLUMNS:
        op.drop_column("llm_providers", column)
    for column in _CATALOG_IMPORT_COLUMNS:
        op.drop_column("llm_provider_catalog", column)


def downgrade() -> None:
    op.add_column("llm_provider_catalog", sa.Column("import_api", sa.String(length=64), nullable=True,
                  comment="Adapter key (registry import_api), e.g. anthropic_enterprise_analytics"))
    op.add_column("llm_provider_catalog", sa.Column("import_endpoint_tmpl", sa.String(length=512), nullable=True,
                  comment="Default base URL / path template for the import API"))
    op.add_column("llm_provider_catalog", sa.Column("import_capabilities", sa.JSON(), nullable=True,
                  comment="{cost,per_user,per_workspace,grain,surfaces,query_window_days,...}"))
    op.add_column("llm_providers", sa.Column("import_enabled", sa.Boolean(), server_default="false", nullable=False,
                  comment="Whether scheduled usage import runs for this provider"))
    op.add_column("llm_providers", sa.Column("import_credentials_encrypted", sa.Text(), nullable=True,
                  comment="Admin/analytics API key, sealed with the installation keyring (write-only)"))
    op.add_column("llm_providers", sa.Column("import_endpoint_override", sa.String(length=512), nullable=True,
                  comment="Override the adapter's default base URL (e.g. analytics path)"))
    op.add_column("llm_providers", sa.Column("import_scope", sa.JSON(), nullable=True,
                  comment="org/project/workspace/region scope passed to the adapter"))
    op.add_column("llm_providers", sa.Column("import_mapping_policy", sa.JSON(), nullable=True,
                  comment="Identity reconciliation policy (auto_create|quarantine, maps)"))
    op.add_column("llm_providers", sa.Column("import_schedule_cron", sa.String(length=128), nullable=True,
                  comment="Cron expression for scheduled import (NULL = manual only)"))
    op.add_column("llm_providers", sa.Column("import_next_run_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Next due time; the scheduler claims rows where this <= now()"))
    op.add_column("llm_providers", sa.Column("import_backfill_through", sa.Date(), nullable=True,
                  comment="Oldest date to pull on first/backfill run"))
    op.create_index("ix_llm_providers_import_due", "llm_providers", ["import_next_run_at"],
                    postgresql_where=sa.text("import_enabled"))

    op.drop_index("ix_usage_import_runs_connector", table_name="usage_import_run_logs")
    op.drop_constraint("usage_import_run_logs_connector_id_fkey", "usage_import_run_logs", type_="foreignkey")
    op.drop_column("usage_import_run_logs", "connector_id")

    op.drop_index("ix_usage_import_checkpoints_tenant", table_name="usage_import_checkpoints")
    op.drop_table("usage_import_checkpoints")
    op.create_table(
        "usage_import_checkpoints",
        sa.Column("provider_id", sa.String(length=64), nullable=False,
                  comment="The configured provider this cursor belongs to"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("last_imported_through", sa.DateTime(timezone=True), nullable=True,
                  comment="Most recent fully-imported bucket end (the resume point)"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["provider_id"], ["llm_providers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("provider_id"),
    )
    op.create_index("ix_usage_import_checkpoints_tenant", "usage_import_checkpoints", ["tenant_id"])

    op.drop_index("ix_usage_import_connectors_due", table_name="usage_import_connectors")
    op.drop_index("ix_usage_import_connectors_tenant", table_name="usage_import_connectors")
    op.drop_table("usage_import_connectors")

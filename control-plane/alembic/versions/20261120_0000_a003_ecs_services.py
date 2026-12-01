# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""MCP servers on Amazon ECS run as ECS services: `ecs_deployments` is replaced.

The table recorded one standalone task per install (`task_arn`, `eni_id`,
`private_ip`). A deployment is now an ECS service registered in Cloud Map,
with its credentials in a secret store, and the row records everything the
driver created in the account (`resources`) for the teardown. The row
outlives its MCP server (`mcp_server_id` is set to NULL when the server is
deleted). A deployment name is unique within its tenant.

No data is migrated: the table is dropped and created again.

Revision ID: a003_ecs_services
Revises: a002_identity_presets
Create Date: 2026-11-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a003_ecs_services"
down_revision: Union[str, None] = "a002_identity_presets"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_index("ix_ecs_deployments_tenant_status", table_name="ecs_deployments")
    op.drop_index(op.f("ix_ecs_deployments_tenant_id"), table_name="ecs_deployments")
    op.drop_index(op.f("ix_ecs_deployments_deployment_name"), table_name="ecs_deployments")
    op.drop_table("ecs_deployments")

    op.create_table(
        "ecs_deployments",
        sa.Column("id", sa.String(length=255), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("deployment_name", sa.String(length=255), nullable=False),
        sa.Column("mcp_server_id", sa.String(length=255), nullable=True),
        sa.Column("mcp_server_name", sa.String(length=255), nullable=True),
        sa.Column("region", sa.String(length=50), nullable=False),
        sa.Column("cluster_name", sa.String(length=255), nullable=False),
        sa.Column("service_name", sa.String(length=255), nullable=False),
        sa.Column("service_arn", sa.String(length=512), nullable=True),
        sa.Column("task_definition_arn", sa.String(length=512), nullable=True),
        sa.Column("discovery_namespace_id", sa.String(length=64), nullable=False),
        sa.Column("discovery_service_arn", sa.String(length=512), nullable=True),
        sa.Column("endpoint_url", sa.String(length=512), nullable=True),
        sa.Column("image_name", sa.String(length=512), nullable=False),
        sa.Column("container_port", sa.Integer(), server_default="8000", nullable=False),
        sa.Column("health_check_path", sa.String(length=255), nullable=True),
        sa.Column("command", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("cpu", sa.String(length=10), nullable=False),
        sa.Column("memory", sa.String(length=10), nullable=False),
        sa.Column("desired_count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("running_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("pending_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("environment", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("secret_store", sa.String(length=20), nullable=False),
        sa.Column("secret_names", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("log_group", sa.String(length=512), nullable=False),
        sa.Column("log_stream_prefix", sa.String(length=255), nullable=False),
        sa.Column("resources", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("status", sa.String(length=50), server_default="creating", nullable=False),
        sa.Column("rollout_state", sa.String(length=50), nullable=True),
        sa.Column("health_status", sa.String(length=50), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("deployed_by", sa.String(length=255), nullable=True),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status_check", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["mcp_server_id"], ["mcp_servers.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "deployment_name", name="uq_ecs_deployments_tenant_name"),
    )
    op.create_index(op.f("ix_ecs_deployments_tenant_id"), "ecs_deployments", ["tenant_id"], unique=False)
    op.create_index("ix_ecs_deployments_tenant_status", "ecs_deployments", ["tenant_id", "status"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_ecs_deployments_tenant_status", table_name="ecs_deployments")
    op.drop_index(op.f("ix_ecs_deployments_tenant_id"), table_name="ecs_deployments")
    op.drop_table("ecs_deployments")

    op.create_table(
        "ecs_deployments",
        sa.Column("id", sa.String(length=255), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("deployment_name", sa.String(length=255), nullable=False),
        sa.Column("mcp_server_id", sa.String(length=255), nullable=True),
        sa.Column("mcp_server_name", sa.String(length=255), nullable=True),
        sa.Column("cluster_name", sa.String(length=255), nullable=False),
        sa.Column("task_definition_arn", sa.String(length=512), nullable=False),
        sa.Column("task_arn", sa.String(length=512), nullable=False),
        sa.Column("region", sa.String(length=50), nullable=False),
        sa.Column("eni_id", sa.String(length=255), nullable=True),
        sa.Column("private_ip", sa.String(length=45), nullable=True),
        sa.Column("image_name", sa.String(length=512), nullable=False),
        sa.Column("container_port", sa.Integer(), server_default="8000", nullable=False),
        sa.Column("status", sa.String(length=50), server_default="pending", nullable=False),
        sa.Column("last_status_check", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["mcp_server_id"], ["mcp_servers.id"]),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("task_arn"),
    )
    op.create_index(op.f("ix_ecs_deployments_deployment_name"), "ecs_deployments", ["deployment_name"], unique=False)
    op.create_index(op.f("ix_ecs_deployments_tenant_id"), "ecs_deployments", ["tenant_id"], unique=False)
    op.create_index("ix_ecs_deployments_tenant_status", "ecs_deployments", ["tenant_id", "status"], unique=False)

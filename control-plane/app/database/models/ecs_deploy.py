# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The record of an MCP server deployed on Amazon ECS (Enterprise Edition,
feature `deployment`).

A deployment is an ECS service on Fargate, registered in a Cloud Map
namespace so that its address does not change when its tasks are replaced,
with its credentials in AWS Secrets Manager or Systems Manager Parameter
Store. The row records what the driver created in the account (`resources`),
so that a teardown can remove it from the row alone: after the deployment
driver was switched, and after a create that failed half-way.

The row outlives its MCP server: deleting the server sets `mcp_server_id` to
NULL, and the teardown deletes the row once the account holds nothing of it.
A teardown that fails leaves the row, with what is left, for the next one.
"""

from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship

from app.database import Base


class EcsDeployment(Base):
    """An MCP server running as an ECS service."""

    __tablename__ = "ecs_deployments"

    id = Column(String(255), primary_key=True)  # ecs-ULID
    tenant_id = Column(String(255), ForeignKey("tenants.id"), nullable=False, index=True)
    deployment_name = Column(String(255), nullable=False)

    # The MCP server it serves. NULL once the server is deleted and the
    # teardown has not removed everything yet.
    mcp_server_id = Column(String(255), ForeignKey("mcp_servers.id", ondelete="SET NULL"), nullable=True)
    mcp_server_name = Column(String(255), nullable=True)

    # Where it runs.
    region = Column(String(50), nullable=False)
    cluster_name = Column(String(255), nullable=False)
    service_name = Column(String(255), nullable=False)
    service_arn = Column(String(512), nullable=True)
    task_definition_arn = Column(String(512), nullable=True)  # the revision the service runs

    # How it is reached: a Cloud Map service in the namespace, so the name
    # stays when tasks are replaced.
    discovery_namespace_id = Column(String(64), nullable=False)
    discovery_service_arn = Column(String(512), nullable=True)
    endpoint_url = Column(String(512), nullable=True)

    # What it runs.
    image_name = Column(String(512), nullable=False)
    container_port = Column(Integer, nullable=False, default=8000, server_default="8000")
    health_check_path = Column(String(255), nullable=True)  # NULL: a TCP check of the port
    command = Column(JSONB, nullable=True)  # the container's command; NULL: the image's
    cpu = Column(String(10), nullable=False)
    memory = Column(String(10), nullable=False)
    # What a start restores; a stop sets the service's count to 0 and keeps this.
    desired_count = Column(Integer, nullable=False, default=1, server_default="1")
    running_count = Column(Integer, nullable=False, default=0, server_default="0")
    pending_count = Column(Integer, nullable=False, default=0, server_default="0")

    # Plain variables only (they are in the task definition in clear). A
    # credential is in the secret store, and only its name is here.
    environment = Column(JSONB, nullable=True)
    secret_store = Column(String(20), nullable=False)  # secretsmanager | ssm
    secret_names = Column(JSONB, nullable=True)

    log_group = Column(String(512), nullable=False)
    log_stream_prefix = Column(String(255), nullable=False)

    # Everything the driver created in the account, by identifier (never a
    # secret value): what a teardown removes.
    resources = Column(JSONB, nullable=False, default=dict, server_default="{}")

    # creating, running, pending, stopped, failed, rolled_back, deleting, teardown_failed
    status = Column(String(50), nullable=False, default="creating", server_default="creating")
    rollout_state = Column(String(50), nullable=True)  # the ECS deployment's: IN_PROGRESS, COMPLETED, FAILED
    health_status = Column(String(50), nullable=True)  # HEALTHY, UNHEALTHY, UNKNOWN
    last_error = Column(Text, nullable=True)

    deployed_by = Column(String(255), nullable=True)
    deployed_at = Column(DateTime(timezone=True), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=True)
    stopped_at = Column(DateTime(timezone=True), nullable=True)
    last_status_check = Column(DateTime(timezone=True), nullable=True)

    mcp_server = relationship("MCPServer", back_populates="ecs_deployment")

    __table_args__ = (
        UniqueConstraint("tenant_id", "deployment_name", name="uq_ecs_deployments_tenant_name"),
        Index("ix_ecs_deployments_tenant_status", "tenant_id", "status"),
    )

    def __repr__(self):
        return (
            f"<EcsDeployment(id={self.id}, name={self.deployment_name}, "
            f"cluster={self.cluster_name}, status={self.status})>"
        )

    def to_dict(self):
        """The record as the API answers it. `resources` is the driver's
        ledger and is not part of it."""

        def when(value):
            return value.isoformat() if value else None

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "deployment_name": self.deployment_name,
            "mcp_server_id": self.mcp_server_id,
            "mcp_server_name": self.mcp_server_name,
            "region": self.region,
            "cluster_name": self.cluster_name,
            "service_name": self.service_name,
            "service_arn": self.service_arn,
            "task_definition_arn": self.task_definition_arn,
            "discovery_namespace_id": self.discovery_namespace_id,
            "discovery_service_arn": self.discovery_service_arn,
            "endpoint_url": self.endpoint_url,
            "image_name": self.image_name,
            "container_port": self.container_port,
            "health_check_path": self.health_check_path,
            "command": list(self.command) if self.command else None,
            "cpu": self.cpu,
            "memory": self.memory,
            "desired_count": self.desired_count,
            "running_count": self.running_count,
            "pending_count": self.pending_count,
            "environment": dict(self.environment or {}),
            "secret_store_kind": self.secret_store,
            "secret_names": list(self.secret_names or []),
            "log_group": self.log_group,
            "log_stream_prefix": self.log_stream_prefix,
            "status": self.status,
            "rollout_state": self.rollout_state,
            "health_status": self.health_status,
            "last_error": self.last_error,
            "deployed_by": self.deployed_by,
            "deployed_at": when(self.deployed_at),
            "updated_at": when(self.updated_at),
            "stopped_at": when(self.stopped_at),
            "last_status_check": when(self.last_status_check),
        }

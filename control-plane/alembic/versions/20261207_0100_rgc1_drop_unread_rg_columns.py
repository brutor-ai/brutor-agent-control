# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A routing group no longer carries the columns nothing reads.

The API refused a value for them and the Core Gateway never read them: the
router's retry and blocking tuning (`retry_policy`, `allowed_fails_policy`,
`routing_max_retries`, `routing_retry_delay`, `ttl_for_blocked_models`,
`router_settings`), the alerting set (`alerting_enabled`, `alerting_threshold`,
`alerting_webhook_url`, `alerting_config`), and `content_policy_fallbacks`: a
provider's refusal never falls over to another model.
`required_capabilities` stays: the gateway now reads it.

No data migration (no backwards compatibility): an installation starts from
scratch.

Revision ID: rgc1_drop_unread_rg_columns
Revises: r31_saml_scim_leftovers
Create Date: 2026-12-07
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "rgc1_drop_unread_rg_columns"
down_revision: Union[str, None] = "r31_saml_scim_leftovers"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "llm_routing_group"


def upgrade() -> None:
    for column in (
        "content_policy_fallbacks",
        "retry_policy",
        "allowed_fails_policy",
        "routing_max_retries",
        "routing_retry_delay",
        "ttl_for_blocked_models",
        "router_settings",
        "alerting_enabled",
        "alerting_threshold",
        "alerting_webhook_url",
        "alerting_config",
    ):
        op.drop_column(TABLE, column)


def downgrade() -> None:
    op.add_column(TABLE, sa.Column('content_policy_fallbacks', sa.JSON(none_as_null=True), nullable=True, comment='\n        Fallback routing group IDs for content policy violation errors.\n        Example: ["anthropic-group", "backup-group"]\n        Format: [{self.id: [...]}] - built automatically by to_router_settings().\n        '))
    op.add_column(TABLE, sa.Column('retry_policy', sa.JSON(), nullable=True, comment='\n        Per-error-type retry counts. Overrides num_retries for specific error types.\n        Example: {\n            "AuthenticationErrorRetries": 0,\n            "TimeoutErrorRetries": 3,\n            "RateLimitErrorRetries": 3,\n            "ContentPolicyViolationErrorRetries": 0,\n            "InternalServerErrorRetries": 4\n        }\n        '))
    op.add_column(TABLE, sa.Column('allowed_fails_policy', sa.JSON(), nullable=True, comment='\n        Per-error-type allowed fails before cooldown. Overrides allowed_fails for specific errors.\n        Example: {\n            "BadRequestErrorAllowedFails": 1000,\n            "AuthenticationErrorAllowedFails": 10,\n            "TimeoutErrorAllowedFails": 12,\n            "RateLimitErrorAllowedFails": 10000,\n            "ContentPolicyViolationErrorAllowedFails": 15,\n            "InternalServerErrorAllowedFails": 20\n        }\n        '))
    op.add_column(TABLE, sa.Column('routing_max_retries', sa.Integer(), nullable=True, comment='Max retries across different models in the group before giving up'))
    op.add_column(TABLE, sa.Column('routing_retry_delay', sa.Float(), nullable=True, comment='Delay between routing retries (seconds)'))
    op.add_column(TABLE, sa.Column('ttl_for_blocked_models', sa.Integer(), nullable=True, comment='How long to keep a model blocked (seconds) after max failures. Overrides cooldown_time if set.'))
    op.add_column(TABLE, sa.Column('router_settings', sa.JSON(none_as_null=True), nullable=True, comment='\n        Advanced router settings.\n        Example: {\n            "redis_host": "localhost",\n            "redis_port": 6379,\n            "redis_password": "...",\n            "routing_strategy_args": {...},\n            "enable_loadbalancing_on_batch_endpoints": true,\n            "enable_pre_call_checks": true,\n            "model_group_alias": {"my-alias": "my-group-id"}\n        }\n        '))
    op.add_column(TABLE, sa.Column('alerting_enabled', sa.Boolean(), nullable=True, comment='Enable alerting for slow/hanging responses'))
    op.add_column(TABLE, sa.Column('alerting_threshold', sa.Integer(), nullable=True, comment='Threshold for slow/hanging LLM responses (in seconds). Alerts sent if exceeded.'))
    op.add_column(TABLE, sa.Column('alerting_webhook_url', sa.String(length=500), nullable=True, comment='Webhook URL for alerts (Slack, Teams, etc.). Alerts sent here when threshold exceeded.'))
    op.add_column(TABLE, sa.Column('alerting_config', sa.JSON(none_as_null=True), nullable=True, comment='\n        Additional alerting configuration.\n        Example: {\n            "alert_types": ["timeout", "failure", "rate_limit"],\n            "email_recipients": ["ops@example.com"],\n            "slack_channel": "#llm-alerts",\n            "alert_interval": 300  # Min seconds between duplicate alerts\n        }\n        '))

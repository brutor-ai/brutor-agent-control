# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Identity detection and partners: the client network on the audit row, integration sources, credentials and external findings.

* `proxy_logs.source_network`, `network_class`, `network_label`: the client
  address's /24 or /48, its class and its cloud or AS label. Outside the
  audit chain (an erasable identifier, two labels). Erasure clears the
  network and keeps the class. `ix_proxy_logs_below_policy` serves the
  detector's below-policy scan.
* `ai_system_runs.source_network_count`.
* `identity_detection_cursors.logs_cursor` and `rescanned_at`: how far the
  detector has read the audit log, and its last 48-hour re-scan. (The
  sighting tables and the sightings cursor exist already.)
* `assurance_inbox_items.source` (NULL or `external:<source_name>`) and
  `health_exempt` (only a partner item can be exempt), the per-source
  open-item index, and the disposition `expired` (the reminder of an
  integration credential that ran out).
* `integration_sources` (a partner's trust policy), `integration_credentials`
  (OIDC, mTLS or a shared secret, one CHECK per method's fields, the expiry
  ceiling), `integration_token_uses` (single-use partner tokens),
  `external_findings` (the partner's payload).
* `audit_export_destinations.preset` and `address_hmac_key_encrypted`.

No data is migrated: every existing detector cursor is the detector's own
(there are none in a new installation).

Revision ID: a018_identity_detection
Revises: a017_tool_prices
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a018_identity_detection"
down_revision: Union[str, None] = "a017_tool_prices"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

NETWORK_CLASSES = "('loopback', 'private', 'cgnat', 'link_local', 'cloud', 'other')"
SEVERITIES = "('info','warning','critical')"
DISPOSITIONS_BEFORE = "('true_positive','false_positive','expected','fixed')"
DISPOSITIONS = "('true_positive','false_positive','expected','fixed','expired')"
SOURCE_NAME = "^[a-z0-9][a-z0-9-]{1,31}$"
ITEM_SOURCE = "^external:[a-z0-9][a-z0-9-]{1,31}$"
FINDING_KINDS = (
    '\'["anomalous_usage","bot_activity","credential_compromise","credential_leak","other",'
    '"policy_violation"]\''
)

_KEY = ("key_hash", "key_prefix")
_PREVIOUS = ("previous_key_hash", "previous_key_expires_at")
_OIDC = ("oidc_idp_server_id", "oidc_subject", "oidc_audience")
_MTLS = ("mtls_idp_server_id", "mtls_spiffe_id")


def _all(columns, op_: str) -> str:
    return " AND ".join(f"{c} IS {op_}" for c in columns)


METHOD_FIELDS = (
    f"(auth_method = 'secret' AND {_all(_KEY, 'NOT NULL')} AND {_all(_OIDC + _MTLS, 'NULL')}) "
    f"OR (auth_method = 'oidc' AND {_all(_OIDC, 'NOT NULL')} AND {_all(_KEY + _PREVIOUS + _MTLS, 'NULL')}) "
    f"OR (auth_method = 'mtls' AND {_all(_MTLS, 'NOT NULL')} AND {_all(_KEY + _PREVIOUS + _OIDC, 'NULL')})"
)
WINDOW = (
    "expires_at > created_at AND expires_at <= COALESCE(rotated_at, created_at) + "
    "CASE auth_method WHEN 'secret' THEN interval '90 days' ELSE interval '365 days' END"
)


def _tenant():
    return sa.Column(
        "tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False, comment="Tenant this record belongs to",
    )


def upgrade() -> None:
    # -- The client network on the audit row ----------------------------------
    op.add_column("proxy_logs", sa.Column(
        "source_network", sa.String(length=64), nullable=True,
        comment="The client address's /24 (IPv4) or /48 (IPv6); NULL when the row has no client address",
    ))
    op.add_column("proxy_logs", sa.Column(
        "network_class", sa.String(length=16), nullable=True,
        comment="loopback, private, cgnat, link_local, cloud or other; NULL exactly when source_network is",
    ))
    op.add_column("proxy_logs", sa.Column(
        "network_label", sa.String(length=64), nullable=True,
        comment="aws:<region>, gcp:<scope>, azure:<region> (cloud) or as<asn>[:<CC>] (other); NULL otherwise",
    ))
    op.create_check_constraint(
        "ck_proxy_logs_network_class", "proxy_logs",
        f"network_class IS NULL OR network_class IN {NETWORK_CLASSES}",
    )
    op.create_check_constraint(
        "ck_proxy_logs_network_pair", "proxy_logs",
        "(source_network IS NULL) = (network_class IS NULL) OR erased_at IS NOT NULL",
    )
    op.create_index(
        "ix_proxy_logs_below_policy", "proxy_logs", ["tenant_id", "timestamp"],
        postgresql_where=sa.text("credential_policy_outcome = 'below_policy'"),
    )

    op.add_column("ai_system_runs", sa.Column(
        "source_network_count", sa.Integer(), nullable=True,
        comment="Distinct client networks over the run's steps; NULL when no step has one",
    ))

    # -- The detector's audit-log cursor --------------------------------------
    op.add_column("identity_detection_cursors", sa.Column(
        "logs_cursor", sa.DateTime(timezone=True), nullable=False,
        comment="How far the detector has read the audit log, as proxy_logs.timestamp",
    ))
    op.add_column("identity_detection_cursors", sa.Column(
        "rescanned_at", sa.DateTime(timezone=True), nullable=True,
        comment="When the detector last re-scanned the last 48 hours of the audit log",
    ))

    # -- Inbox items a partner posted ------------------------------------------
    op.add_column("assurance_inbox_items", sa.Column(
        "source", sa.String(length=64), nullable=True,
        comment="NULL = raised by Brutor; external:<source_name> = posted by a partner",
    ))
    op.add_column("assurance_inbox_items", sa.Column(
        "health_exempt", sa.Boolean(), nullable=False, server_default=sa.text("false"),
        comment="TRUE = never counts toward health or review debt (a partner source's policy)",
    ))
    op.create_check_constraint(
        "ck_inbox_source", "assurance_inbox_items", f"source IS NULL OR source ~ '{ITEM_SOURCE}'"
    )
    op.create_check_constraint(
        "ck_inbox_health_exempt_external", "assurance_inbox_items", "NOT health_exempt OR source IS NOT NULL"
    )
    op.create_index(
        "ix_inbox_source_open", "assurance_inbox_items", ["tenant_id", "source"],
        postgresql_where=sa.text("source IS NOT NULL AND state <> 'resolved'"),
    )
    # A reminder of an integration credential that ran out is resolved as
    # `expired`: nobody fixed it, and it was no false alarm either.
    op.drop_constraint("ck_inbox_disposition", "assurance_inbox_items", type_="check")
    op.create_check_constraint(
        "ck_inbox_disposition", "assurance_inbox_items", f"disposition IS NULL OR disposition IN {DISPOSITIONS}"
    )

    # -- Partners ---------------------------------------------------------------
    op.create_table(
        "integration_sources",
        _tenant(),
        sa.Column("source_name", sa.String(length=32), nullable=False,
                  comment="The partner's name, as in external:<source_name>"),
        sa.Column("display_name", sa.String(length=255), nullable=True, comment="The partner's display name"),
        sa.Column("max_severity", sa.String(length=16), nullable=False, server_default="warning",
                  comment="Highest Inbox severity a finding of this source may carry; higher ones are capped"),
        sa.Column("affects_health", sa.Boolean(), nullable=False, server_default=sa.text("false"),
                  comment="FALSE = its items are health_exempt: shown and notified, never in health or review debt"),
        sa.Column("allowed_kinds", postgresql.JSONB(), nullable=False, server_default=sa.text(FINDING_KINDS),
                  comment="Sorted array of the finding kinds this source may post"),
        sa.Column("max_findings_per_hour_per_credential", sa.Integer(), nullable=False, server_default="300",
                  comment="New findings per rolling hour per credential"),
        sa.Column("max_findings_per_hour_per_system", sa.Integer(), nullable=False, server_default="100",
                  comment="New findings per rolling hour naming one AI System, across the source's credentials"),
        sa.Column("burst_per_minute", sa.Integer(), nullable=False, server_default="60",
                  comment="Requests per minute per credential"),
        sa.Column("max_open_items", sa.Integer(), nullable=False, server_default="500",
                  comment="Open Inbox items of the source"),
        sa.Column("suspend_on_abuse", sa.Boolean(), nullable=False, server_default=sa.text("true"),
                  comment="Suspend a credential automatically on rate or rejection abuse"),
        sa.Column("updated_by", sa.String(length=255), nullable=False,
                  comment="Administrator who last changed the policy"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                  comment="When the policy last changed"),
        sa.PrimaryKeyConstraint("tenant_id", "source_name", name="pk_integration_sources"),
        sa.CheckConstraint(f"source_name ~ '{SOURCE_NAME}'", name="ck_integration_sources_source_name"),
        sa.CheckConstraint(f"max_severity IN {SEVERITIES}", name="ck_integration_sources_severity"),
        sa.CheckConstraint(
            "jsonb_typeof(allowed_kinds) = 'array' AND jsonb_array_length(allowed_kinds) >= 1",
            name="ck_integration_sources_kinds",
        ),
        sa.CheckConstraint(
            "max_findings_per_hour_per_credential BETWEEN 1 AND 10000 "
            "AND max_findings_per_hour_per_system BETWEEN 1 AND 10000 "
            "AND burst_per_minute BETWEEN 1 AND 600 "
            "AND max_open_items BETWEEN 1 AND 5000",
            name="ck_integration_sources_limits",
        ),
        comment="Integration sources (partners) and the trust policy of their findings",
    )

    op.create_table(
        "integration_credentials",
        sa.Column("id", sa.String(length=64), nullable=False, comment="int-<ULID>"),
        _tenant(),
        sa.Column("name", sa.String(length=255), nullable=False, comment="Administrator's label"),
        sa.Column("source_name", sa.String(length=32), nullable=False,
                  comment="The partner's name, as in external:<source_name>"),
        sa.Column("auth_method", sa.String(length=16), nullable=False, comment="oidc, mtls or secret"),
        sa.Column("key_hash", sa.String(length=64), nullable=True,
                  comment="secret only: SHA-256 hex of the current secret"),
        sa.Column("key_prefix", sa.String(length=24), nullable=True,
                  comment="secret only: the first 16 characters of the secret, for display"),
        sa.Column("previous_key_hash", sa.String(length=64), nullable=True,
                  comment="secret only: the secret the last rotation replaced, valid until previous_key_expires_at"),
        sa.Column("previous_key_expires_at", sa.DateTime(timezone=True), nullable=True,
                  comment="End of the rotation overlap (at most 7 days after the rotation)"),
        sa.Column("oidc_idp_server_id", sa.String(length=255),
                  sa.ForeignKey("idp_servers.id", ondelete="RESTRICT"), nullable=True,
                  comment="oidc only: the identity provider that issues the partner's tokens"),
        sa.Column("oidc_subject", sa.String(length=512), nullable=True,
                  comment="oidc only: the sub the partner's token must carry"),
        sa.Column("oidc_audience", sa.String(length=255), nullable=True,
                  comment="oidc only: the aud the partner's token must carry"),
        sa.Column("mtls_idp_server_id", sa.String(length=255),
                  sa.ForeignKey("idp_servers.id", ondelete="RESTRICT"), nullable=True,
                  comment="mtls only: the SPIFFE trust domain (identity provider) of the partner's certificate"),
        sa.Column("mtls_spiffe_id", sa.String(length=2048), nullable=True,
                  comment="mtls only: the exact SPIFFE ID the partner's X.509-SVID must carry"),
        sa.Column("scope", sa.String(length=32), nullable=False, comment="What the credential may do: findings:write"),
        sa.Column("created_by", sa.String(length=255), nullable=False, comment="Administrator who created it"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Last secret rotation or OIDC / mTLS renewal; the expiry ceiling counts from it"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False,
                  comment="secret: at most 90 days after creation or rotation; oidc and mtls: at most 365"),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(length=255), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Set by the abuse controls or an administrator"),
        sa.Column("suspended_reason", sa.String(length=64), nullable=True,
                  comment="rate_abuse, rejected_abuse or administrator"),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True,
                  comment="Updated at most once a minute"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_hash", name="uq_integration_credentials_key_hash"),
        sa.UniqueConstraint("previous_key_hash", name="uq_integration_credentials_previous_key_hash"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_integration_credentials_name"),
        sa.UniqueConstraint("tenant_id", "oidc_idp_server_id", "oidc_subject", "oidc_audience",
                            name="uq_integration_credentials_oidc"),
        sa.UniqueConstraint("tenant_id", "mtls_spiffe_id", name="uq_integration_credentials_mtls"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_name"], ["integration_sources.tenant_id", "integration_sources.source_name"],
            name="fk_integration_credentials_source",
        ),
        sa.CheckConstraint(f"source_name ~ '{SOURCE_NAME}'", name="ck_integration_credentials_source_name"),
        sa.CheckConstraint("auth_method IN ('oidc','mtls','secret')", name="ck_integration_credentials_method"),
        sa.CheckConstraint(METHOD_FIELDS, name="ck_integration_credentials_method_fields"),
        sa.CheckConstraint(WINDOW, name="ck_integration_credentials_window"),
        sa.CheckConstraint(
            "(previous_key_hash IS NULL) = (previous_key_expires_at IS NULL)",
            name="ck_integration_credentials_overlap",
        ),
        sa.CheckConstraint(
            "(suspended_reason IS NULL OR suspended_reason IN ('rate_abuse','rejected_abuse','administrator')) "
            "AND ((suspended_at IS NULL) = (suspended_reason IS NULL))",
            name="ck_integration_credentials_suspension",
        ),
        sa.CheckConstraint("(revoked_at IS NULL) = (revoked_by IS NULL)", name="ck_integration_credentials_revocation"),
        comment="Credentials partners post external findings with",
    )
    op.create_index("ix_integration_credentials_expiry", "integration_credentials", ["tenant_id", "expires_at"])

    op.create_table(
        "integration_token_uses",
        _tenant(),
        sa.Column("credential_id", sa.String(length=64),
                  sa.ForeignKey("integration_credentials.id", ondelete="CASCADE"), nullable=False,
                  comment="The integration credential the token was accepted for"),
        sa.Column("jti", sa.String(length=255), nullable=False, comment="The token's jti"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, comment="The token's exp"),
        sa.PrimaryKeyConstraint("tenant_id", "credential_id", "jti", name="pk_integration_token_uses"),
        comment="The jti of every accepted partner OIDC token, so a token is used once",
    )
    op.create_index("ix_integration_token_uses_expiry", "integration_token_uses", ["expires_at"])

    op.create_table(
        "external_findings",
        sa.Column("id", sa.String(length=64), nullable=False, comment="xf-<ULID>"),
        _tenant(),
        sa.Column("credential_id", sa.String(length=64),
                  sa.ForeignKey("integration_credentials.id", ondelete="SET NULL"), nullable=True,
                  comment="The integration credential that posted it; NULL once the credential is deleted"),
        sa.Column("source", sa.String(length=64), nullable=False, comment="external:<source_name>"),
        sa.Column("external_id", sa.String(length=128), nullable=False, comment="The partner's id of the finding"),
        sa.Column("ai_system_id", sa.String(length=255),
                  sa.ForeignKey("resource_groups.id", ondelete="SET NULL"), nullable=True,
                  comment="The AI System the finding names"),
        sa.Column("credential_ref", sa.String(length=512), nullable=True,
                  comment="The credential the finding names, as posted"),
        sa.Column("api_key_id", sa.String(length=255), nullable=True, comment="The API key the finding names, as posted"),
        sa.Column("kind", sa.String(length=32), nullable=False, comment="What the partner says it found"),
        sa.Column("severity_reported", sa.String(length=16), nullable=False,
                  comment="Severity as the partner reported it"),
        sa.Column("severity", sa.String(length=16), nullable=False, comment="Severity after the source's cap"),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=True, comment="The partner's confidence, 0 to 1"),
        sa.Column("title", sa.String(length=200), nullable=False, comment="Validated plain text"),
        sa.Column("evidence", postgresql.JSONB(), nullable=False, comment="Validated, at most 16 KiB serialised"),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True, comment="When the partner observed it"),
        sa.Column("received_count", sa.Integer(), nullable=False, server_default="1",
                  comment="1, and one more per repost"),
        sa.Column("first_received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("inbox_item_id", sa.String(length=64),
                  sa.ForeignKey("assurance_inbox_items.id", ondelete="SET NULL"), nullable=True,
                  comment="The Inbox item raised for it"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "source", "external_id", name="uq_external_findings_id"),
        sa.CheckConstraint(f"source ~ '{ITEM_SOURCE}'", name="ck_external_findings_source"),
        sa.CheckConstraint(
            f"severity_reported IN {SEVERITIES} AND severity IN {SEVERITIES}",
            name="ck_external_findings_severity",
        ),
        sa.CheckConstraint("confidence IS NULL OR confidence BETWEEN 0 AND 1", name="ck_external_findings_confidence"),
        sa.CheckConstraint(
            "received_count >= 1 AND last_received_at >= first_received_at",
            name="ck_external_findings_received",
        ),
        comment="Findings partners posted; the Inbox item holds a pointer",
    )
    op.create_index("ix_external_findings_recent", "external_findings",
                    ["tenant_id", "credential_id", "first_received_at"])
    op.create_index("ix_external_findings_system_recent", "external_findings",
                    ["tenant_id", "source", "ai_system_id", "first_received_at"])

    # -- The abuse-detection export preset -------------------------------------
    op.add_column("audit_export_destinations", sa.Column(
        "preset", sa.String(length=32), nullable=True,
        comment="Export preset: NULL = none (the allow-list applies); abuse_detection",
    ))
    op.add_column("audit_export_destinations", sa.Column(
        "address_hmac_key_encrypted", sa.Text(), nullable=True,
        comment="Key of the preset's address hash: 32 random bytes, encrypted with ENCRYPTION_KEY",
    ))
    op.create_check_constraint(
        "ck_audit_export_preset", "audit_export_destinations",
        "preset IS NULL OR preset IN ('abuse_detection')",
    )
    op.create_check_constraint(
        "ck_audit_export_preset_or_allowlist", "audit_export_destinations",
        "preset IS NULL OR field_allowlist IS NULL OR json_typeof(field_allowlist) = 'null'",
    )
    op.create_check_constraint(
        "ck_audit_export_hmac_needs_preset", "audit_export_destinations",
        "address_hmac_key_encrypted IS NULL OR COALESCE(preset = 'abuse_detection', false)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_audit_export_hmac_needs_preset", "audit_export_destinations", type_="check")
    op.drop_constraint("ck_audit_export_preset_or_allowlist", "audit_export_destinations", type_="check")
    op.drop_constraint("ck_audit_export_preset", "audit_export_destinations", type_="check")
    op.drop_column("audit_export_destinations", "address_hmac_key_encrypted")
    op.drop_column("audit_export_destinations", "preset")

    op.drop_index("ix_external_findings_system_recent", table_name="external_findings")
    op.drop_index("ix_external_findings_recent", table_name="external_findings")
    op.drop_table("external_findings")
    op.drop_index("ix_integration_token_uses_expiry", table_name="integration_token_uses")
    op.drop_table("integration_token_uses")
    op.drop_index("ix_integration_credentials_expiry", table_name="integration_credentials")
    op.drop_table("integration_credentials")
    op.drop_table("integration_sources")

    op.drop_constraint("ck_inbox_disposition", "assurance_inbox_items", type_="check")
    op.create_check_constraint(
        "ck_inbox_disposition", "assurance_inbox_items", f"disposition IS NULL OR disposition IN {DISPOSITIONS_BEFORE}"
    )
    op.drop_index("ix_inbox_source_open", table_name="assurance_inbox_items")
    op.drop_constraint("ck_inbox_health_exempt_external", "assurance_inbox_items", type_="check")
    op.drop_constraint("ck_inbox_source", "assurance_inbox_items", type_="check")
    op.drop_column("assurance_inbox_items", "health_exempt")
    op.drop_column("assurance_inbox_items", "source")

    op.drop_column("identity_detection_cursors", "rescanned_at")
    op.drop_column("identity_detection_cursors", "logs_cursor")

    op.drop_column("ai_system_runs", "source_network_count")

    op.drop_index("ix_proxy_logs_below_policy", table_name="proxy_logs")
    op.drop_constraint("ck_proxy_logs_network_pair", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_network_class", "proxy_logs", type_="check")
    op.drop_column("proxy_logs", "network_label")
    op.drop_column("proxy_logs", "network_class")
    op.drop_column("proxy_logs", "source_network")

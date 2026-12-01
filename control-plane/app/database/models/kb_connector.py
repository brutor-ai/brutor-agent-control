# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
KB Connector models — control-plane shape only.

A KB Connector pulls content from an external hosted service
(Confluence, Notion, Google Drive, Slack, GitHub, …) on a
schedule and feeds it into the existing KB ingestion pipeline
(the KB Uploader → Qdrant).

The tables:

- ``kb_connectors`` — one row per configured connector instance.
- ``kb_connector_credentials`` — encrypted credential blob (1:1) and its
  authorization state.
- ``kb_connector_checkpoints`` — incremental-sync cursor state.
- ``kb_connector_run_logs`` — per-sync-run history.
- ``resource_group_kb_connectors`` — M2M to resource groups, mirrors
  every other governance object's RG binding.
- ``kb_acl_resync_requests`` — permission re-reads asked for one document
  or a whole connector (a source event, an administrator, a failed check).
- ``kb_oauth_states`` — authorizations in flight (an administrator
  connecting a connector, a Portal user linking an identity).
- ``kb_source_memberships`` — who is in each group, role or level a
  connector's lists name, as its source said at the last read.

The Rust runtime (the KB Connector Sync service) claims due content syncs
and ACL passes with ``SELECT … FOR UPDATE SKIP LOCKED`` against
``kb_connectors``, each under its own lease token, and writes its progress
to ``kb_connector_checkpoints`` / ``kb_connector_run_logs``.
"""

from sqlalchemy import (
    text,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Table,
    Text,
    UniqueConstraint,
    BigInteger,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base


# Connector types — keep in sync with the CHECK constraint in
# the migrations and the Rust dispatcher of the KB Connector Sync service.
CONNECTOR_TYPE_CONFLUENCE = "confluence"
CONNECTOR_TYPE_NOTION = "notion"
CONNECTOR_TYPE_GOOGLE_DRIVE = "google_drive"
CONNECTOR_TYPE_SLACK = "slack"
CONNECTOR_TYPE_GITHUB = "github"
CONNECTOR_TYPE_WEB_CRAWLER = "web_crawler"
CONNECTOR_TYPE_JIRA = "jira"
CONNECTOR_TYPE_SHAREPOINT = "sharepoint"
ALLOWED_CONNECTOR_TYPES = (
    CONNECTOR_TYPE_CONFLUENCE,
    CONNECTOR_TYPE_NOTION,
    CONNECTOR_TYPE_GOOGLE_DRIVE,
    CONNECTOR_TYPE_SLACK,
    CONNECTOR_TYPE_GITHUB,
    CONNECTOR_TYPE_WEB_CRAWLER,
    CONNECTOR_TYPE_JIRA,
    CONNECTOR_TYPE_SHAREPOINT,
)

# Connector types that legitimately have no credential — the catalog
# entry's `credential_fields` is empty and the admin UI must still
# allow Sync Now. Keep in sync with catalog entries whose
# `credential_fields == []`.
CREDENTIALLESS_CONNECTOR_TYPES = frozenset({
    CONNECTOR_TYPE_WEB_CRAWLER,
})

# Credential kinds — drive which payload shape the runtime expects.
CRED_KIND_API_KEY = "api_key"
CRED_KIND_OAUTH = "oauth"
CRED_KIND_SERVICE_ACCOUNT = "service_account"
CRED_KIND_CLIENT_CREDENTIALS = "client_credentials"
CRED_KIND_GITHUB_APP = "github_app"
ALLOWED_CRED_KINDS = (
    CRED_KIND_API_KEY,
    CRED_KIND_OAUTH,
    CRED_KIND_SERVICE_ACCOUNT,
    CRED_KIND_CLIENT_CREDENTIALS,
    CRED_KIND_GITHUB_APP,
)

# Authorization state of a credential (outside the sealed payload).
CRED_STATUS_ACTIVE = "active"
CRED_STATUS_AUTHORIZATION_REQUIRED = "authorization_required"
CRED_STATUS_REAUTHORIZATION_REQUIRED = "reauthorization_required"
CRED_STATUS_REFRESH_FAILING = "refresh_failing"
CREDENTIAL_STATUSES = (
    CRED_STATUS_ACTIVE,
    CRED_STATUS_AUTHORIZATION_REQUIRED,
    CRED_STATUS_REAUTHORIZATION_REQUIRED,
    CRED_STATUS_REFRESH_FAILING,
)

# The interval of a connector's permission re-read, in seconds.
ACL_SYNC_INTERVAL_MIN = 300
ACL_SYNC_INTERVAL_MAX = 86400
ACL_SYNC_INTERVAL_DEFAULT = 3600

# Why a permission re-read was asked for.
ACL_RESYNC_REASONS = ("event", "admin", "query_check")

# What an authorization in flight is for.
OAUTH_PURPOSE_CONNECTOR = "connector_authorization"
OAUTH_PURPOSE_IDENTITY_LINK = "identity_link"
OAUTH_PURPOSES = (OAUTH_PURPOSE_CONNECTOR, OAUTH_PURPOSE_IDENTITY_LINK)


def _in(values) -> str:
    return "(" + ",".join(f"'{v}'" for v in values) + ")"

# Run-log statuses.
RUN_STATUS_RUNNING = "running"
RUN_STATUS_SUCCESS = "success"
RUN_STATUS_FAILURE = "failure"
RUN_STATUS_CANCELLED = "cancelled"
ALLOWED_RUN_STATUSES = (
    RUN_STATUS_RUNNING,
    RUN_STATUS_SUCCESS,
    RUN_STATUS_FAILURE,
    RUN_STATUS_CANCELLED,
)

# Run triggers.
RUN_TRIGGER_SCHEDULE = "schedule"
RUN_TRIGGER_MANUAL = "manual"
RUN_TRIGGER_INITIAL = "initial"
ALLOWED_RUN_TRIGGERS = (
    RUN_TRIGGER_SCHEDULE,
    RUN_TRIGGER_MANUAL,
    RUN_TRIGGER_INITIAL,
)


# =============================================================================
# Many-to-many join — resource_group_kb_connectors
# =============================================================================

resource_group_kb_connectors = Table(
    "resource_group_kb_connectors",
    Base.metadata,
    Column(
        "resource_group_id",
        String(255),
        ForeignKey("resource_groups.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "kb_connector_id",
        String(255),
        ForeignKey("kb_connectors.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "created_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    # Reverse-lookup by connector, the same index the migration creates.
    Index("ix_rg_kb_connectors_connector", "kb_connector_id"),
    comment="Associates KB connectors with resource groups",
)


# =============================================================================
# Main connector instance
# =============================================================================


class KbConnector(Base):
    """One configured connector instance.

    The connector_type field selects which Rust implementation
    handles polling. The config JSON is connector-specific (which
    spaces / repos / channels / folders to sync, what filters to
    apply). Credentials live in a separate one-to-one table so a
    list query doesn't drag the encrypted blob.
    """

    __tablename__ = "kb_connectors"

    id = Column(String(255), primary_key=True)

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )

    name = Column(String(255), nullable=False)
    description = Column(String(1024), nullable=True)

    connector_type = Column(String(64), nullable=False)
    config = Column(JSONB, nullable=False, default=dict, server_default="{}")

    collection_id = Column(
        String(255),
        ForeignKey("kb_collections.id", ondelete="SET NULL"),
        nullable=True,
    )

    schedule_cron = Column(String(128), nullable=True)

    enabled = Column(Boolean, nullable=False, default=True, server_default=text("true"))

    # Derivation of identity mappings from a sign-in's email.
    # Nothing reads or writes this column in this release (there is no
    # single sign-on to derive from); it stays in the schema until the
    # migrations are squashed.
    auto_derive_from_oidc = Column(
        Boolean,
        nullable=False,
        server_default="false",
        default=False,
        comment=(
            "Opt in this connector to OIDC-claim auto-derive. Only enable "
            "when the connector stamps email-keyed ACLs (today: Google Drive)."
        ),
    )

    next_run_at = Column(DateTime(timezone=True), nullable=True)
    last_run_started_at = Column(DateTime(timezone=True), nullable=True)
    last_run_finished_at = Column(DateTime(timezone=True), nullable=True)
    last_run_status = Column(String(32), nullable=True)
    last_run_error = Column(Text, nullable=True)
    # The content sync's claim: a run holds the connector while the lease
    # holds and renews it; every write of the run carries the token.
    sync_lease_token = Column(UUID(as_uuid=False), nullable=True)
    sync_lease_expires_at = Column(DateTime(timezone=True), nullable=True)

    # ── Permission re-read (independent of content) ──────────────
    acl_sync_interval_seconds = Column(
        Integer, nullable=False, default=ACL_SYNC_INTERVAL_DEFAULT,
        server_default=str(ACL_SYNC_INTERVAL_DEFAULT),
        comment="Seconds between two reads of every document's permissions from the source (300-86400)",
    )
    next_acl_sync_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When the next permission re-read is due; NULL for a type that has no permissions to read",
    )
    acl_lease_token = Column(UUID(as_uuid=False), nullable=True)
    acl_lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    memberships_observed_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When the group memberships held for the connector were read (database clock)",
    )
    last_acl_sync_started_at = Column(DateTime(timezone=True), nullable=True)
    last_acl_sync_finished_at = Column(DateTime(timezone=True), nullable=True)
    last_acl_sync_status = Column(String(32), nullable=True)
    last_acl_sync_error = Column(Text, nullable=True)
    last_acl_sync_docs_checked = Column(Integer, nullable=True)
    last_acl_sync_docs_changed = Column(Integer, nullable=True)
    acl_access_gaps = Column(
        JSONB, nullable=False, default=list, server_default=text("'[]'"),
        comment="The permission reads the source refused at the last pass (each with the OAuth "
        "scopes it needs); empty after a pass that completed with every read",
    )
    sealed_event_secret = Column(
        Text, nullable=True,
        comment="Keyring envelope of the secret the source signs its permission events with",
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    created_by = Column(String(255), nullable=True)
    updated_by = Column(String(255), nullable=True)

    # ── Relationships ────────────────────────────────────────────
    credential = relationship(
        "KbConnectorCredential",
        back_populates="connector",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    checkpoint = relationship(
        "KbConnectorCheckpoint",
        back_populates="connector",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    run_logs = relationship(
        "KbConnectorRunLog",
        back_populates="connector",
        cascade="all, delete-orphan",
        order_by="desc(KbConnectorRunLog.started_at)",
        lazy="select",
    )
    groups = relationship(
        "ResourceGroup",
        secondary=resource_group_kb_connectors,
        back_populates="kb_connectors",
        lazy="selectin",
    )
    collection = relationship(
        "KbCollection",
        foreign_keys=[collection_id],
        lazy="selectin",
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_kb_connectors_tenant_name"),
        CheckConstraint(
            "connector_type IN ("
            "'confluence','notion','google_drive','slack','github',"
            "'web_crawler','jira','sharepoint'"
            ")",
            name="ck_kb_connectors_type",
        ),
        CheckConstraint(
            "last_run_status IS NULL OR "
            "last_run_status IN ('success','failure','running')",
            name="ck_kb_connectors_status",
        ),
        CheckConstraint(
            "last_acl_sync_status IS NULL OR "
            "last_acl_sync_status IN ('success','failure','running','incomplete')",
            name="ck_kb_connectors_acl_sync_status",
        ),
        CheckConstraint(
            f"acl_sync_interval_seconds BETWEEN {ACL_SYNC_INTERVAL_MIN} AND {ACL_SYNC_INTERVAL_MAX}",
            name="ck_kb_connectors_acl_sync_interval",
        ),
        Index(
            "ix_kb_connectors_acl_due",
            "enabled",
            "next_acl_sync_at",
            postgresql_where=Column("enabled"),
        ),
        # Partial index — sync workers only ever query enabled rows
        # ordered by next_run_at. Mirrors the migration.
        Index(
            "ix_kb_connectors_due",
            "enabled",
            "next_run_at",
            postgresql_where=Column("enabled"),
        ),
        Index("ix_kb_connectors_tenant", "tenant_id"),
    )

    def to_dict(self, include_credential: bool = False) -> dict:
        groups = list(self.groups or [])
        latest_run = None
        run_logs = self.run_logs or []
        if run_logs:
            latest_run = run_logs[0].to_dict()
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "description": self.description,
            "connector_type": self.connector_type,
            "config": self.config or {},
            "collection_id": self.collection_id,
            "schedule_cron": self.schedule_cron,
            "enabled": self.enabled,
            "next_run_at": (
                self.next_run_at.isoformat() if self.next_run_at else None
            ),
            "last_run_started_at": (
                self.last_run_started_at.isoformat()
                if self.last_run_started_at
                else None
            ),
            "last_run_finished_at": (
                self.last_run_finished_at.isoformat()
                if self.last_run_finished_at
                else None
            ),
            "last_run_status": self.last_run_status,
            "last_run_error": self.last_run_error,
            "latest_run": latest_run,
            "acl_sync_interval_seconds": self.acl_sync_interval_seconds,
            "next_acl_sync_at": (
                self.next_acl_sync_at.isoformat() if self.next_acl_sync_at else None
            ),
            "last_acl_sync_started_at": (
                self.last_acl_sync_started_at.isoformat() if self.last_acl_sync_started_at else None
            ),
            "last_acl_sync_finished_at": (
                self.last_acl_sync_finished_at.isoformat() if self.last_acl_sync_finished_at else None
            ),
            "last_acl_sync_status": self.last_acl_sync_status,
            "last_acl_sync_error": self.last_acl_sync_error,
            "last_acl_sync_docs_checked": self.last_acl_sync_docs_checked,
            "last_acl_sync_docs_changed": self.last_acl_sync_docs_changed,
            "acl_access_gaps": list(self.acl_access_gaps or []),
            "event_secret_configured": self.sealed_event_secret is not None,
            "credential_kind": (
                self.credential.credential_kind if self.credential else None
            ),
            # The sealed payload is never returned — only its kind and its
            # authorization state (`KbConnectorCredential.state_dict`).
            "credential_required": self.connector_type not in CREDENTIALLESS_CONNECTOR_TYPES,
            "credential_configured": (
                self.credential.usable()
                if self.credential is not None
                else self.connector_type in CREDENTIALLESS_CONNECTOR_TYPES
            ),
            "credential": self.credential.state_dict() if self.credential is not None else None,
            "group_ids": [g.id for g in groups],
            "groups": [
                {
                    "id": g.id,
                    "name": g.name,
                    "display_name": getattr(g, "display_name", None),
                    "parent_group_id": getattr(g, "parent_group_id", None),
                    "is_active": getattr(g, "is_active", None),
                }
                for g in groups
            ],
            "created_at": (
                self.created_at.isoformat() if self.created_at else None
            ),
            "updated_at": (
                self.updated_at.isoformat() if self.updated_at else None
            ),
            "created_by": self.created_by,
            "updated_by": self.updated_by,
        }

    def __repr__(self) -> str:
        return (
            f"<KbConnector(id={self.id!r}, tenant={self.tenant_id!r}, "
            f"type={self.connector_type!r}, name={self.name!r})>"
        )


# =============================================================================
# Credential (encrypted) — 1:1 with KbConnector
# =============================================================================


class KbConnectorCredential(Base):
    """Encrypted credential blob for one connector instance.

    ``encrypted_payload`` is JSON sealed with the installation keyring for
    this row. Shape depends on ``credential_kind``:

    - ``api_key``: ``{"token"}``
    - ``oauth``: ``{"client_id", "client_secret", "access_token",
      "refresh_token", "token_type", "scope", "provider": {...}}``; the tokens
      are written by the authorization (Control Plane) and by each refresh
      (KB Connector Sync)
    - ``service_account``: ``{"json", "subject"}``
    - ``client_credentials``: ``{"client_id", "client_secret"}``
    - ``github_app``: ``{"app_id", "app_slug", "private_key",
      "installation_id"}``

    Any kind may carry ``identity_client`` (``{"client_id",
    "client_secret"}``), the OAuth client a Portal user signs in with to link
    their identity at the source, when the connector's own credential is not
    one.

    The authorization state lives beside the payload, in clear: ``status``,
    the access token's expiry, the refresh schedule and its lease, the
    failures and the account that authorized.

    Decryption is done at point-of-use only — either by the
    ``/v1/admin/kb-connectors/{id}/test-connection`` endpoint or by
    the Rust sync runtime when claiming a job. Never returned to
    the admin UI in plaintext.
    """

    __tablename__ = "kb_connector_credentials"

    id = Column(String(255), primary_key=True)

    connector_id = Column(
        String(255),
        ForeignKey("kb_connectors.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )

    credential_kind = Column(String(32), nullable=False)
    encrypted_payload = Column(Text, nullable=False)

    status = Column(
        String(32), nullable=False, default=CRED_STATUS_ACTIVE, server_default=CRED_STATUS_ACTIVE,
        comment=(
            "active; authorization_required (an OAuth client or GitHub App saved, not yet "
            "authorized); reauthorization_required (the source refused the refresh token); "
            "refresh_failing (refreshes fail and are retried)"
        ),
    )
    access_expires_at = Column(DateTime(timezone=True), nullable=True, comment="Expiry of the stored access token")
    next_refresh_at = Column(DateTime(timezone=True), nullable=True, comment="When the refresher next takes this row")
    refresh_failures = Column(Integer, nullable=False, default=0, server_default="0")
    last_refreshed_at = Column(DateTime(timezone=True), nullable=True)
    last_refresh_error = Column(Text, nullable=True, comment="Why the last refresh failed (the source's error, never a secret)")
    token_version = Column(
        Integer, nullable=False, default=0, server_default="0",
        comment="One more each time an authorization or a refresh reseals the payload",
    )
    connected_account = Column(String(512), nullable=True, comment="Who or what authorized, as the source names it")
    granted_scopes = Column(Text, nullable=True)
    refresh_lease_token = Column(UUID(as_uuid=False), nullable=True)
    refresh_lease_expires_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    connector = relationship("KbConnector", back_populates="credential")

    __table_args__ = (
        CheckConstraint(
            "credential_kind IN " + _in(ALLOWED_CRED_KINDS),
            name="ck_kb_connector_credentials_kind",
        ),
        CheckConstraint(
            "status IN " + _in(CREDENTIAL_STATUSES),
            name="ck_kb_connector_credentials_status",
        ),
        Index(
            "ix_kb_connector_credentials_refresh_due",
            "next_refresh_at",
            postgresql_where=text("credential_kind = 'oauth' AND next_refresh_at IS NOT NULL"),
        ),
    )

    def usable(self, now=None) -> bool:
        """A sync can use it: active, or refreshes failing while the access
        token it holds is still valid."""
        from datetime import datetime, timezone

        if self.status == CRED_STATUS_ACTIVE:
            return True
        if self.status == CRED_STATUS_REFRESH_FAILING:
            now = now or datetime.now(timezone.utc)
            expires = self.access_expires_at
            if expires is not None and expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            return expires is None or expires > now
        return False

    def state_dict(self) -> dict:
        """The authorization state an administrator sees (nothing sealed)."""

        def iso(value):
            return value.isoformat() if value else None

        return {
            "kind": self.credential_kind,
            "status": self.status,
            "access_expires_at": iso(self.access_expires_at),
            "next_refresh_at": iso(self.next_refresh_at),
            "refresh_failures": self.refresh_failures,
            "last_refreshed_at": iso(self.last_refreshed_at),
            "last_refresh_error": self.last_refresh_error,
            "connected_account": self.connected_account,
            "granted_scopes": self.granted_scopes,
        }

    def __repr__(self) -> str:
        return (
            f"<KbConnectorCredential(connector_id={self.connector_id!r}, "
            f"kind={self.credential_kind!r})>"
        )


# =============================================================================
# Checkpoint — 1:1 with KbConnector, runtime-owned
# =============================================================================


class KbConnectorCheckpoint(Base):
    """Incremental-sync cursor state.

    The Rust runtime writes here after each successful run with
    whatever cursor it needs to resume from (e.g.
    ``{"last_modified": "2026-05-23T10:00:00Z"}`` for Confluence,
    ``{"page_token": "..."}`` for Google Drive). Operators never
    touch this directly; a "force full re-sync" admin action
    clears the row.
    """

    __tablename__ = "kb_connector_checkpoints"

    connector_id = Column(
        String(255),
        ForeignKey("kb_connectors.id", ondelete="CASCADE"),
        primary_key=True,
    )
    cursor = Column(JSON, nullable=False, default=dict, server_default="{}")
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    connector = relationship("KbConnector", back_populates="checkpoint")

    def __repr__(self) -> str:
        return (
            f"<KbConnectorCheckpoint(connector_id={self.connector_id!r})>"
        )


# =============================================================================
# Run log — per-sync history
# =============================================================================


class KbConnectorRunLog(Base):
    """One row per sync run.

    Inserted at run start with ``status='running'``, updated on
    completion with the terminal status, counts, and any error
    message. Drives the admin UI's "last sync" status pill and the
    per-connector run-history view.
    """

    __tablename__ = "kb_connector_run_logs"

    id = Column(String(255), primary_key=True)

    connector_id = Column(
        String(255),
        ForeignKey("kb_connectors.id", ondelete="CASCADE"),
        nullable=False,
    )

    started_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    finished_at = Column(DateTime(timezone=True), nullable=True)

    status = Column(String(32), nullable=False)
    trigger = Column(String(32), nullable=False, default=RUN_TRIGGER_SCHEDULE, server_default="schedule")

    docs_seen = Column(Integer, nullable=False, default=0, server_default="0")
    docs_indexed = Column(Integer, nullable=False, default=0, server_default="0")
    docs_failed = Column(Integer, nullable=False, default=0, server_default="0")

    error_message = Column(Text, nullable=True)

    connector = relationship("KbConnector", back_populates="run_logs")

    __table_args__ = (
        CheckConstraint(
            "status IN ('success','failure','running','cancelled')",
            name="ck_kb_connector_run_logs_status",
        ),
        CheckConstraint(
            "trigger IN ('schedule','manual','initial')",
            name="ck_kb_connector_run_logs_trigger",
        ),
        Index(
            "ix_kb_connector_run_logs_connector_started",
            "connector_id",
            "started_at",
        ),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "connector_id": self.connector_id,
            "started_at": (
                self.started_at.isoformat() if self.started_at else None
            ),
            "finished_at": (
                self.finished_at.isoformat() if self.finished_at else None
            ),
            "status": self.status,
            "trigger": self.trigger,
            "docs_seen": self.docs_seen,
            "docs_indexed": self.docs_indexed,
            "docs_failed": self.docs_failed,
            "error_message": self.error_message,
        }

    def __repr__(self) -> str:
        return (
            f"<KbConnectorRunLog(id={self.id!r}, "
            f"connector_id={self.connector_id!r}, "
            f"status={self.status!r})>"
        )


# =============================================================================
# Permission re-read requests
# =============================================================================


class KbAclResyncRequest(Base):
    """A permission re-read asked for one document (or a whole connector).

    Written by the KB Connector Sync on a source event, by the Core Gateway
    when a live check could not be made, and by the Control Plane when an
    administrator asks; taken by the KB Connector Sync under a lease. A
    second request for the same document while one waits is the same row
    (``requested_at`` moves on).
    """

    __tablename__ = "kb_acl_resync_requests"

    # BIGSERIAL on Postgres; SQLite numbers only an INTEGER key by itself.
    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id = Column(String(255), ForeignKey("kb_connectors.id", ondelete="CASCADE"), nullable=False)
    source_doc_key = Column(
        String(512), nullable=False, default="", server_default="",
        comment="Source document id; '' for the whole connector",
    )
    reason = Column(String(32), nullable=False)
    requested_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    attempts = Column(Integer, nullable=False, default=0, server_default="0")
    last_error = Column(Text, nullable=True)
    lease_token = Column(UUID(as_uuid=False), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("connector_id", "source_doc_key", name="uq_kb_acl_resync_requests_doc"),
        CheckConstraint("reason IN " + _in(ACL_RESYNC_REASONS), name="ck_kb_acl_resync_requests_reason"),
        Index("ix_kb_acl_resync_requests_requested", "requested_at"),
        {"comment": "Permission re-reads waiting for the KB Connector Sync"},
    )


class KbSourceMembership(Base):
    """One person in one group principal of a connector's lists, as the
    source said at its last read (Jira: the people of a project's roles,
    through their groups, and of an issue security level).

    Written by the KB Connector Sync on each content run and each ACL pass:
    a connector's rows for a principal are replaced whole. Read by the Core
    Gateway: an asker whose principals include ``member`` is also ``principal``.
    The principal names its connector (``kbc:<connector id>:…``), so two
    sources that use the same names do not share members.
    """

    __tablename__ = "kb_source_memberships"

    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id = Column(
        String(255), ForeignKey("kb_connectors.id", ondelete="CASCADE"), primary_key=True,
    )
    principal = Column(String(512), primary_key=True, comment="The group principal the lists name")
    member = Column(String(512), primary_key=True, comment="A person principal in it")
    observed_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index("ix_kb_source_memberships_member", "tenant_id", "member"),
        {"comment": "Members of the group principals of connector lists, read from the source"},
    )


# =============================================================================
# Authorizations in flight
# =============================================================================


class KbOAuthState(Base):
    """One authorization in flight (single use, ten minutes).

    The key is the SHA-256 of the ``state`` value, which is never stored. The
    PKCE verifier is sealed with the keyring for this row. An administrator's
    authorization names the administrator; a Portal user's identity link
    names the end user. Completing it deletes the row.
    """

    __tablename__ = "kb_oauth_states"

    id = Column(String(64), primary_key=True, comment="SHA-256 hex of the state value")
    purpose = Column(String(32), nullable=False)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id = Column(String(255), ForeignKey("kb_connectors.id", ondelete="CASCADE"), nullable=False)
    admin_id = Column(String(255), nullable=True)
    admin_type = Column(String(32), nullable=True)
    end_user_id = Column(Integer, ForeignKey("end_users.id", ondelete="CASCADE"), nullable=True)
    redirect_uri = Column(String(2048), nullable=False)
    sealed_code_verifier = Column(Text, nullable=False, comment="Keyring envelope of the PKCE verifier")
    nonce = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint("purpose IN " + _in(OAUTH_PURPOSES), name="ck_kb_oauth_states_purpose"),
        CheckConstraint(
            "(purpose = 'connector_authorization' AND admin_id IS NOT NULL AND admin_type IS NOT NULL "
            "AND end_user_id IS NULL) OR (purpose = 'identity_link' AND end_user_id IS NOT NULL "
            "AND admin_id IS NULL AND admin_type IS NULL)",
            name="ck_kb_oauth_states_actor",
        ),
        Index("ix_kb_oauth_states_expires", "expires_at"),
        {"comment": "Knowledge-base OAuth authorizations in flight"},
    )

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Knowledge base: connector authorization, ACL freshness, a change log and embedding spaces.

* `kb_connector_credentials` takes the kinds `client_credentials` and
  `github_app` and keeps its authorization state beside the sealed payload:
  `status`, the access token's expiry, the refresh schedule and its lease,
  the failures, the account that authorized and the token version.
* `kb_oauth_states` holds an authorization in flight (an administrator
  connecting a connector, a Portal user linking an identity): the SHA-256 of
  the state, the sealed PKCE verifier, the actor, ten minutes.
* `kb_connectors` gets the content sync's lease token (the lease no longer
  rides on `updated_at`, which an edit writes), and the permission re-read:
  its interval (default an hour), its schedule, its lease, its outcome, and
  the sealed secret a source signs its permission events with.
  `kb_acl_resync_requests` queues a re-read for one document or a connector.
  `kb_source_memberships` holds who is in each group principal of a connector's lists.
* `kb_documents` gets `acl_version` (kept by a trigger: one more on every
  change of `acl`), `acl_indexed_version` (the version the vector store
  holds), `acl_observed_at` (an older observation never overwrites a newer
  one) and the uploader's renewable processing lease.
* `kb_collections.acl_enforcement`: `index`, or `source` for a live check
  against the source at retrieval.
* `kb_change_events`, written by triggers on documents, collections and
  their bindings, keys every cached retrieval to the changes it predates.
* `kb_embedding_spaces` records each vector collection of a tenant and the
  model of its vectors (one active, at most one building);
  `kb_reembed_items` tracks the documents a building space still needs.

No data is migrated.

Revision ID: fxb_kb_connector_auth_acl_spaces
Revises: fxb_ops_log_levels_revisions
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_kb_connector_auth_acl_spaces"
down_revision: Union[str, None] = "fxb_ops_log_levels_revisions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_UUID = postgresql.UUID(as_uuid=False)
_TS = sa.DateTime(timezone=True)

_CRED_KINDS = "('api_key','oauth','service_account','client_credentials','github_app')"
_CRED_KINDS_BEFORE = "('api_key','oauth','service_account')"

# The functions and triggers of the change log and of the ACL version (the
# models install the same; `app/database/models/kb_change_event.py`).
ACL_VERSION_FUNCTION = """
CREATE OR REPLACE FUNCTION kb_documents_acl_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.acl IS DISTINCT FROM OLD.acl THEN
        NEW.acl_version := OLD.acl_version + 1;
    ELSE
        NEW.acl_version := OLD.acl_version;
    END IF;
    RETURN NEW;
END
$$
"""

ACL_VERSION_TRIGGER = """
CREATE OR REPLACE TRIGGER kb_documents_acl_version BEFORE UPDATE ON kb_documents
FOR EACH ROW EXECUTE FUNCTION kb_documents_acl_version()
"""

DOCUMENT_CHANGE_FUNCTION = """
CREATE OR REPLACE FUNCTION kb_documents_change_log() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'ready' THEN
            INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
            VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (OLD.tenant_id, OLD.collection_id, OLD.id, 'deleted');
        RETURN NULL;
    END IF;
    IF NEW.collection_id IS DISTINCT FROM OLD.collection_id THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (OLD.tenant_id, OLD.collection_id, OLD.id, 'content'),
               (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
    ELSIF NEW.status = 'removed' AND OLD.status IS DISTINCT FROM 'removed' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'removed');
    ELSIF (NEW.status = 'ready') IS DISTINCT FROM (OLD.status = 'ready') THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'content');
    END IF;
    IF NEW.acl IS DISTINCT FROM OLD.acl
       OR NEW.acl_indexed_version IS DISTINCT FROM OLD.acl_indexed_version THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, document_id, kind)
        VALUES (NEW.tenant_id, NEW.collection_id, NEW.id, 'acl');
    END IF;
    RETURN NULL;
END
$$
"""

DOCUMENT_CHANGE_TRIGGER = """
CREATE OR REPLACE TRIGGER kb_documents_change_log AFTER INSERT OR UPDATE OR DELETE ON kb_documents
FOR EACH ROW EXECUTE FUNCTION kb_documents_change_log()
"""

COLLECTION_CHANGE_FUNCTION = """
CREATE OR REPLACE FUNCTION kb_collections_change_log() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, kind)
        VALUES (OLD.tenant_id, OLD.id, 'collection');
        RETURN NULL;
    END IF;
    IF (NEW.enabled, NEW.top_k, NEW.similarity_threshold, NEW.max_context_tokens,
        NEW.acl_enforcement, NEW.chunk_size_tokens, NEW.chunk_overlap_tokens,
        NEW.system_prompt_template)
       IS DISTINCT FROM
       (OLD.enabled, OLD.top_k, OLD.similarity_threshold, OLD.max_context_tokens,
        OLD.acl_enforcement, OLD.chunk_size_tokens, OLD.chunk_overlap_tokens,
        OLD.system_prompt_template) THEN
        INSERT INTO kb_change_events (tenant_id, collection_id, kind)
        VALUES (NEW.tenant_id, NEW.id, 'collection');
    END IF;
    RETURN NULL;
END
$$
"""

COLLECTION_CHANGE_TRIGGER = """
CREATE OR REPLACE TRIGGER kb_collections_change_log AFTER UPDATE OR DELETE ON kb_collections
FOR EACH ROW EXECUTE FUNCTION kb_collections_change_log()
"""

BINDING_CHANGE_FUNCTION = """
CREATE OR REPLACE FUNCTION kb_collection_bindings_change_log() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    changed_collection varchar;
BEGIN
    IF TG_OP = 'DELETE' THEN
        changed_collection := OLD.kb_collection_id;
    ELSE
        changed_collection := NEW.kb_collection_id;
    END IF;
    -- A binding deleted with its collection finds no collection row: the
    -- collection's own trigger has recorded the change.
    INSERT INTO kb_change_events (tenant_id, collection_id, kind)
    SELECT c.tenant_id, c.id, 'collection' FROM kb_collections c WHERE c.id = changed_collection;
    RETURN NULL;
END
$$
"""

BINDING_CHANGE_TRIGGER = """
CREATE OR REPLACE TRIGGER kb_collection_bindings_change_log AFTER INSERT OR DELETE ON resource_group_kb_collections
FOR EACH ROW EXECUTE FUNCTION kb_collection_bindings_change_log()
"""

_TRIGGERS = (
    ("kb_documents", ACL_VERSION_FUNCTION, ACL_VERSION_TRIGGER),
    ("kb_documents", DOCUMENT_CHANGE_FUNCTION, DOCUMENT_CHANGE_TRIGGER),
    ("kb_collections", COLLECTION_CHANGE_FUNCTION, COLLECTION_CHANGE_TRIGGER),
    ("resource_group_kb_collections", BINDING_CHANGE_FUNCTION, BINDING_CHANGE_TRIGGER),
)


def upgrade() -> None:
    # ── Credentials ─────────────────────────────────────────────────────
    op.drop_constraint("ck_kb_connector_credentials_kind", "kb_connector_credentials", type_="check")
    op.create_check_constraint(
        "ck_kb_connector_credentials_kind", "kb_connector_credentials", f"credential_kind IN {_CRED_KINDS}"
    )
    cred = "kb_connector_credentials"
    op.add_column(cred, sa.Column(
        "status", sa.String(length=32), server_default="active", nullable=False,
        comment=(
            "active; authorization_required (an OAuth client or GitHub App saved, not yet "
            "authorized); reauthorization_required (the source refused the refresh token); "
            "refresh_failing (refreshes fail and are retried)"
        ),
    ))
    op.add_column(cred, sa.Column("access_expires_at", _TS, nullable=True, comment="Expiry of the stored access token"))
    op.add_column(cred, sa.Column("next_refresh_at", _TS, nullable=True, comment="When the refresher next takes this row"))
    op.add_column(cred, sa.Column("refresh_failures", sa.Integer(), server_default="0", nullable=False))
    op.add_column(cred, sa.Column("last_refreshed_at", _TS, nullable=True))
    op.add_column(cred, sa.Column(
        "last_refresh_error", sa.Text(), nullable=True,
        comment="Why the last refresh failed (the source's error, never a secret)",
    ))
    op.add_column(cred, sa.Column(
        "token_version", sa.Integer(), server_default="0", nullable=False,
        comment="One more each time an authorization or a refresh reseals the payload",
    ))
    op.add_column(cred, sa.Column(
        "connected_account", sa.String(length=512), nullable=True,
        comment="Who or what authorized, as the source names it",
    ))
    op.add_column(cred, sa.Column("granted_scopes", sa.Text(), nullable=True))
    op.add_column(cred, sa.Column("refresh_lease_token", _UUID, nullable=True))
    op.add_column(cred, sa.Column("refresh_lease_expires_at", _TS, nullable=True))
    op.create_check_constraint(
        "ck_kb_connector_credentials_status", cred,
        "status IN ('active','authorization_required','reauthorization_required','refresh_failing')",
    )
    op.create_index(
        "ix_kb_connector_credentials_refresh_due", cred, ["next_refresh_at"],
        postgresql_where=sa.text("credential_kind = 'oauth' AND next_refresh_at IS NOT NULL"),
    )

    # ── Connectors ──────────────────────────────────────────────────────
    con = "kb_connectors"
    op.add_column(con, sa.Column("sync_lease_token", _UUID, nullable=True))
    op.add_column(con, sa.Column("sync_lease_expires_at", _TS, nullable=True))
    op.add_column(con, sa.Column(
        "acl_sync_interval_seconds", sa.Integer(), server_default="3600", nullable=False,
        comment="Seconds between two reads of every document's permissions from the source (300-86400)",
    ))
    op.add_column(con, sa.Column(
        "next_acl_sync_at", _TS, nullable=True,
        comment="When the next permission re-read is due; NULL for a type that has no permissions to read",
    ))
    op.add_column(con, sa.Column("acl_lease_token", _UUID, nullable=True))
    op.add_column(con, sa.Column("acl_lease_expires_at", _TS, nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_started_at", _TS, nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_finished_at", _TS, nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_status", sa.String(length=32), nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_error", sa.Text(), nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_docs_checked", sa.Integer(), nullable=True))
    op.add_column(con, sa.Column("last_acl_sync_docs_changed", sa.Integer(), nullable=True))
    op.add_column(con, sa.Column(
        "memberships_observed_at", _TS, nullable=True,
        comment="When the group memberships held for the connector were read (database clock)",
    ))
    op.add_column(con, sa.Column(
        "acl_access_gaps", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
        server_default=sa.text("'[]'"),
        comment="The permission reads the source refused at the last pass (each with the OAuth "
        "scopes it needs); empty after a pass that completed with every read",
    ))
    op.add_column(con, sa.Column(
        "sealed_event_secret", sa.Text(), nullable=True,
        comment="Keyring envelope of the secret the source signs its permission events with",
    ))
    op.create_check_constraint(
        "ck_kb_connectors_acl_sync_status", con,
        "last_acl_sync_status IS NULL OR last_acl_sync_status IN ('success','failure','running','incomplete')",
    )
    op.create_check_constraint(
        "ck_kb_connectors_acl_sync_interval", con, "acl_sync_interval_seconds BETWEEN 300 AND 86400",
    )
    op.create_index(
        "ix_kb_connectors_acl_due", con, ["enabled", "next_acl_sync_at"], postgresql_where="enabled",
    )

    # ── Collections and documents ───────────────────────────────────────
    op.add_column("kb_collections", sa.Column(
        "acl_enforcement", sa.String(length=16), server_default="index", nullable=False,
        comment=(
            "How a connector document's access list is enforced at retrieval: 'index' (the vector "
            "store's filter, then the database's current list) or 'source' (also checked live "
            "against the source system for every result; a failed check withholds the result)"
        ),
    ))
    op.create_check_constraint(
        "ck_kb_collections_acl_enforcement", "kb_collections", "acl_enforcement IN ('index','source')",
    )
    doc = "kb_documents"
    op.add_column(doc, sa.Column(
        "acl_version", sa.BigInteger(), server_default="0", nullable=False,
        comment="Version of acl; a trigger adds one on every change of acl",
    ))
    op.add_column(doc, sa.Column(
        "acl_indexed_version", sa.BigInteger(), server_default="0", nullable=False,
        comment="Version of acl the vector store's payload holds",
    ))
    op.add_column(doc, sa.Column(
        "acl_observed_at", _TS, nullable=True,
        comment="When acl was read from the source; an older observation never overwrites it",
    ))
    op.add_column(doc, sa.Column(
        "processing_lease_expires_at", _TS, nullable=True,
        comment="Until when the KB Uploader's claim of a processing document holds; renewed while it works",
    ))
    op.create_index(
        "ix_kbd_acl_unindexed", doc, ["tenant_id", "updated_at"],
        postgresql_where=sa.text("status = 'ready' AND acl_indexed_version < acl_version"),
    )

    # ── New tables ──────────────────────────────────────────────────────
    op.create_table(
        "kb_acl_resync_requests",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("connector_id", sa.String(length=255), nullable=False),
        sa.Column(
            "source_doc_key", sa.String(length=512), server_default="", nullable=False,
            comment="Source document id; '' for the whole connector",
        ),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column("requested_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("lease_token", _UUID, nullable=True),
        sa.Column("lease_expires_at", _TS, nullable=True),
        sa.CheckConstraint("reason IN ('event','admin','query_check')", name="ck_kb_acl_resync_requests_reason"),
        sa.ForeignKeyConstraint(["connector_id"], ["kb_connectors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("connector_id", "source_doc_key", name="uq_kb_acl_resync_requests_doc"),
        comment="Permission re-reads waiting for the KB Connector Sync",
    )
    op.create_index("ix_kb_acl_resync_requests_requested", "kb_acl_resync_requests", ["requested_at"])

    op.create_table(
        "kb_source_memberships",
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("connector_id", sa.String(length=255), nullable=False),
        sa.Column("principal", sa.String(length=512), nullable=False,
                  comment="The group principal the lists name"),
        sa.Column("member", sa.String(length=512), nullable=False, comment="A person principal in it"),
        sa.Column("observed_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["connector_id"], ["kb_connectors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("connector_id", "principal", "member"),
        comment="Members of the group principals of connector lists, read from the source",
    )
    op.create_index("ix_kb_source_memberships_member", "kb_source_memberships", ["tenant_id", "member"])

    op.create_table(
        "kb_oauth_states",
        sa.Column("id", sa.String(length=64), nullable=False, comment="SHA-256 hex of the state value"),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("connector_id", sa.String(length=255), nullable=False),
        sa.Column("admin_id", sa.String(length=255), nullable=True),
        sa.Column("admin_type", sa.String(length=32), nullable=True),
        sa.Column("end_user_id", sa.Integer(), nullable=True),
        sa.Column("redirect_uri", sa.String(length=2048), nullable=False),
        sa.Column("sealed_code_verifier", sa.Text(), nullable=False, comment="Keyring envelope of the PKCE verifier"),
        sa.Column("nonce", sa.String(length=128), nullable=True),
        sa.Column("created_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", _TS, nullable=False),
        sa.CheckConstraint(
            "purpose IN ('connector_authorization','identity_link')", name="ck_kb_oauth_states_purpose",
        ),
        sa.CheckConstraint(
            "(purpose = 'connector_authorization' AND admin_id IS NOT NULL AND admin_type IS NOT NULL "
            "AND end_user_id IS NULL) OR (purpose = 'identity_link' AND end_user_id IS NOT NULL "
            "AND admin_id IS NULL AND admin_type IS NULL)",
            name="ck_kb_oauth_states_actor",
        ),
        sa.ForeignKeyConstraint(["connector_id"], ["kb_connectors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["end_user_id"], ["end_users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Knowledge-base OAuth authorizations in flight",
    )
    op.create_index("ix_kb_oauth_states_expires", "kb_oauth_states", ["expires_at"])

    op.create_table(
        "kb_embedding_spaces",
        sa.Column("id", sa.String(length=64), nullable=False, comment="'kbspace-' + ULID"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column(
            "generation", sa.Integer(), nullable=False,
            comment="1 for a tenant's first space, then one more per re-embedding",
        ),
        sa.Column(
            "qdrant_collection", sa.String(length=255), nullable=False,
            comment="Vector collection: brutor_kb_<tenant>_g<generation>",
        ),
        sa.Column(
            "embedding_model_id", sa.String(length=255), nullable=True,
            comment="Catalog row of the model the vectors were made with (NULL once that row is deleted)",
        ),
        sa.Column(
            "model_name", sa.String(length=255), nullable=False,
            comment="Model name the vectors were made with; retrieval embeds the question with it",
        ),
        sa.Column("dimension", sa.Integer(), nullable=True, comment="Vector length; set by the first vector written"),
        sa.Column("distance", sa.String(length=16), server_default="cosine", nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False, comment="building, active, retired, cancelled or failed"),
        sa.Column(
            "documents_total", sa.Integer(), server_default="0", nullable=False,
            comment="Documents queued when the space started building",
        ),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("created_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=True),
        sa.Column("activated_at", _TS, nullable=True),
        sa.Column("retired_at", _TS, nullable=True),
        sa.Column(
            "vectors_dropped_at", _TS, nullable=True,
            comment="When the vector collection of a retired, cancelled or failed space was dropped",
        ),
        sa.CheckConstraint(
            "state IN ('building','active','retired','cancelled','failed')", name="ck_kb_embedding_spaces_state",
        ),
        sa.CheckConstraint("generation >= 1", name="ck_kb_embedding_spaces_generation"),
        sa.CheckConstraint(
            "qdrant_collection = 'brutor_kb_' || tenant_id || '_g' || generation",
            name="ck_kb_embedding_spaces_collection",
        ),
        sa.ForeignKeyConstraint(["embedding_model_id"], ["llm_model.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("qdrant_collection"),
        comment="Vector collections of a tenant's Knowledge Base and the embedding model of each",
    )
    op.create_index(
        "uq_kb_embedding_spaces_generation", "kb_embedding_spaces", ["tenant_id", "generation"], unique=True,
    )
    op.create_index(
        "uq_kb_embedding_spaces_active", "kb_embedding_spaces", ["tenant_id"], unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_index(
        "uq_kb_embedding_spaces_building", "kb_embedding_spaces", ["tenant_id"], unique=True,
        postgresql_where=sa.text("state = 'building'"),
    )

    op.create_table(
        "kb_reembed_items",
        sa.Column("space_id", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.String(length=255), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "document_updated_at", _TS, nullable=True,
            comment="The document's updated_at the vectors were made from",
        ),
        sa.Column("lease_token", _UUID, nullable=True),
        sa.Column("lease_expires_at", _TS, nullable=True),
        sa.Column("updated_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("status IN ('pending','done','skipped','failed')", name="ck_kb_reembed_items_status"),
        sa.ForeignKeyConstraint(["document_id"], ["kb_documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["space_id"], ["kb_embedding_spaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("space_id", "document_id", name="pk_kb_reembed_items"),
        comment="Documents a building embedding space still needs, and the ones it has",
    )
    op.create_index("ix_kb_reembed_items_space_status", "kb_reembed_items", ["space_id", "status"])
    op.create_index("ix_kb_reembed_items_document", "kb_reembed_items", ["document_id"])

    op.create_table(
        "kb_change_events",
        sa.Column("seq", sa.BigInteger(), autoincrement=True, nullable=False, comment="Order of the change"),
        sa.Column(
            "tenant_id", sa.String(length=255), nullable=False,
            comment="Tenant of the collection (no key: the log outlives a deleted tenant until pruned)",
        ),
        sa.Column(
            "collection_id", sa.String(length=255), nullable=False,
            comment="Collection whose cached retrievals the change makes stale",
        ),
        sa.Column(
            "document_id", sa.String(length=255), nullable=True,
            comment="Document that changed; NULL for a collection change",
        ),
        sa.Column(
            "kind", sa.String(length=16), nullable=False,
            comment="content, acl, removed, deleted (a document) or collection (settings or bindings)",
        ),
        sa.Column("created_at", _TS, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "kind IN ('content','acl','removed','deleted','collection')", name="ck_kb_change_events_kind",
        ),
        sa.PrimaryKeyConstraint("seq"),
        comment="Append-only log of changes that make cached KB retrievals stale; written by triggers",
    )
    op.create_index("ix_kb_change_events_collection_seq", "kb_change_events", ["collection_id", "seq"])

    for _table, function, trigger in _TRIGGERS:
        op.execute(function)
        op.execute(trigger)


def downgrade() -> None:
    for table, _function, _trigger in reversed(_TRIGGERS):
        name = _trigger.split("TRIGGER", 1)[1].split()[0]
        op.execute(f"DROP TRIGGER IF EXISTS {name} ON {table}")
    for name in ("kb_collection_bindings_change_log", "kb_collections_change_log",
                 "kb_documents_change_log", "kb_documents_acl_version"):
        op.execute(f"DROP FUNCTION IF EXISTS {name}()")

    op.drop_index("ix_kb_change_events_collection_seq", table_name="kb_change_events")
    op.drop_table("kb_change_events")
    op.drop_index("ix_kb_reembed_items_document", table_name="kb_reembed_items")
    op.drop_index("ix_kb_reembed_items_space_status", table_name="kb_reembed_items")
    op.drop_table("kb_reembed_items")
    for index in ("uq_kb_embedding_spaces_building", "uq_kb_embedding_spaces_active",
                  "uq_kb_embedding_spaces_generation"):
        op.drop_index(index, table_name="kb_embedding_spaces")
    op.drop_table("kb_embedding_spaces")
    op.drop_index("ix_kb_oauth_states_expires", table_name="kb_oauth_states")
    op.drop_table("kb_oauth_states")
    op.drop_index("ix_kb_source_memberships_member", table_name="kb_source_memberships")
    op.drop_table("kb_source_memberships")
    op.drop_index("ix_kb_acl_resync_requests_requested", table_name="kb_acl_resync_requests")
    op.drop_table("kb_acl_resync_requests")

    op.drop_index("ix_kbd_acl_unindexed", table_name="kb_documents")
    for column in ("processing_lease_expires_at", "acl_observed_at", "acl_indexed_version", "acl_version"):
        op.drop_column("kb_documents", column)
    op.drop_constraint("ck_kb_collections_acl_enforcement", "kb_collections", type_="check")
    op.drop_column("kb_collections", "acl_enforcement")

    op.drop_index("ix_kb_connectors_acl_due", table_name="kb_connectors")
    op.drop_constraint("ck_kb_connectors_acl_sync_interval", "kb_connectors", type_="check")
    op.drop_constraint("ck_kb_connectors_acl_sync_status", "kb_connectors", type_="check")
    for column in ("acl_access_gaps", "memberships_observed_at", "sealed_event_secret", "last_acl_sync_docs_changed", "last_acl_sync_docs_checked",
                   "last_acl_sync_error", "last_acl_sync_status", "last_acl_sync_finished_at",
                   "last_acl_sync_started_at", "acl_lease_expires_at", "acl_lease_token",
                   "next_acl_sync_at", "acl_sync_interval_seconds", "sync_lease_expires_at",
                   "sync_lease_token"):
        op.drop_column("kb_connectors", column)

    op.drop_index("ix_kb_connector_credentials_refresh_due", table_name="kb_connector_credentials")
    op.drop_constraint("ck_kb_connector_credentials_status", "kb_connector_credentials", type_="check")
    for column in ("refresh_lease_expires_at", "refresh_lease_token", "granted_scopes", "connected_account",
                   "token_version", "last_refresh_error", "last_refreshed_at", "refresh_failures",
                   "next_refresh_at", "access_expires_at", "status"):
        op.drop_column("kb_connector_credentials", column)
    # A credential of a kind the older schema does not know cannot stay.
    op.execute(f"DELETE FROM kb_connector_credentials WHERE credential_kind NOT IN {_CRED_KINDS_BEFORE}")
    op.drop_constraint("ck_kb_connector_credentials_kind", "kb_connector_credentials", type_="check")
    op.create_check_constraint(
        "ck_kb_connector_credentials_kind", "kb_connector_credentials", f"credential_kind IN {_CRED_KINDS_BEFORE}"
    )

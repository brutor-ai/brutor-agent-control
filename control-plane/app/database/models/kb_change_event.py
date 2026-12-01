# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Knowledge Base change log.

One row for every change that makes a cached retrieval of a collection
stale: a document becoming searchable or leaving that state, a change of its
access list or of the access list the vector store holds, its removal at the
source, its deletion, and a change of a collection's retrieval settings or
of its resource-group bindings.

The rows are written by triggers, in the transaction of the change, so no
writer (the Control Plane, the KB Uploader, the KB Connector Sync) can
forget one and no two writers share a row lock. A reader keys a cached
retrieval on the newest `seq` of each collection it searched: a result
computed before a change is stored under a key nobody reads again, on every
replica at once. The KB Uploader prunes rows older than a day, keeping the
newest of each collection that still exists.

A document's access-list version (`kb_documents.acl_version`) is kept by a
trigger too: every change of `acl` adds one, whatever the writer sent.
"""

from sqlalchemy import BigInteger, CheckConstraint, Column, DateTime, DDL, Index, Integer, String, event
from sqlalchemy.sql import func

from app.database import Base

CHANGE_KINDS = ("content", "acl", "removed", "deleted", "collection")


class KbChangeEvent(Base):
    """One change that makes a collection's cached retrievals stale."""

    __tablename__ = "kb_change_events"

    # BIGSERIAL on Postgres; SQLite numbers only an INTEGER key by itself.
    seq = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True,
                 comment="Order of the change")
    tenant_id = Column(String(255), nullable=False, comment="Tenant of the collection (no key: the log outlives a deleted tenant until pruned)")
    collection_id = Column(String(255), nullable=False, comment="Collection whose cached retrievals the change makes stale")
    document_id = Column(String(255), nullable=True, comment="Document that changed; NULL for a collection change")
    kind = Column(
        String(16), nullable=False,
        comment="content, acl, removed, deleted (a document) or collection (settings or bindings)",
    )
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        CheckConstraint(
            "kind IN (" + ",".join(f"'{k}'" for k in CHANGE_KINDS) + ")",
            name="ck_kb_change_events_kind",
        ),
        Index("ix_kb_change_events_collection_seq", "collection_id", "seq"),
        {"comment": "Append-only log of changes that make cached KB retrievals stale; written by triggers"},
    )


# ---------------------------------------------------------------------------
# Triggers. The revision creates the same functions and triggers;
# tests/test_alembic_head_is_the_models_schema.py holds the two equal.
# ---------------------------------------------------------------------------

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

# (table the trigger is on, function DDL, trigger DDL), in creation order.
TRIGGERS = (
    ("kb_documents", ACL_VERSION_FUNCTION, ACL_VERSION_TRIGGER),
    ("kb_documents", DOCUMENT_CHANGE_FUNCTION, DOCUMENT_CHANGE_TRIGGER),
    ("kb_collections", COLLECTION_CHANGE_FUNCTION, COLLECTION_CHANGE_TRIGGER),
    ("resource_group_kb_collections", BINDING_CHANGE_FUNCTION, BINDING_CHANGE_TRIGGER),
)


def _install_triggers() -> None:
    """`create_all` builds the triggers once every table they read exists:
    after the change log, after the tables they are on."""

    def create(target, connection, **_):
        if connection.dialect.name != "postgresql":
            return
        present = lambda name: connection.exec_driver_sql(  # noqa: E731
            "SELECT to_regclass(%(name)s) IS NOT NULL", {"name": name}
        ).scalar()
        if not present("kb_change_events"):
            return
        for table_name, function, trigger in TRIGGERS:
            if present(table_name):
                connection.execute(DDL(function))
                connection.execute(DDL(trigger))

    # `after_create` of the metadata runs once all tables exist, so the
    # order of model imports does not matter.
    event.listen(Base.metadata, "after_create", create)


_install_triggers()

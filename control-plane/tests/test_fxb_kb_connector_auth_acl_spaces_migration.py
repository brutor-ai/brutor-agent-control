# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The knowledge-base schema for connector authorization, ACL freshness,
change tracking and embedding spaces.

* A connector credential carries its authorization state outside the sealed
  payload (status, expiry, refresh schedule, lease), and a web crawler needs
  no credential row.
* A document's access list has a version the database keeps: every change of
  `acl` bumps it, and the version the vector store holds is recorded beside it.
* Every change that makes a cached retrieval stale writes a row of the change
  log in the same transaction: a document becoming or leaving `ready`, an ACL
  change, a removal, a delete, a collection setting or binding change.
* A tenant has at most one active and at most one building embedding space.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema (triggers included); the Postgres-gated class
applies the revision, its downgrade and the revision again on a fresh
database and probes each rule.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_kb_connector_auth_acl_spaces"
PREVIOUS = "fxb_ops_log_levels_revisions"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_contract(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_the_chain_stays_linear_after_it(self):
        after = [
            p for p in VERSIONS.glob("*.py")
            if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()
        ]
        # One chain: at most one revision follows it (tests/test_alembic_single_head.py
        # holds the one head).
        assert len(after) <= 1, after

    def test_its_downgrade_drops_what_it_creates(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for table in ("kb_embedding_spaces", "kb_reembed_items", "kb_change_events",
                      "kb_acl_resync_requests", "kb_oauth_states", "kb_source_memberships"):
            assert f'"{table}"' in up and f'"{table}"' in down, table
        assert "DROP TRIGGER" in down and "DROP FUNCTION" in down


class TestModels:
    def test_the_new_tables_are_models(self):
        import app.database.models  # noqa: F401  (every model registered, whatever ran before)
        from app.database import Base

        for table in ("kb_embedding_spaces", "kb_reembed_items", "kb_change_events",
                      "kb_acl_resync_requests", "kb_oauth_states", "kb_source_memberships"):
            assert table in Base.metadata.tables, table

    def test_the_credential_states_are_the_contract(self):
        from app.database.models.kb_connector import CREDENTIAL_STATUSES, ALLOWED_CRED_KINDS

        assert CREDENTIAL_STATUSES == (
            "active", "authorization_required", "reauthorization_required", "refresh_failing",
        )
        assert ALLOWED_CRED_KINDS == (
            "api_key", "oauth", "service_account", "client_credentials", "github_app",
        )


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("kb_auth_acl_spaces"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO kb_collections (id, tenant_id, name, enabled, top_k, similarity_threshold, "
                "max_context_tokens, version) VALUES ('c1','t1','c1',true,5,0.5,2000,'1.0'), "
                "('c2','t1','c2',true,5,0.5,2000,'1.0')"
            ))
            c.execute(text(
                "INSERT INTO kb_connectors (id, tenant_id, name, connector_type, collection_id) "
                "VALUES ('k1','t1','k1','confluence','c1')"
            ))
        yield engine
        engine.dispose()


def _events(c, collection_id: str):
    from sqlalchemy import text

    return [
        tuple(r) for r in c.execute(
            text("SELECT document_id, kind FROM kb_change_events WHERE collection_id = :c ORDER BY seq"),
            {"c": collection_id},
        )
    ]


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def _doc(self, c, doc_id: str, status: str = "pending", collection: str = "c1", acl: str = "null"):
        from sqlalchemy import text

        c.execute(text(
            "INSERT INTO kb_documents (id, collection_id, tenant_id, name, filename, content_type, "
            "status, source, acl, connector_doc_key) VALUES (:id, :c, 't1', :id, :id, 'text/plain', "
            ":s, 'connector', CAST(:acl AS jsonb), :key)"
        ), {"id": doc_id, "c": collection, "s": status, "acl": acl, "key": f"k1::{doc_id}"})

    def test_an_acl_change_bumps_the_version_and_nothing_else_does(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            self._doc(c, "d-acl", acl='["public"]')
            version = lambda: c.execute(text("SELECT acl_version FROM kb_documents WHERE id='d-acl'")).scalar()  # noqa: E731
            assert version() == 0
            c.execute(text("UPDATE kb_documents SET name = 'renamed' WHERE id='d-acl'"))
            assert version() == 0
            c.execute(text("UPDATE kb_documents SET acl = '[\"user:a\"]' WHERE id='d-acl'"))
            assert version() == 1
            c.execute(text("UPDATE kb_documents SET acl = '[\"user:a\"]' WHERE id='d-acl'"))
            assert version() == 1
            # A writer cannot set the version itself past the rule.
            c.execute(text("UPDATE kb_documents SET acl = '[\"user:b\"]', acl_version = 0 WHERE id='d-acl'"))
            assert version() == 2
            tx.rollback()

    def test_the_change_log_records_what_makes_a_retrieval_stale(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            self._doc(c, "d1")
            assert _events(c, "c1") == []  # pending: nothing searchable changed
            c.execute(text("UPDATE kb_documents SET status='processing' WHERE id='d1'"))
            assert _events(c, "c1") == []
            c.execute(text("UPDATE kb_documents SET status='ready' WHERE id='d1'"))
            assert _events(c, "c1") == [("d1", "content")]
            c.execute(text("UPDATE kb_documents SET acl='[\"user:x\"]' WHERE id='d1'"))
            assert _events(c, "c1")[-1] == ("d1", "acl")
            c.execute(text("UPDATE kb_documents SET acl_indexed_version = acl_version WHERE id='d1'"))
            assert _events(c, "c1")[-1] == ("d1", "acl")
            c.execute(text("UPDATE kb_documents SET collection_id='c2' WHERE id='d1'"))
            assert _events(c, "c1")[-1] == ("d1", "content")
            assert _events(c, "c2")[-1] == ("d1", "content")
            c.execute(text("UPDATE kb_documents SET status='removed' WHERE id='d1'"))
            assert _events(c, "c2")[-1] == ("d1", "removed")
            c.execute(text("DELETE FROM kb_documents WHERE id='d1'"))
            assert _events(c, "c2")[-1] == ("d1", "deleted")
            tx.rollback()

    def test_a_retrieval_setting_or_a_binding_of_a_collection_is_a_change(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text("UPDATE kb_collections SET description='x' WHERE id='c1'"))
            assert _events(c, "c1") == []
            c.execute(text("UPDATE kb_collections SET top_k=7 WHERE id='c1'"))
            assert _events(c, "c1") == [(None, "collection")]
            c.execute(text("UPDATE kb_collections SET acl_enforcement='source' WHERE id='c1'"))
            assert len(_events(c, "c1")) == 2
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, inherit_from_parent, "
                "is_active, is_system, group_type) VALUES ('g1','t1','g1',0,true,true,false,'CUSTOM')"
            ))
            c.execute(text("INSERT INTO resource_group_kb_collections VALUES ('g1','c1')"))
            assert len(_events(c, "c1")) == 3
            c.execute(text("DELETE FROM resource_group_kb_collections WHERE kb_collection_id='c1'"))
            assert len(_events(c, "c1")) == 4
            c.execute(text("DELETE FROM kb_collections WHERE id='c2'"))
            assert _events(c, "c2")[-1] == (None, "collection")
            tx.rollback()

    def test_one_active_and_one_building_space_per_tenant(self, engine):
        insert = (
            "INSERT INTO kb_embedding_spaces (id, tenant_id, generation, qdrant_collection, model_name, state) "
            "VALUES (:id, 't1', :g, :q, 'm', :s)"
        )
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(insert), {"id": "s1", "g": 1, "q": "brutor_kb_t1_g1", "s": "active"})
            c.execute(text(insert), {"id": "s2", "g": 2, "q": "brutor_kb_t1_g2", "s": "building"})
            c.execute(text(insert), {"id": "s3", "g": 3, "q": "brutor_kb_t1_g3", "s": "retired"})
            for row in (
                {"id": "s4", "g": 4, "q": "brutor_kb_t1_g4", "s": "active"},
                {"id": "s5", "g": 5, "q": "brutor_kb_t1_g5", "s": "building"},
                {"id": "s6", "g": 1, "q": "brutor_kb_t1_g1x", "s": "retired"},
                {"id": "s7", "g": 7, "q": "brutor_kb_t1_g7", "s": "unknown"},
            ):
                nested = c.begin_nested()
                with pytest.raises(IntegrityError):
                    c.execute(text(insert), row)
                nested.rollback()
            tx.rollback()

    def test_the_collection_name_is_the_tenant_and_generation(self, engine):
        insert = (
            "INSERT INTO kb_embedding_spaces (id, tenant_id, generation, qdrant_collection, model_name, state) "
            "VALUES ('sx', 't1', 9, :q, 'm', 'retired')"
        )
        assert self._refused(engine, insert, q="brutor_kb_t2_g9")
        assert not self._refused(engine, insert, q="brutor_kb_t1_g9")

    def test_a_credential_kind_status_and_the_acl_interval_are_checked(self, engine):
        cred = (
            "INSERT INTO kb_connector_credentials (id, connector_id, credential_kind, encrypted_payload, status) "
            "VALUES ('cr1','k1',:k,'x',:s)"
        )
        assert not self._refused(engine, cred, k="github_app", s="authorization_required")
        assert not self._refused(engine, cred, k="client_credentials", s="active")
        assert self._refused(engine, cred, k="none", s="active")
        assert self._refused(engine, cred, k="oauth", s="expired")
        interval = "UPDATE kb_connectors SET acl_sync_interval_seconds = :v WHERE id='k1'"
        assert self._refused(engine, interval, v=299)
        assert self._refused(engine, interval, v=86401)
        assert not self._refused(engine, interval, v=300)

    def test_an_oauth_state_names_its_actor(self, engine):
        insert = (
            "INSERT INTO kb_oauth_states (id, purpose, tenant_id, connector_id, admin_id, admin_type, "
            "end_user_id, redirect_uri, sealed_code_verifier, expires_at) VALUES "
            "(:id, :p, 't1', 'k1', :a, :at, NULL, 'https://admin.example/cb', 'x', now() + interval '10 minutes')"
        )
        assert not self._refused(engine, insert, id="s" * 64, p="connector_authorization", a="7", at="tenant_admin")
        assert self._refused(engine, insert, id="t" * 64, p="connector_authorization", a=None, at=None)
        assert self._refused(engine, insert, id="u" * 64, p="identity_link", a="7", at="tenant_admin")

    def test_a_membership_is_one_row_per_group_and_person_and_goes_with_its_connector(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        insert = (
            "INSERT INTO kb_source_memberships (tenant_id, connector_id, principal, member) "
            "VALUES ('t1', 'k1', :p, :m)"
        )
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(insert), {"p": "kbc:k1:jira:project:ENG", "m": "jira:user:ann"})
            c.execute(text(insert), {"p": "kbc:k1:jira:project:ENG", "m": "jira:user:bob"})
            nested = c.begin_nested()
            with pytest.raises(IntegrityError):
                c.execute(text(insert), {"p": "kbc:k1:jira:project:ENG", "m": "jira:user:ann"})
            nested.rollback()
            c.execute(text("UPDATE kb_connectors SET memberships_observed_at = now() WHERE id = 'k1'"))
            c.execute(text("DELETE FROM kb_connectors WHERE id = 'k1'"))
            left = c.execute(text("SELECT count(*) FROM kb_source_memberships")).scalar()
            tx.rollback()
        assert left == 0

    def test_one_resync_request_per_connector_and_document(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        insert = (
            "INSERT INTO kb_acl_resync_requests (tenant_id, connector_id, source_doc_key, reason) "
            "VALUES ('t1','k1',:d,'event')"
        )
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(insert), {"d": ""})
            c.execute(text(insert), {"d": "page-1"})
            nested = c.begin_nested()
            with pytest.raises(IntegrityError):
                c.execute(text(insert), {"d": "page-1"})
            nested.rollback()
            tx.rollback()

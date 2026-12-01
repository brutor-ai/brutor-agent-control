# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A data-subject erasure reaches the person's A2A tasks: every task the Core
Gateway recorded with the person as its caller (their gateway user, their
identity-provider subject, the person an agent acted for, or one of their
personal API keys) is deleted, with its push-notification settings; a dry
run counts them and deletes nothing; another person's tasks stay.
"""

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.database.models  # noqa: F401
from app.api.v1.models.admin.data_erasure import DataErasureRequest
from app.database import Base
from app.database.models.a2a_task import A2aPushNotificationConfig, A2aTask
from app.database.models.api_key import APIKey
from app.database.models.end_user import EndUser
from app.database.models.tenant import Tenant
from app.services import personal_data_registry as registry
from app.services.data_erasure import erase


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    for tid in ("t1", "t2"):
        s.add(Tenant(id=tid, name=tid, display_name=tid, primary_contact_email=f"a@{tid}.example"))
    s.flush()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def _task(db, task_id, tenant="t1", **caller):
    db.add(A2aTask(id=task_id, tenant_id=tenant, state="TASK_STATE_COMPLETED",
                   task_json={"id": task_id, "history": [{"parts": [{"text": "my account number is 42"}]}]},
                   **caller))
    db.flush()


def _remaining(db):
    return sorted(t.id for t in db.query(A2aTask).all())


def _person(db):
    """Ann, whose identity provider knows her as `idp-ann` (her federation
    link): a task stored under that subject is hers."""
    from app.database.models.end_user_idp_link import EndUserIdpLink
    from app.database.models.idp_server import IdPServer

    person = EndUser(tenant_id="t1", email="ann@t1.example", username="ann", password_hash="x")
    db.add(person)
    db.add(IdPServer(id="idp-1", tenant_id="t1", name="idp-1", issuer="https://idp-1.test",
                     protocol="oidc", type="manual"))
    db.flush()
    db.add(EndUserIdpLink(tenant_id="t1", end_user_id=person.id, idp_server_id="idp-1",
                          idp_subject="idp-ann", linked_by="person"))
    db.flush()
    return person


def test_every_task_of_the_person_is_deleted_and_no_one_elses(db):
    ann = _person(db)
    db.add(APIKey(id="key-ann", tenant_id="t1", name="ann's key", key_hash="h", key_prefix="p",
                  scope="user", user_id=ann.id))
    db.flush()
    _task(db, "by-gateway-user", gateway_user_id=str(ann.id))
    _task(db, "by-idp-subject", idp_user_id="idp-ann")
    _task(db, "agent-for-ann", subject_id=str(ann.id), actor_agent_id="agent-1")
    _task(db, "by-anns-key", api_key_id="key-ann")
    _task(db, "someone-else", gateway_user_id="999", idp_user_id="idp-bob", api_key_id="key-bob")
    _task(db, "other-tenant", tenant="t2", gateway_user_id=str(ann.id))
    _task(db, "no-caller")
    db.add(A2aPushNotificationConfig(id="push-1", tenant_id="t1", task_id="by-idp-subject",
                                     config_json={"url": "https://hooks.example/ann"}))
    db.flush()

    event = erase(db, "t1", DataErasureRequest(end_user_id=ann.id, dry_run=False), requested_by="dpo")

    assert event.counts["a2a_tasks"] == 4
    assert _remaining(db) == ["no-caller", "other-tenant", "someone-else"]
    assert db.query(A2aPushNotificationConfig).count() == 0
    assert all("42" not in str(t.task_json) for t in db.query(A2aTask).filter(A2aTask.tenant_id == "t1",
                                                                              A2aTask.id != "someone-else",
                                                                              A2aTask.id != "no-caller"))


def test_a_subject_named_only_by_identifiers_is_reached(db):
    _task(db, "idp", idp_user_id="idp-zed")
    _task(db, "delegated", subject_id="77")
    _task(db, "other", idp_user_id="idp-other")
    event = erase(db, "t1", DataErasureRequest(idp_user_id="idp-zed", subject_id="77", dry_run=False),
                  requested_by="dpo")
    assert event.counts["a2a_tasks"] == 2
    assert _remaining(db) == ["other"]


def test_a_dry_run_counts_and_deletes_nothing(db):
    ann = _person(db)
    _task(db, "t-1", gateway_user_id=str(ann.id))
    _task(db, "t-2", idp_user_id="idp-ann")
    event = erase(db, "t1", DataErasureRequest(end_user_id=ann.id, dry_run=True), requested_by="dpo")
    assert event.counts["a2a_tasks"] == 2
    assert _remaining(db) == ["t-1", "t-2"]


def test_the_task_store_is_registered_for_erasure_and_retention_and_is_no_gap():
    [store] = [s for s in registry.REGISTRY if s.table == "a2a_tasks"]
    assert store.erasure == "a2a_tasks"
    assert "a2a_tasks_deleted" in store.retention
    assert "a2a_tasks" not in registry.ERASURE_GAPS

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An AI System always has a lifecycle stage.

Every AI System is born `proposed` and moves only through the lifecycle
gate; "no stage" is not a state an AI System can be in. The ORM hook makes
every writer (the admin API, seeds, configuration as code, discovery,
tests) produce a stage, and the table's CHECK holds it against a writer
that goes around the ORM. Other group types keep `lifecycle_stage` as free
documentation, unset included.
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine, insert, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database.models.ai_asset import LIFECYCLE_ACTIVE, LIFECYCLE_PROPOSED
from app.database.models.resource_group import GroupType, ResourceGroup


@pytest.fixture()
def session():
    engine = create_engine("sqlite://")
    from app.database import Base

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def group(gid: str, group_type: GroupType = GroupType.AI_SYSTEM, **kw) -> ResourceGroup:
    return ResourceGroup(
        id=gid, tenant_id="t1", name=gid, hierarchy_level=0, inherit_resources=False,
        is_active=True, is_system=False, group_type=group_type, **kw,
    )


def stage_of(s, gid: str):
    return s.execute(text("SELECT lifecycle_stage FROM resource_groups WHERE id = :i"), {"i": gid}).scalar()


def test_an_ai_system_created_without_a_stage_is_proposed(session):
    session.add(group("a"))
    session.commit()
    assert stage_of(session, "a") == LIFECYCLE_PROPOSED


def test_an_explicit_null_stage_on_create_is_proposed(session):
    session.add(group("a", lifecycle_stage=None))
    session.commit()
    assert stage_of(session, "a") == LIFECYCLE_PROPOSED


def test_a_stage_given_at_create_is_kept(session):
    session.add(group("a", lifecycle_stage=LIFECYCLE_ACTIVE))
    session.commit()
    assert stage_of(session, "a") == LIFECYCLE_ACTIVE


def test_clearing_an_ai_systems_stage_is_refused(session):
    session.add(group("a", lifecycle_stage=LIFECYCLE_ACTIVE))
    session.commit()
    row = session.get(ResourceGroup, "a")
    row.lifecycle_stage = None
    with pytest.raises(ValueError, match="always has a lifecycle stage"):
        session.commit()
    session.rollback()
    assert stage_of(session, "a") == LIFECYCLE_ACTIVE


def test_a_group_that_becomes_an_ai_system_is_born_proposed(session):
    session.add(group("g", GroupType.TEAM))
    session.commit()
    assert stage_of(session, "g") is None
    row = session.get(ResourceGroup, "g")
    row.group_type = GroupType.AI_SYSTEM
    session.commit()
    assert stage_of(session, "g") == LIFECYCLE_PROPOSED


def test_other_group_types_may_have_no_stage(session):
    session.add(group("g", GroupType.DEPARTMENT))
    session.commit()
    assert stage_of(session, "g") is None
    row = session.get(ResourceGroup, "g")
    row.lifecycle_stage = LIFECYCLE_ACTIVE
    session.commit()
    row.lifecycle_stage = None
    session.commit()
    assert stage_of(session, "g") is None


def test_the_table_refuses_an_ai_system_without_a_stage_written_around_the_orm(session):
    # The plant: a Core insert skips the ORM hook; the CHECK still holds.
    stmt = insert(ResourceGroup.__table__).values(
        id="raw", tenant_id="t1", name="raw", hierarchy_level=0,
        is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
        lifecycle_stage=None,
    )
    with pytest.raises(IntegrityError, match="ck_resource_groups_ai_system_lifecycle_stage"):
        session.execute(stmt)
    session.rollback()


def test_the_table_lets_another_group_type_go_without_a_stage(session):
    session.execute(insert(ResourceGroup.__table__).values(
        id="raw", tenant_id="t1", name="raw", hierarchy_level=0,
        is_active=True, is_system=False, group_type=GroupType.TEAM, lifecycle_stage=None,
    ))
    session.commit()
    assert stage_of(session, "raw") is None


def test_the_migration_adds_the_same_check():
    from pathlib import Path

    import app.database.models.resource_group as rg

    versions = Path(rg.__file__).resolve().parents[3] / "alembic" / "versions"
    [mig] = [p for p in versions.glob("*.py") if "ck_resource_groups_ai_system_lifecycle_stage" in p.read_text()]
    assert rg.AI_SYSTEM_STAGE_CHECK in mig.read_text()


def test_the_summary_always_carries_a_stage():
    """The list answer states what the table holds: an AI System's summary
    has a stage, so its schema requires one and refuses none."""
    from pydantic import ValidationError

    from app.api.v1.models.admin.ai_system import AISystemSummary

    schema = AISystemSummary.model_json_schema()
    assert "lifecycle_stage" in schema["required"], schema["required"]
    assert "anyOf" not in schema["properties"]["lifecycle_stage"], schema["properties"]["lifecycle_stage"]
    field = AISystemSummary.model_fields["lifecycle_stage"]
    with pytest.raises(ValidationError):
        AISystemSummary.__pydantic_validator__.validate_assignment(
            AISystemSummary.model_construct(), "lifecycle_stage", None
        )
    assert field.is_required()

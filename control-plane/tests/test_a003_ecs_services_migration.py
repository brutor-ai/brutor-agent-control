# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The record of an MCP server deployed on Amazon ECS: the revision after the
identity presets, and the model.

A deployment on ECS is an ECS service (not a standalone task), registered in
Cloud Map, whose credentials are held in AWS Secrets Manager or Systems
Manager Parameter Store. The row records everything the driver created in the
account (`resources`), so that a teardown can remove it later from the row
alone: after the deployment driver has been switched, and after a failed
create. For the same reason the row outlives its MCP server: deleting the
server sets `mcp_server_id` to NULL (in the database and in the ORM), and the
teardown deletes the row once the account holds nothing of it.

`tests/test_alembic_head_is_the_models_schema.py` proves on Postgres that the
revisions and the models build the same schema; this file pins what that
schema must hold.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

from sqlalchemy import DateTime, ForeignKeyConstraint, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a003_ecs_services"

# column -> (type, length or None, nullable)
COLUMNS = {
    "id": (String, 255, False),
    "tenant_id": (String, 255, False),
    "deployment_name": (String, 255, False),
    "mcp_server_id": (String, 255, True),
    "mcp_server_name": (String, 255, True),
    "region": (String, 50, False),
    "cluster_name": (String, 255, False),
    "service_name": (String, 255, False),
    "service_arn": (String, 512, True),
    "task_definition_arn": (String, 512, True),
    "discovery_namespace_id": (String, 64, False),
    "discovery_service_arn": (String, 512, True),
    "endpoint_url": (String, 512, True),
    "image_name": (String, 512, False),
    "container_port": (Integer, None, False),
    "health_check_path": (String, 255, True),
    "command": (JSONB, None, True),
    "cpu": (String, 10, False),
    "memory": (String, 10, False),
    "desired_count": (Integer, None, False),
    "running_count": (Integer, None, False),
    "pending_count": (Integer, None, False),
    "environment": (JSONB, None, True),
    "secret_store": (String, 20, False),
    "secret_names": (JSONB, None, True),
    "log_group": (String, 512, False),
    "log_stream_prefix": (String, 255, False),
    "resources": (JSONB, None, False),
    "status": (String, 50, False),
    "rollout_state": (String, 50, True),
    "health_status": (String, 50, True),
    "last_error": (Text, None, True),
    "deployed_by": (String, 255, True),
    "deployed_at": (DateTime, None, False),
    "updated_at": (DateTime, None, True),
    "stopped_at": (DateTime, None, True),
    "last_status_check": (DateTime, None, True),
}

# Of the standalone task the driver no longer runs.
GONE = ("task_arn", "eni_id", "private_ip")


def _revision_path() -> Path:
    found = sorted(VERSIONS.glob(f"*_0000_{REVISION}.py"))
    assert len(found) == 1, f"expected one {REVISION} revision, found {found}"
    return found[0]


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sections() -> tuple[str, str]:
    up, down = _revision_path().read_text().split("def downgrade", 1)
    return up, down


def _table():
    from app.database import Base
    import app.database.models  # noqa: F401

    return Base.metadata.tables["ecs_deployments"]


class TestRevision:
    def test_it_follows_the_identity_presets(self):
        rev = _revision()
        assert rev.revision == REVISION
        assert rev.down_revision == "a002_identity_presets"
        assert len(rev.revision) <= 32

    def test_it_migrates_no_data(self):
        up, _ = _sections()
        for verb in ("UPDATE ", "INSERT "):
            assert verb not in up.upper(), verb

    def test_it_replaces_the_table_of_standalone_tasks(self):
        up, down = _sections()
        assert up.index("drop_table") < up.index("create_table")
        assert re.search(r"create_table\(\s*['\"]ecs_deployments['\"]", up)
        for name in COLUMNS:
            assert f'"{name}"' in up or f"'{name}'" in up, name
        for name in GONE:
            assert f'"{name}"' not in up and f"'{name}'" not in up, name
            # The downgrade gives back the table of the revision before.
            assert f'"{name}"' in down or f"'{name}'" in down, name


class TestModel:
    def test_the_columns(self):
        table = _table()
        assert set(table.c.keys()) == set(COLUMNS)
        for name, (kind, length, nullable) in COLUMNS.items():
            column = table.c[name]
            assert isinstance(column.type, kind), (name, column.type)
            if length is not None:
                assert column.type.length == length, name
            assert column.nullable is nullable, name

    def test_a_deployment_name_is_unique_within_its_tenant(self):
        uniques = [c for c in _table().constraints if isinstance(c, UniqueConstraint)]
        assert [sorted(c.columns.keys()) for c in uniques] == [["deployment_name", "tenant_id"]]
        assert any(c.name == "uq_ecs_deployments_tenant_name" for c in uniques)

    def test_the_row_outlives_its_mcp_server(self):
        [fk] = [
            c for c in _table().constraints
            if isinstance(c, ForeignKeyConstraint) and c.referred_table.name == "mcp_servers"
        ]
        assert fk.ondelete == "SET NULL"
        up, _ = _sections()
        assert 'ondelete="SET NULL"' in up

        from app.database.models.mcp_server import MCPServer

        relationship = MCPServer.__mapper__.relationships["ecs_deployment"]
        assert not relationship.cascade.delete and not relationship.cascade.delete_orphan

    def test_deleting_the_server_keeps_the_row_and_unlinks_it(self):
        from datetime import datetime, timezone

        from sqlalchemy import create_engine, event
        from sqlalchemy.orm import sessionmaker

        from app.database import Base
        from app.database.models.ecs_deploy import EcsDeployment
        from app.database.models.mcp_server import MCPServer
        from app.database.models.tenant import Tenant

        engine = create_engine("sqlite://")

        @event.listens_for(engine, "connect")
        def _fk(dbapi_conn, _rec):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

        Base.metadata.create_all(engine)
        db = sessionmaker(bind=engine)()
        db.add(Tenant(id="t1", name="t1", display_name="T1", primary_contact_email="ops@example.com"))
        db.commit()
        db.add(MCPServer(id="mcp-1", tenant_id="t1", name="s", base_url="http://x"))
        db.commit()
        db.add(EcsDeployment(
            id="ecs-1", tenant_id="t1", deployment_name="d", mcp_server_id="mcp-1",
            region="eu-west-1", cluster_name="c", service_name="brutor-mcp-t1-d",
            discovery_namespace_id="ns-1", image_name="img", container_port=8099,
            cpu="512", memory="1024", secret_store="secretsmanager", log_group="/brutor/mcp",
            log_stream_prefix="brutor-mcp-t1-d", resources={"service_arn": "arn"},
            status="teardown_failed", deployed_at=datetime.now(timezone.utc),
        ))
        db.commit()
        db.delete(db.get(MCPServer, "mcp-1"))
        db.commit()
        row = db.get(EcsDeployment, "ecs-1")
        assert row is not None and row.mcp_server_id is None
        assert row.resources == {"service_arn": "arn"}
        db.close()
        engine.dispose()

    def test_to_dict_never_holds_a_secret_value(self):
        from app.database.models.ecs_deploy import EcsDeployment

        row = EcsDeployment(secret_names=["API_KEY"], environment={"LOG_LEVEL": "info"}, resources={})
        out = row.to_dict()
        assert out["secret_names"] == ["API_KEY"]
        assert out["environment"] == {"LOG_LEVEL": "info"}
        # The ledger is the driver's: ARNs, not values; it is not part of the answer.
        assert "resources" not in out

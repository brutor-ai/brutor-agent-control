# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The identity columns: "none" is SQL NULL, and every API dict carries them.

`agent_identities.required_claims`, `api_keys.allowed_cidrs` and
`tenants.network_bound_keys_in_production` mean "no constraint" by SQL NULL;
their check constraints and the core read them so. A JSON column given
`None` writes the JSON value `null` unless it is declared `none_as_null`, so
each is declared that way, and no route has to write `null()` itself. The
`to_dict()` of the agent identity, the identity provider and the tenant
carries the columns the routes answer with.
"""

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, select, text

import tests.conftest  # noqa: F401  (registers the SQLite JSONB shims)
from app.database.models.agent_identity import AgentIdentity
from app.database.models.api_key import APIKey
from app.database.models.idp_server import IdPServer
from app.database.models.tenant import Tenant

COLUMNS = [
    (AgentIdentity, "required_claims"),
    (APIKey, "allowed_cidrs"),
    (Tenant, "network_bound_keys_in_production"),
]


@pytest.mark.parametrize("model, column", COLUMNS, ids=[c for _, c in COLUMNS])
def test_none_is_written_as_sql_null(model, column):
    column_type = model.__table__.c[column].type
    metadata = MetaData()
    table = Table("t", metadata, Column("id", Integer, primary_key=True), Column("v", column_type))
    engine = create_engine("sqlite:///:memory:")
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(table.insert(), [{"id": 1, "v": None}, {"id": 2, "v": {"a": 1}}])
        nulls = connection.execute(select(table.c.id).where(text("v IS NULL"))).scalars().all()
    assert nulls == [1]


def test_the_agent_identity_dict_carries_its_pinned_claims():
    agent = AgentIdentity(id="agent-1", tenant_id="t1", name="a", required_claims={"repository": "acme/loans"})
    assert agent.to_dict()["required_claims"] == {"repository": "acme/loans"}
    assert AgentIdentity(id="agent-2", tenant_id="t1", name="b").to_dict()["required_claims"] is None


def test_the_identity_provider_dict_carries_its_preset():
    idp = IdPServer(
        id="idp-1",
        name="AWS",
        issuer="urn:brutor:aws-iam:brutor:t1:3fa9c2d1",
        type="manual",
        protocol="aws_iam",
        workload_kind="aws_iam",
        aws_server_id="brutor:t1:3fa9c2d1",
        max_token_lifetime_s=None,
        spiffe_trust_domain=None,
    )
    data = idp.to_dict()
    assert {k: data[k] for k in ("workload_kind", "spiffe_trust_domain", "max_token_lifetime_s", "aws_server_id")} == {
        "workload_kind": "aws_iam",
        "spiffe_trust_domain": None,
        "max_token_lifetime_s": None,
        "aws_server_id": "brutor:t1:3fa9c2d1",
    }


def test_the_tenant_dict_carries_the_network_bound_keys_setting():
    setting = {"min_ipv4_prefix_length": 28, "min_ipv6_prefix_length": 64}
    assert Tenant(id="t1", name="t1", network_bound_keys_in_production=setting).to_dict()[
        "network_bound_keys_in_production"
    ] == setting
    assert Tenant(id="t2", name="t2").to_dict()["network_bound_keys_in_production"] is None


@pytest.mark.parametrize("aware", [True, False], ids=["aware", "naive"])
def test_a_key_reads_its_expiry_whether_or_not_the_database_kept_the_zone(aware):
    """SQLite hands `expires_at` back without its zone; Postgres with it. A
    naive value is UTC (what the column stores), never a TypeError."""
    from datetime import datetime, timedelta, timezone

    def at(delta):
        moment = datetime.now(timezone.utc) + delta
        return moment if aware else moment.replace(tzinfo=None)

    past = APIKey(id="k1", enabled=True, revoked=False, expires_at=at(timedelta(hours=-1)))
    future = APIKey(id="k2", enabled=True, revoked=False, expires_at=at(timedelta(hours=1)))
    assert (past.is_expired, past.is_valid) == (True, False)
    assert (future.is_expired, future.is_valid) == (False, True)

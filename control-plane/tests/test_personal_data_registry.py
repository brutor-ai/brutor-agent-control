# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every store of request content is reached by erasure, retention and tenant
deletion (`app/services/personal_data_registry.py`).

The replay suites were a store of copied requests that neither erasure nor
retention knew about. This guard makes that impossible to repeat: a column
that reads as request content belongs to a registered table, or is named
with the reason it is not content; and each registered table is one that
`erase()` reports, that the retention sweeper reports, and that the tenant
purge deletes. Each rule is proven against a plant.
"""

from __future__ import annotations

import dataclasses
import re

import pytest
from sqlalchemy import JSON, Column, MetaData, String, Table, Text
from sqlalchemy.dialects.postgresql import JSONB

import app.database.models  # noqa: F401 — every model on Base.metadata
from app.database import Base
from app.services import personal_data_registry as registry
from app.services.data_retention.sweeper import SweepResult

#: A column whose name reads as request content.
CONTENT = re.compile(
    r"(^|_)(body|bodies|prompt|completion|request|response|arguments|messages?|transcript|task_json"
    r"|payload|content|preview|input|output|case_results|trajectory)($|_)"
)
#: ... unless the name says it is a hash, an id, a count or a setting.
NOT_CONTENT = re.compile(
    r"_(hash|id|ids|count|type|sha256|fingerprint|formats?|window|mode|action|provider|surfaces"
    r"|thresholds|per_surface|policy|enabled|file_id|at|size|bytes|key|message|method|path)$"
)
#: The column types content can be held in.
TEXTUAL = (Text, JSON, JSONB, String)


def content_columns(metadata) -> list[str]:
    return sorted(
        f"{t.name}.{c.name}"
        for t in metadata.tables.values()
        for c in t.columns
        if CONTENT.search(c.name) and not NOT_CONTENT.search(c.name) and isinstance(c.type, TEXTUAL)
    )


def problems(metadata, stores, not_content, gaps, sweep_fields, erasure_keys) -> list[str]:
    out: list[str] = []
    registered = {s.table: s for s in stores}
    found = content_columns(metadata)
    for col in found:
        table = col.split(".")[0]
        if table in registered or col in not_content:
            continue
        out.append(
            f"{col} reads as request content and its table is not in the personal data registry: "
            f"register it with its erasure and retention, or say why it is not content"
        )
    for col in sorted(not_content):
        if col not in found:
            out.append(f"{col} is named as not content but no such content column exists any more")
    for store in stores:
        table = metadata.tables.get(store.table)
        if table is None:
            out.append(f"{store.table} is registered but is not a table")
            continue
        if "tenant_id" not in table.columns:
            out.append(f"{store.table} has no tenant_id: the tenant purge cannot delete it")
        for col in store.columns:
            if col not in table.columns:
                out.append(f"{store.table}.{col} is registered but is not a column")
        if store.erasure is None:
            if store.table not in gaps:
                out.append(f"{store.table} has no erasure and is not a listed erasure gap")
        elif store.erasure not in erasure_keys:
            out.append(f"{store.table}: erase() does not report {store.erasure!r}")
        if not store.retention:
            out.append(f"{store.table} has no retention pass")
        for f in store.retention:
            if f not in sweep_fields:
                out.append(f"{store.table}: the retention sweeper reports no {f!r}")
    for table in gaps:
        if table not in registered or registered[table].erasure is not None:
            out.append(f"{table} is an erasure gap but is not a registered store without erasure")
    return out


#: The gaps an erasure cannot reach yet. Lowered as they are closed, never raised.
GAP_CEILING = 0


@pytest.fixture(scope="module")
def erasure_keys():
    """The keys a dry-run erasure reports, from the real `erase()`."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.api.v1.models.admin.data_erasure import DataErasureRequest
    from app.database.models.tenant import Tenant
    from app.services.data_erasure import erase

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    try:
        s.add(Tenant(id="t1", name="t1", display_name="t1", primary_contact_email="a@t1.example"))
        s.flush()
        event = erase(s, "t1", DataErasureRequest(end_user_id=1, idp_user_id="i", email="e@x.example",
                                                  subject_id="1", dry_run=True), requested_by="test")
        return set(event.counts)
    finally:
        s.close()
        engine.dispose()


def _sweep_fields():
    return {f.name for f in dataclasses.fields(SweepResult)}


def test_every_store_of_request_content_is_reached(erasure_keys):
    p = problems(Base.metadata, registry.REGISTRY, registry.NOT_REQUEST_CONTENT,
                 registry.ERASURE_GAPS, _sweep_fields(), erasure_keys)
    assert p == [], "\n".join(p)


def test_the_erasure_gaps_only_shrink():
    assert len(registry.ERASURE_GAPS) <= GAP_CEILING


def test_the_replay_copies_are_registered():
    for table in ("ai_system_replay_cases", "ai_system_replay_runs"):
        assert registry.registered(table) is not None, table


class TestPlants:
    """Each rule fails on the shape it forbids."""

    def _base(self, erasure_keys):
        return dict(stores=registry.REGISTRY, not_content=registry.NOT_REQUEST_CONTENT,
                    gaps=registry.ERASURE_GAPS, sweep_fields=_sweep_fields(), erasure_keys=erasure_keys)

    def test_a_new_table_of_request_content(self, erasure_keys):
        md = MetaData()
        for t in Base.metadata.tables.values():
            t.to_metadata(md)
        Table("agent_transcripts", md, Column("id", String, primary_key=True),
              Column("tenant_id", String), Column("transcript", Text))
        p = problems(md, **self._base(erasure_keys))
        assert p == [
            "agent_transcripts.transcript reads as request content and its table is not in the "
            "personal data registry: register it with its erasure and retention, or say why it is "
            "not content"
        ]

    def test_the_replay_cases_unregistered(self, erasure_keys):
        base = self._base(erasure_keys)
        base["stores"] = tuple(s for s in registry.REGISTRY if s.table != "ai_system_replay_cases")
        p = problems(Base.metadata, **base)
        assert any(m.startswith("ai_system_replay_cases.recorded_request reads as request content") for m in p), p

    def test_a_store_erase_does_not_report(self, erasure_keys):
        base = self._base(erasure_keys)
        base["erasure_keys"] = erasure_keys - {"replay_cases"}
        p = problems(Base.metadata, **base)
        assert p == ["ai_system_replay_cases: erase() does not report 'replay_cases'"]

    def test_a_store_retention_does_not_reach(self, erasure_keys):
        base = self._base(erasure_keys)
        base["sweep_fields"] = _sweep_fields() - {"replay_case_bodies_scrubbed"}
        p = problems(Base.metadata, **base)
        assert p == ["ai_system_replay_cases: the retention sweeper reports no 'replay_case_bodies_scrubbed'"]

    def test_a_store_without_a_tenant(self, erasure_keys):
        md = MetaData()
        Table("loose", md, Column("id", String, primary_key=True), Column("request_body", Text))
        stores = (registry.ContentStore("loose", ("request_body",), erasure="replay_cases",
                                        retention=("logs_deleted",), how="x"),)
        p = problems(md, stores, {}, {}, _sweep_fields(), erasure_keys)
        assert p == ["loose has no tenant_id: the tenant purge cannot delete it"]

    def test_a_stale_exemption(self, erasure_keys):
        base = self._base(erasure_keys)
        base["not_content"] = {**registry.NOT_REQUEST_CONTENT, "gone.request_body": "was here"}
        p = problems(Base.metadata, **base)
        assert p == ["gone.request_body is named as not content but no such content column exists any more"]

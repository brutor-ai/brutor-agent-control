# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every prune record is sealed by the Core Gateway before its rows are deleted.

A prune record turns a hole in the audit chain into a declared prune. Unsealed,
anyone who can write `audit_chain_prunes` could cover a deletion with one. So
the control plane asks the Core Gateway to seal each record
(`POST /v1/audit/prunes/seal`). The gateway checks the declared rows against
the chain, assigns the record's id and time, and signs the record with the
audit key. The control plane stores the seal and only then deletes. If no seal
can be had, nothing is deleted.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.audit_chain_prune import REASON_MANUAL, AuditChainPrune
from app.database.models.proxy_log import ProxyLog
from app.database.models.tenant import Tenant
from app.services import proxy_signing
from app.services.proxy_log_service import UnifiedProxyLogService
from app.services.proxy_signing import PruneSealError


@pytest.fixture
def db():
    engine = create_engine("sqlite://", future=True)
    Base.metadata.create_all(engine, tables=[Tenant.__table__, ProxyLog.__table__, AuditChainPrune.__table__])
    session = sessionmaker(bind=engine, future=True)()
    session.add(Tenant(id="tenant-a", name="tenant-a", display_name="tenant-a", primary_contact_email="a@a.example"))
    session.flush()
    yield session
    session.close()
    engine.dispose()


def _log(db, seq, age_days=100):
    db.add(ProxyLog(
        id=f"row-{seq}", tenant_id="tenant-a", timestamp=datetime.now(timezone.utc) - timedelta(days=age_days),
        proxy_type="mcp", proxy_subtype="mcp_jsonrpc", end_user_session_id="s", http_method="POST", endpoint="/x",
        http_status_code=200, success=True, chain_id="chain-a", chain_seq=seq, row_hash=f"{seq:02d}" * 32,
    ))


def _cleanup(db):
    service = UnifiedProxyLogService(BrutorLogger("t"))
    return asyncio.run(service.cleanup_old_logs(db=db, tenant_id="tenant-a", days_to_keep=30, actor="admin-1"))


def test_the_record_carries_the_gateways_seal_id_and_time(db, fake_prune_sealer):
    for seq in (1, 2, 4):
        _log(db, seq)
    db.flush()
    assert _cleanup(db) == 3
    (asked,) = fake_prune_sealer.requests
    assert asked == {
        "chain_id": "chain-a",
        "tenant_id": "tenant-a",
        "runs": [
            {"from": 1, "to": 2, "tail_hash": "02" * 32},
            {"from": 4, "to": 4, "tail_hash": "04" * 32},
        ],
        "reason": REASON_MANUAL,
        "actor": "admin-1",
    }
    (prune,) = db.query(AuditChainPrune).all()
    assert prune.id == "prune-sealed-0001"
    assert prune.signature == "01" * 64 and prune.public_key == "ab" * 32
    assert prune.to_dict()["sealed"] is True


def test_without_an_audit_key_the_record_is_stored_unsealed(db, fake_prune_sealer):
    fake_prune_sealer.mode = "no_key"
    _log(db, 1)
    db.flush()
    assert _cleanup(db) == 1
    (prune,) = db.query(AuditChainPrune).all()
    assert prune.signature is None and prune.public_key is None
    assert prune.to_dict()["sealed"] is False


def test_a_prune_the_gateway_does_not_seal_deletes_nothing(db, fake_prune_sealer):
    fake_prune_sealer.mode = "refused"
    _log(db, 1)
    db.commit()
    with pytest.raises(PruneSealError):
        _cleanup(db)
    db.rollback()
    assert db.query(ProxyLog).count() == 1
    assert db.query(AuditChainPrune).count() == 0


class _Answer:
    def __init__(self, status, body=None, text=""):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        return self._body


def _answering(monkeypatch, answer):
    import app.services.first_party_http as fph

    seen = {}

    def request(service, method, url, **kw):
        seen.update(service=service, method=method, url=url, json=kw.get("json"))
        if isinstance(answer, Exception):
            raise answer
        return answer(kw.get("json")) if callable(answer) else answer

    monkeypatch.setattr(fph, "first_party_request", request)
    return seen


ASK = {
    "chain_id": "chain-a",
    "tenant_id": "tenant-a",
    "runs": [{"from": 1, "to": 1, "tail_hash": "01" * 32}],
    "reason": "retention",
    "actor": "retention-sweeper",
}


def test_seal_prune_posts_the_record_and_returns_the_seal(monkeypatch):
    def sealed(body):
        return _Answer(200, {
            "record": {**body, "id": "prune-x", "pruned_at": "2026-11-23T19:10:00.123456Z"},
            "signature": "aa" * 64,
            "public_key": "bb" * 32,
        })

    seen = _answering(monkeypatch, sealed)
    out = proxy_signing.seal_prune(**ASK)
    assert seen["method"] == "POST" and seen["url"].endswith("/v1/audit/prunes/seal")
    assert seen["json"] == ASK
    assert out["record"]["id"] == "prune-x" and out["signature"] == "aa" * 64


def test_seal_prune_reads_no_audit_key_as_unsealed(monkeypatch):
    _answering(monkeypatch, _Answer(501, {"error": "audit_signing_not_configured"}))
    assert proxy_signing.seal_prune(**ASK) is proxy_signing.PRUNE_UNSEALED


@pytest.mark.parametrize("answer", [
    _Answer(409, {"error": "prune_rows_do_not_match"}, "prune_rows_do_not_match"),
    _Answer(503, {"error": "audit_signing_unavailable"}, "audit_signing_unavailable"),
    httpx.ConnectError("refused"),
])
def test_seal_prune_raises_on_anything_but_a_seal(monkeypatch, answer):
    _answering(monkeypatch, answer)
    with pytest.raises(PruneSealError):
        proxy_signing.seal_prune(**ASK)


def test_a_seal_over_another_record_is_refused(monkeypatch):
    def other(body):
        return _Answer(200, {
            "record": {**body, "actor": "someone-else", "id": "prune-x", "pruned_at": "2026-11-23T19:10:00.123456Z"},
            "signature": "aa" * 64,
            "public_key": "bb" * 32,
        })

    _answering(monkeypatch, other)
    with pytest.raises(PruneSealError):
        proxy_signing.seal_prune(**ASK)

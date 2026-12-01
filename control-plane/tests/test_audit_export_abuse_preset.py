# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The abuse-detection export preset (`app/services/audit_export/abuse_preset.py`).

* Its column set is the rule, computed here from the pinned canonical copy of
  the audit chain: the sealed columns, the chain columns, the metering columns,
  the three network columns, and `client_ip_hmac` with a key.
* An export of rows holding a marker in every column it excludes carries none
  of the markers: no address, user agent, e-mail, user name, header, body,
  free text, label, correlation id or request shape.
* The address HMAC: the shared `address_hmac_cases` vectors (the HMAC standard, the
  canonical address text), null for a row without an address.
* The routes: a preset and an allow-list refused together; a key only with
  the preset, generated here, never returned or logged; `rotate_address_hmac_key`
  replaces it (rows before and after no longer link).
* Every exported row stays verifiable: the chain block recomputes `row_hash`.

The guard is proven against a plant: `user_agent` added to the preset
(`logs/plant-abuse-preset.log`).
"""

from __future__ import annotations

import gzip
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.logging_system import BrutorLogger
from app.database import Base
from app.database.models.audit_export_destination import DEST_TYPE_WEBHOOK, AuditExportDestination
from app.database.models.proxy_log import ProxyLog
from app.database.models.tenant import Tenant
from app.services import audit_chain_canonical as canonical
from app.services.audit_export import abuse_preset
from app.services.audit_export.service import AuditExportService
from app.services.config_manager import ConfigManager
from app.services.oauth.encryption_service import EncryptionService
from tests.admin_endpoint_harness import build_admin_harness
from tests.integration_partner_world import CASES

BASE = "/v1/admin/audit-export-destinations"
#: What the preset never sends, by the chain's classification and by name.
NEVER_CLASSES = ("RemovableContent", "ErasableIdentifier", "FreeText", "Label", "CallerCorrelation",
                 "RequestShape", "AfterSeal")
NEVER_NAMES = ("client_ip", "user_agent", "idp_user_email", "idp_user_username", "gateway_user_username",
               "request_headers", "response_headers", "request_body_preview", "response_body_preview",
               "error_message", "api_key_name", "correlation_id", "request_id", "trace_id", "llm_temperature")
NETWORK = ("source_network", "network_class", "network_label")


def _encryption() -> EncryptionService:
    return EncryptionService(config_manager=ConfigManager(logger=BrutorLogger("t"), validate=False))


def expected_fields(address_hmac: bool):
    """Rules 1 to 5, from the pinned map."""
    rule1 = list(canonical.V3_FIELDS) + list(canonical.V4_ADDED_FIELDS) + list(canonical.V5_ADDED_FIELDS)
    rule2 = list(canonical.CHAIN_COLUMNS)
    rule3 = [name for name, why in canonical.CHAIN_EXCLUDED_COLUMNS.items() if why == "Metering"]
    rule4 = list(NETWORK)
    out = []
    for name in rule1 + rule2 + rule3 + rule4:
        if name not in out:
            out.append(name)
    return out + (["client_ip_hmac"] if address_hmac else [])


def test_the_preset_is_the_rule():
    assert list(abuse_preset.fields(address_hmac=False)) == expected_fields(False)
    assert list(abuse_preset.fields(address_hmac=True)) == expected_fields(True)
    assert {"tool_cost_usd", "tool_unpriced", "priced_kind", "llm_total_tokens", "duration_ms"} <= set(
        abuse_preset.FIELDS)


def test_the_preset_sends_nothing_the_rule_excludes():
    fields = set(abuse_preset.fields(address_hmac=True))
    excluded_by_class = {
        name for name, why in canonical.CHAIN_EXCLUDED_COLUMNS.items()
        if why in NEVER_CLASSES and name not in NETWORK
    }
    assert not fields & excluded_by_class, sorted(fields & excluded_by_class)
    assert not fields & set(NEVER_NAMES), sorted(fields & set(NEVER_NAMES))


@pytest.mark.parametrize("case", CASES["address_hmac_cases"], ids=[c["name"] for c in CASES["address_hmac_cases"]])
def test_the_address_hmac_vectors(case):
    key = bytes.fromhex(case["key_hex"])
    assert abuse_preset.canonical_address(case["ip"]) == case["canonical"]
    assert abuse_preset.address_hmac(key, case["ip"]) == case["client_ip_hmac"]


def test_a_value_that_is_no_address_is_hashed_to_null_and_never_sent():
    assert abuse_preset.address_hmac(b"k" * 32, "not-an-address") is None
    assert abuse_preset.address_hmac(b"k" * 32, "") is None


# ---------------------------------------------------------------------------
# An export
# ---------------------------------------------------------------------------


@pytest.fixture
def db():
    engine = create_engine("sqlite://", future=True)
    Base.metadata.create_all(engine, tables=[Tenant.__table__, ProxyLog.__table__, AuditExportDestination.__table__])
    session = sessionmaker(bind=engine, future=True)()
    session.add(Tenant(id="tenant-a", name="tenant-a", display_name="T", primary_contact_email="t@example.invalid"))
    session.flush()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture(autouse=True)
def _no_commit_lag(monkeypatch):
    from app.services.audit_export import service as module

    monkeypatch.setattr(module, "COMMIT_LAG_SECONDS", 0)


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def send(payload, **kwargs):
        calls.append(payload)
        return True, None

    monkeypatch.setattr("app.services.audit_export.backends.SEND_WEBHOOK", send)
    return calls


MARK = "MARKER-must-not-leave"


def _marked_row(db, ident, client_ip="198.51.100.7"):
    """A row with a marker in every text column the preset excludes."""
    at = datetime.now(timezone.utc) - timedelta(minutes=5)
    row = ProxyLog(
        id=ident, tenant_id="tenant-a", timestamp=at, created_at=at, proxy_type="llm", proxy_subtype="chat",
        end_user_session_id=f"{MARK}-session", http_method="POST", endpoint="/v1/chat", http_status_code=200,
        success=True, client_ip=client_ip, user_agent=f"{MARK}-agent/1.0", idp_user_email=f"{MARK}@example.invalid",
        idp_user_username=f"{MARK}-user", gateway_user_username=f"{MARK}-gw", request_headers=json.dumps({"x": MARK}),
        response_headers=json.dumps({"y": MARK}), request_body_preview=f"{MARK}-body", response_body_preview=f"{MARK}-answer",
        error_message=f"{MARK}-error", api_key_name=f"{MARK}-key", correlation_id=f"{MARK}-corr",
        request_id=f"{MARK}-req", trace_id=f"{MARK}-trace", source_network="198.51.100.0/24",
        network_class="other", network_label="as64500", llm_total_tokens=42,
    )
    db.add(row)
    db.flush()
    return row


def _destination(db, *, key=None):
    dest = AuditExportDestination(
        id=f"axd-{uuid.uuid4().hex[:12]}", tenant_id="tenant-a", name=uuid.uuid4().hex, enabled=True,
        destination_type=DEST_TYPE_WEBHOOK, config={"url": "https://siem.example.invalid/in"},
        interval_seconds=3600, preset="abuse_detection",
    )
    if key is not None:
        dest.address_hmac_key_encrypted = abuse_preset.seal_key(_encryption(), dest.id, dest.tenant_id, key)
    db.add(dest)
    db.flush()
    return dest


def _lines(payload):
    return [json.loads(line) for line in gzip.decompress(payload).decode().strip().split("\n")]


@pytest.mark.parametrize("keyed", [False, True])
def test_an_export_carries_none_of_the_excluded_columns(db, sent, keyed):
    key = bytes(range(32)) if keyed else None
    _marked_row(db, "row-1")
    _marked_row(db, "row-2", client_ip=None)
    dest = _destination(db, key=key)
    result = AuditExportService(db, _encryption()).run_destination(dest.id)
    assert result.rows_exported == 2
    payload = gzip.decompress(sent[0]).decode()
    assert MARK not in payload
    assert "198.51.100.7" not in payload
    meta, *rows = _lines(sent[0])
    assert meta["_meta"]["preset"] == "abuse_detection"
    assert meta["_meta"]["address_hmac"] is keyed
    assert meta["_meta"]["fields"] == expected_fields(keyed) + ["chain"]
    for row in rows:
        assert list(row) == expected_fields(keyed) + ["chain"]
        assert row["source_network"] == "198.51.100.0/24" and row["llm_total_tokens"] == 42
    if keyed:
        by_id = {r["id"]: r for r in rows}
        assert by_id["row-1"]["client_ip_hmac"] == abuse_preset.address_hmac(key, "198.51.100.7")
        assert by_id["row-2"]["client_ip_hmac"] is None


def test_every_exported_row_stays_verifiable(db, sent):
    row = _marked_row(db, "row-v")
    row.chain_version = canonical.CANONICAL_VERSION
    row.prev_hash = canonical.GENESIS_HASH
    row.row_hash = canonical.hash_row(row, canonical.GENESIS_HASH)
    db.flush()
    dest = _destination(db)
    AuditExportService(db, _encryption()).run_destination(dest.id)
    exported = _lines(sent[0])[1]
    block = exported["chain"]

    class Row:
        pass

    rebuilt = Row()
    for name, value in block["fields"].items():
        setattr(rebuilt, name, value)
    assert canonical.hash_row(rebuilt, block["prev_hash"]) == block["row_hash"] == row.row_hash


def test_a_key_that_does_not_open_fails_the_run_and_sends_nothing(db, sent):
    _marked_row(db, "row-k")
    dest = _destination(db)
    dest.address_hmac_key_encrypted = "not-a-sealed-value"
    db.flush()
    result = AuditExportService(db, _encryption()).run_destination(dest.id)
    assert result.outcome.value == "failure" and not sent


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness():
    from app.api.v1.endpoints.admin.audit_export_destinations import create_audit_export_router

    h = build_admin_harness([create_audit_export_router(_encryption())])
    yield h
    h.close()


WEBHOOK = {"destination_type": DEST_TYPE_WEBHOOK, "config": {"url": "https://siem.example.invalid/in"}}


def _create(h, **body):
    return h.client.post(BASE, json={"name": uuid.uuid4().hex, **WEBHOOK, **body}, headers=h.headers())


def _stored(h, destination_id):
    s = h.Factory()
    try:
        return s.get(AuditExportDestination, destination_id)
    finally:
        s.close()


def test_a_preset_and_an_allowlist_are_refused_together(harness):
    response = _create(harness, preset="abuse_detection", field_allowlist=["id"])
    assert response.status_code == 422 and response.json()["detail"]["code"] == "preset_with_field_allowlist"
    created = _create(harness, field_allowlist=["id"]).json()
    patched = harness.client.patch(f"{BASE}/{created['id']}", json={"preset": "abuse_detection"},
                                   headers=harness.headers())
    assert patched.status_code == 422 and patched.json()["detail"]["code"] == "preset_with_field_allowlist"
    switched = harness.client.patch(f"{BASE}/{created['id']}", json={"preset": "abuse_detection",
                                                                     "field_allowlist": None},
                                    headers=harness.headers())
    assert switched.status_code == 200 and switched.json()["preset"] == "abuse_detection"


def test_an_address_key_needs_the_preset(harness):
    response = _create(harness, address_hmac=True)
    assert response.status_code == 422 and response.json()["detail"]["code"] == "address_hmac_needs_preset"
    created = _create(harness).json()
    for body in ({"rotate_address_hmac_key": True}, {"address_hmac": True}):
        patched = harness.client.patch(f"{BASE}/{created['id']}", json=body, headers=harness.headers())
        assert patched.status_code == 422 and patched.json()["detail"]["code"] == "address_hmac_needs_preset"


def test_the_key_is_generated_never_returned_and_rotated(harness):
    created = _create(harness, preset="abuse_detection", address_hmac=True)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["preset"] == "abuse_detection" and body["has_address_hmac_key"] is True
    stored = _stored(harness, body["id"])
    sealed = stored.address_hmac_key_encrypted
    key = abuse_preset.open_key(_encryption(), stored)
    assert len(key) == 32
    assert sealed not in created.text and key.hex() not in created.text
    listed = harness.client.get(BASE, headers=harness.headers()).text
    assert sealed not in listed and key.hex() not in listed
    rotated = harness.client.patch(f"{BASE}/{body['id']}", json={"rotate_address_hmac_key": True},
                                   headers=harness.headers())
    assert rotated.status_code == 200 and rotated.json()["has_address_hmac_key"] is True
    new_key = abuse_preset.open_key(_encryption(), _stored(harness, body["id"]))
    assert new_key != key
    assert abuse_preset.address_hmac(new_key, "192.0.2.10") != abuse_preset.address_hmac(key, "192.0.2.10")
    s = harness.Factory()
    try:
        from app.database.models.admin import TenantAdminAuditLog

        trail = " ".join(str(r.details) for r in s.query(TenantAdminAuditLog))
    finally:
        s.close()
    assert key.hex() not in trail and new_key.hex() not in trail and sealed not in trail


def test_turning_the_preset_off_removes_the_key(harness):
    created = _create(harness, preset="abuse_detection", address_hmac=True).json()
    off = harness.client.patch(f"{BASE}/{created['id']}", json={"preset": None}, headers=harness.headers())
    assert off.status_code == 200
    assert off.json()["preset"] is None and off.json()["has_address_hmac_key"] is False
    assert _stored(harness, created["id"]).address_hmac_key_encrypted is None


def test_hashing_is_turned_off_and_on_again(harness):
    created = _create(harness, preset="abuse_detection", address_hmac=True).json()
    off = harness.client.patch(f"{BASE}/{created['id']}", json={"address_hmac": False}, headers=harness.headers())
    assert off.json()["has_address_hmac_key"] is False
    on = harness.client.patch(f"{BASE}/{created['id']}", json={"address_hmac": True}, headers=harness.headers())
    assert on.json()["has_address_hmac_key"] is True


def test_the_csv_view_names_the_network_columns():
    from app.services.admin_export import PROXY_LOG_CSV_HEADERS, flatten_proxy_log

    for name in NETWORK:
        assert name in PROXY_LOG_CSV_HEADERS
    flat = flatten_proxy_log({"source_network": "203.0.113.0/24", "network_class": "other",
                              "network_label": "as64500"})
    assert (flat["source_network"], flat["network_class"], flat["network_label"]) == (
        "203.0.113.0/24", "other", "as64500")

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the re-encryption job writes to the log.

A pass over every sealed column runs every `BRUTOR_KEYRING_REENCRYPT_SECS`
(300 s). It used to write one INFO line per column (28) every time, with
nothing to do. Now:

* one INFO summary per run of the job: the columns passed over, what they
  held, what was re-encrypted, failed, conflicted or is left, how long it took;
* a column's own `reencryption_pass` line at DEBUG when the pass had nothing
  to report, at INFO when it re-encrypted a value, conflicted or left one
  under another version, at WARNING when a value failed;
* the key event itself unchanged: every sink (the tests', any other) still
  receives every `reencryption_pass`, with every field. The key events are
  log lines and sinks; nothing of them is stored (the durable record of a
  pass is `keyring_reencryption_status`, one row per column, replaced).
"""

from __future__ import annotations

import logging

import pytest
from app.services.keyring import audit, reencrypt
from app.services.keyring.columns import SealedColumn
from app.services.keyring.reencrypt import PassReport

COLUMNS = [SealedColumn("t_a", "sealed", "id"), SealedColumn("t_b", "sealed", "id"),
           SealedColumn("t_c", "sealed", "id")]


@pytest.fixture
def events():
    seen = []
    remove = audit.add_sink(lambda event, fields: seen.append((event, fields)))
    yield seen
    remove()


def _pass(store, scanned=0, rewrapped=0, conflicts=0, failed=0, remaining=0):
    audit.record("reencryption_pass", store=store, scanned=scanned, rewrapped=rewrapped,
                 conflicts=conflicts, failed=failed, remaining=remaining)


def _key_audit(caplog):
    return [r for r in caplog.records if r.name == audit.LOGGER_NAME]


def test_a_pass_with_nothing_to_report_is_a_debug_line_and_still_an_event(caplog, events):
    caplog.set_level(logging.DEBUG, logger=audit.LOGGER_NAME)
    _pass("llm_model.api_key", scanned=12)
    (record,) = _key_audit(caplog)
    assert record.levelno == logging.DEBUG
    assert "reencryption_pass" in record.getMessage() and '"scanned": 12' in record.getMessage()
    assert events == [("reencryption_pass", {"store": "llm_model.api_key", "scanned": 12, "rewrapped": 0,
                                             "conflicts": 0, "failed": 0, "remaining": 0})]


def test_a_quiet_pass_writes_nothing_at_info(caplog):
    caplog.set_level(logging.INFO, logger=audit.LOGGER_NAME)
    _pass("llm_model.api_key")
    assert _key_audit(caplog) == []


@pytest.mark.parametrize("counts, level", [
    ({"rewrapped": 3}, logging.INFO),
    ({"conflicts": 1}, logging.INFO),
    ({"remaining": 2}, logging.INFO),
    ({"failed": 1, "remaining": 1}, logging.WARNING),
])
def test_a_pass_that_did_or_left_something_is_logged_at_info_or_warning(caplog, events, counts, level):
    caplog.set_level(logging.DEBUG, logger=audit.LOGGER_NAME)
    _pass("mcp_servers.auth_token", scanned=5, **counts)
    (record,) = _key_audit(caplog)
    assert record.levelno == level
    for name, n in counts.items():
        assert f'"{name}": {n}' in record.getMessage()
    assert events[0][1]["store"] == "mcp_servers.auth_token"


def test_every_other_event_keeps_its_level(caplog):
    caplog.set_level(logging.DEBUG, logger=audit.LOGGER_NAME)
    audit.record("version_activated", kid="kr-b", previous="kr-a")
    audit.record("reencryption_value_failed", store="t.c", id="1", reason="does not open")
    assert [r.levelno for r in _key_audit(caplog)] == [logging.INFO, logging.WARNING]


def _run_all(monkeypatch, reports, errors=None):
    """`run_all` over COLUMNS, each pass answering its report (or raising)."""
    errors = errors or {}

    def run_pass(engine, service, column, page_size=reencrypt.PAGE_SIZE):
        if column.name in errors:
            raise RuntimeError(errors[column.name])
        report = reports[column.name]
        _pass(column.name, scanned=report.scanned, rewrapped=report.rewrapped, conflicts=report.conflicts,
              failed=report.failed, remaining=report.remaining_total())
        return report

    monkeypatch.setattr(reencrypt, "run_pass", run_pass)
    monkeypatch.setattr(reencrypt, "_record_status", lambda engine, report: None)
    return reencrypt.run_all(object(), object(), COLUMNS)


def _summary(caplog):
    return [r for r in caplog.records if r.name == reencrypt.SUMMARY_LOGGER]


def test_a_quiet_run_is_one_info_line(caplog, monkeypatch):
    caplog.set_level(logging.INFO)
    reports = {c.name: PassReport(store=c.name, encrypting_kid="kr-a", scanned=4) for c in COLUMNS}
    results = _run_all(monkeypatch, reports)
    assert [r for _c, r, _e in results] == [reports[c.name] for c in COLUMNS]
    info = [r for r in caplog.records if r.levelno >= logging.INFO]
    assert len(info) == 1, [r.getMessage() for r in info]
    (summary,) = _summary(caplog)
    assert summary.levelno == logging.INFO
    message = summary.getMessage()
    for part in ("3 stores", "12 values scanned", "0 rewrapped", "0 failed", "0 conflicts", "0 remaining",
                 "0 stopped"):
        assert part in message, message
    assert " ms" in message


def test_a_busy_run_is_the_summary_and_a_line_for_each_store_that_did_something(caplog, monkeypatch):
    caplog.set_level(logging.INFO)
    reports = {
        "t_a.sealed": PassReport(store="t_a.sealed", encrypting_kid="kr-b", scanned=10, rewrapped=10),
        "t_b.sealed": PassReport(store="t_b.sealed", encrypting_kid="kr-b", scanned=6),
        "t_c.sealed": PassReport(store="t_c.sealed", encrypting_kid="kr-b", scanned=3, failed=1, conflicts=1,
                                 remaining={"kr-a": 2}),
    }
    _run_all(monkeypatch, reports)
    lines = [(r.levelno, r.name, r.getMessage()) for r in caplog.records if r.levelno >= logging.INFO]
    stores = [(level, message) for level, name, message in lines if name == audit.LOGGER_NAME]
    assert [level for level, _m in stores] == [logging.INFO, logging.WARNING]
    assert '"store": "t_a.sealed"' in stores[0][1] and '"store": "t_c.sealed"' in stores[1][1]
    (summary,) = _summary(caplog)
    assert summary.levelno == logging.INFO
    for part in ("3 stores", "19 values scanned", "10 rewrapped", "1 failed", "1 conflicts", "2 remaining"):
        assert part in summary.getMessage(), summary.getMessage()


def test_a_store_whose_pass_stopped_is_counted_in_the_summary(caplog, monkeypatch):
    caplog.set_level(logging.INFO)
    reports = {c.name: PassReport(store=c.name, encrypting_kid="kr-a") for c in COLUMNS}
    results = _run_all(monkeypatch, reports, errors={"t_b.sealed": "the table does not read"})
    assert [e for _c, _r, e in results] == [None, "the table does not read", None]
    (summary,) = _summary(caplog)
    assert "1 stopped" in summary.getMessage()
    assert summary.levelno == logging.WARNING

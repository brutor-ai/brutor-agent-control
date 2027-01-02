# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A stand-in for the Core Gateway's scan worker, for the Control Plane's tests.

The Control Plane only queues scans (`agent_skill_scan_requests`); the core
(`core-gateway/src/services/skill_scan_worker.rs`) claims each request,
has the skill runner scan it and settles it with one evidence row. These
tests have no core, so `CoreDouble` does what the worker does to the
database, in SQL, through the database's own guards: a claim (queued ->
running, one more attempt, a lease) and a settlement (the evidence row and
the request's terminal status, in one transaction, only while the claim
holds the lease). What the runner answered is the test's `outcome`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import text
from ulid import ULID

from app.constants.agent_skill_admission import SCANNER_VERSIONS, ScanStatus, Severity

_REQUEST_STATUS = {
    ScanStatus.CLEAN: "done", ScanStatus.FINDINGS: "done", ScanStatus.INCOMPLETE: "done",
    ScanStatus.TIMEOUT: "timeout", ScanStatus.ERROR: "failed", ScanStatus.NOT_RUN: "failed",
}


@dataclass
class Outcome:
    """What the runner answered for one scan, as the evidence keeps it."""

    status: ScanStatus = ScanStatus.CLEAN
    error_code: Optional[str] = None
    scanner_version: Optional[str] = "<pinned>"
    rules_digest: Optional[str] = "d" * 64
    max_severity: Optional[Severity] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    analyzers: List[str] = field(default_factory=lambda: ["static_analyzer"])
    incomplete_reasons: List[str] = field(default_factory=list)

    @classmethod
    def failure(cls, status: ScanStatus, code: str) -> "Outcome":
        return cls(status, code, scanner_version=None, rules_digest=None, analyzers=[])


def findings(severity: Severity) -> Outcome:
    return Outcome(ScanStatus.FINDINGS, max_severity=severity, analyzers=["static"],
                   findings=[{"rule_id": "R1", "category": "prompt_injection", "severity": severity.value,
                              "analyzer": "static", "file_path": "SKILL.md", "line": 2}])


class CoreDouble:
    WORKER = "sw-test-double"

    def __init__(self, engine):
        self.engine = engine
        self.outcome = Outcome()
        #: Per scanner, when a test wants them to differ.
        self.outcomes: Dict[str, Outcome] = {}
        self.settled: List[Dict[str, Any]] = []
        #: When a scan is finished: a test about old evidence sets it back.
        self.clock = lambda: datetime.now(timezone.utc)

    def requests(self, skill_id: str, statuses=("queued", "running")) -> List[Dict[str, Any]]:
        with self.engine.begin() as c:
            rows = c.execute(text(
                "SELECT * FROM agent_skill_scan_requests WHERE skill_id = :s AND status = ANY(:st) "
                "ORDER BY created_at, id"), {"s": skill_id, "st": list(statuses)}).mappings().all()
        return [dict(r) for r in rows]

    def claim(self, request_id: str, worker: str = WORKER, lease_seconds: int = 300) -> int:
        """The worker's claim: queued (or running with a lapsed lease) ->
        running, one more attempt. Returns the attempt, 0 if nothing was
        claimed."""
        with self.engine.begin() as c:
            row = c.execute(text(
                "UPDATE agent_skill_scan_requests SET status = 'running', attempts = attempts + 1, "
                "lease_owner = :w, lease_expires_at = now() + make_interval(secs => :l), "
                "started_at = COALESCE(started_at, now()) "
                "WHERE id = :id AND (status = 'queued' OR (status = 'running' AND lease_expires_at < now())) "
                "RETURNING attempts"), {"id": request_id, "w": worker, "l": lease_seconds}).first()
        return row[0] if row else 0

    def settle_request(self, request_id: str, outcome: Optional[Outcome] = None, worker: str = WORKER,
                       attempt: Optional[int] = None) -> bool:
        """The worker's settlement of a request it holds: one evidence row
        and the terminal status, together, or neither (the lease lost)."""
        now = self.clock()
        with self.engine.begin() as c:
            req = c.execute(text("SELECT * FROM agent_skill_scan_requests WHERE id = :id FOR UPDATE"),
                            {"id": request_id}).mappings().first()
            if req is None or req["status"] != "running" or req["lease_owner"] != worker or (
                    attempt is not None and req["attempts"] != attempt):
                return False
            o = outcome or self.outcomes.get(req["scanner_id"]) or self.outcome
            version = SCANNER_VERSIONS[req["scanner_id"]] if o.scanner_version == "<pinned>" else o.scanner_version
            scan_id = f"scan-{ULID()}"
            c.execute(text(
                "INSERT INTO agent_skill_scan_evidence (id, scan_request_id, tenant_id, skill_id, content_hash, "
                "scanner_id, scanner_version, rules_digest, policy_fingerprint, status, error_code, max_severity, "
                "findings_count, findings, findings_truncated, analyzers, incomplete_reasons, trigger, "
                "requested_by, started_at, completed_at, duration_ms) VALUES (:id, :rq, :t, :s, :h, :sc, :v, :rd, "
                "NULL, :st, :ec, :ms, :fc, CAST(:f AS json), false, CAST(:a AS json), CAST(:ir AS json), :tr, :rb, "
                ":sa, :ca, 5)"), {
                    "id": scan_id, "rq": req["id"], "t": req["tenant_id"], "s": req["skill_id"],
                    "h": req["content_hash"], "sc": req["scanner_id"], "v": version, "rd": o.rules_digest,
                    "st": o.status.value, "ec": o.error_code, "ms": o.max_severity.value if o.max_severity else None,
                    "fc": len(o.findings), "f": json.dumps(o.findings), "a": json.dumps(o.analyzers),
                    "ir": json.dumps(o.incomplete_reasons), "tr": req["trigger"], "rb": req["requested_by"],
                    "sa": req["started_at"] or now, "ca": now})
            c.execute(text(
                "UPDATE agent_skill_scan_requests SET status = :st, error_code = :ec, completed_at = :ca, "
                "lease_owner = NULL, lease_expires_at = NULL WHERE id = :id"),
                {"st": _REQUEST_STATUS[o.status], "ec": o.error_code, "ca": now, "id": request_id})
        self.settled.append({"request_id": request_id, "scan_id": scan_id, "content_hash": req["content_hash"]})
        return True

    def run(self, skill_id: str, outcome: Optional[Outcome] = None) -> List[str]:
        """Claim and settle every pending request of the version, as the
        worker would; returns the evidence ids."""
        ids = []
        for req in self.requests(skill_id):
            if req["status"] == "queued":
                assert self.claim(req["id"]) == req["attempts"] + 1
            assert self.settle_request(req["id"], outcome), req
            ids.append(self.settled[-1]["scan_id"])
        return ids

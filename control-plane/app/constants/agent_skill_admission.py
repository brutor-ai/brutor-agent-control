# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill admission: origins, scanners, scan statuses and severities.

See `app/services/agent_skill_admission/__init__.py` for the model.
"""

from __future__ import annotations

from enum import Enum


class SkillOrigin(str, Enum):
    """Where a version's content came from (`agent_skills.origin_type`).

    MANUAL: written in the Admin Console or the API by an administrator.
    ZIP: imported from an archive. GIT: synchronised from a skill source.
    NEW_VERSION: a copy of another version (`parent_version_id`). MCP:
    reserved for an MCP Skills import; the database refuses it until one
    exists.

    A new version is NEW_VERSION; its lineage's origin is
    agent_skill_provenance.lineage_origin(skill), and that is the origin
    admission judges it by.
    """

    MANUAL = "manual"
    ZIP = "zip"
    GIT = "git"
    NEW_VERSION = "new_version"   # a copy of another version (parent_version_id)
    MCP = "mcp"                   # reserved for an MCP Skills import; refused by the CHECK until one exists


#: The origins an admission policy has a rule for: the origin of a
#: version's lineage, which is never NEW_VERSION (a copy is judged by its
#: lineage's origin). MCP gets a rule when its import exists.
POLICY_ORIGINS = (SkillOrigin.MANUAL, SkillOrigin.ZIP, SkillOrigin.GIT)

#: The origins whose content an administrator did not write: imported.
EXTERNAL_ORIGINS = frozenset({SkillOrigin.ZIP, SkillOrigin.GIT})


class ScanStatus(str, Enum):
    """A scan's result, as evidence records it.

    CLEAN and FINDINGS are a complete analysis. ERROR, TIMEOUT and NOT_RUN
    are none: never clean. INCOMPLETE is a partial analysis (a scanner that
    says it could not analyse everything): never clean either.
    """

    CLEAN = "clean"
    FINDINGS = "findings"
    ERROR = "error"
    TIMEOUT = "timeout"
    NOT_RUN = "not_run"
    INCOMPLETE = "incomplete"


#: A result that says nothing about the content: the scan did not run, or
#: not to its end.
FAILED_SCAN_STATUSES = (ScanStatus.ERROR.value, ScanStatus.TIMEOUT.value, ScanStatus.NOT_RUN.value,
                        ScanStatus.INCOMPLETE.value)


#: The error code of a scan whose scanner does not work on the machine the
#: skill runner is on: the runner tried it on a test skill of its own, and it
#: failed in the same way (skill-runner src/scanner_check.rs).
SCANNER_BROKEN = "scanner_broken"

#: What a version's scan state reads as for one scanner, besides a stored
#: status: no evidence for its exact content hash, or evidence too old or
#: made by another scanner version; or a scan of exactly this content hash
#: queued, or running in the Core Gateway's scan worker (not yet scanned,
#: never clean, whatever older evidence says).
NOT_SCANNED = "not_scanned"
STALE = "stale"
QUEUED = "queued"
RUNNING = "running"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class ScanRequestStatus(str, Enum):
    """A queued scan (`agent_skill_scan_requests.status`).

    The Control Plane queues a request (QUEUED); the Core Gateway's scan
    worker claims it (RUNNING, under a lease), calls the skill runner and
    settles it with one evidence row: DONE (the runner analysed the content:
    clean, findings or incomplete), TIMEOUT (the scan, or the request's
    deadline, ran out) or FAILED (no analysis: the runner unavailable after
    every attempt, a refusal, the content changed). QUEUED and RUNNING are
    not yet scanned: never clean.
    """

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    TIMEOUT = "timeout"


PENDING_SCAN_STATUSES = (ScanRequestStatus.QUEUED.value, ScanRequestStatus.RUNNING.value)

#: How long a queued scan may take, from the moment it is queued, before it
#: is `timeout`: the Core Gateway's worker settles it so, and until it does
#: the decision reads a request past its deadline as `timeout` too (a
#: gateway that is not running never leaves a version "scanning" forever).
SCAN_REQUEST_DEADLINE_SECONDS = 15 * 60

#: The same for a scheduled scan, which nobody waits for and which lets a
#: person's scan go first.
SCHEDULED_SCAN_DEADLINE_SECONDS = 2 * 60 * 60


class ScanTrigger(str, Enum):
    """Why a scan ran: asked for (`manual`, a rescan included), by a skill
    source's automatic publication (`sync`), or because the newest evidence
    of a published version is old (`scheduled`,
    `app/services/agent_skill_rescan_sweep.py`)."""

    MANUAL = "manual"
    SYNC = "sync"
    SCHEDULED = "scheduled"


class RescanOutcome(str, Enum):
    """What one evidence row of a published version meant when it was judged
    (`agent_skill_rescan_results.outcome`).

    PASSED: a complete result the policy admits, with an exception or
    without. FINDINGS: the version would not be admitted now, because of
    them. FAILED: no complete result. NOT_REQUIRED: the policy does not
    require the scanner for the version's origin. SUPERSEDED: a newer
    result of the scanner was there already.
    """

    PASSED = "passed"
    FINDINGS = "findings"
    FAILED = "failed"
    NOT_REQUIRED = "not_required"
    SUPERSEDED = "superseded"


class RescanAction(str, Enum):
    """What was done about it."""

    NONE = "none"
    ALERTED = "alerted"
    SWITCHED_OFF = "switched_off"


class ExceptionKind(str, Enum):
    """What an admission exception waives, for one scanner (or the content
    check) and one content hash, until it expires.

    FINDINGS: findings at or above the policy's threshold are accepted.
    SCANNER_FAILURE: the scanner's error, timeout, partial analysis or not
    running is accepted (the version has no clean result).

    COMMANDS_ON_LOAD and PREAPPROVED_SHELLS: what the content check
    (`CONTENT_CHECK`) found is accepted; each is waived on its own.

    No exception waives separation of duties, the trusted origins, content
    the content check cannot read, or any runtime rule.
    """

    FINDINGS = "findings"
    SCANNER_FAILURE = "scanner_failure"
    COMMANDS_ON_LOAD = "commands_on_load"
    PREAPPROVED_SHELLS = "preapproved_shells"


#: The first scanner adapter (the runner's `scan.rs`): the Cisco AI Defense
#: skill-scanner, local static analysers.
CISCO_SKILL_SCANNER = "cisco-skill-scanner"

#: The second (the runner's `scan_skillspector.rs`): NVIDIA SkillSpector,
#: static analysers (`--no-llm`), its OSV.dev lookup off, so a skill that
#: declares dependencies scans `incomplete`.
SKILLSPECTOR = "skillspector"

#: Each scanner's id and the version the images pin: evidence of another
#: version is stale.
SCANNER_VERSIONS = {CISCO_SKILL_SCANNER: "2.3.2", SKILLSPECTOR: "2.13.7"}

#: Brutor's own check of a version's files
#: (`app/services/agent_skill_admission/content_check.py`): no scanner, it
#: runs in the Control Plane when a decision is made. An exception to it
#: names it as its `scanner_id`.
CONTENT_CHECK = "brutor-content-check"
#: Raised when the check finds something it did not find before: a
#: distribution clearance decided with another one is decided again.
CONTENT_CHECK_VERSION = "1"

#: The exception kinds of the content check; the others are a scanner's.
CONTENT_CHECK_KINDS = frozenset({ExceptionKind.COMMANDS_ON_LOAD, ExceptionKind.PREAPPROVED_SHELLS})

#: What a distribution clearance is decided with, besides the policy: the
#: scanner versions and the content check's.
DECISION_PINS = {**SCANNER_VERSIONS, CONTENT_CHECK: CONTENT_CHECK_VERSION}

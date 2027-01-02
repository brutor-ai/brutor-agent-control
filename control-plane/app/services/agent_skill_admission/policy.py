# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The tenant's admission policy: what a version needs to be published.

Versioned: each change is a new row of `agent_skill_admission_policies`
(version 1, 2, ...), the newest in force; with none stored, the default
(`DEFAULT_POLICY`, version 0) is. A change names the version it replaces
(`expected_version`), so two administrators never overwrite each other
unseen, and it is audited with the policy before and after.

The default:

* the Cisco skill-scanner is **required** for imported skills (zip, Git and
  any later import source) and optional for skills written in the Admin
  Console; an administrator may require it for
  every skill (`origins.manual.required_scanners`);
* separation of duties for imported skills: the publisher is not one of the
  version's authors (an importer, a sync, an editor);
* findings of severity `high` or above block;
* evidence older than 30 days is stale; an exception lasts at most 90 days;
* every origin is trusted (an origin left out of `trusted_origins` is never
  published);
* NVIDIA SkillSpector is optional everywhere: its evidence is reported, and an
  administrator may require it for any origin (then its `incomplete`, which
  every skill that declares dependencies gets, blocks like an error unless
  an exception accepts it);
* dependency pinning is off for every origin (`dependency_pinning`). The skill
  runner never installs a skill's dependencies (its image has no pip or npm,
  and a script's network is the egress allow-list), so a declared dependency
  is inventory, not something Brutor fetches; blocking every imported skill
  whose requirements use a range would refuse most of them for a risk this
  runtime does not take. An administrator whose skills are also installed
  elsewhere (an agent that runs `pip install -r`) turns it on: `pinned`
  requires every dependency pinned or locked, `pinned_and_hashed` also
  hashed, and both require a complete inventory;
* commands that run when a host loads the skill (`commands_on_load`, found
  by the content check) **block** an imported skill and are reported for one
  written in the Admin Console: whoever writes such a skill sees what it
  runs, whoever imports one may not;
* a shell or an interpreter that `allowed-tools` pre-approves without limits
  (`preapproved_shells`) is reported everywhere. Many honest skills ask for
  one, and Brutor honours none of them;
* a published version is scanned again by itself every 7 days
  (`rescan_days`) by each scanner its origin requires. When a new result
  would no longer admit it, an administrator is alerted; the version is
  switched off only if the policy says so (`on_bad_rescan`).
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional, Tuple

from pydantic import ConfigDict, Field, field_validator, model_validator
from app.core.model_base import BrutorModel
from sqlalchemy import func
from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.agent_skill_admission import (
    CISCO_SKILL_SCANNER,
    SCANNER_VERSIONS,
    Severity,
    POLICY_ORIGINS,
    SkillOrigin,
)
from app.database.models.agent_skill_admission import AgentSkillAdmissionPolicy


class OriginRule(BrutorModel):
    """What a version of one origin needs."""

    model_config = ConfigDict(extra="forbid")

    required_scanners: List[str] = Field(
        default_factory=list,
        description="Scanners whose clean (or below-threshold) fresh result for the version's exact content "
                    "hash is required. A scanner's error, timeout, partial analysis or not running blocks.",
        max_length=8,
    )
    separation_of_duties: bool = Field(
        description="The publisher must not be one of the version's authors (who created it or last changed "
                    "it or one of its files, an importer or a sync included)."
    )
    dependency_pinning: Literal["off", "pinned", "pinned_and_hashed"] = Field(
        "off",
        description="What the version's dependency inventory needs: off (nothing), pinned (every declared or "
                    "locked dependency pinned to one version, or resolved by a lockfile of its directory) or "
                    "pinned_and_hashed (also hashed). Both need a complete inventory: a manifest that is not "
                    "supported or does not parse blocks. No exception waives it."
    )
    commands_on_load: Literal["report", "block"] = Field(
        "block",
        description="Commands in SKILL.md that some hosts run when they load the skill, before the model sees "
                    "it, as Brutor's content check finds them: report (shown with the decision) or block. "
                    "Block also refuses content the check cannot read. An exception of the kind "
                    "commands_on_load accepts them for one content hash."
    )
    preapproved_shells: Literal["report", "block"] = Field(
        "report",
        description="Entries of allowed-tools that pre-approve a shell, an interpreter, a package runner or a "
                    "downloader without limits (Bash, Bash(*), Bash(node:*), npx, curl): report or block, as "
                    "for commands_on_load. An exception of the kind preapproved_shells accepts them."
    )

    @field_validator("required_scanners")
    @classmethod
    def _known_and_unique(cls, v: List[str]) -> List[str]:
        unknown = [s for s in v if s not in SCANNER_VERSIONS]
        if unknown:
            raise ValueError(f"unknown scanner(s): {', '.join(unknown)}; known: {', '.join(sorted(SCANNER_VERSIONS))}")
        if len(set(v)) != len(v):
            raise ValueError("a scanner is named twice")
        return sorted(v)


class AdmissionPolicy(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    origins: Dict[SkillOrigin, OriginRule] = Field(description="The rule of each origin (every origin named)")
    trusted_origins: List[SkillOrigin] = Field(
        description="The origins whose versions may be published at all; a version of another origin never is."
    )
    block_severity: Severity = Field(
        description="Findings at or above this severity block publication (without an exception)."
    )
    max_evidence_age_days: int = Field(ge=1, le=365, description="Scan evidence older than this is stale.")
    max_exception_days: int = Field(ge=1, le=365, description="The longest an exception may last.")
    rescan_days: int = Field(
        7, ge=0, le=365,
        description="A published, enabled version is scanned again when the newest evidence of a scanner its "
                    "origin requires is older than this many days, or was made by another scanner version. 0: "
                    "never by itself. Longer than max_evidence_age_days, the evidence is stale before the scan."
    )
    on_bad_rescan: Literal["alert", "switch_off"] = Field(
        "alert",
        description="What happens when a new result means the version would not be admitted now because of its "
                    "findings: alert (an alert and an audit entry) or switch_off (also enabled=false on the "
                    "version, so the gateway refuses it by name and by id). A scan that fails switches nothing "
                    "off. Copies already distributed are not recalled."
    )

    @model_validator(mode="after")
    def _every_origin(self) -> "AdmissionPolicy":
        missing = [o.value for o in POLICY_ORIGINS if o not in self.origins]
        if missing:
            raise ValueError(f"origins must name every origin; missing: {', '.join(missing)}")
        # A copy is judged by its lineage's origin, and mcp has no import
        # yet: a rule or a trust for either would never apply.
        extra = sorted({o.value for o in [*self.origins, *self.trusted_origins] if o not in POLICY_ORIGINS})
        if extra:
            raise ValueError(f"not an origin a policy has a rule for: {', '.join(extra)}")
        if len(set(self.trusted_origins)) != len(self.trusted_origins):
            raise ValueError("an origin is trusted twice")
        self.trusted_origins = sorted(self.trusted_origins, key=lambda o: o.value)
        return self

    def rule(self, origin: SkillOrigin) -> OriginRule:
        return self.origins[origin]

    def stored(self) -> dict:
        return self.model_dump(mode="json")


DEFAULT_POLICY = AdmissionPolicy(
    origins={
        SkillOrigin.MANUAL: OriginRule(required_scanners=[], separation_of_duties=False,
                                       commands_on_load="report"),
        SkillOrigin.ZIP: OriginRule(required_scanners=[CISCO_SKILL_SCANNER], separation_of_duties=True),
        SkillOrigin.GIT: OriginRule(required_scanners=[CISCO_SKILL_SCANNER], separation_of_duties=True),
    },
    trusted_origins=[SkillOrigin.MANUAL, SkillOrigin.ZIP, SkillOrigin.GIT],
    block_severity=Severity.HIGH,
    max_evidence_age_days=30,
    max_exception_days=90,
)


class PolicyInForce(BrutorModel):
    version: int
    policy: AdmissionPolicy
    is_default: bool
    reason: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[str] = None


def _in_force(row: Optional[AgentSkillAdmissionPolicy]) -> PolicyInForce:
    if row is None:
        return PolicyInForce(version=0, policy=DEFAULT_POLICY, is_default=True)
    return PolicyInForce(
        version=row.version,
        policy=AdmissionPolicy.model_validate(row.policy),
        is_default=False,
        reason=row.reason,
        created_by=row.created_by,
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


def current(db: Session, tenant_id: str) -> PolicyInForce:
    row = (
        db.query(AgentSkillAdmissionPolicy)
        .filter(AgentSkillAdmissionPolicy.tenant_id == tenant_id)
        .order_by(AgentSkillAdmissionPolicy.version.desc())
        .first()
    )
    return _in_force(row)


def versions(db: Session, tenant_id: str, limit: int = 50) -> List[PolicyInForce]:
    rows = (
        db.query(AgentSkillAdmissionPolicy)
        .filter(AgentSkillAdmissionPolicy.tenant_id == tenant_id)
        .order_by(AgentSkillAdmissionPolicy.version.desc())
        .limit(limit)
        .all()
    )
    return [_in_force(r) for r in rows]


class PolicyConflict(Exception):
    """The policy in force is not the version the change was made against."""

    def __init__(self, in_force: int) -> None:
        super().__init__(f"the policy in force is version {in_force}")
        self.in_force = in_force


def save(
    db: Session, tenant_id: str, policy: AdmissionPolicy, *, expected_version: int, actor: Optional[str],
    reason: Optional[str],
) -> Tuple[PolicyInForce, PolicyInForce]:
    """Store `policy` as the next version; `(before, after)`. Raises
    `PolicyConflict` when the version in force is not `expected_version` (the
    unique (tenant, version) key settles a race the same way)."""
    before = current(db, tenant_id)
    if before.version != expected_version:
        raise PolicyConflict(before.version)
    latest = (
        db.query(func.max(AgentSkillAdmissionPolicy.version))
        .filter(AgentSkillAdmissionPolicy.tenant_id == tenant_id)
        .scalar()
    ) or 0
    row = AgentSkillAdmissionPolicy(
        id=f"skap-{ULID()}",
        tenant_id=tenant_id,
        version=latest + 1,
        policy=policy.stored(),
        reason=reason,
        created_by=actor,
    )
    db.add(row)
    db.flush()
    # The new version forgot every distribution clearance of the tenant
    # (`skill_distribution_ddl`): decide them again under it.
    from app.services import agent_skill_distribution

    agent_skill_distribution.refresh_tenant(db, tenant_id, decided_by=actor)
    return before, _in_force(row)

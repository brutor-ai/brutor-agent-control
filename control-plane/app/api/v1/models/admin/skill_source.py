# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Pydantic models for /v1/admin/skill-sources REST API + ingest payload.

Models for the operator-facing CRUD endpoints + the internal
/v1/admin/skill-sources/{id}/sync-ingest endpoint the Rust scheduler
POSTs to with discovered skills.

# Why the ingest endpoint takes a typed payload instead of raw JSON

The Rust scheduler is doing the heavy lifting (cloning the repo,
walking the tree, parsing YAML frontmatter, hashing files). The
Python side trusts that input *structurally* (it's our own
gateway-core talking) but still validates field bounds so a buggy
scheduler can't poison the DB with 10MB description fields.
"""

from __future__ import annotations

import re
from typing import List, Literal, Optional

from pydantic import ConfigDict, Field, SecretStr, field_validator, model_validator
from app.core.model_base import BrutorModel

from app.api.v1.models.admin.agent_skill import SkillBlockMark
from app.database.models.skill_source import (
    ALLOWED_SYNC_STATUSES,
    DEFAULT_SYNC_INTERVAL_SECONDS,
    MAX_SYNC_INTERVAL_SECONDS,
    MIN_SYNC_INTERVAL_SECONDS,
)


# ----------------------------------------------------------------------
# Shared helpers
# ----------------------------------------------------------------------

_REPO_URL_RE = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:\.git)?/?$"
)
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._\-/]{1,255}$")


def _validate_repo_url(value: str) -> str:
    """Today we only support github.com — the Rust scheduler walks
    GitHub's REST tree API. GitLab / Bitbucket / self-hosted git would
    each need its own walker; we'd rather fail loud at create-time
    than pretend the URL works and silently never sync.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("repo_url must be a non-empty string")
    cleaned = value.strip().rstrip("/")
    if not _REPO_URL_RE.match(cleaned):
        raise ValueError(
            "repo_url must be an https://github.com/<owner>/<repo> URL "
            "(GitLab / Bitbucket / self-hosted not yet supported)"
        )
    return cleaned


def _validate_git_ref(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("git_ref must be a non-empty string")
    cleaned = value.strip()
    # Git's actual ref name rules are a maze; this regex catches the
    # 99% case (branch / tag / SHA) and rejects shell-metacharacter
    # injection attempts. Scheduler does final validation against the
    # GitHub API.
    if not _GIT_REF_RE.match(cleaned):
        raise ValueError(
            "git_ref must contain only alphanumerics, dots, hyphens, "
            "underscores, and slashes"
        )
    return cleaned


_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-.]{1,1024}$")


def _validate_token(value: Optional[SecretStr]) -> Optional[SecretStr]:
    """A GitHub token: printable, no whitespace. The value is never quoted
    back."""
    if value is None:
        return None
    if not _TOKEN_RE.match(value.get_secret_value()):
        raise ValueError(
            "github_token must be a GitHub token: up to 1024 letters, digits, "
            "underscores, hyphens and dots"
        )
    return value


_GITHUB_TOKEN_DESCRIPTION = (
    "The tenant's own GitHub token for this repository (write-only). Tested against the "
    "repository before it is saved, stored encrypted, never returned. Required for a "
    "repository that is not public."
)


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------


class SkillSourceCreate(BrutorModel):
    """Admin POST body to register a new skill source."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=255)
    repo_url: str = Field(..., max_length=1024)
    git_ref: str = Field(default="main", max_length=255)
    subpath: Optional[str] = Field(default=None, max_length=512)
    enabled: bool = Field(default=True)
    sync_interval_seconds: int = Field(
        default=DEFAULT_SYNC_INTERVAL_SECONDS,
        ge=MIN_SYNC_INTERVAL_SECONDS,
        le=MAX_SYNC_INTERVAL_SECONDS,
    )
    auto_publish: bool = Field(default=False)
    github_token: Optional[SecretStr] = Field(default=None, description=_GITHUB_TOKEN_DESCRIPTION)

    @field_validator("github_token")
    @classmethod
    def _v_github_token(cls, v: Optional[SecretStr]) -> Optional[SecretStr]:
        return _validate_token(v)

    @field_validator("repo_url")
    @classmethod
    def _v_repo_url(cls, v: str) -> str:
        return _validate_repo_url(v)

    @field_validator("git_ref")
    @classmethod
    def _v_git_ref(cls, v: str) -> str:
        return _validate_git_ref(v)


class SkillSourceUpdate(BrutorModel):
    """Admin PATCH body. All fields optional. `repo_url` + `git_ref`
    are immutable after create (drop the source and re-register if
    you want a different target — keeps re-ingest semantics simple)."""

    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    subpath: Optional[str] = Field(default=None, max_length=512)
    enabled: Optional[bool] = None
    sync_interval_seconds: Optional[int] = Field(
        default=None,
        ge=MIN_SYNC_INTERVAL_SECONDS,
        le=MAX_SYNC_INTERVAL_SECONDS,
    )
    auto_publish: Optional[bool] = None
    github_token: Optional[SecretStr] = Field(
        default=None,
        description=_GITHUB_TOKEN_DESCRIPTION + " A new token replaces the stored one (a rotation).",
    )
    clear_github_token: bool = Field(
        default=False,
        description=(
            "Delete the stored credential. Refused for a repository that is not public "
            "without one."
        ),
    )

    @field_validator("github_token")
    @classmethod
    def _v_github_token(cls, v: Optional[SecretStr]) -> Optional[SecretStr]:
        return _validate_token(v)

    @model_validator(mode="after")
    def _v_one_credential_change(self) -> "SkillSourceUpdate":
        if self.clear_github_token and self.github_token is not None:
            raise ValueError("send github_token or clear_github_token, not both")
        return self


# ----------------------------------------------------------------------
# Response models
# ----------------------------------------------------------------------


class SkillSourceCredentialScope(BrutorModel):
    """What GitHub said of the credential when it was last tested."""

    model_config = ConfigDict(extra="ignore")

    repository: str
    repository_private: bool
    # The credential's permissions on the repository: pull, triage, push,
    # maintain, admin.
    permissions: List[str] = Field(default_factory=list)
    # A classic token's OAuth scopes; null for a token GitHub states none for.
    token_scopes: Optional[List[str]] = None
    expires_at: Optional[str] = None


class SkillSourceCredential(BrutorModel):
    """The source's credential as it is shown: never its value."""

    model_config = ConfigDict(extra="ignore")

    state: Literal["not_set", "valid", "invalid"]
    # The credential's reference, new at every save; what the audit trail records.
    ref: Optional[str] = None
    # From the token's prefix alone (a fine-grained or classic personal access token, ...).
    token_kind: Optional[str] = None
    scope: Optional[SkillSourceCredentialScope] = None
    checked_at: Optional[str] = None
    error: Optional[str] = None


class SkillSourceResponse(BrutorModel):
    """Full skill-source row for admin UI display."""

    model_config = ConfigDict(extra="ignore")

    id: str
    tenant_id: str
    name: str
    repo_url: str
    git_ref: str
    subpath: Optional[str] = None
    enabled: bool
    sync_interval_seconds: int
    auto_publish: bool
    status: str
    last_synced_at: Optional[str] = None
    last_attempted_at: Optional[str] = None
    last_commit_sha: Optional[str] = None
    sync_error: Optional[str] = None
    discovered_skill_count: int = 0
    credential: SkillSourceCredential
    # The reference of the credential the last sync read with: a credential
    # reference, `platform:BRUTOR_GITHUB_TOKEN` or `anonymous`.
    last_sync_credential_ref: Optional[str] = None
    # Whether the operator lists this repository for the platform token.
    platform_token_allowed: bool = False
    blocked: Optional[SkillBlockMark] = Field(
        None, description="The entry of the block list that holds for this repository: the source is not "
                          "synchronised until it is lifted")
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    created_by: Optional[str] = None


class SkillSourceListResponse(BrutorModel):
    sources: List[SkillSourceResponse]
    total: int


# ----------------------------------------------------------------------
# Ingest payload (Rust scheduler → Python)
# ----------------------------------------------------------------------


class DiscoveredSkillFile(BrutorModel):
    """One file the scheduler found within a discovered skill directory.
    `kind` mirrors the on-disk layout: SKILL.md, scripts/, references/,
    assets/.
    """

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=1024)
    # `skill_md` | `script` | `reference` | `asset`
    kind: str = Field(..., min_length=1, max_length=32)
    # Plain text OR base64 for binary assets (caller sets encoding).
    content: str = Field(..., max_length=10_000_000)  # 10 MB hard cap
    encoding: str = Field(default="utf-8", max_length=16)
    mime_type: Optional[str] = Field(default=None, max_length=200)


class DiscoveredSkill(BrutorModel):
    """One discovered skill = one SKILL.md + sibling files, as the
    repository holds them. Nothing is parsed by the sender: the ingest reads
    `skill_md` (and `settings`, the skill's `brutor.skill.yaml`) with the
    one parser of the format (`app/services/agent_skill_format`), as a zip
    import does, and refuses a skill that does not conform.
    """

    model_config = ConfigDict(extra="forbid")

    # The relative path of the SKILL.md within the repo, used as the
    # stable key for matching re-syncs to existing rows.
    skill_path: str = Field(..., min_length=1, max_length=1024)
    # The SKILL.md as the repository holds it (frontmatter and body).
    skill_md: str = Field(..., max_length=5_100_000)
    # The skill's brutor.skill.yaml, when the repository has one.
    settings: Optional[str] = Field(default=None, max_length=262_144)
    # Sibling files keyed by relative path:
    files: List[DiscoveredSkillFile] = Field(default_factory=list)


class SkillSourceIngestRequest(BrutorModel):
    """The full payload the scheduler posts after walking a repo.

    `commit_sha` is the SHA the scheduler resolved the ref to — every
    skill below carries that same SHA into `agent_skills.source_commit_sha`.
    If the scheduler can't resolve the ref it should report an error
    via /sync-error instead of posting this with a null sha.
    """

    model_config = ConfigDict(extra="forbid")

    # A full commit id (SHA-1 or SHA-256 object format): it is the
    # synchronised versions' source digest (`git:<commit>:<path>`).
    commit_sha: str = Field(..., pattern=r"^([0-9a-f]{40}|[0-9a-f]{64})$")
    discovered: List[DiscoveredSkill] = Field(default_factory=list)
    # Skill paths that exist in the DB tagged to this source but were
    # NOT found in this sync run. Caller may decide to mark them
    # deprecated rather than delete (we want to preserve execution
    # history). For now, the Python side just reports them in the
    # response — actual deprecation is a follow-up admin action.
    removed_paths: List[str] = Field(default_factory=list)


class SkillSourceIngestSummary(BrutorModel):
    """What the ingest endpoint returns to the scheduler."""

    model_config = ConfigDict(extra="ignore")

    source_id: str
    commit_sha: str
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    skipped: int = 0
    errors: List[str] = Field(default_factory=list)
    # A source with auto_publish: the versions admission admitted and
    # published, and `<path>: not published: <requirement>:<state>, ...`
    # for each it did not (they stay validated; a person publishes them).
    auto_published: int = 0
    auto_publish_refused: List[str] = Field(default_factory=list)


class SkillSourceVersionRequest(BrutorModel):
    """Which skill to make a new version of."""

    model_config = ConfigDict(extra="forbid")

    skill_id: str = Field(..., max_length=255, description="A published, deprecated, archived or revoked version "
                                                           "that this source brought in.")


class SkillSourceVersionResponse(BrutorModel):
    """The new draft."""

    skill_id: str
    name: str = Field(description="The skill's name. Another one than before when the repository renamed the skill.")
    version: str
    commit_sha: str = Field(description="The commit it was read at.")
    groups_carried: bool = Field(description="Whether it has the groups and switches of the version it follows. Not "
                                             "for a renamed skill, nor when the source publishes automatically.")


class SkillSourceSyncErrorRequest(BrutorModel):
    """Posted by the scheduler when a sync attempt fails before it
    can produce an ingest payload (network error, parse error, etc.).
    Records the failure on the row so the admin UI shows it."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=8000)

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Skill source sync scheduler — background asyncio loop that wakes
every minute, finds due SkillSource rows, walks each one's GitHub
repo, and feeds discovered skills + sibling files into the existing
`_ingest_discovered_skills` reconciler.

Mirrors the pattern used by `audit_export_scheduler` and
`llm_retirement_warner`:

  * One asyncio task, NOT one per source.
  * `asyncio.to_thread(...)` for the DB-bound work so SQLAlchemy's
    sync session doesn't fight the event loop.
  * The async GitHub walks happen on the loop directly (httpx
    AsyncClient).
  * Per-source failures are caught and recorded on the row via
    `record_error()`; the loop never dies on one bad repo.
  * Per-tick beacon written FIRST so the badge doesn't flap.
  * Each source reads its repository with its own credential, or the
    platform token for an allow-listed public repository, or none
    (`credentials.py`); every sync is audited with the reference of the
    credential it used, never its value.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx
from app.services.outbound_http import outbound_async_client

from app.constants.agent_skill_block_list import SOURCE_BLOCKED_CODE
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database import SessionLocal
from app.database.models.scheduler_runtime_state import (
    SCHEDULER_SKILL_SOURCE_SYNC,
)
from app.services.scheduler_leader import run_as_leader
from app.services.tenant.tenant_work import held_tenants
from app.services import agent_skill_block_list as block_list
from app.services.skill_source_sync import credentials
from app.services.skill_source_sync.credentials import (
    CredentialRefused,
    CredentialRejected,
    RepositoryNotVisible,
    ResolvedCredential,
)
from app.services.skill_source_sync.github_walker import (
    GithubError,
    GithubRateLimitedError,
    SiblingFile,
    SkillTooLargeError,
    check_size_caps,
    check_skill_total,
    classify_sibling,
    collect_sibling_files,
    decode_blob_for_storage,
    fetch_blob,
    fetch_tree,
    find_skill_md_paths,
    parse_github_url,
    skill_dir_of,
    tree_size_of_skill,
)
from app.services.tenant import outgoing, standing


log = logging.getLogger("brutor-skill-source-sync")
_brutor_log = BrutorLogger("brutor-skill-source-sync")


# Wake every minute. SkillSource intervals are minutes-to-hours, so
# 60s granularity is more than enough; tighter ticks would just burn
# DB queries finding "nothing's due yet".
TICK_INTERVAL_SECONDS = 60


# Cap concurrent sources per tick. Most installs have <10 sources
# total, so this rarely kicks in — but it keeps a 100-source tenant
# from saturating the GitHub rate limit in a single burst.
MAX_CONCURRENT_SOURCES = 4


async def skill_source_sync_loop(
    tick_interval_seconds: int = TICK_INTERVAL_SECONDS,
) -> None:
    """The actual background loop. Long-running, never returns under
    normal operation.

    Args:
        tick_interval_seconds: Override for tests. Production should
            leave at the default.
    """
    log.info(
        "Skill source sync scheduler started — tick every %ds",
        tick_interval_seconds,
    )
    while True:
        try:
            # Per-tick beacon. Best-effort: a
            # beacon write failure logs but never blocks the tick.
            await asyncio.to_thread(_write_beacon_safe)
            await _run_due_sources()
        except Exception:
            # Defensive — per-source failures are already caught
            # inside `_sync_one_source`. This catches catastrophic
            # failures (DB unreachable, etc.) so the loop doesn't
            # silently die.
            log.exception(
                "Skill source sync scheduler tick failed at the top level"
            )
        await asyncio.sleep(tick_interval_seconds)


def _write_beacon_safe() -> None:
    """Write the per-tick beacon. Runs inside `asyncio.to_thread` so
    the sync SQLAlchemy session doesn't block the event loop. Failure
    is non-fatal."""
    from app.services.system_ops.schedulers import write_beacon

    db = SessionLocal()
    try:
        write_beacon(db, "skill_source_sync")
    except Exception:
        log.exception("Skill source sync beacon write failed (non-fatal)")
    finally:
        db.close()


async def _run_due_sources() -> None:
    """One scheduler tick:
      1. Fetch the list of due source IDs (sync, short DB session).
      2. Open ONE httpx AsyncClient for the whole tick (connection
         pooling).
      3. Process each due source. We bound concurrency with a
         semaphore — see MAX_CONCURRENT_SOURCES rationale at module
         top.
    """
    # Leader election (app/services/scheduler_leader.py). Gunicorn's
    # default 2 workers each run this loop, and `_claim_source`'s CAS is
    # a read-then-write with no row lock — two workers can both see the
    # row `idle` and both walk the same GitHub repo, burning double the
    # rate limit for one sync. Gating the *selection* means only the
    # winning worker even attempts a claim; `run_as_leader` returns None
    # on a skipped tick, which falls through the empty check below.
    due = await asyncio.to_thread(
        run_as_leader, SCHEDULER_SKILL_SOURCE_SYNC, _fetch_due_sources
    )
    if not due:
        log.debug("Skill source sync tick: no sources due")
        return

    sem = asyncio.Semaphore(MAX_CONCURRENT_SOURCES)
    # One source of a tenant at a time: many repositories of one tenant, or a
    # very large one, leave places to the others.
    of_tenant: Dict[str, asyncio.Semaphore] = {tenant_id: asyncio.Semaphore(1) for _, tenant_id in due}
    # httpx.AsyncClient + connection-pool. One client per tick gives
    # GitHub's TCP/TLS overhead a chance to amortise across sibling
    # blob fetches; reopening per-source would be measurably slower.
    async with outbound_async_client(
        follow_redirects=True,
        timeout=httpx.Timeout(30.0),
        # GitHub asks API clients to set a UA. Some endpoints
        # 403 without it.
        headers={"User-Agent": "brutor-skill-source-sync/1.0"},
    ) as client:
        async def _bounded(source_id: str, tenant_id: str) -> None:
            async with of_tenant[tenant_id], sem:
                await _sync_one_source(client, source_id)

        await asyncio.gather(
            *(_bounded(sid, tenant_id) for sid, tenant_id in due),
            return_exceptions=False,
        )


def _fetch_due_sources() -> List[Tuple[str, str]]:
    """Return the id and tenant of all SkillSource rows that are due for a sync.

    Rule (delegated to `SkillSource.is_due()` so the model owns the
    state machine): enabled AND not currently syncing AND elapsed-
    time check passes.

    We pre-filter in SQL on the easy predicates (enabled, status) to
    keep the candidate set small, then evaluate `is_due()` in Python
    because it does timezone-aware arithmetic that's awkward in SQL.
    The sources of a tenant whose work waits (`tenant_work.py`) stay due.
    """
    from app.database.models.skill_source import (
        SYNC_STATUS_SYNCING,
        SkillSource,
    )

    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        rows = (
            standing.working(db.query(SkillSource), SkillSource.tenant_id, standing.START_WORK)
            .filter(
                SkillSource.enabled.is_(True),
                SkillSource.status != SYNC_STATUS_SYNCING,
            )
            .all()
        )
        due = [r for r in rows if r.is_due(now)]
        # A source of a blocked repository waits until the entry is lifted;
        # the list of sources says so (`blocked`).
        due = [r for r in due if block_list.source_block(db, r.tenant_id, r.repo_url) is None]
        held = held_tenants(db, (r.tenant_id for r in due))
        return [(r.id, r.tenant_id) for r in due if r.tenant_id not in held]
    finally:
        db.close()


async def _sync_one_source(
    client: httpx.AsyncClient, source_id: str
) -> None:
    """End-to-end sync of a single source.

      1. CAS the row to `syncing` (short DB session).
      2. Walk GitHub (async, no DB).
      3. Fetch SKILL.md + sibling blobs (async, no DB).
      4. Hand the discovered set to `_ingest_discovered_skills`
         (short DB session — the existing reconciler).
      5. Finish or record the error (short DB session).

    All per-source exceptions land in `record_error()`; we don't
    re-raise.
    """
    # Step 1 — claim the row. If is_due() raced and another scheduler
    # already started this one, the CAS short-circuits.
    claim = await asyncio.to_thread(_claim_source, source_id)
    if not claim:
        return
    credential = claim.credential
    token = credential.token
    subpath = claim.subpath

    try:
        # Step 2 + 3 — walk GitHub. First what GitHub says of the
        # repository to this credential: a repository it cannot see is
        # refused before anything of it is asked for, and the platform
        # token reads only one GitHub reports public.
        owner, repo = parse_github_url(claim.repo_url)
        repository = f"{owner}/{repo}"
        try:
            access = await credentials.fetch_repo_access(client, owner, repo, token)
        except (RepositoryNotVisible, CredentialRejected) as e:
            if isinstance(e, CredentialRejected) and credential.source == credentials.SOURCE_TENANT:
                await asyncio.to_thread(_mark_credential_invalid, source_id, credential.ref, str(e))
            raise CredentialRefused(
                credentials.refusal_for(e, credential.source, repository) + ". Nothing was read."
            ) from None
        credentials.check_for_sync(access, credential, repository)
        if access.canonical_url:
            await asyncio.to_thread(_refuse_blocked, claim.tenant_id, access.canonical_url)
        git_ref = claim.git_ref
        commit_sha, entries = await fetch_tree(
            client, owner, repo, git_ref, token
        )
        skill_md_entries = find_skill_md_paths(entries, subpath)
        if not skill_md_entries:
            # Empty repo / wrong subpath / etc. is a real operator
            # error — record it on the row so the Sources tab shows
            # something useful, but don't crash.
            await asyncio.to_thread(
                _finish_or_error,
                source_id,
                credential,
                commit_sha=commit_sha,
                error_message=(
                    "no SKILL.md files found"
                    + (f" under subpath {subpath!r}" if subpath else "")
                ),
            )
            return

        discovered_list = []
        refused: list = []
        unread: list = []  # the download failed: nothing is known of the skill
        for skill_md_entry in skill_md_entries:
            try:
                discovered = await _build_discovered_skill(
                    client, owner, repo, token, entries, skill_md_entry
                )
            except SkillTooLargeError as e:
                # Past the per-skill limit: reported on the source with the
                # other refusals of this sync, the others go on.
                from app.api.v1.endpoints.admin.skill_sources import refused_line

                refused.append(refused_line(skill_md_entry.path, str(e)))
                _brutor_log.warning(
                    "skill_source_sync: refused one skill (too large)",
                    context={"source_id": source_id, "path": skill_md_entry.path, "reason": e.reason},
                )
                continue
            except SkillRefused as e:
                # A skill the sync cannot take whole (a file too large or that
                # could not be downloaded, a SKILL.md that is not UTF-8):
                # reported on the source with the other refusals, never
                # ingested with a file missing; the others go on.
                from app.api.v1.endpoints.admin.skill_sources import refused_line

                refused.append(refused_line(skill_md_entry.path, str(e), e.reason))
                _brutor_log.warning(
                    "skill_source_sync: refused one skill",
                    context={"source_id": source_id, "path": skill_md_entry.path, "reason": e.reason},
                )
                continue
            except GithubRateLimitedError:
                # Rate limit is a hard stop — don't try the next
                # skill, abort the whole source. The outer `except
                # GithubRateLimitedError` records the error on the
                # row and the next tick (after the limit resets)
                # picks up where we left off.
                raise
            except GithubError as e:
                # One skill that could not be downloaded: reported on the
                # source, the next tick tries again; the others go on.
                from app.api.v1.endpoints.admin.skill_sources import refused_line

                refused.append(refused_line(skill_md_entry.path, str(e)[:300], "skill_fetch_failed"))
                unread.append(skill_md_entry.path)
                _brutor_log.warning(
                    "skill_source_sync: refused one skill (download failed)",
                    context={
                        "source_id": source_id,
                        "path": skill_md_entry.path,
                        "error": str(e)[:500],
                    },
                )
                continue
            discovered_list.append(discovered)

        # Step 4 + 5 — call the existing reconciler in a thread.
        await asyncio.to_thread(
            _ingest_and_finish,
            source_id,
            credential,
            commit_sha,
            discovered_list,
            refused,
            unread,
        )

    except GithubRateLimitedError as e:
        # Special-case rate-limit so it shows up clearly in the
        # Sources tab. Logging at WARN (not ERROR) because the
        # tenant can fix this by saving a credential on the source —
        # paging on-call isn't appropriate.
        log.warning(
            "skill_source_sync: %s hit GitHub rate limit — "
            "a credential saved on the source raises the limit",
            source_id,
        )
        await asyncio.to_thread(
            _finish_or_error,
            source_id,
            credential,
            commit_sha=None,
            error_message=str(e),
        )
    except GithubError as e:
        # Hard GitHub-level failure (404 repo, malformed JSON, etc.) —
        # record it on the row, no commit_sha to stamp because we
        # never got one. A refusal by the credential rules lands here too.
        await asyncio.to_thread(
            _finish_or_error,
            source_id,
            credential,
            commit_sha=None,
            error_message=str(e),
        )
    except Exception as e:  # noqa: BLE001
        # Anything else (bug, OOM, etc.) — same handling, but at
        # ERROR level so it shows up in alerting.
        log.exception(
            "skill_source_sync: unexpected error syncing %s", source_id
        )
        await asyncio.to_thread(
            _finish_or_error,
            source_id,
            credential,
            commit_sha=None,
            error_message=f"unexpected: {type(e).__name__}: {str(e)[:500]}",
        )


@dataclass(frozen=True)
class _Claim:
    tenant_id: str
    repo_url: str
    git_ref: str
    subpath: Optional[str]
    credential: ResolvedCredential


def _encryption_service() -> Any:
    """The installation's encryption service, or None where there is no
    key (a stored credential then cannot be read, and is not replaced)."""
    from app.services.config_manager import ConfigManager
    from app.services.oauth.encryption_service import EncryptionService

    try:
        return EncryptionService(config_manager=ConfigManager(validate=False))
    except ValueError:
        return None


def _claim_source(source_id: str) -> Optional[_Claim]:
    """CAS the row to `syncing` and return what the walker needs, with the
    credential it reads with. Returns None if the row vanished, was
    already claimed (race against another scheduler — should not happen
    in single-replica mode but we handle it cheaply), or its credential
    refuses the sync (recorded on the row and audited)."""
    from app.database.models.skill_source import (
        SYNC_STATUS_IDLE,
        SkillSource,
    )

    db = SessionLocal()
    try:
        row = (
            db.query(SkillSource).filter(SkillSource.id == source_id).first()
        )
        if row is None:
            return None
        if row.status != SYNC_STATUS_IDLE and row.status != "failed":
            # Either someone else has it OR is_due() lied to us.
            # Bail without touching the row.
            return None
        block = block_list.source_block(db, row.tenant_id, row.repo_url)
        if block is not None:
            row.record_error(block.sentence)
            db.commit()
            return None
        row.begin_sync()
        db.commit()
        # Resolved here so the async path opens no session. The token
        # stays in memory for the walk and is never written anywhere.
        try:
            credential = credentials.resolve_for_sync(row, _encryption_service())
        except CredentialRefused as refusal:
            from app.database.models.skill_source import CREDENTIAL_INVALID

            row.record_error(str(refusal))
            row.last_sync_credential_ref = row.credential_ref
            # A credential that cannot be decrypted is shown invalid, with
            # the reason, until it is saved again.
            if row.credential_status != CREDENTIAL_INVALID:
                row.credential_status = CREDENTIAL_INVALID
                row.credential_error = str(refusal)[:2000]
                row.credential_checked_at = datetime.now(timezone.utc)
            db.commit()
            _audit_sync(
                db,
                row,
                credential_ref=row.credential_ref,
                credential_source=credentials.SOURCE_TENANT,
                success=False,
                error=str(refusal),
            )
            return None
        return _Claim(
            tenant_id=row.tenant_id,
            repo_url=row.repo_url,
            git_ref=row.git_ref or "main",
            subpath=row.subpath,
            credential=credential,
        )
    finally:
        db.close()


class RepositoryBlocked(GithubError):
    """The repository is on the tenant's block list: nothing of it is written."""


def _refuse_blocked(tenant_id: str, canonical_url: str) -> None:
    """Raise `RepositoryBlocked` when the name GitHub gives the repository now
    is on the block list (it was renamed or moved)."""
    db = SessionLocal()
    try:
        block = block_list.source_block(db, tenant_id, canonical_url)
        if block is not None:
            raise RepositoryBlocked(f"{block.sentence} Nothing was read.")
    finally:
        db.close()


def _mark_credential_invalid(source_id: str, credential_ref: str, reason: str) -> None:
    """GitHub rejected the source's credential during a sync: shown invalid
    until it is replaced or tested again. A credential rotated meanwhile is
    left alone."""
    from app.database.models.skill_source import CREDENTIAL_INVALID, SkillSource

    db = SessionLocal()
    try:
        row = db.query(SkillSource).filter(SkillSource.id == source_id).first()
        if row is None or row.credential_ref != credential_ref:
            return
        row.credential_status = CREDENTIAL_INVALID
        row.credential_error = reason[:2000]
        row.credential_checked_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


def _audit_sync(
    db,
    source,
    *,
    credential_ref: Optional[str],
    credential_source: str,
    success: bool,
    commit_sha: Optional[str] = None,
    discovered_count: Optional[int] = None,
    error: Optional[str] = None,
) -> None:
    """One row in the tenant's audit trail per sync: which credential it
    read with, by reference. The scheduler is the actor."""
    from app.constants.admin import AdminType
    from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger

    details = {
        "actor": f"skill-source-sync:{source.id}",
        "repo_url": source.repo_url,
        "git_ref": source.git_ref,
        "credential_ref": credential_ref,
        "credential_source": credential_source,
    }
    if commit_sha:
        details["commit_sha"] = commit_sha
    if discovered_count is not None:
        details["discovered_count"] = discovered_count
    if error:
        details["error"] = error[:500]
    try:
        UnifiedAdminAuditLogger().log(
            action="skill_source_sync",
            db=db,
            admin_id=None,
            admin_type=AdminType.TENANT_ADMIN_TYPE,
            success=success,
            resource_type="skill_source",
            resource_id=source.id,
            tenant_id=source.tenant_id,
            details=details,
        )
    except Exception:  # noqa: BLE001 — never fail a sync on its audit
        log.exception("skill_source_sync: audit of %s failed", source.id)


class SkillRefused(ValueError):
    """A discovered skill the sync cannot take whole, with the reason."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


async def _build_discovered_skill(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    token: Optional[str],
    entries: list,
    skill_md_entry,
):
    """Fetch one SKILL.md + its sibling files and assemble the
    DiscoveredSkill payload that `_ingest_discovered_skills`
    expects.

    Returns the Pydantic model instance directly so the caller can
    just hand the list to the ingestor.
    """
    # Lazy import to keep this module light at FastAPI startup.
    from app.api.v1.models.admin.skill_source import (
        DiscoveredSkill,
        DiscoveredSkillFile,
    )

    # Size guard — refuse comically large SKILL.md before paying for
    # the blob download.
    size_err = check_size_caps(skill_md_entry, "skill_md")
    if size_err:
        raise SkillRefused("skill_md_too_large", size_err)
    # The whole skill against the per-skill limit, from the tree's sizes,
    # before any of it is downloaded.
    skill_dir = skill_dir_of(skill_md_entry.path)
    label = skill_dir.rsplit("/", 1)[-1] if skill_dir else skill_md_entry.path
    check_skill_total(label, tree_size_of_skill(entries, skill_md_entry))

    raw = await fetch_blob(client, owner, repo, skill_md_entry.sha, token)
    try:
        skill_md_text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SkillRefused("skill_md_encoding", (
            f"SKILL.md at {skill_md_entry.path} is not UTF-8 (an invalid byte at offset {e.start})")) from e

    # Sibling files. Skill dir is the parent of SKILL.md. The skill's
    # `brutor.skill.yaml` is its settings, read by the ingest, never a file.
    from app.services.agent_skill_format.sidecar import SIDECAR_FILENAME

    siblings = collect_sibling_files(entries, skill_dir) if skill_dir else []
    settings_path = f"{skill_dir}/{SIDECAR_FILENAME}" if skill_dir else SIDECAR_FILENAME
    settings_text: Optional[str] = None
    settings_entry = next((e for e in (siblings if skill_dir else entries) if e.path == settings_path), None)
    if settings_entry is not None:
        size_err = check_size_caps(settings_entry, "skill_md")
        if size_err:
            raise SkillRefused("sidecar_too_large", f"{settings_path}: {size_err}")
        raw_settings = await fetch_blob(client, owner, repo, settings_entry.sha, token)
        try:
            settings_text = raw_settings.decode("utf-8")
        except UnicodeDecodeError as e:
            raise SkillRefused("sidecar_encoding", f"{settings_path} is not UTF-8 (an invalid byte at offset "
                                                   f"{e.start})") from e
        siblings = [s for s in siblings if s.path != settings_path]

    files: list = []
    for s in siblings:
        # classify_sibling always buckets into script/reference/asset —
        # it never drops a file (the spec permits arbitrary sibling
        # dirs, which all bucket to asset). The stored filename keeps the
        # full root-relative path, so the bucket is only a UI grouping.
        kind = classify_sibling(s.path, skill_dir)
        size_err = check_size_caps(s, kind)
        if size_err:
            # A skill is synced whole or not at all: a skill missing one of
            # its files would not be what the repository holds.
            raise SkillRefused("archive_file_too_large", f"{s.path}: {size_err}")
        # A rate limit propagates (every remaining call would fail the same
        # way until it resets); any other failure refuses this skill.
        raw_blob = await fetch_blob(client, owner, repo, s.sha, token)
        # decode_blob_for_storage returns the EFFECTIVE kind it
        # decided on (may differ from the classifier's guess when a
        # binary tarball / image is committed under scripts/ or
        # references/). The decoder auto-demotes to "asset" rather
        # than dropping the file.
        content, encoding, effective_kind = decode_blob_for_storage(
            raw_blob, kind
        )
        if effective_kind != kind:
            _brutor_log.info(
                "skill_source_sync: demoted non-text sibling to asset",
                context={
                    "path": s.path,
                    "original_kind": kind,
                    "effective_kind": effective_kind,
                },
            )
        files.append(
            DiscoveredSkillFile(
                path=s.path,
                kind=effective_kind,
                content=content,
                encoding=encoding,
                mime_type=None,
            )
        )

    # Again from what was downloaded (GitHub does not always state a size).
    from app.services import agent_skill_size

    check_skill_total(label, agent_skill_size.discovered_bytes(skill_md_text, files))

    return DiscoveredSkill(
        skill_path=skill_md_entry.path,
        skill_md=skill_md_text,
        settings=settings_text,
        files=files,
    )


class NotInRepository(GithubError):
    """The repository has no SKILL.md at the path asked for."""


async def read_one_skill(tenant_id: str, owner: str, repo: str, git_ref: str, path: str,
                         credential: ResolvedCredential) -> tuple:
    """(commit, `DiscoveredSkill`) of the skill whose SKILL.md is at `path`, read
    under the rules a sync reads the repository by."""
    repository = f"{owner}/{repo}"
    async with outbound_async_client(
        follow_redirects=True,
        timeout=httpx.Timeout(30.0),
        headers={"User-Agent": "brutor-skill-source-sync/1.0"},
    ) as client:
        try:
            access = await credentials.fetch_repo_access(client, owner, repo, credential.token)
        except (RepositoryNotVisible, CredentialRejected) as e:
            raise CredentialRefused(credentials.refusal_for(e, credential.source, repository) + ".") from None
        credentials.check_for_sync(access, credential, repository)
        if access.canonical_url:
            await asyncio.to_thread(_refuse_blocked, tenant_id, access.canonical_url)
        commit_sha, entries = await fetch_tree(client, owner, repo, git_ref, credential.token)
        entry = next((e for e in find_skill_md_paths(entries, None) if e.path == path), None)
        if entry is None:
            raise NotInRepository(path)
        return commit_sha, await _build_discovered_skill(client, owner, repo, credential.token, entries, entry)


def _ingest_and_finish(
    source_id: str,
    credential: ResolvedCredential,
    commit_sha: str,
    discovered_list: list,
    refused: Sequence[str] = (),
    unread: Sequence[str] = (),
) -> None:
    """Call the existing `_ingest_discovered_skills` reconciler
    and then flip the row to `idle` with the discovered count."""
    from app.api.v1.endpoints.admin.skill_sources import (
        _ingest_discovered_skills,
    )
    from app.api.v1.models.admin.skill_source import (
        SkillSourceIngestRequest,
    )
    from app.database.models.skill_source import SkillSource

    db = SessionLocal()
    try:
        source = (
            db.query(SkillSource).filter(SkillSource.id == source_id).first()
        )
        if source is None:
            return
        payload = SkillSourceIngestRequest(
            commit_sha=commit_sha,
            discovered=discovered_list,
            removed_paths=[],
        )
        try:
            summary = _ingest_discovered_skills(
                db=db,
                source=source,
                payload=payload,
                logger=_brutor_log,
                refused=refused,
                unread=unread,
            )
        except Refusal as refusal:
            if refusal.detail["code"] != SOURCE_BLOCKED_CODE:
                raise
            # Blocked while the repository was being read.
            db.rollback()
            raise RepositoryBlocked(refusal.detail["message"]) from None
        # `_ingest_discovered_skills` commits internally. Now flip
        # the source row to idle.
        source.finish_sync(
            commit_sha=commit_sha,
            discovered_count=len(discovered_list),
        )
        source.last_sync_credential_ref = credential.ref
        db.commit()
        _audit_sync(
            db,
            source,
            credential_ref=credential.ref,
            credential_source=credential.source,
            success=True,
            commit_sha=commit_sha,
            discovered_count=len(discovered_list),
        )
        log.info(
            "skill_source_sync: %s synced — created=%d updated=%d "
            "unchanged=%d skipped=%d",
            source_id,
            summary.created,
            summary.updated,
            summary.unchanged,
            summary.skipped,
        )
    finally:
        db.close()


def _finish_or_error(
    source_id: str,
    credential: ResolvedCredential,
    *,
    commit_sha: Optional[str],
    error_message: Optional[str],
) -> None:
    """Helper used on the failure paths: record the error if any,
    else mark idle with the resolved commit_sha. Always commits."""
    from app.database.models.skill_source import SkillSource

    db = SessionLocal()
    try:
        source = (
            db.query(SkillSource).filter(SkillSource.id == source_id).first()
        )
        if source is None:
            return
        if error_message:
            source.record_error(error_message)
        elif commit_sha:
            source.finish_sync(commit_sha=commit_sha, discovered_count=0)
        source.last_sync_credential_ref = credential.ref
        db.commit()
        _audit_sync(
            db,
            source,
            credential_ref=credential.ref,
            credential_source=credential.source,
            success=not error_message,
            commit_sha=commit_sha,
            error=error_message,
        )
    finally:
        db.close()


def start_skill_source_sync_scheduler() -> asyncio.Task:
    """Spawn the scheduler as a background asyncio task. Call once at
    FastAPI lifespan startup. Returns the task so the lifespan
    handler can cancel it on shutdown."""
    log.info("Starting skill source sync scheduler")
    return asyncio.create_task(
        skill_source_sync_loop(),
        name="skill-source-sync-scheduler",
    )


def trigger_sync_now(source_id: str) -> asyncio.Task:
    """Fire-and-forget an immediate sync of one source on the
    running event loop. Used by the `POST /{source_id}/refresh`
    admin endpoint so the operator sees the row go to `syncing`
    within a second of clicking, instead of waiting up to a minute
    for the periodic scheduler to tick.

    Safe to call repeatedly — the underlying `_claim_source` does
    a status-check CAS so a refresh that races with the periodic
    scheduler quietly bails on the second one.

    Returns the task so callers in tests can `await` it; the
    endpoint just lets it run in the background and returns.
    """
    log.info(
        "skill_source_sync: immediate-sync requested for %s", source_id
    )

    async def _run_one_off() -> None:
        # Local httpx client — we don't share the tick loop's
        # client because the lifecycles are independent.
        async with outbound_async_client(
            follow_redirects=True,
            timeout=httpx.Timeout(30.0),
            headers={"User-Agent": "brutor-skill-source-sync/1.0"},
        ) as client:
            await _sync_one_source(client, source_id)

    task = asyncio.create_task(
        _run_one_off(),
        name=f"skill-source-sync-refresh-{source_id}",
    )
    outgoing.goes_on(task)
    return task

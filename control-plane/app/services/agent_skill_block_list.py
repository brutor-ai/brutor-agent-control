# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The block list for skills: content and repositories a tenant wants nothing of.

An entry names one exact version by its **content hash**, or a **repository**
(or everything of one owner) by its one key (`repository_identity`). While it
is live:

* a matching version is not published, not switched on, not distributed and
  not exported, and none is imported or synchronised. It is a requirement of
  the admission decision (`agent_skill_admission/decision.py`) that no
  exception waives; the other paths ask `refuse_if_blocked`. Every refusal has
  the code `skill_blocked` and the entry's reason;
* a source of a blocked repository is not created, switched on or refreshed,
  and one that is there is not synchronised (`source_block`).

The database holds the same (`app/database/skill_block_list_ddl.py`).

**Adding an entry** (`add`) also looks at what is there. For a content hash,
the matching published or deprecated version is revoked in the same
transaction (`agent_skill_lifecycle.revoke`): the gateway refuses it on the
next call and stops the runs that loaded it. For a repository that is the
administrator's choice; the versions left running are named. Distribution ends
either way: the clearance is decided again. Revoking is final: lifting an
entry (`lift`) brings no version back.

The content hash covers the name, the version number and every setting, so a
copy under another version number is another content hash. An entry therefore
also keeps the digest of the version's **files** (`bundle_digest`: SKILL.md and
every other file, byte for byte), when the tenant had a version with that hash,
and holds for versions with the same files too. The same of the files that
version was imported from, as they came (`original_digest`,
`agent_skill_original`): that is what a computer has that took the skill from
its repository. It only refuses those: one that
is served already goes on running and is named (`same_files_running`), and its
distribution ends. "New version" copies the files as they are, so its copy is
refused until something in them is changed.

**No window**: whoever makes a version available takes the tenant's lock
shared, and `add` and `lift` take it alone (`lock`), before any row lock. See
the database module for why that is enough.

Both editions (Community).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

from sqlalchemy import and_, func, or_, text
from sqlalchemy.orm import Session
from ulid import ULID

from app.constants.agent_skill import SkillStatus
from app.constants.agent_skill_block_list import (
    BLOCKED_CODE,
    SOURCE_BLOCKED_CODE,
    VERSIONS_LISTED,
    BlockKind,
    BlockMatch,
)
from app.core.refusal import Refusal
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_block import AgentSkillBlock
from app.database.models.skill_source import SkillSource
from app.database.skill_block_list_ddl import LOCK_PREFIX
from app.services import agent_skill_original, repository_identity

#: The statuses a version is served in, by name or by id: what an entry revokes.
SERVED = (SkillStatus.PUBLISHED, SkillStatus.DEPRECATED)


def lock(db: Session, tenant_id: str, *, alone: bool = False) -> None:
    """The tenant's block-list lock to the end of the transaction: shared for
    whoever makes a version available, alone for who changes the list. Taken
    before any row of a skill is locked, so the two never wait on each other
    crosswise."""
    if db.get_bind().dialect.name != "postgresql":
        return
    fn = "pg_advisory_xact_lock" if alone else "pg_advisory_xact_lock_shared"
    db.execute(text(f"SELECT {fn}(hashtextextended(:key, 0))"), {"key": LOCK_PREFIX + tenant_id})


# ----------------------------------------------------------------------------- what is blocked


@dataclass(frozen=True)
class Match:
    """A live entry that holds for something, and how it matches it."""

    entry: AgentSkillBlock
    by: BlockMatch

    def mark(self) -> Dict[str, Any]:
        return self.entry.mark(self.by.value)

    @property
    def sentence(self) -> str:
        what = {BlockMatch.CONTENT_HASH: "This exact content is",
                BlockMatch.FILES: "A version with the same files is",
                BlockMatch.REPOSITORY: f"{self.entry.value} is"}[self.by]
        end = "" if self.entry.reason.endswith((".", "!", "?")) else "."
        return f"{what} on the block list: {self.entry.reason}{end}"


def _live(db: Session, tenant_id: str):
    return db.query(AgentSkillBlock).filter(AgentSkillBlock.tenant_id == tenant_id,
                                            AgentSkillBlock.lifted_at.is_(None))


_ORDER = (BlockMatch.CONTENT_HASH, BlockMatch.FILES, BlockMatch.REPOSITORY)


class Files(NamedTuple):
    """The digests of one version's files: in our form, and as they were imported."""

    bundle_digest: Optional[str] = None
    original_digest: Optional[str] = None

    @property
    def known(self) -> set:
        return {d for d in self if d}

    @classmethod
    def of(cls, skill: AgentSkill, bundle_digest: Optional[str] = None) -> "Files":
        return cls(bundle_digest or skill.bundle_digest, agent_skill_original.of(skill, bundle_digest))


NO_FILES = Files()


def _narrowest(entries: Iterable[AgentSkillBlock], *, content_hash: Optional[str] = None,
               files: Files = NO_FILES, repository: Optional[str] = None) -> Optional[Match]:
    """The match a refusal names: the exact content, then the same files, then
    the longest repository key."""
    found = []
    for e in entries:
        if e.kind == BlockKind.REPOSITORY.value:
            if repository and repository_identity.covers(e.value, repository):
                found.append(Match(e, BlockMatch.REPOSITORY))
        elif content_hash and e.value == content_hash:
            found.append(Match(e, BlockMatch.CONTENT_HASH))
        elif files.known & {e.bundle_digest, e.original_digest}:
            found.append(Match(e, BlockMatch.FILES))
    return min(found, key=lambda m: (_ORDER.index(m.by), -len(m.entry.value), m.entry.created_at), default=None)


def _wanted(hashes: Iterable[Optional[str]], files: Iterable[Files], repositories: Iterable[Optional[str]]):
    """The entries that could match any of these, as a condition; None for none."""
    of_hash, of_files = {h for h in hashes if h}, {d for f in files for d in f.known}
    keys = {k for r in repositories if r for k in repository_identity.covering_keys(r)}
    wanted = []
    if of_hash:
        wanted.append(and_(AgentSkillBlock.kind == BlockKind.CONTENT_HASH.value, AgentSkillBlock.value.in_(of_hash)))
    if of_files:
        wanted.append(or_(AgentSkillBlock.bundle_digest.in_(of_files), AgentSkillBlock.original_digest.in_(of_files)))
    if keys:
        wanted.append(and_(AgentSkillBlock.kind == BlockKind.REPOSITORY.value, AgentSkillBlock.value.in_(keys)))
    return or_(*wanted) if wanted else None


def find(db: Session, tenant_id: str, *, content_hash: Optional[str] = None, files: Files = NO_FILES,
         repository: Optional[str] = None) -> Optional[Match]:
    """The live entry that holds for this content, these files or this
    repository key."""
    wanted = _wanted([content_hash], [files], [repository])
    if wanted is None:
        return None
    return _narrowest(_live(db, tenant_id).filter(wanted).all(), content_hash=content_hash, files=files, repository=repository)


def prospective_identity(db: Session, skill: AgentSkill) -> Tuple[Optional[str], Optional[str]]:
    """The content hash and the digest of the files that a draft (flushed,
    files and all) would get if it were validated now, as the database computes
    them; of any other version, the ones it has."""
    if skill.content_hash or db.get_bind().dialect.name != "postgresql":
        return skill.content_hash, skill.bundle_digest
    row = db.execute(text(
        "SELECT encode(sha256(convert_to(m, 'UTF8')), 'hex'), brutor_skill_manifest_bundle(m) "
        "FROM (SELECT brutor_skill_manifest(a) AS m FROM agent_skills a WHERE a.id = :id AND a.tenant_id = :tenant) x"),
        {"id": skill.id, "tenant": skill.tenant_id}).first()
    return (row[0], row[1]) if row is not None else (None, None)


def block_of(db: Session, skill: AgentSkill) -> Optional[Match]:
    """The entry that holds for a version. A draft has no content hash and no
    digest yet: they are computed, but only when an entry names a content."""
    content_hash, bundle_digest = skill.content_hash, skill.bundle_digest
    if not content_hash:
        named = _live(db, skill.tenant_id).filter(AgentSkillBlock.kind == BlockKind.CONTENT_HASH.value)
        if db.query(named.exists()).scalar():
            content_hash, bundle_digest = prospective_identity(db, skill)
    return find(db, skill.tenant_id, content_hash=content_hash, files=Files.of(skill, bundle_digest),
                repository=skill.source_repository)


def marks(db: Session, tenant_id: str, skills: Sequence[AgentSkill]) -> Dict[str, Dict[str, Any]]:
    """`{skill id: its mark}` for the blocked ones of a page of one tenant's
    versions, with one query. A draft is marked for its repository only."""
    wanted = _wanted([s.content_hash for s in skills], [Files.of(s) for s in skills],
                     [s.source_repository for s in skills])
    if wanted is None:
        return {}
    entries = _live(db, tenant_id).filter(wanted).all()
    out: Dict[str, Dict[str, Any]] = {}
    for s in skills if entries else ():
        match = _narrowest(entries, content_hash=s.content_hash, files=Files.of(s),
                           repository=s.source_repository)
        if match is not None:
            out[s.id] = match.mark()
    return out


def refusal(match: Match, what: str, **context: Any) -> Refusal:
    return Refusal(409, BLOCKED_CODE, f"{what}. {match.sentence} Only lifting the entry changes that.",
                   block=match.mark(), **context)


def refuse_if_blocked(db: Session, skill: AgentSkill, done: str) -> None:
    """`409 skill_blocked` when a live entry matches `skill`; `done` is what is
    refused ("published", "switched on", ...). Takes the tenant's lock."""
    match = block_of_incoming(db, skill)
    if match is not None:
        raise refusal(match, f"Skill '{skill.name}' v{skill.version} is not {done}", skill_id=skill.id)


def block_of_incoming(db: Session, skill: AgentSkill) -> Optional[Match]:
    """`block_of` under the tenant's lock, for a version about to be made
    available, or a draft just imported or synchronised."""
    lock(db, skill.tenant_id)
    return block_of(db, skill)


# ----------------------------------------------------------------------------- sources


def source_block(db: Session, tenant_id: str, *repositories: Optional[str]) -> Optional[Match]:
    """The live entry that holds for a source: for its address, or for the
    name GitHub says the repository has now (a repository that was renamed or
    moved answers under its old name too)."""
    for repository in repositories:
        match = find(db, tenant_id, repository=repository_identity.key_or_text(repository)) if repository else None
        if match is not None:
            return match
    return None


def refuse_blocked_source(db: Session, tenant_id: str, done: str, *repositories: Optional[str]) -> None:
    """`409 skill_source_blocked`. Takes the tenant's lock."""
    lock(db, tenant_id)
    match = source_block(db, tenant_id, *repositories)
    if match is not None:
        raise Refusal(409, SOURCE_BLOCKED_CODE, f"The source is not {done}. {match.sentence} "
                                                "Only lifting the entry changes that.", block=match.mark())


def source_marks(db: Session, tenant_id: str, sources: Sequence[SkillSource]) -> Dict[str, Dict[str, Any]]:
    entries = _live(db, tenant_id).filter(AgentSkillBlock.kind == BlockKind.REPOSITORY.value).all() if sources else []
    out: Dict[str, Dict[str, Any]] = {}
    for s in sources if entries else ():
        match = _narrowest(entries, repository=repository_identity.key_or_text(s.repo_url))
        if match is not None:
            out[s.id] = match.mark()
    return out


# ----------------------------------------------------------------------------- the list


@dataclass(frozen=True)
class Target:
    kind: BlockKind
    value: str

    @property
    def whole_owner(self) -> bool:
        return self.kind == BlockKind.REPOSITORY and repository_identity.is_owner(self.value)


def existing(db: Session, tenant_id: str, target: Target) -> Optional[AgentSkillBlock]:
    return _live(db, tenant_id).filter(AgentSkillBlock.kind == target.kind.value,
                                       AgentSkillBlock.value == target.value).first()


def files_of(db: Session, tenant_id: str, content_hash: str) -> Files:
    """The digests of the files of the tenant's version with this content hash;
    none when there is no such version (nothing tells the files from the hash)."""
    skill = db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id,
                                        AgentSkill.content_hash == content_hash).limit(1).one_or_none()
    return Files.of(skill) if skill is not None else NO_FILES


def learn_original(db: Session, skill: AgentSkill) -> None:
    """The original of a version became known: an entry for its content hash,
    live or lifted, that knows none holds for it too. The caller took the
    tenant's lock before it wrote the version: an entry added meanwhile waits,
    and reads the original from the version."""
    original = agent_skill_original.of(skill)
    if not (original and skill.content_hash):
        return
    db.query(AgentSkillBlock).filter(
        AgentSkillBlock.tenant_id == skill.tenant_id, AgentSkillBlock.kind == BlockKind.CONTENT_HASH.value,
        AgentSkillBlock.value == skill.content_hash, AgentSkillBlock.original_digest.is_(None),
    ).update({AgentSkillBlock.original_digest: original}, synchronize_session="fetch")


def same_files(db: Session, tenant_id: str, target: Target, files: Files):
    """The tenant's versions with these files that are not the target itself,
    as a query; None when the files are not known."""
    if target.kind != BlockKind.CONTENT_HASH or not files.known:
        return None
    return db.query(AgentSkill).filter(
        AgentSkill.tenant_id == tenant_id, AgentSkill.content_hash != target.value,
        or_(AgentSkill.bundle_digest.in_(files.known),
            and_(agent_skill_original.IS_ITS_OWN, AgentSkill.original_digest.in_(files.known))))


def matching(db: Session, tenant_id: str, target: Target):
    """The tenant's versions the target names (not those that only have the
    same files), as a query: what revoking is about."""
    q = db.query(AgentSkill).filter(AgentSkill.tenant_id == tenant_id)
    if target.kind == BlockKind.CONTENT_HASH:
        return q.filter(AgentSkill.content_hash == target.value)
    return q.filter(or_(AgentSkill.source_repository == target.value,
                        AgentSkill.source_repository.startswith(target.value + "/", autoescape=True)))


def matching_sources(db: Session, tenant_id: str, target: Target) -> List[SkillSource]:
    if target.kind != BlockKind.REPOSITORY:
        return []
    rows = db.query(SkillSource).filter(SkillSource.tenant_id == tenant_id).order_by(SkillSource.name, SkillSource.id)
    return [s for s in rows if repository_identity.covers(target.value, repository_identity.key_or_text(s.repo_url))]


def listed(q, *, limit: int = VERSIONS_LISTED, offset: int = 0) -> Tuple[List[AgentSkill], int]:
    """One page of matching versions, the served ones first, and their number."""
    first = or_(*(AgentSkill.status == s for s in SERVED))
    rows = q.order_by(first.desc(), AgentSkill.name, AgentSkill.created_at.desc(), AgentSkill.id)
    return rows.offset(offset).limit(limit).all(), q.order_by(None).with_entities(func.count(AgentSkill.id)).scalar()


@dataclass
class Added:
    entry: AgentSkillBlock
    #: False: a live entry for it was there, and stays as it was written.
    created: bool
    revoked: List[AgentSkill] = field(default_factory=list)
    #: Served versions the entry matches that go on running (a repository's).
    left_running: List[AgentSkill] = field(default_factory=list)
    #: Served versions with the same files as the blocked one, which go on
    #: running too: an entry never revokes them.
    same_files_running: List[AgentSkill] = field(default_factory=list)
    #: Of both, the ones whose distribution ended with the entry.
    distribution_ended: List[AgentSkill] = field(default_factory=list)


def add(db: Session, tenant_id: str, target: Target, *, reason: str, actor: str, revoke_versions: bool,
        revoke: Callable[[AgentSkill, AgentSkillBlock], Any]) -> Added:
    """Write the entry, or find the live one there is, and deal with what it
    matches. `revoke` withdraws one version (locked) with its audit record.
    The caller commits: all of it or nothing."""
    lock(db, tenant_id, alone=True)
    entry = existing(db, tenant_id, target)
    created = entry is None
    if entry is None:
        files = files_of(db, tenant_id, target.value) if target.kind == BlockKind.CONTENT_HASH else NO_FILES
        entry = AgentSkillBlock(id=f"skb-{ULID()}", tenant_id=tenant_id, kind=target.kind.value, value=target.value,
                                bundle_digest=files.bundle_digest, original_digest=files.original_digest,
                                reason=reason, created_by=actor, created_at=datetime.now(timezone.utc))
        db.add(entry)
        db.flush()
    out = Added(entry, created)
    served = (matching(db, tenant_id, target).filter(AgentSkill.status.in_(SERVED))
              .order_by(AgentSkill.id).populate_existing().with_for_update().all())
    for skill in served:
        if revoke_versions or target.kind == BlockKind.CONTENT_HASH:
            revoke(skill, entry)
            out.revoked.append(skill)
        else:
            out.left_running.append(skill)
    alike = same_files(db, tenant_id, target, Files(entry.bundle_digest, entry.original_digest))
    if alike is not None:
        out.same_files_running = alike.filter(AgentSkill.status.in_(SERVED)).order_by(AgentSkill.id).all()
    out.distribution_ended = _decide_again(db, [*out.left_running, *out.same_files_running], actor)
    return out


def lift(db: Session, entry: AgentSkillBlock, *, reason: str, actor: str) -> List[AgentSkill]:
    """Lift a live entry (its tenant's lock is taken here; the row is read
    again under it). Returns the versions whose distribution was decided
    again. No revoked version comes back."""
    lock(db, entry.tenant_id, alone=True)
    db.refresh(entry, with_for_update=True)
    if entry.lifted_at is not None:
        raise Refusal(409, "skill_block_lifted", f"The entry was lifted already, by {entry.lifted_by}: "
                                                 f"{entry.lift_reason}", block_id=entry.id)
    entry.lifted_at = datetime.now(timezone.utc)
    entry.lifted_by = actor
    entry.lift_reason = reason
    db.flush()
    target = Target(BlockKind(entry.kind), entry.value)
    versions = []
    for q in (matching(db, entry.tenant_id, target), same_files(db, entry.tenant_id, target, Files(entry.bundle_digest, entry.original_digest))):
        if q is not None:
            versions += q.filter(AgentSkill.status == SkillStatus.PUBLISHED).order_by(AgentSkill.id).all()
    return _decide_again(db, versions, actor)


def _decide_again(db: Session, skills: Sequence[AgentSkill], actor: str) -> List[AgentSkill]:
    """The distribution clearance again, for the versions that have the switch on."""
    from app.services import agent_skill_distribution as distribution

    on = [s for s in skills if s.distribution_enabled]
    for skill in on:
        distribution.refresh(db, skill, decided_by=actor)
    return on


def entries(db: Session, tenant_id: str, *, live: Optional[bool], kind: Optional[BlockKind], limit: int,
            offset: int) -> Tuple[List[AgentSkillBlock], int]:
    """One page of the list, the newest first."""
    q = db.query(AgentSkillBlock).filter(AgentSkillBlock.tenant_id == tenant_id)
    if live is not None:
        q = q.filter(AgentSkillBlock.lifted_at.is_(None) if live else AgentSkillBlock.lifted_at.isnot(None))
    if kind is not None:
        q = q.filter(AgentSkillBlock.kind == kind.value)
    rows = q.order_by(AgentSkillBlock.created_at.desc(), AgentSkillBlock.id.desc()).offset(offset).limit(limit).all()
    return rows, q.count()

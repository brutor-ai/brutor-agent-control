# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Where a skill version came from: the provenance columns of `agent_skills`.

Every write path that makes a version states its provenance through this
module, so the columns mean the same thing whoever wrote them:

==========================  =============================================  ===============
made by                     source_digest / source_locator                 verification
==========================  =============================================  ===============
the Admin Console or API    none                                           unsigned
a zip import                sha256:<archive> / zip:<uploaded file name>    unknown
a skill-source sync         git:<commit>:<path of SKILL.md> / repo URL     unknown
a new version               the parent's (the lineage's import)            the parent's
==========================  =============================================  ===============

A new version also records its parent (`parent_version_id`), so a version's
lineage reads back to the version that was imported or written: the chain
of provenance is kept, never replaced by "the copy is a manual skill".

* `source_digest` is integrity evidence of what was imported, never
  publisher authentication. The content identity of the version itself is
  its content hash and bundle digest (`agent_skill_identity`).
* `source_locator` is redacted (`redact_locator`): a URL keeps its scheme,
  host, port and path, and loses its user information (a token in
  `https://x-access-token:...@host/...` among them), its query and its
  fragment. The database refuses a locator that still has any of them
  (`ck_agent_skills_source_locator`).
* `verification_status`: nothing verifies a publisher signature yet, so
  imported content is `unknown` and content written here is `unsigned`; the
  database refuses `verified` and `invalid` until a verifier exists. Trust is
  never inferred from a repository URL or a claimed publisher name.
* Once a version is fixed (published, deprecated, archived), its source
  digest and locator cannot change, and its parent only becomes NULL when
  the parent is deleted (`skill_version_lock`).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import asdict, dataclass
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from app.constants.agent_skill_provenance import (
    GIT_DIGEST_PREFIX,
    MAX_LOCATOR_CHARS,
    MAX_SOURCE_DIGEST_CHARS,
    ZIP_DIGEST_PREFIX,
    ZIP_LOCATOR_PREFIX,
    VerificationStatus,
)

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
# `user@host:path`, git's scp-like syntax (no scheme).
_SCP = re.compile(r"(?:[^@/:\s]+@)?(?P<host>[A-Za-z0-9.-]+):(?P<path>(?!//).+)")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


@dataclass(frozen=True)
class Provenance:
    parent_version_id: Optional[str] = None
    source_digest: Optional[str] = None
    source_locator: Optional[str] = None
    verification_status: str = VerificationStatus.UNSIGNED.value

    def apply(self, skill) -> None:
        for key, value in asdict(self).items():
            setattr(skill, key, value)

    def columns(self) -> dict:
        return asdict(self)


def _printable(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")


def redact_locator(raw: Optional[str]) -> Optional[str]:
    """`raw` without credentials, query or fragment, and without control
    characters; None for nothing left."""
    if raw is None:
        return None
    text = _printable(raw.strip())
    if not text:
        return None
    if _SCHEME.match(text):
        parts = urlsplit(text)
        host = parts.hostname or ""
        if ":" in host:  # an IPv6 literal
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = host + (f":{port}" if port else "")
        text = urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))
    else:
        scp = _SCP.fullmatch(text)
        if scp:
            text = f"{scp.group('host')}:{scp.group('path')}"
        # A '?' or '#' can carry a token in any form.
        text = re.split(r"[?#]", text, maxsplit=1)[0]
    text = text[:MAX_LOCATOR_CHARS]
    return text or None


def manual() -> Provenance:
    """Content written here: no source, unsigned."""
    return Provenance()


def zip_archive(zip_bytes: bytes, zip_filename: str) -> Provenance:
    """A version imported from the zip `zip_bytes` uploaded as `zip_filename`."""
    name = _printable(zip_filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = re.split(r"[?#]", name, maxsplit=1)[0] or "archive.zip"
    return Provenance(
        source_digest=ZIP_DIGEST_PREFIX + hashlib.sha256(zip_bytes).hexdigest(),
        source_locator=(ZIP_LOCATOR_PREFIX + name)[:MAX_LOCATOR_CHARS],
        verification_status=VerificationStatus.UNKNOWN.value,
    )


def git_source(repo_url: str, commit_sha: str, skill_path: str) -> Provenance:
    """A version synchronised from `skill_path` at `commit_sha` of `repo_url`."""
    commit = (commit_sha or "").lower()
    if not _COMMIT.fullmatch(commit):
        raise ValueError(f"not a commit id: {commit_sha!r}")
    path = _printable(skill_path or "")
    if not path:
        raise ValueError("a synchronised skill has a path")
    return Provenance(
        source_digest=f"{GIT_DIGEST_PREFIX}{commit}:{path}"[:MAX_SOURCE_DIGEST_CHARS],
        source_locator=redact_locator(repo_url),
        verification_status=VerificationStatus.UNKNOWN.value,
    )


def new_version(parent) -> Provenance:
    """A new version of `parent`: its lineage's import, and the parent."""
    return Provenance(
        parent_version_id=parent.id,
        source_digest=parent.source_digest,
        source_locator=parent.source_locator,
        verification_status=parent.verification_status or VerificationStatus.UNSIGNED.value,
    )


def lineage_origin(skill) -> str:
    """Where the version's lineage began, from its source digest: `zip`,
    `git`, or `manual` (written here). The origin an admission rule applies
    to a new version (`origin_type` `new_version`), whose own origin says only
    that it was copied."""
    digest = skill.source_digest or ""
    if digest.startswith(GIT_DIGEST_PREFIX):
        return "git"
    if digest.startswith(ZIP_DIGEST_PREFIX):
        return "zip"
    return "manual"


def is_imported(skill) -> bool:
    """Whether the version's lineage began with an import (zip or git): its
    content was not written here."""
    return skill.source_digest is not None

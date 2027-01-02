# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The files a version was imported from, as they came.

An import writes the frontmatter of the SKILL.md anew (`agent_skill_format/
skill_md.py`), so the version's `bundle_digest` is that of **our form** of the
skill. A computer that has the skill straight from its repository has other
bytes, and another digest. A version therefore also keeps the digest of the
original:

* `original_digest`: the portable bundle digest of the files as they came,
  under the CLI's rules for a copy on a computer (`cli/crates/brutor-cli/src/
  skill_files.rs`): every file by its path and bytes; not the
  `brutor.skill.yaml` at its top, nor a `.DS_Store` that Finder wrote;
* `original_bundle_digest`: the bundle digest our form of those files has.

The two are a pair, and the pair is why no edit has to forget it: the original
is this version's **while its files are the ones that were imported**, that is
while `original_bundle_digest` is its `bundle_digest` (`of`, `IS_ITS_OWN`). A
draft that is edited after the import has another digest; one whose number
alone changes, or a copy of it, keeps its original.

Read by the block list (an entry holds for the original too), by the check of
the skills on a computer (the core gateway's `services/skill_check.rs`) and by
the comparison of a version with its repository (`agent_skill_upstream`). A
version imported before these columns has none; a sync fills them when the
repository still holds the version's files. The database keeps the pair as it
is once it belongs to a fixed version (`app/database/skill_original_ddl.py`).
"""

from __future__ import annotations

from typing import Iterable, List, NamedTuple, Optional, Tuple

from sqlalchemy import and_

from app.database.models.agent_skill import AgentSkill
from app.services import agent_skill_identity
from app.services.agent_skill_format.sidecar import SIDECAR_FILENAME
from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md

#: The first bytes of the file Finder writes into a folder it shows.
_DS_STORE_START = b"\x00\x00\x00\x01Bud1"

#: As a condition: the version's original is known, and its files are of it.
IS_ITS_OWN = and_(AgentSkill.original_digest.isnot(None),
                  AgentSkill.original_bundle_digest == AgentSkill.bundle_digest)


class Original(NamedTuple):
    digest: str
    bundle_digest: str

    def apply(self, skill: AgentSkill) -> None:
        skill.original_digest, skill.original_bundle_digest = self


def _counts(path: str, data: bytes) -> bool:
    if path == SIDECAR_FILENAME:
        return False
    return not (path.rsplit("/", 1)[-1] == ".DS_Store" and data.startswith(_DS_STORE_START))


def copy_digest(files: Iterable[Tuple[str, bytes]]) -> str:
    """The digest `brutor skills check` computes of a folder with these files."""
    return agent_skill_identity.bundle_digest_of_bytes([(p, d) for p, d in files if _counts(p, d)])


def original_of(skill_md: bytes, fields: SkillFields, body: str, files: List[Tuple[str, bytes]]) -> Original:
    """The pair for an import of `skill_md` (its bytes as they came, read as
    `fields` and `body`) and `files` (path in the skill, bytes)."""
    path = agent_skill_identity.SKILL_MD_PATH
    ours = render_skill_md(fields, body).encode("utf-8")
    return Original(copy_digest([(path, skill_md), *files]),
                    agent_skill_identity.bundle_digest_of_bytes([(path, ours), *files]))


def of(skill: AgentSkill, bundle_digest: Optional[str] = None) -> Optional[str]:
    """The original's digest while the version's files are the imported ones.
    `bundle_digest`: a draft's, which its row does not have."""
    mine = bundle_digest or skill.bundle_digest
    return skill.original_digest if mine and skill.original_bundle_digest == mine else None

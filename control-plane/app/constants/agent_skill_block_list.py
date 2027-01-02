# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The block list for skills (`app/services/agent_skill_block_list.py`)."""

from __future__ import annotations

from enum import Enum


class BlockKind(str, Enum):
    """What an entry names. CONTENT_HASH: one exact version, by its content
    hash. REPOSITORY: a repository, or everything of an owner, by its key
    (`app/services/repository_identity.py`)."""

    CONTENT_HASH = "content_hash"
    REPOSITORY = "repository"


class BlockMatch(str, Enum):
    """How an entry matches a version. CONTENT_HASH: it is the very version.
    FILES: a version with the same files (its `bundle_digest`: SKILL.md and
    every other file, byte for byte, or the files it was imported from) and
    another version number or settings.
    REPOSITORY: it came from there."""

    CONTENT_HASH = "content_hash"
    FILES = "files"
    REPOSITORY = "repository"


#: The refusal's code, the admission requirement and the reason of a refused
#: import or synchronisation.
BLOCKED_CODE = "skill_blocked"
SOURCE_BLOCKED_CODE = "skill_source_blocked"
REQUIREMENT = "block_list"
BLOCKED_STATE = "blocked"

REASON_MAX_LENGTH = 1000
VALUE_MAX_LENGTH = 1024
#: The most versions one answer lists by name; the counts are of all.
VERSIONS_LISTED = 200

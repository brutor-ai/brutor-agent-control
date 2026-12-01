# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Where a skill version's content came from, and what is known of its publisher.

See `app/services/agent_skill_provenance.py` for the rules.
"""

from __future__ import annotations

from enum import Enum


class VerificationStatus(str, Enum):
    """Whether the publisher of a version's content was verified
    (`agent_skills.verification_status`).

    UNSIGNED: content written here (in the Admin Console, the API, or a new
    version of such content); there is no publisher signature to verify.
    UNKNOWN: imported content (a zip, a skill source) whose publisher nothing
    has verified. A digest is integrity evidence, never publisher
    authentication, and a repository URL or a claimed name is no evidence
    of who published it.
    VERIFIED and INVALID are reserved for a signature verifier; the database
    refuses them until one exists (`ck_agent_skills_verification_status`).
    """

    UNSIGNED = "unsigned"
    UNKNOWN = "unknown"
    VERIFIED = "verified"
    INVALID = "invalid"


#: The statuses a version may hold today.
ACTIVE_VERIFICATION_STATUSES = (VerificationStatus.UNSIGNED, VerificationStatus.UNKNOWN)
#: The ones reserved for a signature verifier.
RESERVED_VERIFICATION_STATUSES = (VerificationStatus.VERIFIED, VerificationStatus.INVALID)

#: `agent_skills.source_digest` of a zip import: the archive's SHA-256.
ZIP_DIGEST_PREFIX = "sha256:"
#: `agent_skills.source_digest` of a skill-source sync: the commit and the
#: path of the skill's SKILL.md in it (`git:<commit>:<path>`).
GIT_DIGEST_PREFIX = "git:"
#: `agent_skills.source_locator` of a zip import (`zip:<uploaded file name>`).
ZIP_LOCATOR_PREFIX = "zip:"
MAX_LOCATOR_CHARS = 2048
MAX_SOURCE_DIGEST_CHARS = 1200

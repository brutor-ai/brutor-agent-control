# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Records that cite a key version: a version is never retired while one does.

What a purpose's keys make is either sealed (re-encrypted, `columns.py`),
short-lived (a run handle, a DPoP nonce: the purpose's minimum overlap), or
kept in a record that names the version: a keyed record reference, a run
fact's MAC, a keyed placeholder of redacted personal data (`Purpose.cited`).
Such a record stays verifiable only while its version decrypts, so a retirement counts, for every registered citation, the
records that cite the version, and is refused while any does.

The feature that writes such records registers where they are, with the SQL
that counts the records citing a key id (its only parameter, `:kid`). The
schema's own citations are registered here or beside their tables:

* `proxy-log-pii-placeholders`: a stored request or response body keeps the
  keyed placeholders of the personal data redacted from it
  (`[REDACTED-<CAT>:<kid>:<mac>]`); the gateway's writer records the key ids
  they name in `proxy_logs.pii_placeholder_kids`.
* the run history's events (`run_event_facts`, fact-hmac), registered beside
  that table.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from sqlalchemy import text

from app.services.keyring.purpose import Purpose


@dataclass(frozen=True)
class Citation:
    """Where records of `purpose` name the key version they were made with."""

    name: str
    purpose: Purpose
    #: Counts the records citing `:kid`.
    count_sql: str

    def __post_init__(self):
        if not self.purpose.cited:
            raise ValueError(f"{self.purpose} is not a purpose whose records cite their version")
        if ":kid" not in self.count_sql:
            raise ValueError("the count names the key id as :kid")


_CITATIONS: Dict[str, Citation] = {}

#: The rows of `proxy_logs` whose stored bodies keep a placeholder made with
#: version `:kid`.
PROXY_LOG_PII_PLACEHOLDERS = Citation(
    name="proxy-log-pii-placeholders",
    purpose=Purpose.PII_PLACEHOLDER,
    count_sql=(
        "SELECT count(*) FROM proxy_logs "
        "WHERE pii_placeholder_kids @> jsonb_build_array(CAST(:kid AS text))"
    ),
)
_CITATIONS[PROXY_LOG_PII_PLACEHOLDERS.name] = PROXY_LOG_PII_PLACEHOLDERS


def register(citation: Citation) -> None:
    if citation.name in _CITATIONS and _CITATIONS[citation.name] != citation:
        raise ValueError(f"a citation named {citation.name} is registered already")
    _CITATIONS[citation.name] = citation


def unregister(name: str) -> None:
    _CITATIONS.pop(name, None)


def registered() -> List[Citation]:
    return list(_CITATIONS.values())


def count(engine, kid: str) -> Dict[str, int]:
    """The records citing `kid`, per registered citation; those with none
    are left out."""
    out: Dict[str, int] = {}
    with engine.connect() as connection:
        for c in registered():
            n = int(connection.execute(text(c.count_sql), {"kid": kid}).scalar() or 0)
            if n:
                out[c.name] = n
    return out

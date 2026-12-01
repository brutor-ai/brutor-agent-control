# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
SPIFFE IDs, as the SPIFFE ID specification defines them.

`parse` reads an ID or refuses it with `InvalidSpiffeId`, whose `reason` is
the first rule it breaks, in this order:

    too_long               the whole ID is over 2048 bytes
    scheme                 it does not start with exactly `spiffe://`
    query_or_fragment      it holds a `?` or a `#`
    trust_domain_empty     nothing between `spiffe://` and the first `/`
    trust_domain_too_long  the trust domain is over 255 bytes
    trust_domain_char      the trust domain holds a character outside [a-z0-9._-]
    path_trailing_slash    the path ends with `/`
    path_empty_segment     the path holds `//`
    path_dot_segment       a path segment is `.` or `..`
    path_char              a path segment holds a character outside [a-zA-Z0-9._-]

`spiffe://example.org` parses: it names the trust domain itself, with no
path. A workload subject needs a path, which `subject_verdict` checks along
with the trust domain of the issuer that vouches for it.

The core runs the same rules (`src/services/spiffe_id.rs`); both run the
shared cases `tests/fixtures/spiffe_id_cases.json` of the core.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SCHEME = "spiffe://"
MAX_ID_BYTES = 2048
MAX_TRUST_DOMAIN_BYTES = 255

_TRUST_DOMAIN = re.compile(r"[a-z0-9._-]+")
_SEGMENT = re.compile(r"[a-zA-Z0-9._-]+")

# What `subject_verdict` answers beyond a parser reason.
OK = "ok"
NO_PATH = "no_path"
TRUST_DOMAIN_MISMATCH = "trust_domain_mismatch"


class InvalidSpiffeId(ValueError):
    """The value is not a SPIFFE ID; `reason` is the first rule it breaks."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"not a SPIFFE ID: {reason}")
        self.reason = reason


@dataclass(frozen=True)
class SpiffeId:
    trust_domain: str
    #: Empty, or starting with `/`.
    path: str

    @property
    def has_path(self) -> bool:
        return bool(self.path)


def parse(value: str) -> SpiffeId:
    """The SPIFFE ID `value`, or `InvalidSpiffeId`."""
    if len(value.encode("utf-8")) > MAX_ID_BYTES:
        raise InvalidSpiffeId("too_long")
    if not value.startswith(SCHEME):
        raise InvalidSpiffeId("scheme")
    if "?" in value or "#" in value:
        raise InvalidSpiffeId("query_or_fragment")
    rest = value[len(SCHEME):]
    trust_domain, slash, path = rest.partition("/")
    path = slash + path
    if not trust_domain:
        raise InvalidSpiffeId("trust_domain_empty")
    if len(trust_domain.encode("utf-8")) > MAX_TRUST_DOMAIN_BYTES:
        raise InvalidSpiffeId("trust_domain_too_long")
    if not _TRUST_DOMAIN.fullmatch(trust_domain):
        raise InvalidSpiffeId("trust_domain_char")
    if path:
        if path.endswith("/"):
            raise InvalidSpiffeId("path_trailing_slash")
        segments = path[1:].split("/")
        if any(segment == "" for segment in segments):
            raise InvalidSpiffeId("path_empty_segment")
        if any(segment in (".", "..") for segment in segments):
            raise InvalidSpiffeId("path_dot_segment")
        if not all(_SEGMENT.fullmatch(segment) for segment in segments):
            raise InvalidSpiffeId("path_char")
    return SpiffeId(trust_domain=trust_domain, path=path)


def subject_verdict(value: str, issuer_trust_domain: str) -> str:
    """Whether `value` names a workload of the issuer's trust domain:
    `ok`, `no_path`, `trust_domain_mismatch`, or the parser's reason."""
    try:
        parsed = parse(value)
    except InvalidSpiffeId as refused:
        return refused.reason
    if not parsed.has_path:
        return NO_PATH
    if parsed.trust_domain != issuer_trust_domain:
        return TRUST_DOMAIN_MISMATCH
    return OK

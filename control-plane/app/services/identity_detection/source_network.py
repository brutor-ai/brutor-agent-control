# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The client label and sighting key of a call: the rules the Core Gateway
records sightings with, for the sightings the rescan recovers from the audit
log. Both planes are held to one set of cases (the core's
`tests/fixtures/source_network_cases.json`), so a recovered sighting is the
one the gateway would have recorded.

The network, its class and its label are never derived here: the core
stamps them on every audit row (`proxy_logs.source_network`,
`network_class`, `network_label`) with its cloud ranges and its operator
database, which this plane does not have, and the rescan reads them.

* The client label: the user agent's text before the first space, split at
  its first `/`; the product lowercased with every character outside
  `[a-z0-9._-]` made `-` and cut to 40; the version's leading digits (at most
  20) as the major. `<product>/<major>`, `<product>`, or `none`.
* The sighting key: the credential reference, a Brutor token's parent, an
  X.509 SVID's SPIFFE ID without the certificate's hash; none outside the
  credential ladder.
"""

from __future__ import annotations

from typing import Any, Optional

SIGHTED_KINDS = ("api_key", "workload_token", "brutor_token", "x509_svid")
BRUTOR_TOKEN_PARENT_SEPARATOR = "←"
PRODUCT_MAX = 40
MAJOR_MAX = 20


def client_label(user_agent: Optional[str]) -> str:
    ua = (user_agent or "").strip()
    if not ua:
        return "none"
    first = ua.split(None, 1)[0]
    product, _, version = first.partition("/")
    tamed = "".join(
        c if (c.isascii() and (c.islower() or c.isdigit())) or c in "._-" else "-"
        for c in product.lower()
    )[:PRODUCT_MAX]
    if not tamed:
        return "none"
    major = ""
    for c in version:
        if not ("0" <= c <= "9") or len(major) == MAJOR_MAX:
            break
        major += c
    return f"{tamed}/{major}" if major else tamed


def sighting_key(credential_kind: Optional[str], credential_ref: Optional[str]) -> Optional[str]:
    if credential_kind not in SIGHTED_KINDS or not credential_ref:
        return None
    key = credential_ref
    if credential_kind == "brutor_token" and BRUTOR_TOKEN_PARENT_SEPARATOR in credential_ref:
        key = credential_ref.split(BRUTOR_TOKEN_PARENT_SEPARATOR, 1)[1]
    elif credential_kind == "x509_svid" and "#" in credential_ref:
        key = credential_ref.split("#", 1)[0]
    return key or None


def sighting_key_sql(db: Any, alias: str) -> str:
    """`sighting_key` in SQL over `<alias>.credential_kind` and
    `<alias>.credential_ref`, for a GROUP BY or a PARTITION BY (the
    credential kinds outside the ladder are filtered by the caller)."""
    ref, kind = f"{alias}.credential_ref", f"{alias}.credential_kind"
    sep = BRUTOR_TOKEN_PARENT_SEPARATOR
    find = "strpos" if db.get_bind().dialect.name == "postgresql" else "instr"
    return (
        f"(CASE WHEN {kind} = 'brutor_token' AND {find}({ref}, '{sep}') > 0 "
        f"THEN substr({ref}, {find}({ref}, '{sep}') + 1) "
        f"WHEN {kind} = 'x509_svid' AND {find}({ref}, '#') > 0 "
        f"THEN substr({ref}, 1, {find}({ref}, '#') - 1) "
        f"ELSE {ref} END)"
    )


__all__ = ["SIGHTED_KINDS", "client_label", "sighting_key", "sighting_key_sql"]

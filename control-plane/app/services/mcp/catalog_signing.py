# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# MCP catalog entry signing

Signs catalog entries with the tenant's Agent Card signing keys
(`app/services/a2a/card_keys.py`), the same way agent cards are signed:
an RFC 7515 signature per published key, over the RFC 8785 form of the
entry's signing body. The signatures are stored as a JSON array of
`{protected, signature}` objects in `signature`; every key rotation
re-signs the tenant's signed entries (`resign_tenant_entries`).

# Why share the A2A primitive

A tenant only needs one signing key. Adding a separate
catalog-specific key would mean:
  - Operators rotate twice when they rotate keys
  - Audit logs split across two signing surfaces
  - Two encryption-at-rest stories

Instead we use the tenant's card keys and the card signature format;
only the columns we write differ.

# Signing surface

The body that gets signed is the RFC 8785 form of `{...catalog entry
contents...}`. We DELIBERATELY exclude the signature columns
themselves and the binary `icon_data` (large + already content-
addressed via `icon_hash`). What stays in is the operator-visible
metadata: name, slug, description, runtime, configs, env_vars,
tool_preview, categories, etc. Any tamper with these fields
breaks the signature; tampering with `enabled` (an operator-side
toggle) does not — that's an intentional escape hatch so
operators can disable a verified entry without invalidating its
signature.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict

import json

from sqlalchemy.orm import Session

from app.database.models.mcp_catalog_entry import (
    MCPCatalogEntry,
    TRUST_TIER_PARTNER_SIGNED,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
)
from app.services.a2a import card_keys
from app.services.a2a.card_signing import SignatureRefused, signing_payload, verify_any


log = logging.getLogger("brutor-catalog-signing")


class CatalogSigningError(RuntimeError):
    """The entry cannot be signed as it is (a revoked entry): HTTP 400."""


class CatalogSigningUnavailable(CatalogSigningError):
    """The tenant has no card key that signs now, or its key does not open:
    the installation's state, not the request's (HTTP 503, as for a card)."""


# ---------------------------------------------------------------------------
# Canonical signing body
# ---------------------------------------------------------------------------


def _entry_signing_body(entry: MCPCatalogEntry) -> Dict[str, Any]:
    """Build the dict that gets canonicalised + signed.

    Includes everything that defines the entry's IDENTITY +
    BEHAVIOUR — name, runtime, configs, env_vars, etc. Excludes:

      - `signature`, `signature_algorithm`, `signed_by`, `signed_at`,
        `trust_tier` (the signature can't sign over itself)
      - `enabled` (operator toggle; can flip without re-signing)
      - `icon_data` (large binary, already content-addressed via
        `icon_hash`)
      - `created_at`, `updated_at` (server-managed timestamps)
      - `tenant_id`, `id` (identifiers; the signature is attested
        within its tenant scope by the tenant-bound public key)

    A change to ANY included field invalidates the signature on
    next verify.
    """
    return {
        "name": entry.name,
        "slug": entry.slug,
        "short_description": entry.short_description,
        "description": entry.description,
        "icon_url": entry.icon_url,
        "icon_hash": entry.icon_hash,
        "repo_url": entry.repo_url,
        "runtime": entry.runtime,
        "remote_config": entry.remote_config,
        "containerized_config": entry.containerized_config,
        "env_vars": entry.env_vars or [],
        "tool_preview": entry.tool_preview or [],
        "categories": entry.categories or [],
        "metadata_extra": entry.metadata_extra,
        "auth_pattern": entry.auth_pattern,
        "source": entry.source,
    }


# ---------------------------------------------------------------------------
# Sign / verify
# ---------------------------------------------------------------------------


def _sign_body(db: Session, entry: MCPCatalogEntry) -> None:
    signatures = card_keys.sign_payload(db, entry.tenant_id, signing_payload(_entry_signing_body(entry)))
    entry.signature = json.dumps(signatures, separators=(",", ":"))
    entry.signature_algorithm = card_keys.ALGORITHM


def sign_catalog_entry(
    db: Session,
    entry: MCPCatalogEntry,
    signed_by: str,
) -> MCPCatalogEntry:
    """Sign `entry` with the tenant's card keys.

    Mutates the entry in place; caller owns `db.commit()`.

    Returns the same entry (for chaining). Raises CatalogSigningError
    on revoked entries — operators must clone + re-sign instead of
    resurrecting a revoked one (revocation is terminal) — and
    CatalogSigningUnavailable when no card key of the tenant signs now or
    one does not open.
    """
    if entry.trust_tier == TRUST_TIER_REVOKED:
        raise CatalogSigningError(
            f"Catalog entry {entry.id} is revoked. Clone + re-sign "
            "instead of resurrecting a revoked entry."
        )
    try:
        # A tenant whose provisioning could not make its key gets it here.
        card_keys.ensure_key(db, entry.tenant_id, actor="first key use")
        _sign_body(db, entry)
    except card_keys.SigningUnavailable as e:
        raise CatalogSigningUnavailable(str(e)) from e
    entry.signed_by = signed_by
    entry.signed_at = datetime.now(timezone.utc)
    entry.trust_tier = TRUST_TIER_TENANT_SIGNED

    log.info(
        "Signed MCP catalog entry",
        extra={"entry_id": entry.id, "tenant_id": entry.tenant_id, "signed_by": signed_by},
    )
    return entry


def resign_tenant_entries(db: Session, tenant_id: str) -> list:
    """Re-sign every tenant-signed entry of the tenant with the keys that
    sign now (a card key changed). Returns the entry ids."""
    entries = (
        db.query(MCPCatalogEntry)
        .filter(MCPCatalogEntry.tenant_id == tenant_id, MCPCatalogEntry.trust_tier == TRUST_TIER_TENANT_SIGNED)
        .all()
    )
    for entry in entries:
        _sign_body(db, entry)
    if entries:
        db.flush()
    return [entry.id for entry in entries]


def verify_catalog_entry_signature(
    db: Session,
    entry: MCPCatalogEntry,
) -> bool:
    """True iff one of `entry.signature`'s signatures verifies over the
    entry's body with a key of the tenant's JWK Set now.

    Read-only. Revoked entries always return False regardless of
    signature validity. Unsigned entries return False with no DB
    access.
    """
    if entry.trust_tier == TRUST_TIER_REVOKED:
        return False
    if not entry.signature or entry.signature_algorithm != card_keys.ALGORITHM:
        return False
    try:
        signatures = json.loads(entry.signature)
    except ValueError:
        return False
    document = {**_entry_signing_body(entry), "signatures": signatures}
    try:
        verify_any(document, card_keys.jwk_set(db, entry.tenant_id)["keys"], allow_jku=False)
        return True
    except SignatureRefused:
        return False


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------


def revoke_catalog_entry(
    db: Session,
    entry: MCPCatalogEntry,
    revoked_by: str,
) -> MCPCatalogEntry:
    """Mark an entry as `revoked` — terminal state.

    Sets `trust_tier=revoked` and audits via standard log. The
    signature bytes stay on the row so an operator can forensically
    verify what the entry's body looked like at sign time (the body
    can drift after revocation, but the signature would no longer
    verify even without the trust_tier check).
    """
    entry.trust_tier = TRUST_TIER_REVOKED
    # Repurpose `signed_by` / `signed_at` to capture revocation
    # metadata — same column meaning ("who last attested + when"),
    # different semantics.
    entry.signed_by = revoked_by
    entry.signed_at = datetime.now(timezone.utc)
    log.info(
        "Revoked MCP catalog entry",
        extra={
            "entry_id": entry.id,
            "tenant_id": entry.tenant_id,
            "revoked_by": revoked_by,
        },
    )
    return entry


__all__ = [
    "CatalogSigningError",
    "sign_catalog_entry",
    "resign_tenant_entries",
    "verify_catalog_entry_signature",
    "revoke_catalog_entry",
    # Re-export tier constants for convenience.
    "TRUST_TIER_UNSIGNED",
    "TRUST_TIER_TENANT_SIGNED",
    "TRUST_TIER_PARTNER_SIGNED",
    "TRUST_TIER_REVOKED",
]

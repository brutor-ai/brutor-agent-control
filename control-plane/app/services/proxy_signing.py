# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Manifest signing via the core proxy's audit key

The audit key lives in the Rust core (a local Ed25519 seed, or a key held
by a KMS, Key Vault, Vault Transit or a PKCS#11 token); the control plane
never holds it. Anything the control plane wants attested (an audit-export
manifest, an assurance-report certificate, a prune record) is POSTed to the
core's internal signing endpoints and comes back with a signature and the
public key.

Manifests are best-effort by design, and honest about it: an unsigned manifest still
carries its digest, which detects corruption and truncation. `signed:
false` plus `unsigned_reason` records which of the two a recipient is
holding — it is never implied. Prune records are not best-effort: rows are
deleted only after their declaration is sealed (`seal_prune`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from app.constants.proxy import proxy_internal_url, gateway_service_api_key

DEFAULT_TIMEOUT_SECONDS = 5.0


def sign_manifest(
    manifest: Dict[str, Any], *, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> Dict[str, Any]:
    """Return the manifest with a signature block, or with the reason there
    is none. Never raises: refusing to produce an artifact because the
    proxy was briefly unreachable would trade a complete evidence gap for
    a partial one."""
    out = dict(manifest)
    out["signed"] = False
    try:
        from app.services.first_party_http import first_party_request

        base = proxy_internal_url()
        headers = {"Content-Type": "application/json"}
        key = gateway_service_api_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
            headers["X-API-Key"] = key
        resp = first_party_request(
            "core-gateway",
            "POST",
            f"{base}/v1/audit/export-manifest/sign",
            json=manifest,
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code == 501:
            # Deployment has no audit key. Expected, not a fault.
            out["unsigned_reason"] = "audit signing not configured"
            return out
        resp.raise_for_status()
        body = resp.json()
        out["signature"] = body["signature"]
        out["public_key"] = body["public_key"]
        out["canonical_version"] = body["canonical_version"]
        out["signed"] = True
    except Exception as exc:  # noqa: BLE001 - best-effort by design
        # Bounded: an HTTP error can carry a whole HTML page, and a
        # manifest is evidence a recipient reads, not a stack-trace dump.
        reason = str(exc).replace("\n", " ")[:200]
        out["unsigned_reason"] = f"signing unavailable: {reason}"
    return out


class PruneSealError(RuntimeError):
    """The Core Gateway did not seal a prune record: the rows must not be
    deleted. A deletion without a sealed declaration reads as an
    undeclared gap, so the prune waits (the retention sweep tries again at
    its next pass) rather than going ahead."""


#: The Core Gateway has no audit key: the record is stored unsealed (it then
#: declares nothing, and the core's health report shows the chain unsigned).
PRUNE_UNSEALED = None


def seal_prune(
    *,
    chain_id: str,
    tenant_id: Optional[str],
    runs: List[Dict[str, Any]],
    reason: str,
    actor: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Optional[Dict[str, Any]]:
    """Have the Core Gateway seal a prune record before its rows are deleted.

    The gateway checks that every declared row still exists (and is the
    tenant's) with the declared tail hashes, assigns the record's id and
    time, and signs it with the audit key. Returns `{"record": {...},
    "signature", "public_key"}`, or `PRUNE_UNSEALED` (None) when the gateway
    has no audit key. Raises `PruneSealError` otherwise (unreachable, a
    refusal, a key backend that did not sign)."""
    from app.services.first_party_http import first_party_request

    headers = {"Content-Type": "application/json"}
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
        headers["X-API-Key"] = key
    body = {"chain_id": chain_id, "tenant_id": tenant_id, "runs": runs, "reason": reason, "actor": actor}
    try:
        resp = first_party_request(
            "core-gateway",
            "POST",
            f"{proxy_internal_url()}/v1/audit/prunes/seal",
            json=body,
            headers=headers,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 — reported as a refusal to prune
        raise PruneSealError(f"the Core Gateway could not be reached: {str(exc)[:200]}") from exc
    if resp.status_code == 501:
        return PRUNE_UNSEALED
    if resp.status_code != 200:
        raise PruneSealError(f"the Core Gateway refused to seal the prune ({resp.status_code}): {resp.text[:200]}")
    sealed = resp.json()
    record = sealed.get("record") or {}
    if (
        record.get("chain_id") != chain_id
        or record.get("runs") != runs
        or record.get("reason") != reason
        or record.get("actor") != actor
        or record.get("tenant_id") != tenant_id
        or not sealed.get("signature")
        or not sealed.get("public_key")
    ):
        raise PruneSealError("the Core Gateway sealed another record than the one asked for")
    return sealed


__all__ = ["sign_manifest", "seal_prune", "PruneSealError", "PRUNE_UNSEALED", "DEFAULT_TIMEOUT_SECONDS"]

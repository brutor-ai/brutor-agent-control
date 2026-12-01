# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The abuse-detection export preset

An audit-export destination with `preset = "abuse_detection"` sends a partner
the metadata it needs to detect abuse, and nothing that identifies a person or
repeats what was said. Each exported row holds exactly:

1. every column the audit chain seals (`V3_FIELDS`, `V4_ADDED_FIELDS`,
   `V5_ADDED_FIELDS` of the pinned canonical copy, so the preset follows the
   chain's own classification);
2. the chain mechanics (`chain_id`, `chain_seq`, `prev_hash`, `row_hash`,
   `chain_version`) and the `chain` block, so every exported row stays
   verifiable;
3. the columns the chain classifies `Metering` (tokens, cost, sizes, latency);
4. `source_network`, `network_class`, `network_label` (the client's /24 or
   /48, never its address);
5. `client_ip_hmac`, when the destination has an address key: the lowercase
   hex HMAC-SHA256 (the HMAC standard) of the client address in canonical text (IPv4
   dotted decimal; IPv6 in RFC 5952 form; an IPv4-mapped address as IPv4),
   null when the row has no address.

Never `client_ip`, `user_agent`, a person's e-mail or user names, headers,
bodies and previews, free text (`error_message`), labels (`api_key_name`),
caller-asserted correlation ids, or request shape.

The address key is 32 random bytes the control plane generates, stored
encrypted (`address_hmac_key_encrypted`), never returned and never logged.
It lets a partner link rows of one address without learning the address;
rotating it ends that linkability across the rotation.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from typing import Any, Dict, Optional, Tuple

from app.constants.integrations import EXPORT_PRESET_ABUSE_DETECTION
from app.services.audit_chain_canonical import (
    CHAIN_COLUMNS,
    CHAIN_EXCLUDED_COLUMNS,
    V3_FIELDS,
    V4_ADDED_FIELDS,
    V5_ADDED_FIELDS,
    chain_evidence,
)
from app.services.keyring.context import Row

PRESET = EXPORT_PRESET_ABUSE_DETECTION
HMAC_FIELD = "client_ip_hmac"
CHAIN_BLOCK = "chain"
NETWORK_FIELDS: Tuple[str, ...] = ("source_network", "network_class", "network_label")
#: The chain's classification of the columns it leaves out that the preset sends.
SENT_EXCLUDED_CLASSES = ("Metering",)
KEY_BYTES = 32


def _unique(*groups: Tuple[str, ...]) -> Tuple[str, ...]:
    out: Dict[str, None] = {}
    for group in groups:
        for name in group:
            out.setdefault(name, None)
    return tuple(out)


#: The sealed columns, the chain mechanics, the metering columns and the
#: network columns: what every preset row carries (rules 1 to 4).
SEALED_FIELDS: Tuple[str, ...] = V3_FIELDS + V4_ADDED_FIELDS + V5_ADDED_FIELDS
METERING_FIELDS: Tuple[str, ...] = tuple(
    name for name, why in CHAIN_EXCLUDED_COLUMNS.items() if why in SENT_EXCLUDED_CLASSES
)
FIELDS: Tuple[str, ...] = _unique(SEALED_FIELDS, CHAIN_COLUMNS, METERING_FIELDS, NETWORK_FIELDS)


def fields(*, address_hmac: bool) -> Tuple[str, ...]:
    """The columns of a preset row, in order (the `chain` block besides)."""
    return FIELDS + ((HMAC_FIELD,) if address_hmac else ())


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def key_row(destination_id: str, tenant_id: str) -> Row:
    """What a destination's address key is sealed for: its row and column."""
    return Row("audit_export_destinations", "address_hmac_key_encrypted", destination_id, tenant_id)


def seal_key(encryption_service: Any, destination_id: str, tenant_id: str, key: bytes) -> str:
    return encryption_service.seal_row(key_row(destination_id, tenant_id), key.hex())


def open_key(encryption_service: Any, destination: Any) -> Optional[bytes]:
    """The destination's address key, or None when it has none. Raises
    ValueError when the stored value does not open."""
    sealed = getattr(destination, "address_hmac_key_encrypted", None)
    if not sealed:
        return None
    return bytes.fromhex(encryption_service.open_row(key_row(destination.id, destination.tenant_id), sealed))


def canonical_address(value: Any) -> Optional[str]:
    """The address as hashed: IPv4 dotted decimal, IPv6 in RFC 5952 form, an
    IPv4-mapped IPv6 address as its IPv4 address. None for none, and for a
    value that is no address (it is never sent in its stead)."""
    if value is None:
        return None
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def address_hmac(key: bytes, value: Any) -> Optional[str]:
    canonical = canonical_address(value)
    if canonical is None:
        return None
    return hmac.new(key, canonical.encode("ascii"), hashlib.sha256).hexdigest()


def row(log: Any, key: Optional[bytes]) -> Dict[str, Any]:
    """One exported row of the preset."""
    out: Dict[str, Any] = {}
    for name in FIELDS:
        value = getattr(log, name, None)
        out[name] = value.isoformat() if hasattr(value, "isoformat") else value
    if key is not None:
        out[HMAC_FIELD] = address_hmac(key, getattr(log, "client_ip", None))
    out[CHAIN_BLOCK] = chain_evidence(log)
    return out


def meta(*, address_hmac_on: bool) -> Dict[str, Any]:
    """What the `_meta` line of a preset export adds."""
    return {"preset": PRESET, "fields": list(fields(address_hmac=address_hmac_on)) + [CHAIN_BLOCK],
            "address_hmac": address_hmac_on}


__all__ = [
    "CHAIN_BLOCK",
    "FIELDS",
    "HMAC_FIELD",
    "METERING_FIELDS",
    "NETWORK_FIELDS",
    "PRESET",
    "SEALED_FIELDS",
    "address_hmac",
    "canonical_address",
    "fields",
    "key_row",
    "meta",
    "new_key",
    "open_key",
    "row",
    "seal_key",
]

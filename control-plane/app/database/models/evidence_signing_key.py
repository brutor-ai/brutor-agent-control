# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Evidence signing keys — per-tenant and retired keys

The deployment key comes from the environment; rows here are per-tenant
keys (opt-in via `evidence_settings.per_tenant_key`) and retired keys a
verifier must still trust. `kid` is the key in its normal form, in hex (an
Ed25519 key's 32 bytes, a P-256 key's DER SubjectPublicKeyInfo), published at
`/.well-known/brutor-evidence-keys.json`.

`custody` says where the private half is:

* `sealed`: `encrypted_seed` holds the seed (Ed25519 or P-256), sealed with
  the installation keyring by the Rust core;
* `created`: a key the core created on the keyring's key backend (`backend`,
  `key_ref`); once retired, the backend disables it (`disabled_at`);
* `referenced`: a backend key a platform operator named (`backend`,
  `key_ref`); its life is the operator's.

The control plane never decrypts a seed; `to_dict()` returns neither the seed
nor the key reference (a key reference names the operator's account).

A partial unique index allows at most one `active` key per tenant.
`tenant_id IS NULL` is a deployment key; Postgres treats NULLs as distinct,
so that index does not constrain deployment rows — the core retires the old
row and inserts the new one in one transaction.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, Index, String, Text, text
from sqlalchemy.orm import validates

from app.database import Base
from app.database.models.evidence_columns import check_vocab, created_at_column, iso

KEY_STATUS_ACTIVE = "active"
KEY_STATUS_RETIRED = "retired"
KEY_STATUSES = frozenset({KEY_STATUS_ACTIVE, KEY_STATUS_RETIRED})

KEY_CUSTODY_SEALED = "sealed"
KEY_CUSTODY_CREATED = "created"
KEY_CUSTODY_REFERENCED = "referenced"
KEY_CUSTODIES = frozenset({KEY_CUSTODY_SEALED, KEY_CUSTODY_CREATED, KEY_CUSTODY_REFERENCED})


class EvidenceSigningKey(Base):
    """One signing key (core-written; CP reads the public metadata)."""

    __tablename__ = "evidence_signing_keys"

    kid = Column(
        String(182),
        primary_key=True,
        comment="The key in its normal form, hex: an Ed25519 key's 32 bytes, a P-256 key's DER SubjectPublicKeyInfo",
    )
    tenant_id = Column(String(255), nullable=True, comment="NULL = deployment key")
    encrypted_seed = Column(
        Text,
        nullable=True,
        comment="The seed of a sealed key, sealed with the installation keyring; NULL for a backend key. Never exposed",
    )
    custody = Column(
        String(16),
        nullable=False,
        default=KEY_CUSTODY_SEALED,
        server_default="sealed",
        comment="sealed (a seed under the keyring) | created (created by the core on the key backend) | "
        "referenced (a backend key the operator named)",
    )
    key_ref = Column(
        Text,
        nullable=True,
        comment="The backend key's reference (a KMS key ARN, a key version, a PKCS#11 URI); NULL when sealed",
    )
    backend = Column(
        String(32),
        nullable=True,
        comment="The key backend holding the key (aws_kms, gcp_kms, azure_key_vault, vault_transit, pkcs11)",
    )
    disabled_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the backend disabled this retired created key (it signs nothing more)",
    )
    status = Column(String(16), nullable=False, default=KEY_STATUS_ACTIVE, server_default="active")
    created_at = created_at_column()
    retired_at = Column(DateTime(timezone=True), nullable=True)
    rotation_record_id = Column(String(64), nullable=True, comment="ai.brutor.key-rotation record")

    __table_args__ = (
        CheckConstraint("custody IN ('sealed','created','referenced')", name="ck_evidence_signing_keys_custody"),
        CheckConstraint(
            "CASE WHEN custody = 'sealed' "
            "THEN encrypted_seed IS NOT NULL AND key_ref IS NULL AND backend IS NULL "
            "ELSE encrypted_seed IS NULL AND key_ref IS NOT NULL AND backend IS NOT NULL END",
            name="ck_evidence_signing_keys_custody_shape",
        ),
        CheckConstraint(
            "disabled_at IS NULL OR (custody = 'created' AND status = 'retired')",
            name="ck_evidence_signing_keys_disabled",
        ),
        Index(
            "uq_evidence_signing_keys_active",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
    )

    @validates("status")
    def _validate_status(self, _key, value):
        return check_vocab("status", value, KEY_STATUSES)

    @validates("custody")
    def _validate_custody(self, _key, value):
        return check_vocab("custody", value, KEY_CUSTODIES)

    def to_dict(self) -> Dict[str, Any]:
        # encrypted_seed and key_ref deliberately omitted.
        return {
            "kid": self.kid,
            "tenant_id": self.tenant_id,
            "scope": "deployment" if self.tenant_id is None else "tenant",
            "status": self.status,
            "custody": self.custody,
            "backend": self.backend,
            "disabled_at": iso(self.disabled_at),
            "created_at": iso(self.created_at),
            "retired_at": iso(self.retired_at),
            "rotation_record_id": self.rotation_record_id,
        }


__all__ = [
    "EvidenceSigningKey",
    "KEY_CUSTODIES",
    "KEY_CUSTODY_CREATED",
    "KEY_CUSTODY_REFERENCED",
    "KEY_CUSTODY_SEALED",
    "KEY_STATUSES",
    "KEY_STATUS_ACTIVE",
    "KEY_STATUS_RETIRED",
]

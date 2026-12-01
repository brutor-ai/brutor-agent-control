# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation keyring: the key table both the control plane and the core
gateway read their keyring from, and the re-encryption job's last report per
sealed column.

`keyring_versions` holds one row per key version: its key id, its state, its
HKDF salt and check value, and its root as a key backend wrapped it (or, for
the bootstrap version, the reference of the master secret it is derived
from). A retired version's wrapped root is erased when it is retired
(`destroyed`): nothing can unwrap it again, a backup of this table included. No row holds clear key material. A table without rows is an
installation on its bootstrap version, derived from `ENCRYPTION_KEY`. Times
are epoch seconds, as the keyring document has them.

The constraints are the keyring document's rules that one row can state, and
the partial unique indexes the ones that span rows: at most one active
version (the code adds "at least one" whenever there are rows), at most one
staged one, at most one bootstrap version.
"""

from sqlalchemy import BigInteger, CheckConstraint, Column, DateTime, Index, Integer, LargeBinary, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

VERSION_STATES = ("staged", "active", "decrypt_only", "retired")
ROOT_ORIGINS = ("wrapped", "bootstrap", "destroyed")


class KeyringVersion(Base):
    """One version of the installation's root key."""

    __tablename__ = "keyring_versions"

    kid = Column(String(48), primary_key=True, comment="Key id, written into every envelope and derived-key use")
    state = Column(String(16), nullable=False, comment="staged | active | decrypt_only | retired")
    origin = Column(String(16), nullable=False, comment="wrapped (a random root a backend wraps) | bootstrap | destroyed (a retired version's root, erased)")
    backend = Column(String(32), nullable=True, comment="The key backend that wrapped the root; NULL for bootstrap")
    key_ref = Column(String(512), nullable=False, comment="The backend's key (local: a fingerprint of the master)")
    wrapped_root = Column(LargeBinary, nullable=True, comment="The backend's ciphertext of the root; NULL for bootstrap and once retired (destroyed)")
    salt = Column(LargeBinary, nullable=False, comment="HKDF salt of every key derived from this version (32 bytes)")
    check_value = Column(LargeBinary, nullable=False, comment="Check value of the root (16 bytes)")
    created_at = Column(BigInteger, nullable=False, comment="When the version was created (epoch seconds)")
    activate_at = Column(BigInteger, nullable=True, comment="A staged version's activation time (epoch seconds)")
    deactivated_at = Column(
        BigInteger, nullable=True,
        comment="When it stopped being the encrypting version (epoch seconds); set from decrypt_only on",
    )
    retired_at = Column(BigInteger, nullable=True, comment="When it was retired (epoch seconds)")
    created_by = Column(String(255), nullable=True, comment="Who staged it (an administrator, or the operator CLI)")

    __table_args__ = (
        CheckConstraint("kid ~ '^[a-z][a-z0-9-]{2,47}$'", name="ck_keyring_versions_kid").ddl_if(dialect="postgresql"),
        CheckConstraint("state IN ('staged', 'active', 'decrypt_only', 'retired')", name="ck_keyring_versions_state"),
        CheckConstraint(
            "(origin = 'wrapped' AND backend IS NOT NULL AND wrapped_root IS NOT NULL)"
            " OR (origin = 'bootstrap' AND backend IS NULL AND wrapped_root IS NULL AND kid LIKE 'boot-%')"
            " OR (origin = 'destroyed' AND backend IS NULL AND wrapped_root IS NULL AND state = 'retired')",
            name="ck_keyring_versions_root",
        ),
        CheckConstraint("length(salt) = 32 AND length(check_value) = 16", name="ck_keyring_versions_lengths"),
        CheckConstraint("(state = 'staged') = (activate_at IS NOT NULL)", name="ck_keyring_versions_activate_at"),
        CheckConstraint("(state = 'retired') = (retired_at IS NOT NULL)", name="ck_keyring_versions_retired_at"),
        CheckConstraint(
            "(state IN ('decrypt_only', 'retired')) = (deactivated_at IS NOT NULL)",
            name="ck_keyring_versions_deactivated_at",
        ),
        Index("uq_keyring_versions_one_active", "state", unique=True,
              postgresql_where=text("state = 'active'"), sqlite_where=text("state = 'active'")),
        Index("uq_keyring_versions_one_staged", "state", unique=True,
              postgresql_where=text("state = 'staged'"), sqlite_where=text("state = 'staged'")),
        Index("uq_keyring_versions_one_bootstrap", "origin", unique=True,
              postgresql_where=text("origin = 'bootstrap'"), sqlite_where=text("origin = 'bootstrap'")),
        {"comment": "The installation keyring: one row per key version, no clear key material"},
    )

    def __repr__(self) -> str:
        return f"<KeyringVersion(kid={self.kid!r}, state={self.state!r})>"


class KeyringReencryptionStatus(Base):
    """The last re-encryption pass over one sealed column."""

    __tablename__ = "keyring_reencryption_status"

    store = Column(String(255), primary_key=True, comment="table.column")
    encrypting_kid = Column(String(48), nullable=False, comment="The encrypting version the pass moved values to")
    finished_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(),
                         comment="When the pass finished")
    scanned = Column(Integer, nullable=False, comment="Values read")
    rewrapped = Column(Integer, nullable=False, comment="Values re-encrypted")
    conflicts = Column(Integer, nullable=False, comment="Values a writer changed during the pass, left to it")
    failed = Column(Integer, nullable=False, comment="Values that did not open, left as they are")
    remaining = Column(JSONB, nullable=False, comment="Values not under the encrypting version, by key id")

    __table_args__ = (
        CheckConstraint("scanned >= 0 AND rewrapped >= 0 AND conflicts >= 0 AND failed >= 0",
                        name="ck_keyring_reencryption_status_counts"),
        {"comment": "The re-encryption job's last report per sealed column"},
    )


__all__ = ["KeyringReencryptionStatus", "KeyringVersion", "ROOT_ORIGINS", "VERSION_STATES"]

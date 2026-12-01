# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keys the control plane's token issuers sign with: one ES256 key pair per
issuer and key id (`app/services/issuer_keys.py` names the issuers and what
each signs). The one table of these keys: the control plane writes it, the
Core Gateway reads it (never `private_key_encrypted` for an issuer it does
not sign for).

## The binding of an issuer to its tokens

Every row carries its issuer's binding, the rule both sides read:
`jose_typ` (the JOSE `typ` of every token of the issuer), `session_typ` (the
`typ` claim of the session it is, or NULL for an issuer whose tokens are no
session anywhere: the sign-in issuer's), and `max_token_lifetime_secs`. The
`ck_issuer_signing_keys_binding` check holds each issuer to exactly one
binding, so a row cannot say otherwise. A verifier accepts a token as a
session only under a key whose row has a `session_typ`, whose `jose_typ` is
the token's header `typ`, and whose `session_typ` is the token's `typ` claim.
The `iss` of every token is `urn:brutor:control-plane:<issuer>`.

## States

    staged ──(activate_at)──> active ──(successor active)──> retiring ──(retire_after)──> retired

A `staged` key is published (every verifier holds it) and signs nothing until
`activate_at`, at least two minutes after it was made. At that time it is the
key that signs, and the key it replaces stops signing and verifies the tokens
it signed until its `retire_after` (the end of its overlap, set when the
successor was staged). The background loop writes each change down; the
times decide, whether or not it has run. A `retired` key never verifies again
and its private half is erased: nothing can sign with it, a backup of this
table included. The public half stays, so a token from the past can still be
attributed to a key.

The private key is a PKCS#8 PEM sealed with the installation keyring for the
purpose `issuer-signing-key` and bound to its row (the issuer and the key
id): copied into another issuer's row, or under another key id, it does not
open. `kid` is the JWK thumbprint of `public_jwk`. No row holds clear key
material.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

ISSUER_KEY_STATUS_STAGED = "staged"
ISSUER_KEY_STATUS_ACTIVE = "active"
ISSUER_KEY_STATUS_RETIRING = "retiring"
ISSUER_KEY_STATUS_RETIRED = "retired"
ISSUER_KEY_STATUSES = (
    ISSUER_KEY_STATUS_STAGED, ISSUER_KEY_STATUS_ACTIVE, ISSUER_KEY_STATUS_RETIRING, ISSUER_KEY_STATUS_RETIRED,
)
ISSUER_KEY_ALGORITHM = "ES256"

#: Each issuer's binding: (JOSE `typ`, session `typ` claim or None, the
#: longest a token of it lives in seconds). The table's check is made from it.
ISSUER_BINDINGS = {
    "admin-session": ("brutor-admin+jwt", "admin", 8 * 3600),
    "sign-in": ("brutor-sign-in+jwt", None, 10 * 60),
    "portal-session": ("brutor-portal+jwt", "portal", 24 * 3600),
}
#: The issuers a key may belong to.
ISSUER_NAMES = tuple(ISSUER_BINDINGS)


def private_key_context(issuer: str, kid: str) -> bytes:
    """The context a key's private half is sealed with: its row, as
    `issuer_signing_keys/<length of the issuer name in bytes>:<issuer>/<kid>`
    (the length keeps a `/` in a name from making two rows one). The control
    plane seals with it, the keyring's re-encryption job re-seals with it,
    and the Core Gateway opens the Portal issuer's keys with it."""
    return f"issuer_signing_keys/{len(issuer.encode('utf-8'))}:{issuer}/{kid}".encode("utf-8")


def _binding_check() -> str:
    def one(name, jose_typ, session_typ, lifetime):
        session = "session_typ IS NULL" if session_typ is None else f"session_typ = '{session_typ}'"
        return (f"(issuer = '{name}' AND jose_typ = '{jose_typ}' AND {session} "
                f"AND max_token_lifetime_secs = {lifetime})")

    return " OR ".join(one(name, *binding) for name, binding in ISSUER_BINDINGS.items())


class IssuerSigningKey(Base):
    """One signing key of one of the control plane's token issuers."""

    __tablename__ = "issuer_signing_keys"

    id = Column(String(64), primary_key=True, comment="Key row id")
    issuer = Column(String(32), nullable=False,
                    comment="The issuer the key signs for: admin-session | sign-in | portal-session")
    jose_typ = Column(String(32), nullable=False, comment="The JOSE typ of every token of the issuer")
    session_typ = Column(String(16), nullable=True,
                         comment="The typ claim of the session the issuer's tokens are; NULL: no session anywhere")
    max_token_lifetime_secs = Column(Integer, nullable=False,
                                     comment="The longest a token of the issuer lives (exp - iat), in seconds")
    kid = Column(String(64), nullable=False,
                 comment="The JWK thumbprint (SHA-256 of its required members, base64url) of public_jwk")
    algorithm = Column(String(8), nullable=False, comment="Signature algorithm (ES256)")
    public_jwk = Column(JSONB, nullable=False, comment="The public key as a JWK, as the issuer's JWK Set publishes it")
    private_key_encrypted = Column(
        Text,
        nullable=True,
        comment="PKCS#8 PEM private key, sealed with the keyring for its row (purpose issuer-signing-key); "
                "NULL once retired (erased)",
    )
    status = Column(String(16), nullable=False, comment="staged | active | retiring | retired")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False,
                        comment="When the key was generated")
    created_by = Column(String(255), nullable=False,
                        comment="Who generated it: an administrator, the command line, or the start bootstrap")
    activate_at = Column(DateTime(timezone=True), nullable=True,
                         comment="A staged key's activation: it signs, and verifies, from this time on")
    retire_after = Column(DateTime(timezone=True), nullable=True,
                          comment="The end of the key's overlap, set when its successor is staged: it verifies "
                                  "no token from this time on")
    retired_at = Column(DateTime(timezone=True), nullable=True, comment="When the key was retired")

    __table_args__ = (
        CheckConstraint(_binding_check(), name="ck_issuer_signing_keys_binding"),
        CheckConstraint("algorithm = 'ES256'", name="ck_issuer_signing_keys_algorithm"),
        CheckConstraint(
            "(status = 'staged' AND activate_at IS NOT NULL AND retire_after IS NULL AND retired_at IS NULL"
            " AND private_key_encrypted IS NOT NULL)"
            " OR (status = 'active' AND retired_at IS NULL AND private_key_encrypted IS NOT NULL)"
            " OR (status = 'retiring' AND retire_after IS NOT NULL AND retired_at IS NULL"
            " AND private_key_encrypted IS NOT NULL)"
            " OR (status = 'retired' AND retired_at IS NOT NULL AND private_key_encrypted IS NULL)",
            name="ck_issuer_signing_keys_status",
        ),
        UniqueConstraint("issuer", "kid", name="uq_issuer_signing_keys_kid"),
        Index(
            "uq_issuer_signing_keys_active",
            "issuer",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
        Index(
            "uq_issuer_signing_keys_staged",
            "issuer",
            unique=True,
            postgresql_where=text("status = 'staged'"),
            sqlite_where=text("status = 'staged'"),
        ),
        {"comment": "The keys the control plane's token issuers sign with, and the binding of each issuer"},
    )

    def __repr__(self) -> str:
        # The sealed private key is never part of a representation.
        return f"<IssuerSigningKey(issuer={self.issuer!r}, kid={self.kid!r}, status={self.status!r})>"


__all__ = [
    "ISSUER_BINDINGS",
    "ISSUER_KEY_ALGORITHM",
    "ISSUER_KEY_STATUSES",
    "ISSUER_KEY_STATUS_ACTIVE",
    "ISSUER_KEY_STATUS_RETIRED",
    "ISSUER_KEY_STATUS_RETIRING",
    "ISSUER_KEY_STATUS_STAGED",
    "ISSUER_NAMES",
    "IssuerSigningKey",
    "private_key_context",
]

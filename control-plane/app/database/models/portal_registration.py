# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Portal self-registration: sign-up tokens and the e-mail outbox.

The schema of the Enterprise Edition's Portal self-registration
(`tenants.portal_self_registration`). One schema serves both editions; the
Community Edition never writes these tables.

`portal_signup_tokens` holds the links that let a person create their own
Portal account: a link the Core Gateway mails to an address that asked to
register (`verify_email`), or an administrator's invitation (`invite`). Only
the SHA-256 of a token is stored. A token is used once (`consumed_at`, set
by the same statement that checks it is unused), expires (`expires_at`), and
an invitation can be withdrawn (`revoked_at`).

`portal_email_outbox` carries what the Core Gateway asks to be mailed: it has
no mail transport of its own, and the Control Plane's dispatcher delivers.
The link token rides sealed with `ENCRYPTION_KEY` (`sealed_token`) and is
cleared once the message is sent or given up.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.database import Base

# `portal_signup_tokens.purpose`.
PURPOSE_VERIFY_EMAIL = "verify_email"
PURPOSE_INVITE = "invite"

# `portal_email_outbox.kind`. `verify_email`: the link that finishes a
# sign-up. `account_exists`: the notice sent instead when the address already
# has an account, so the reply to the sign-up does not say which it was.
OUTBOX_VERIFY_EMAIL = "verify_email"
OUTBOX_ACCOUNT_EXISTS = "account_exists"


class PortalSignupToken(Base):
    """A single-use link to create a Portal account for one address."""

    __tablename__ = "portal_signup_tokens"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="The tenant the account is created in; the token opens no other",
    )
    purpose = Column(String(16), nullable=False, comment="verify_email | invite")
    token_sha256 = Column(
        String(64), nullable=False, comment="SHA-256 (hex) of the token; the token is never stored"
    )
    email = Column(
        String(255), nullable=False, comment="The address the token was sent to, as it was typed"
    )
    invited_by = Column(
        String(255), nullable=True, comment="The administrator who sent the invitation (invite only)"
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True, comment="When the account was created")
    revoked_at = Column(DateTime(timezone=True), nullable=True, comment="When an administrator withdrew it")
    end_user_id = Column(
        Integer,
        ForeignKey("end_users.id", ondelete="SET NULL"),
        nullable=True,
        comment="The account created with it",
    )
    grants = Column(
        JSONB(none_as_null=True),
        nullable=False,
        default=list,
        server_default=text("'[]'"),
        comment=(
            "What an invitation gives the account it creates: [{group_id, role, added_by}], "
            "applied with the account; empty for a mailed link"
        ),
    )

    __table_args__ = (
        CheckConstraint(
            "purpose IN ('verify_email', 'invite')", name="ck_portal_signup_tokens_purpose"
        ),
        CheckConstraint(
            "(purpose = 'invite') = (invited_by IS NOT NULL)",
            name="ck_portal_signup_tokens_invited_by",
        ),
        CheckConstraint("expires_at > created_at", name="ck_portal_signup_tokens_expiry"),
        CheckConstraint(
            "jsonb_typeof(grants) = 'array' AND (purpose = 'invite' OR jsonb_array_length(grants) = 0)",
            name="ck_portal_signup_tokens_grants",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "token_sha256 ~ '^[0-9a-f]{64}$'", name="ck_portal_signup_tokens_sha256"
        ).ddl_if(dialect="postgresql"),
        Index("uq_portal_signup_tokens_sha256", "token_sha256", unique=True),
        # One open invitation per address: a new one replaces the old.
        Index(
            "uq_portal_signup_tokens_open_invite",
            "tenant_id",
            text("lower(email)"),
            unique=True,
            postgresql_where=text(
                "purpose = 'invite' AND consumed_at IS NULL AND revoked_at IS NULL"
            ),
            sqlite_where=text(
                "purpose = 'invite' AND consumed_at IS NULL AND revoked_at IS NULL"
            ),
        ),
        Index("ix_portal_signup_tokens_tenant_purpose", "tenant_id", "purpose", "created_at"),
        Index("ix_portal_signup_tokens_expires", "expires_at"),
        {"comment": "Single-use links that let a person create their own Portal account"},
    )

    def to_invite_dict(self) -> dict:
        return {
            "groups": [
                {"group_id": g.get("group_id"), "role": g.get("role")} for g in (self.grants or [])
            ],
            "id": self.id,
            "email": self.email,
            "invited_by": self.invited_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "accepted_at": self.consumed_at.isoformat() if self.consumed_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "end_user_id": self.end_user_id,
        }


class PortalEmailOutbox(Base):
    """A message the Core Gateway asked to be mailed for a sign-up."""

    __tablename__ = "portal_email_outbox"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(32), nullable=False, comment="verify_email | account_exists")
    to_email = Column(String(255), nullable=False)
    sealed_token = Column(
        Text,
        nullable=True,
        comment="The link token sealed with ENCRYPTION_KEY; cleared when sent or given up",
    )
    token_expires_at = Column(
        DateTime(timezone=True), nullable=True, comment="When the link stops working (verify_email)"
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    attempts = Column(Integer, nullable=False, default=0, server_default=text("0"))
    sent_at = Column(DateTime(timezone=True), nullable=True)
    failed_at = Column(DateTime(timezone=True), nullable=True, comment="When delivery was given up")
    last_error = Column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "kind IN ('verify_email', 'account_exists')", name="ck_portal_email_outbox_kind"
        ),
        CheckConstraint(
            "(kind = 'verify_email') = (token_expires_at IS NOT NULL)",
            name="ck_portal_email_outbox_link_expiry",
        ),
        CheckConstraint(
            "kind = 'verify_email' OR sealed_token IS NULL",
            name="ck_portal_email_outbox_token_only_for_links",
        ),
        CheckConstraint(
            "sealed_token IS NULL OR (sent_at IS NULL AND failed_at IS NULL)",
            name="ck_portal_email_outbox_token_cleared",
        ),
        Index(
            "ix_portal_email_outbox_pending",
            "created_at",
            postgresql_where=text("sent_at IS NULL AND failed_at IS NULL"),
            sqlite_where=text("sent_at IS NULL AND failed_at IS NULL"),
        ),
        {"comment": "Sign-up e-mail the Core Gateway asked for; delivered by the Control Plane"},
    )

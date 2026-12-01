# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Federation links: which person of the gateway a subject of an identity
provider is.

An MCP access token of the gateway's OAuth facade names an identity provider
and a subject; it is a person's credential only through one of these rows.
A link is made by the person when they connect a per-user OAuth MCP server
from the Portal (the gateway checked the authorization response's issuer and
read the subject from the provider), or by an administrator in the Admin
Console. Both are audited, and either can remove it.

* One person per subject: `uq_end_user_idp_links_tenant_idp_subject`. An MCP
  access token for a subject is one person's credential, never a guess
  between two.
* One subject per person and identity provider:
  `uq_end_user_idp_links_person_idp`. A person links several identity
  providers, each with the one subject that provider knows them as.
* The person, the provider and the link are of one tenant: both foreign keys
  carry the tenant, so the database refuses a link across tenants.
* Deleting the person or the provider deletes their links.
"""

import uuid

from sqlalchemy import (
    CheckConstraint, Column, DateTime, ForeignKeyConstraint, Index, Integer, String, UniqueConstraint,
)
from sqlalchemy.sql import func

from app.database import Base

LINKED_BY_PERSON = "person"
LINKED_BY_ADMINISTRATOR = "administrator"
LINKED_BY = (LINKED_BY_PERSON, LINKED_BY_ADMINISTRATOR)

# The longest subject a link stores.
MAX_SUBJECT_CHARS = 500


class EndUserIdpLink(Base):
    """One identity provider subject linked to one person."""

    __tablename__ = "end_user_idp_links"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()), comment="Link id (a UUID)")
    tenant_id = Column(String(255), nullable=False, comment="Tenant this record belongs to")
    end_user_id = Column(Integer, nullable=False, comment="The person the subject is")
    idp_server_id = Column(String(255), nullable=False, comment="The identity provider that knows the subject")
    idp_subject = Column(
        String(MAX_SUBJECT_CHARS), nullable=False,
        comment="The subject (sub) the identity provider knows the person as",
    )
    linked_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When the link was made",
    )
    linked_by = Column(
        String(16), nullable=False,
        comment="Who made the link: person (connecting an MCP server in the Portal) or administrator",
    )
    linked_by_admin = Column(
        String(255), nullable=True,
        comment="The administrator who made the link (their user name); null when the person made it",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "end_user_id"], ["end_users.tenant_id", "end_users.id"],
            name="fk_end_user_idp_links_person", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "idp_server_id"], ["idp_servers.tenant_id", "idp_servers.id"],
            name="fk_end_user_idp_links_idp", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        UniqueConstraint(
            "tenant_id", "idp_server_id", "idp_subject", name="uq_end_user_idp_links_tenant_idp_subject",
        ),
        UniqueConstraint("end_user_id", "idp_server_id", name="uq_end_user_idp_links_person_idp"),
        CheckConstraint(
            "trim(idp_subject) <> ''", name="ck_end_user_idp_links_subject",
        ),
        CheckConstraint(
            "linked_by IN ('person', 'administrator')", name="ck_end_user_idp_links_linked_by",
        ),
        CheckConstraint(
            "(linked_by = 'administrator') = (linked_by_admin IS NOT NULL)",
            name="ck_end_user_idp_links_admin",
        ),
        Index("ix_end_user_idp_links_idp", "idp_server_id"),
        {"comment": "Federation links: the identity provider subjects each person is"},
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "end_user_id": self.end_user_id,
            "idp_server_id": self.idp_server_id,
            "idp_subject": self.idp_subject,
            "linked_at": self.linked_at.isoformat() if self.linked_at else None,
            "linked_by": self.linked_by,
            "linked_by_admin": self.linked_by_admin,
        }

    def __repr__(self) -> str:
        return (
            f"<EndUserIdpLink(id={self.id!r}, end_user_id={self.end_user_id!r}, "
            f"idp_server_id={self.idp_server_id!r})>"
        )

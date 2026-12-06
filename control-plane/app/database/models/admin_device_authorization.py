# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A device authorization: a client that cannot show a sign-in page (the Brutor
CLI) asks for a session, and a person signed in to the Admin Console grants
it (the OAuth 2.0 Device Authorization Grant's flow, RFC 8628).

The client starts it and gets a `device_code` (its secret, for polling) and a
`user_code` (eight letters the person types or compares in the Console). The
person sees what asked (the client's label, the host label it gave, its
address and user agent, the scope it wants) and approves or denies. The
client's next poll receives the session, once.

Neither code is stored: the rows keep their SHA-256, so a row read from the
database opens nothing. A row lives ten minutes; what it was is kept in the
audit trail.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import JSON, Boolean, CheckConstraint, Column, DateTime, Index, Integer, String, Text
from sqlalchemy.sql import func

from app.core import audit_attribution
from app.core.admin_user import session_kinds
from app.database import Base

#: The states of a device authorization. `pending` until the person decides;
#: `approved` until the client's poll takes the session (`issued`); `denied`
#: by the person; `expired` once its ten minutes passed undecided or untaken.
PENDING = "pending"
APPROVED = "approved"
DENIED = "denied"
ISSUED = "issued"
EXPIRED = "expired"
STATUSES = (PENDING, APPROVED, DENIED, ISSUED, EXPIRED)

#: The kinds a device authorization may issue (the device sign-in's).
DEVICE_KINDS = tuple(sorted(s.kind.value for s in session_kinds.SESSION_KINDS.values() if s.device_sign_in))

MAX_HOST_LABEL_LEN = 128


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in sorted(values))})"


class AdminDeviceAuthorization(Base):
    __tablename__ = "admin_device_authorizations"

    id = Column(String(50), primary_key=True)
    device_code_sha256 = Column(
        String(64), nullable=False, unique=True,
        comment="SHA-256 of the device code (the client's polling secret), in hex. The code is not stored.",
    )
    user_code_sha256 = Column(
        String(64), nullable=False,
        comment="SHA-256 of the normalised user code (the person's), in hex. The code is not stored.",
    )
    client_kind = Column(String(16), nullable=False, comment="The kind of session the client asks for.")
    client = Column(
        String(audit_attribution.MAX_CLIENT_LEN), nullable=True,
        comment="Self-reported: the client's label (X-Brutor-Client), bounded.",
    )
    host_label = Column(
        String(MAX_HOST_LABEL_LEN), nullable=True,
        comment="Self-reported: the host label the client gave (its machine's name), bounded.",
    )
    ip_address = Column(String(45), nullable=True, comment="The address the client started from.")
    user_agent = Column(Text, nullable=True, comment="Self-reported: the client's User-Agent, bounded.")
    requested_scope = Column(
        JSON, nullable=True,
        comment="The permissions the client asked for; null: every permission the approver holds.",
    )
    read_only = Column(
        Boolean, nullable=False, default=False,
        comment="The client asked for the approver's read-only permissions only.",
    )
    status = Column(String(16), nullable=False, default=PENDING)
    interval_seconds = Column(
        Integer, nullable=False,
        comment="The fewest seconds between two polls; raised by 5 at each poll that came sooner (slow_down).",
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    last_polled_at = Column(DateTime(timezone=True), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    approver_admin_type = Column(String(32), nullable=True, comment="The approver's principal.")
    approver_admin_id = Column(String(50), nullable=True)
    approver_tenant_id = Column(String(255), nullable=True)
    granted_scope = Column(
        JSON, nullable=True,
        comment="The permissions granted: the request's, within the approver's; null: every one the approver holds.",
    )
    session_id = Column(String(50), nullable=True, comment="The session the approval issued, once taken.")
    issued_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(_in("status", STATUSES), name="ck_admin_device_authorizations_status"),
        CheckConstraint(_in("client_kind", DEVICE_KINDS), name="ck_admin_device_authorizations_client_kind"),
        CheckConstraint("interval_seconds > 0", name="ck_admin_device_authorizations_interval"),
        # One pending authorization per user code: a code names one request.
        Index(
            "uix_admin_device_authorizations_pending_user_code", "user_code_sha256", unique=True,
            postgresql_where=Column("status") == PENDING, sqlite_where=Column("status") == PENDING,
        ),
        Index("ix_admin_device_authorizations_expires_at", "expires_at"),
        {"comment": "Device authorizations (RFC 8628): a CLI asks for a session, a person in the Admin Console grants it."},
    )

    #: Never in an answer or an audit record: what a code is checked against.
    SECRET_COLUMNS = ("device_code_sha256", "user_code_sha256")

    def to_dict(self) -> Dict[str, Any]:
        """The request as an audit record holds it: everything but the codes' hashes."""
        return {c.name: getattr(self, c.name) for c in self.__table__.columns if c.name not in self.SECRET_COLUMNS}

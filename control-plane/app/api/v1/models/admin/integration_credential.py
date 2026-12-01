# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The documents of `/v1/admin/integration-credentials`.

The request models type each member; the rules a value must meet (a source
name's form, a method's fields, an expiry within the method's ceiling, an
overlap of 1 to 168 hours) are checked by
`app/services/integration_credentials.py`, each with its own refusal code."""

from __future__ import annotations

from typing import List, Literal, Optional

from pydantic import AwareDatetime, ConfigDict, Field
from app.core.model_base import BrutorModel

AuthMethod = Literal["oidc", "mtls", "secret"]
CredentialState = Literal["active", "expiring", "expired", "suspended", "revoked"]


class IntegrationCredentialInfo(BrutorModel):
    """An integration credential. Never a secret or its hash."""

    id: str = Field(..., description="int-<ULID>")
    name: str
    source_name: str = Field(..., description="The partner, as in an Inbox item's external:<source_name>")
    auth_method: str = Field(..., description="oidc and mtls are preferred; secret is the fallback")
    key_prefix: Optional[str] = Field(None, description="secret only: the secret's first 16 characters")
    oidc_idp_server_id: Optional[str] = None
    oidc_subject: Optional[str] = None
    oidc_audience: Optional[str] = None
    mtls_idp_server_id: Optional[str] = None
    mtls_spiffe_id: Optional[str] = None
    scope: str
    created_by: str
    created_at: Optional[str]
    rotated_at: Optional[str] = Field(None, description="The last rotation (secret) or renewal (oidc, mtls)")
    expires_at: Optional[str]
    previous_key_expires_at: Optional[str] = Field(None, description="secret only: the end of the rotation overlap")
    revoked_at: Optional[str]
    revoked_by: Optional[str]
    suspended_at: Optional[str]
    suspended_reason: Optional[str] = Field(None, description="rate_abuse, rejected_abuse or administrator")
    last_used_at: Optional[str]
    state: CredentialState = Field(..., description="expiring: within 14 days of its expiry")


class IntegrationCredentialIssued(IntegrationCredentialInfo):
    """A credential and, for a shared secret, the secret: shown this once."""

    secret: Optional[str] = Field(
        None,
        description="secret only: the bearer secret, shown this once and stored as its SHA-256. "
        "Send it as `Authorization: Bearer <secret>` with `X-Tenant-ID`.",
    )


class IntegrationCredentialList(BrutorModel):
    """One page of the tenant's credentials, by source then name."""

    credentials: List[IntegrationCredentialInfo]
    total: int = Field(..., description="Every credential of the tenant, not only this page's")
    limit: int
    offset: int


class CreateIntegrationCredential(BrutorModel):
    """A credential of one of three methods, offered in this order: `oidc`
    (a partner's workload-identity token: a JWT workload issuer of the tenant,
    the token's subject, its audience), `mtls` (a SPIFFE identity provider of
    the tenant and the partner's SPIFFE ID, served by the core's mTLS
    listener), `secret` (the fallback: a bearer secret of at most 90 days)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=255, description="The administrator's label, unique in the tenant")
    source_name: str = Field(
        ..., description="2 to 32 of a-z, 0-9 and '-'; the first credential naming a source creates it"
    )
    auth_method: str = Field(..., description="oidc, mtls or secret")
    expires_at: Optional[AwareDatetime] = Field(
        None, description="Default and ceiling: now + 90 days (secret), now + 365 days (oidc, mtls)"
    )
    oidc_idp_server_id: Optional[str] = Field(None, description="oidc: a JWT workload issuer of the tenant")
    oidc_subject: Optional[str] = Field(None, description="oidc: the `sub` the partner's token carries, exactly")
    oidc_audience: Optional[str] = Field(
        None, description="oidc: the `aud` the token carries; default brutor-integrations:<tenant_id>"
    )
    mtls_idp_server_id: Optional[str] = Field(None, description="mtls: a SPIFFE identity provider of the tenant")
    mtls_spiffe_id: Optional[str] = Field(None, description="mtls: the partner's SPIFFE ID, in that trust domain")


class RotateIntegrationCredential(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    overlap_hours: int = Field(24, description="1 to 168: how long the replaced secret stays valid")
    expires_at: Optional[AwareDatetime] = Field(None, description="Default and ceiling: now + 90 days")


class RenewIntegrationCredential(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    expires_at: Optional[AwareDatetime] = Field(None, description="Default and ceiling: now + 365 days")


class ReinstateIntegrationCredential(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1, max_length=1000, description="Why the suspension is lifted (audited)")


class SuspendIntegrationCredential(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1, max_length=1000, description="Why the credential is suspended (audited)")


__all__ = [
    "CreateIntegrationCredential",
    "IntegrationCredentialInfo",
    "IntegrationCredentialIssued",
    "IntegrationCredentialList",
    "ReinstateIntegrationCredential",
    "RenewIntegrationCredential",
    "RotateIntegrationCredential",
    "SuspendIntegrationCredential",
]

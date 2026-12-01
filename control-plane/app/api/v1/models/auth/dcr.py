# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Dynamic Client Registration (RFC 7591, RFC 7592) — request and response models

`POST /v1/auth/dcr/{tenant_id}/{idp_id}/register` lets an OAuth client
register itself against an identity provider whose `dcr_mode` allows it
(`app/database/models/dcr.py`). The answer is a Brutor-issued client id and
secret, and a registration access token with which the client reads, updates
or deletes its own registration at `registration_client_uri` (RFC 7592).

# What is accepted

* `redirect_uris`: one to `MAX_REDIRECT_URIS` absolute URIs without a
  fragment or user information. `https` for any host; `http` only for a
  loopback host (`127.0.0.1`, `[::1]`, `localhost`, any port: RFC 8252
  §7.3); a private-use URI (`com.example.app:/callback`, RFC 8252 §7.1) only
  for an `application_type` of `native`. The rules are
  `app/services/oauth/redirect_uris.py`.
* `grant_types`: `authorization_code`, `refresh_token`.
* `response_types`: `code`.
* `token_endpoint_auth_method`: `client_secret_basic` (the default) or
  `client_secret_post`: the client is confidential.

Anything else is refused with RFC 7591 §3.2.2's `invalid_redirect_uri` or
`invalid_client_metadata` (400), never stored.
"""

from __future__ import annotations

from typing import List, Optional

from pydantic import ConfigDict, Field, field_validator, model_validator
from app.core.model_base import BrutorModel

from app.services.oauth.redirect_uris import registration_problem

MAX_REDIRECT_URIS = 10
GRANT_TYPES = ("authorization_code", "refresh_token")
RESPONSE_TYPES = ("code",)
AUTH_METHODS = ("client_secret_basic", "client_secret_post")
APPLICATION_TYPES = ("web", "native")


class InvalidRedirectUri(ValueError):
    """A redirect URI the registration refuses (`invalid_redirect_uri`)."""


def check_redirect_uri(uri: str, application_type: str) -> None:
    """Raise `InvalidRedirectUri` for a redirect URI registration refuses
    (`app/services/oauth/redirect_uris.py`)."""
    problem = registration_problem(uri, application_type)
    if problem:
        raise InvalidRedirectUri(problem)


class DCRRegistrationRequest(BrutorModel):
    """RFC 7591 §2 — Client Registration Request.

    Field names match the RFC exactly. Unknown members are ignored, as RFC
    7591 §2 asks of a server.
    """

    model_config = ConfigDict(extra="ignore")

    redirect_uris: List[str] = Field(
        ...,
        description="OAuth redirect URIs the client will use (https; http only on loopback; a private-use scheme for a native application)",
        min_length=1,
        max_length=MAX_REDIRECT_URIS,
    )
    client_name: Optional[str] = Field(
        None, max_length=255,
        description="Human-readable client name (becomes oauth_app_clients.name)",
    )
    client_uri: Optional[str] = Field(None, max_length=500, description="Public-facing URL of the client homepage")
    logo_uri: Optional[str] = Field(None, max_length=500, description="Public-facing logo URL")
    scope: Optional[str] = Field(None, max_length=2000, description="Space-separated list of requested OAuth scopes")
    grant_types: Optional[List[str]] = Field(
        None, max_length=len(GRANT_TYPES), description="authorization_code, refresh_token"
    )
    response_types: Optional[List[str]] = Field(None, max_length=1, description="code")
    token_endpoint_auth_method: Optional[str] = Field(
        None, max_length=50, description="client_secret_basic (default) or client_secret_post"
    )
    contacts: Optional[List[str]] = Field(None, max_length=20, description="Email addresses for the client's responsible party")
    tos_uri: Optional[str] = Field(None, max_length=500)
    policy_uri: Optional[str] = Field(None, max_length=500)
    software_id: Optional[str] = Field(None, max_length=255)
    software_version: Optional[str] = Field(None, max_length=100)
    application_type: Optional[str] = Field(None, max_length=50, description="'web' (default) or 'native'")

    @field_validator("grant_types", mode="after")
    @classmethod
    def _grant_types(cls, v):
        if v is not None and any(g not in GRANT_TYPES for g in v):
            raise ValueError(f"grant_types may hold only {', '.join(GRANT_TYPES)}")
        return v

    @field_validator("response_types", mode="after")
    @classmethod
    def _response_types(cls, v):
        if v is not None and any(r not in RESPONSE_TYPES for r in v):
            raise ValueError("response_types may hold only code")
        return v

    @field_validator("token_endpoint_auth_method", mode="after")
    @classmethod
    def _auth_method(cls, v):
        if v is not None and v not in AUTH_METHODS:
            raise ValueError(f"token_endpoint_auth_method must be one of {', '.join(AUTH_METHODS)}")
        return v

    @field_validator("application_type", mode="after")
    @classmethod
    def _application_type(cls, v):
        if v is not None and v not in APPLICATION_TYPES:
            raise ValueError("application_type must be web or native")
        return v

    @model_validator(mode="after")
    def _consistent(self):
        grants = self.grant_types or ["authorization_code"]
        if "authorization_code" in grants and self.response_types is not None and "code" not in self.response_types:
            raise ValueError("the authorization_code grant needs the code response type")
        return self

    def checked_redirect_uris(self) -> List[str]:
        """The redirect URIs, each checked (raises `InvalidRedirectUri`)."""
        for uri in self.redirect_uris:
            check_redirect_uri(uri, self.application_type or "web")
        return list(self.redirect_uris)


class DCRRegistrationResponse(BrutorModel):
    """RFC 7591 §3.2.1 — Client Information Response (and RFC 7592 §3's
    `registration_access_token` and `registration_client_uri`)."""

    client_id: str = Field(..., description="Brutor-issued OAuth client ID")
    client_secret: Optional[str] = Field(
        None, description="OAuth client secret: in the registration's answer only — store it now"
    )
    client_id_issued_at: int = Field(..., description="Unix timestamp of issuance")
    client_secret_expires_at: int = Field(
        0, description="0 = never expires. Rotation is admin-driven, not time-based."
    )
    registration_access_token: Optional[str] = Field(
        None,
        description=(
            "The bearer token for reading, updating and deleting this registration at "
            "`registration_client_uri` (RFC 7592): in the registration's answer only"
        ),
    )
    registration_client_uri: str = Field(..., description="Where this registration is read, updated and deleted")
    redirect_uris: List[str]
    client_name: Optional[str] = None
    client_uri: Optional[str] = None
    logo_uri: Optional[str] = None
    scope: Optional[str] = None
    grant_types: List[str]
    response_types: List[str]
    token_endpoint_auth_method: str
    application_type: str


class DCRErrorResponse(BrutorModel):
    """RFC 7591 §3.2.2 — error envelope. Use ONLY for 4xx responses."""

    error: str = Field(
        ...,
        description=(
            "RFC 7591 error code: invalid_redirect_uri, invalid_client_metadata, "
            "invalid_software_statement; RFC 6750's invalid_token for a missing or wrong bearer token"
        ),
    )
    error_description: Optional[str] = Field(None, description="Human-readable error detail")

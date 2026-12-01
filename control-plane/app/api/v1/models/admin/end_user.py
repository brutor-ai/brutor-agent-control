# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
End-User Admin management Models
Pydantic models for end-user management by administrators
"""

from app.core.password_rule import NewPassword
from typing import Optional, Dict, Any, List
from pydantic import Field, field_validator, ConfigDict
from app.core.model_base import BrutorModel


class UserStatusUpdate(BrutorModel):
    """Request model for updating user status"""

    model_config = ConfigDict(extra="forbid")
    is_active: bool = Field(..., description="Active status")


class CreateEndUserRequest(BrutorModel):
    """Request model for creating an end user from the admin console."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=100, description="Login username")
    email: str = Field(..., description="Email address")
    password: NewPassword
    display_name: Optional[str] = Field(None, max_length=255, description="Display name")
    role_id: Optional[str] = Field(None, description="Role to assign")
    group_ids: Optional[List[str]] = Field(None, description="Resource groups to add user to")
    avatar_url: Optional[str] = Field(None, description="Profile photo URL")
    send_welcome_email: bool = Field(True, description="Send account-confirmation welcome email (never contains the password)")

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        import re
        if not re.match(r'^[a-zA-Z0-9_\-\.]+$', v):
            raise ValueError("Username can only contain letters, numbers, hyphens, underscores, and dots")
        return v.strip()

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email address")
        # Kept as typed: addresses are compared without regard to case
        # (`same_name`), and the stored form is the one shown.
        return v.strip()


class FederationLink(BrutorModel):
    """An identity provider subject linked to a person: an MCP client's
    access token from the gateway's OAuth facade for that subject is that
    person's credential. Made by the person (connecting an OAuth MCP server
    in the Portal) or by an administrator."""
    id: str
    end_user_id: int
    idp_server_id: str
    idp_subject: str
    linked_at: Optional[str] = None
    linked_by: str = Field(..., description="`person` or `administrator`")
    linked_by_admin: Optional[str] = Field(None, description="The administrator who made the link")


class FederationLinkList(BrutorModel):
    """A person's federation links, oldest first."""
    links: List[FederationLink]


class CreateFederationLinkRequest(BrutorModel):
    """Link a subject of one of the tenant's identity providers to a person."""

    model_config = ConfigDict(extra="forbid")
    idp_server_id: str = Field(..., min_length=1, max_length=255, description="The identity provider")
    idp_subject: str = Field(
        ..., min_length=1, max_length=500,
        description="The subject (`sub`) the identity provider knows the person as, exactly as it issues it",
    )

    @field_validator("idp_subject")
    @classmethod
    def _subject_not_blank(cls, v: str) -> str:
        # Kept exactly: a subject is compared byte for byte.
        if not v.strip():
            raise ValueError("idp_subject must not be blank")
        return v


class DeleteFederationLinkResponse(BrutorModel):
    success: bool
    removed: FederationLink


class EndUserResponse(BrutorModel):
    """Response model for end user information"""
    id: int
    username: str
    email: Optional[str] = None
    display_name: Optional[str] = None
    is_verified: bool
    is_active: bool
    avatar_url: Optional[str] = None
    totp_enabled: bool = False
    created_at: str
    last_login: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    # Primary resource group — active runtime scope for this user.
    # NULL only when the user has no group memberships.
    primary_group_id: Optional[str] = None
    # The identity provider subjects linked to the person, oldest first.
    federation_links: List[FederationLink] = Field(default_factory=list)


class UserDetailResponse(EndUserResponse):
    """Detailed user response with related data"""
    stats: Dict[str, Any] = Field(default_factory=dict)

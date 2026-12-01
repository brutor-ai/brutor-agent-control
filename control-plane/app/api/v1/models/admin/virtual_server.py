# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"MCP Gateway virtual server endpoints models"

from typing import Optional, Dict, Any

from pydantic import Field, ConfigDict
from app.core.model_base import BrutorModel

from app.api.v1.models.admin.tool_metadata_review import MetadataReviewOverride

_REVIEW = (
    "An administrator's acceptance of the catalog's metadata that breaks the built-in "
    "injection baseline: the metadata_hash a tool_metadata_injection refusal names, and a reason"
)


class VirtualServerRequest(BrutorModel):
    """A new virtual server. The Control Plane gives it its id, and its
    owner is the administrator who creates it (an update hands it on)."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., description="Name of the virtual server")
    description: str = Field(..., description="Description of the virtual server")
    capabilities: Dict[str, list] = Field(..., description="Selected capabilities from different servers")
    enabled: bool = Field(
        True, description="Whether the virtual server is enabled: the gateway serves only an enabled one"
    )
    metadata_review: Optional[MetadataReviewOverride] = Field(None, description=_REVIEW)


class VirtualServerUpdateRequest(BrutorModel):

    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(None, description="Name of the virtual server")
    description: Optional[str] = Field(None, description="Description of the virtual server")
    capabilities: Optional[Dict[str, list]] = Field(None, description="Selected capabilities from different servers")
    enabled: Optional[bool] = Field(None, description="Whether the virtual server is enabled")
    owner: Optional[str] = Field(None, description="Owner user ID (can only be changed by admins)")
    metadata_review: Optional[MetadataReviewOverride] = Field(None, description=_REVIEW)

class MCPRequest(BrutorModel):
    jsonrpc: str = "2.0"
    id: Optional[str] = None
    method: str
    params: Optional[Dict[str, Any]] = None

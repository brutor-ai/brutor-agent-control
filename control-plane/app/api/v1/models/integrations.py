# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The documents of the partner findings API (`/v1/integrations/findings`).

The route validates the body itself, member by member, so that each member
has its own refusal code (`app/services/external_findings.py`); these models
describe the body and the answer in the OpenAPI document."""

from __future__ import annotations

from typing import Any, Dict, Literal, Optional

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel

FindingKind = Literal[
    "credential_compromise", "credential_leak", "anomalous_usage", "bot_activity", "policy_violation", "other"
]
Severity = Literal["info", "warning", "critical"]


class ExternalFindingPost(BrutorModel):
    """A finding a partner posts. At least one of `credential_ref`,
    `api_key_id` and `ai_system_id` is required."""

    model_config = ConfigDict(extra="forbid")

    external_id: str = Field(
        ..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$",
        description="The partner's id of the finding; a repost with the same id counts on the same finding",
    )
    source: Optional[str] = Field(None, description="When sent, the credential's source name")
    credential_ref: Optional[str] = Field(
        None, max_length=512,
        description="api_key:<id>, token:<idp>:<sub>, x509:<spiffe_id>[#hash] or brutor_token:<jti>←<one of those>",
    )
    api_key_id: Optional[str] = Field(None, max_length=255, description="An API key of the tenant")
    ai_system_id: Optional[str] = Field(None, description="An AI System of the tenant")
    kind: FindingKind = Field(..., description="What the partner found; the source's policy allows some kinds")
    severity: Severity = Field(..., description="Capped to the source's highest severity")
    title: str = Field(
        ..., min_length=1, max_length=200,
        description="Plain text, 1 to 200 characters after NFC; no control, bidirectional or zero-width characters",
    )
    evidence: Optional[Dict[str, Any]] = Field(
        None, description="A JSON object: at most 16384 bytes, 8 levels, 200 members, strings of 2048 characters"
    )
    confidence: Optional[float] = Field(None, ge=0, le=1)
    observed_at: Optional[str] = Field(
        None, description="RFC 3339 with an offset, at most 30 days ago and 5 minutes ahead"
    )


class ExternalFindingAccepted(BrutorModel):
    """The answer to an accepted finding: 201 when it is new, 200 for a repost."""

    id: str = Field(..., description="xf-<ULID>")
    inbox_item_id: Optional[str] = Field(..., description="The Inbox item raised for it")
    deduplicated: bool = Field(..., description="A repost of a known external_id")
    severity: Severity = Field(..., description="The finding's severity as stored, after the source's cap")
    severity_capped: bool = Field(..., description="This post's severity was lowered to the source's highest")
    affects_health: bool = Field(..., description="The source's items count toward health and review debt")
    credential_resolved: bool = Field(
        ..., description="The finding names a credential the tenant has (a finding naming none is accepted)"
    )


def request_body_document() -> Dict[str, Any]:
    """The `requestBody` of the findings routes, for `openapi_extra`."""
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": ExternalFindingPost.model_json_schema()}},
        }
    }


__all__ = ["ExternalFindingAccepted", "ExternalFindingPost", "request_body_document"]

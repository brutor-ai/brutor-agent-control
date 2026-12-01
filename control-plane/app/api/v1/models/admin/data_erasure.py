# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Data-subject erasure request/response shapes. See https://docs.brutor.ai/governance/data-handling/
"""

from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import Field, field_validator, model_validator, ConfigDict
from app.core.model_base import BrutorModel

from app.constants.outcomes import MAX_RECORD_ID, MAX_RECORD_KIND, RECORD_ID_RE, RECORD_KIND_RE

#: The most business records one erasure request names.
MAX_ERASURE_RECORDS = 100


class ErasureRecord(BrutorModel):
    """A business record a delegate may have named in an outcome basis, as
    `<kind>:<id>` (the version is not part of what identifies it)."""

    model_config = ConfigDict(extra="forbid")

    kind: str = Field(..., description=f"Record kind: 1–{MAX_RECORD_KIND} of A–Z a–z 0–9 . _ -")
    id: str = Field(..., description=f"Record id: 1–{MAX_RECORD_ID} of A–Z a–z 0–9 . _ : -")

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if not RECORD_KIND_RE.match(v):
            raise ValueError(f"kind must be 1–{MAX_RECORD_KIND} characters of A–Z a–z 0–9 . _ -")
        return v

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not RECORD_ID_RE.match(v):
            raise ValueError(f"id must be 1–{MAX_RECORD_ID} characters of A–Z a–z 0–9 . _ : -")
        return v


class DataErasureRequest(BrutorModel):
    model_config = ConfigDict(extra="forbid")

    end_user_id: Optional[int] = Field(None, description="end_users.id")
    idp_user_id: Optional[str] = Field(None, description="IdP subject as stamped on proxy logs")
    email: Optional[str] = Field(None, description="Email, matched against end_users and proxy-log idp_user_email")
    subject_id: Optional[str] = Field(
        None,
        description="Delegation subject as stamped on proxy logs (e.g. the user id an agent acted for)",
    )
    records: Optional[List[ErasureRecord]] = Field(
        None,
        min_length=1,
        max_length=MAX_ERASURE_RECORDS,
        description=(
            "Business records (kind and id) to erase from the outcome bases delegates reported: "
            "the rows whose sealed basis names one of them are erased like a person's rows"
        ),
    )
    dry_run: bool = Field(False, description="Count what would be removed without changing anything")

    @model_validator(mode="after")
    def _at_least_one(self) -> "DataErasureRequest":
        if not any((self.end_user_id, self.idp_user_id, self.email, self.subject_id, self.records)):
            raise ValueError("at least one of end_user_id, idp_user_id, email, subject_id, records is required")
        return self


class DataErasureResponse(BrutorModel):
    id: str
    tenant_id: str
    subject_fingerprint: str
    subject_kinds: List[str]
    requested_by: str
    requested_at: Optional[str]
    dry_run: bool
    counts: Dict[str, int]


class DataErasureListResponse(BrutorModel):
    events: List[DataErasureResponse]
    total: int

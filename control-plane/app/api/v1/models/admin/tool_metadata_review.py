# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The tool-metadata review, as the API carries it: the findings of the
built-in injection baseline and an administrator's acceptance of them.
One model for upstream MCP servers and virtual servers
(`app.services.guardrails.metadata_review`).
"""

from typing import List

from pydantic import ConfigDict, Field, field_validator
from app.core.model_base import BrutorModel


class PoisonedMetadataRule(BrutorModel):
    """One rule of the built-in tool-metadata injection baseline a field breaks."""
    rule: str = Field(..., description="The rule's id, e.g. instruction_override, invisible_characters")
    description: str = Field(..., description="What the rule catches")
    excerpt: str = Field(..., description="The matched text with context; invisible characters shown as U+XXXX")


class PoisonedToolFinding(BrutorModel):
    """One metadata field (of a tool, resource or prompt) that breaks the
    built-in injection baseline. A tool whose name and description both
    break it is two findings."""
    tool_name: str = Field(..., description="The entry's name as a client sees it")
    capability: str = Field("tool", description="tool, resource or prompt")
    field_kind: str = Field(
        "description",
        description="Which field: 'name', 'title', 'description' or 'argument:<name>'",
    )
    description_excerpt: str = Field(..., description="The first 500 characters of the field's text")
    description_truncated: bool = Field(..., description="Whether the text is longer than 500 characters")
    rules: List[PoisonedMetadataRule] = Field(..., description="Every baseline rule the field breaks")


class MetadataReviewOverride(BrutorModel):
    """An administrator's acceptance of the findings of exactly the metadata
    with `metadata_hash` (the hash a `tool_metadata_injection` refusal
    names). Stored and audited; it covers no other metadata."""

    model_config = ConfigDict(extra="forbid")

    metadata_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$",
                               description="SHA-256 of the reviewed metadata, from the refusal")
    reason: str = Field(..., min_length=10, max_length=2000, description="Why the findings are accepted")

    @field_validator("reason")
    @classmethod
    def _reason_has_words(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 10:
            raise ValueError("the reason must say why the findings are accepted (10 characters at least)")
        return v

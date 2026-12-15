# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Prompt injection and jailbreak are saved only on surfaces the gateway judges.

The gateway runs both checks on what a model reads next: every input
surface, and the output surfaces that carry third-party text (a tool's
answer `mcp_output`, a skill's answer `skill_output`, a peer agent's reply
on `a2a_inbound`; `THIRD_PARTY_OUTPUT_SURFACES` in
`src/services/guardrails/orchestrator.rs`). A surface that carries a
model's own generation (`chat_output`, `image_gen_output`, ...) is never
judged by either check, so a list or a per-surface override naming one
was stored and did nothing: it is refused when saved.
"""

from __future__ import annotations

import os
import re

import pytest
from pydantic import ValidationError

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.api.v1.models.admin.guardrail import GuardrailBuiltinConfig
from app.constants.guardrail_surfaces import (
    GUARDRAIL_CHECK_SURFACES,
    INJECTION_CHECK_UNJUDGED_SURFACES,
)
from tests.core_repo import core_source

INJECTION_CHECKS = ("prompt_injection", "jailbreak")
GENERATION_OUTPUTS = (
    "chat_output",
    "image_gen_output",
    "audio_tts_output",
    "audio_stt_output",
    "video_gen_output",
    "batch_output",
)


def _gateway_third_party_outputs() -> set[str]:
    source = core_source("services", "guardrails", "orchestrator.rs").read_text(encoding="utf-8")
    body = source[source.index("pub(crate) const THIRD_PARTY_OUTPUT_SURFACES"):]
    body = body[: body.index("];")]
    return set(re.findall(r'"([a-z0-9_]+)"', body))


def test_the_unjudged_surfaces_are_the_model_generation_outputs():
    assert set(INJECTION_CHECK_UNJUDGED_SURFACES) == set(GENERATION_OUTPUTS)


def test_every_output_surface_is_either_judged_by_the_gateway_or_refused():
    third_party = _gateway_third_party_outputs()
    assert {"mcp_output", "skill_output", "a2a_inbound"} <= third_party
    assert not third_party & set(INJECTION_CHECK_UNJUDGED_SURFACES)
    outputs = {s for s in GUARDRAIL_CHECK_SURFACES if s.endswith("_output")}
    assert outputs <= third_party | set(INJECTION_CHECK_UNJUDGED_SURFACES)


@pytest.mark.parametrize("check", INJECTION_CHECKS)
@pytest.mark.parametrize("surface", GENERATION_OUTPUTS)
def test_a_list_naming_a_model_generation_output_is_refused(check, surface):
    with pytest.raises(ValidationError) as e:
        GuardrailBuiltinConfig(**{f"{check}_surfaces": ["chat_input", surface]})
    assert surface in str(e.value)
    assert "never judged" in str(e.value)


@pytest.mark.parametrize("check", INJECTION_CHECKS)
@pytest.mark.parametrize("surface", GENERATION_OUTPUTS)
def test_a_per_surface_override_on_a_model_generation_output_is_refused(check, surface):
    with pytest.raises(ValidationError) as e:
        GuardrailBuiltinConfig(**{f"{check}_per_surface": {surface: {"action": "warn"}}})
    assert surface in str(e.value)


@pytest.mark.parametrize("check", INJECTION_CHECKS)
@pytest.mark.parametrize("surface", ("mcp_output", "skill_output", "a2a_inbound", "a2a_outbound", "mcp_input"))
def test_the_judged_surfaces_are_accepted(check, surface):
    cfg = GuardrailBuiltinConfig(**{f"{check}_surfaces": [surface]})
    assert getattr(cfg, f"{check}_surfaces") == [surface]


@pytest.mark.parametrize("surface", GENERATION_OUTPUTS)
def test_the_other_checks_still_take_every_output(surface):
    for check in ("pii", "toxic_content", "secrets", "banned_words", "banned_patterns"):
        cfg = GuardrailBuiltinConfig(**{f"{check}_surfaces": [surface]})
        assert getattr(cfg, f"{check}_surfaces") == [surface]

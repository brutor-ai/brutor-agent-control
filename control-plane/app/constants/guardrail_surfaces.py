# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The surfaces a guardrail check can be put on.

Each check of a guardrail configuration has a list of surfaces. The gateway
asks that list for the name of the surface a call is on; these are the
names it asks for, and the only ones a list may hold: any other entry would
be stored and never matched. A check with no list (SQL NULL) runs on the
gateway's default set for that check.

Every validator, default, seed and template of surface names uses this
tuple; `tests/test_guardrail_surfaces_are_the_gateways.py` holds it to the
gateway's source.
"""

GUARDRAIL_CHECK_SURFACES = (
    # One per LLM route and direction.
    "chat_input", "chat_output",
    "embeddings_input",
    "image_gen_input", "image_gen_output",
    "audio_tts_input", "audio_tts_output",
    "audio_stt_input", "audio_stt_output",
    "video_gen_input", "video_gen_output",
    "batch_input", "batch_output",
    "moderation_input",
    # MCP tool calls, skill executions, agent-to-agent calls.
    "mcp_input", "mcp_output",
    "skill_input", "skill_output",
    "a2a_inbound", "a2a_outbound",
)

# The surfaces the gateway never judges with prompt injection or jailbreak:
# each carries a model's own generation. The two checks run on what a model
# reads next, the input surfaces and the output surfaces whose text is
# third-party text (`mcp_output`, `skill_output`, a peer's reply on
# `a2a_inbound`; `THIRD_PARTY_OUTPUT_SURFACES` in the gateway's
# `services/guardrails/orchestrator.rs`). A list or override naming one of
# these is refused when saved: it would be stored and do nothing.
# `tests/test_guardrail_injection_surfaces.py` holds it to the gateway.
INJECTION_CHECKS = ("prompt_injection", "jailbreak")
INJECTION_CHECK_UNJUDGED_SURFACES = (
    "chat_output",
    "image_gen_output",
    "audio_tts_output",
    "audio_stt_output",
    "video_gen_output",
    "batch_output",
)


def unjudged_surfaces_message(check: str, unjudged) -> str:
    """The refusal of a prompt-injection or jailbreak surface that carries a
    model's own generation."""
    return (
        f"{check} is never judged on {', '.join(repr(s) for s in unjudged)}: "
        "these surfaces carry a model's own generation. The check runs on the "
        "input surfaces and on mcp_output, skill_output and a2a_inbound."
    )


def unknown_surfaces_message(unknown) -> str:
    """The refusal of a surface list that names something else."""
    return (
        f"Unknown surfaces: {', '.join(repr(s) for s in unknown)}. "
        f"A check runs only on: {', '.join(GUARDRAIL_CHECK_SURFACES)}."
    )

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a model's `capabilities` hold: the catalogue's description of the
model (its context window and output limit, what it accepts and supports),
copied onto a configured model when it is imported, and the flags the
gateway forwards by (`requires_responses_api`, `temperature_locked`,
`supports_function_calling`, `supports_reasoning`, `supports_response_schema`,
`tools_require_reasoning_effort_none`).

One member per name the catalogue writes (`app/database/provider_data/*`,
and the flags `init_llms.CAPABILITY_FLAGS` projects), typed as it writes
them. `tests/test_config_remaining_blocks_closed.py` holds the model to every
seed and to every name the gateway reads.
"""

from __future__ import annotations

from typing import Annotated, List, Optional, Union

from pydantic import ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr
from app.core.model_base import BrutorModel

Flag = Optional[StrictBool]
Count = Optional[Annotated[StrictInt, Field(ge=0)]]
Amount = Optional[Union[Annotated[StrictInt, Field(ge=0)], Annotated[StrictFloat, Field(ge=0)]]]
Names = Optional[List[StrictStr]]
Text = Optional[StrictStr]


class ModelCapabilitiesDocument(BrutorModel):
    """A model's capabilities, as the catalogue describes them."""

    model_config = ConfigDict(extra="forbid")

    # Size and modalities.
    context_window: Count = Field(None, description="The largest input, in tokens")
    max_output_tokens: Count = Field(None, description="The largest output, in tokens")
    modalities: Names = Field(None, description="What it takes and gives (text, vision, audio, ...)")
    dimensions: Count = Field(None, description="An embedding's dimensions")
    min_dimensions: Count = Field(None, description="The fewest dimensions an embedding may ask for")
    multi_vector: Flag = Field(None, description="It answers several vectors per input")
    max_documents: Count = Field(None, description="Documents per rerank request")
    languages: Count = Field(None, description="Languages it speaks or transcribes")
    max_characters: Count = Field(None, description="The longest text synthesized, in characters")
    max_file_size_mb: Count = Field(None, description="The largest file it takes, in megabytes")
    max_reference_images: Count = Field(None, description="Reference images per request")
    max_resolution: Text = Field(None, description="The highest resolution it generates")
    output_formats: Names = Field(None, description="The formats it answers in")
    supported_aspect_ratios: Names = Field(None, description="The aspect ratios it generates")
    latency_ms: Count = Field(None, description="Its typical latency, in milliseconds")
    license: Text = Field(None, description="The licence of an open model")
    required_tier: Text = Field(None, description="The provider's tier the model needs")
    restricted_tier: Flag = Field(None, description="The provider serves it to some tiers only")
    token_priced: Flag = Field(None, description="Images are priced by their tokens")
    cost_per_image_input_token: Amount = Field(None, description="Dollars per million image input tokens")
    cost_per_image_output_token: Amount = Field(None, description="Dollars per million image output tokens")
    text_rendering: Text = Field(None, description="How well it renders text in images")
    # What it supports.
    supports_function_calling: Flag = Field(None, description="Tools: the gateway forwards a caller's tools")
    supports_reasoning: Flag = Field(None, description="It reasons (the gateway forwards a reasoning effort)")
    supports_response_schema: Flag = Field(None, description="A structured output schema")
    supports_responses: Flag = Field(None, description="The Responses API")
    requires_responses_api: Flag = Field(None, description="The gateway calls it through the Responses API only")
    tools_require_reasoning_effort_none: Flag = Field(
        None, description="Tools only with reasoning effort none (the gateway sets it)")
    temperature_locked: Flag = Field(None, description="Its temperature is fixed (the gateway drops one)")
    supports_prompt_caching: Flag = Field(None, description="Prompt caching")
    supports_pdf_input: Flag = Field(None, description="PDF input")
    supports_computer_use: Flag = Field(None, description="Computer use")
    supports_system_messages: Flag = Field(None, description="System messages")
    supports_vision: Flag = Field(None, description="Image input")
    supports_streaming: Flag = Field(None, description="Streamed answers")
    supports_batch: Flag = Field(None, description="Batch requests")
    streaming: Flag = Field(None, description="Streamed answers")
    async_queue: Flag = Field(None, description="Requests are queued and answered later")
    seed_control: Flag = Field(None, description="A seed makes a generation repeatable")
    negative_prompt: Flag = Field(None, description="A negative prompt")
    guidance_scale: Flag = Field(None, description="A guidance scale")
    style_presets: Flag = Field(None, description="Style presets")
    multi_reference: Flag = Field(None, description="Several reference images")
    speaker_diarization: Flag = Field(None, description="Speakers told apart in a transcript")
    word_timestamps: Flag = Field(None, description="A time per word in a transcript")
    smart_formatting: Flag = Field(None, description="Formatted transcripts")
    entity_detection: Flag = Field(None, description="Entities found in a transcript")
    keyterm_prompting: Flag = Field(None, description="Key terms given to a transcription")
    audio_tags: Flag = Field(None, description="Audio tags in synthesized speech")
    audio_event_tagging: Flag = Field(None, description="Audio events tagged in a transcript")


__all__ = ["ModelCapabilitiesDocument"]

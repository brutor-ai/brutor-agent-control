# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What an LLM and a skill limits document holds: the check and the schema.

A resource group's `llm_global_limits`, `skill_global_limits` and
`media_global_limits` (each media mode's limits, keyed by the mode), a model
binding's `limits`, a skill assignment's `limits`, a model's and a skill's
`tenant_limits` are stored and answered as JSON objects. These models are
the rule they are held to at save (`ResourceGroup.validate_llm_limits`,
`validate_skill_limits`, `resource_groups.check_item_limits`, the model and
skill requests and `llm_models` validate through them) and the schema the
API description and the configuration kinds publish, so the two cannot
disagree. They are closed: a key the gateway does not read would be stored
and never enforced, so it is refused.

A model's `tenant_limits` is an LLM limits document; a media model's
(`MEDIA_LIMITS`) also holds its mode's media limits, at the top level beside
the sections: the gateway folds the whole document into a group's limits of
the mode (`usage::collect_effective_media_limits_for_model`) and into its
LLM limits (every media route runs the LLM quota too).

What the gateway reads (`services/limits.rs`, `services/usage.rs`): a
number that is not positive is no limit. `tests/test_closed_config_schemas.py`
and `tests/test_model_skill_tenant_limits.py` hold each model to the keys
the gateway's readers take. `hard_stop: false` is refused
(every LLM budget blocks when it is reached).
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, Optional, Tuple, Type, Union

from pydantic import (
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    ValidationError,
    field_validator,
    model_validator,
)
from app.core import validation_errors
from app.core.model_base import BrutorModel
from pydantic_core import InitErrorDetails, PydanticCustomError

from app.services import release_scope

#: A count: a whole number, 0 or more (0 is no limit).
Count = Annotated[StrictInt, Field(ge=0)]
#: A dollar amount, 0 or more (0 is no limit): a number, never a string.
Usd = Annotated[StrictFloat, Field(ge=0)]
#: The percentage of a limit at which an alert warns (0: no warning).
Percent = Annotated[StrictInt, Field(ge=0, le=100)]


class _Closed(BrutorModel):
    model_config = ConfigDict(extra="forbid")


class LlmBudgetLimits(_Closed):
    """Dollars per day and per month."""

    daily_limit_usd: Optional[Usd] = Field(None, description="Dollars a day")
    monthly_limit_usd: Optional[Usd] = Field(None, description="Dollars a month")
    daily_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the daily budget")
    monthly_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the monthly budget")
    hard_stop: Optional[StrictBool] = Field(
        None, description="Always true: a budget blocks when it is reached (false is refused)",
        json_schema_extra={"const": True},
    )

    @field_validator("hard_stop")
    @classmethod
    def _blocks(cls, value: Optional[bool]) -> Optional[bool]:
        if value is False:
            raise ValueError(release_scope.llm_limits_problem({"budget": {"hard_stop": False}}))
        return value


class LlmTokenLimits(_Closed):
    """Tokens per day and per month: in total, and the input and the output side each."""

    daily_limit: Optional[Count] = Field(None, description="Input and output tokens a day, together")
    monthly_limit: Optional[Count] = Field(None, description="Input and output tokens a month, together")
    daily_input_limit: Optional[Count] = Field(None, description="Input tokens a day")
    monthly_input_limit: Optional[Count] = Field(None, description="Input tokens a month")
    daily_output_limit: Optional[Count] = Field(None, description="Output tokens a day")
    monthly_output_limit: Optional[Count] = Field(None, description="Output tokens a month")
    daily_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the daily total")
    monthly_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the monthly total")


class LlmRequestLimits(_Closed):
    """Requests per day and per month."""

    daily_limit: Optional[Count] = Field(None, description="Requests a day")
    monthly_limit: Optional[Count] = Field(None, description="Requests a month")
    daily_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the daily limit")
    monthly_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the monthly limit")


class LlmThroughputLimits(_Closed):
    """The rate limits of LLM calls: rates per minute with their bursts, the
    requests an hour and a day, and a cooldown after a refusal. The gateway
    applies them at each scope that states them (a group, a model binding,
    a model's tenant-wide limits; `usage::llm_rate_dims`)."""

    max_requests_per_minute: Optional[Count] = Field(None, description="Requests a minute")
    max_requests_per_hour: Optional[Count] = Field(
        None, description="Requests an hour (a fixed clock hour: refused until the next one starts)")
    max_requests_per_day: Optional[Count] = Field(
        None, description="Requests a day (a fixed UTC day: refused until the next one starts)")
    max_input_tokens_per_minute: Optional[Count] = Field(None, description="Input tokens a minute")
    max_output_tokens_per_minute: Optional[Count] = Field(None, description="Output tokens a minute")
    max_usd_per_minute: Optional[Usd] = Field(None, description="Dollars a minute")
    request_burst: Optional[Count] = Field(None, description="Requests above the rate taken at once")
    tokens_burst: Optional[Count] = Field(None, description="Tokens above the rate taken at once")
    usd_burst: Optional[Usd] = Field(None, description="Dollars above the rate taken at once")
    cooldown_seconds: Optional[Count] = Field(
        None, description="Seconds refused after a per-minute rate is exceeded")

    @model_validator(mode="after")
    def _ordered(self) -> "LlmThroughputLimits":
        rates = (("max_requests_per_minute", self.max_requests_per_minute),
                 ("max_requests_per_hour", self.max_requests_per_hour),
                 ("max_requests_per_day", self.max_requests_per_day))
        stated = [(name, value) for name, value in rates if value]
        for (short, a), (long, b) in zip(stated, stated[1:]):
            if a > b:
                raise ValueError(f"{short} cannot exceed {long}")
        return self


class LlmConcurrencyLimits(_Closed):
    """Requests in flight at once."""

    max_concurrent: Optional[Count] = Field(None, description="Requests in flight at once")


class LlmLimitsDocument(_Closed):
    """LLM limits: a budget, token and request quotas, throughput (the rate limits) and concurrency."""

    budget: Optional[LlmBudgetLimits] = None
    tokens: Optional[LlmTokenLimits] = None
    requests: Optional[LlmRequestLimits] = None
    throughput: Optional[LlmThroughputLimits] = None
    concurrency: Optional[LlmConcurrencyLimits] = None


class SkillExecutionLimits(_Closed):
    """Skill executions per day and per month."""

    daily_limit: Optional[Count] = Field(None, description="Executions a day")
    monthly_limit: Optional[Count] = Field(None, description="Executions a month")
    daily_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the daily limit")
    monthly_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the monthly limit")


class SkillLimitsDocument(_Closed):
    """Skill limits: executions per day and per month (cost and tokens are the LLM limits')."""

    execution: Optional[SkillExecutionLimits] = None


# ── A2A limits ───────────────────────────────────────────────────────────


#: A rate: a whole number, 1 or more.
Rate = Annotated[StrictInt, Field(ge=1)]


class A2AInvocationLimits(_Closed):
    """Invocations of the agent a day and a month (`usage::enforce_a2a_quota`)."""

    daily_limit: Optional[Count] = Field(None, description="Invocations a day")
    monthly_limit: Optional[Count] = Field(None, description="Invocations a month")
    daily_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the daily limit")
    monthly_warning_percent: Optional[Percent] = Field(None, description="Warn at this percentage of the monthly limit")
    hard_stop: Optional[StrictBool] = Field(
        None, description="Always true: an invocation cap blocks when it is reached (false is refused)",
        json_schema_extra={"const": True},
    )

    @field_validator("hard_stop")
    @classmethod
    def _blocks(cls, value: Optional[bool]) -> Optional[bool]:
        if value is False:
            raise ValueError(release_scope.not_available(
                "A2A limit invocations.hard_stop: false", keep="leave it unset or true",
                why="every A2A invocation cap blocks when it is reached"))
        return value


class A2AFrequencyLimits(_Closed):
    """Calls a minute, an hour and a day, a burst and a cooldown."""

    max_calls_per_minute: Optional[Rate] = Field(None, description="Calls a minute")
    max_calls_per_hour: Optional[Rate] = Field(None, description="Calls an hour")
    max_calls_per_day: Optional[Rate] = Field(None, description="Calls a day")
    burst_limit: Optional[Rate] = Field(None, description="Calls above the per-minute rate taken at once")
    cooldown_seconds: Optional[Rate] = Field(None, description="Seconds refused after a rate is exceeded")


class A2AChainLimits(_Closed):
    """How deep a delegation may go."""

    max_delegation_depth: Optional[Annotated[StrictInt, Field(ge=0, le=32)]] = Field(
        None, description="Delegation hops allowed: 0 to 32 (the proxy's absolute cap)")


class A2ALimitsDocument(_Closed):
    """A2A limits: a resource group's `a2a_global_limits` or an agent card's
    tenant limits (`validate_a2a_limits` holds the same document)."""

    invocations: Optional[A2AInvocationLimits] = None
    frequency: Optional[A2AFrequencyLimits] = None
    chain: Optional[A2AChainLimits] = None


# ── a model's tenant-wide limits ─────────────────────────────────────────


def _always_blocks(setting: str, value: Optional[bool]) -> Optional[bool]:
    if value is False:
        raise ValueError(release_scope.not_available(
            f"{setting}: false", keep="leave it unset or true", why="every media limit blocks when it is reached"))
    return value


class MediaLimits(_Closed):
    """A media mode's limits: requests and dollars a day and a month, and
    the percentages at which an alert warns (`usage::enforce_media_quota`,
    `evaluate_media_alerts`)."""

    daily_requests: Optional[Count] = Field(None, description="Requests a day")
    monthly_requests: Optional[Count] = Field(None, description="Requests a month")
    daily_budget_usd: Optional[Usd] = Field(None, description="Dollars a day")
    monthly_budget_usd: Optional[Usd] = Field(None, description="Dollars a month")
    daily_warning_percent: Optional[Percent] = Field(
        None, description="Warn at this percentage of a daily limit (unset: 80; 0: no warning)")
    monthly_warning_percent: Optional[Percent] = Field(
        None, description="Warn at this percentage of a monthly limit (unset: 90; 0: no warning)")
    hard_stop: Optional[StrictBool] = Field(
        None, description="Always true: a media limit blocks when it is reached (false is refused)",
        json_schema_extra={"const": True},
    )

    @field_validator("hard_stop")
    @classmethod
    def _blocks(cls, value: Optional[bool]) -> Optional[bool]:
        return _always_blocks("Media limit hard_stop", value)


class AudioSpeechLimits(MediaLimits):
    """Speech synthesis: the input characters synthesized, besides requests and dollars."""

    daily_characters: Optional[Count] = Field(None, description="Input characters synthesized a day")
    monthly_characters: Optional[Count] = Field(None, description="Input characters synthesized a month")


class AudioTranscriptionLimits(MediaLimits):
    """Transcription: the seconds of audio transcribed, besides requests and dollars."""

    daily_audio_seconds: Optional[Count] = Field(None, description="Seconds of audio transcribed a day")
    monthly_audio_seconds: Optional[Count] = Field(None, description="Seconds of audio transcribed a month")


class ImageGenerationLimits(MediaLimits):
    """Image generation: the images generated, besides requests and dollars."""

    daily_images: Optional[Count] = Field(None, description="Images generated a day")
    monthly_images: Optional[Count] = Field(None, description="Images generated a month")


class VideoGenerationLimits(MediaLimits):
    """Video generation: the seconds of video generated, besides requests and dollars."""

    daily_video_seconds: Optional[Count] = Field(None, description="Seconds of video generated a day")
    monthly_video_seconds: Optional[Count] = Field(None, description="Seconds of video generated a month")


#: The media modes the gateway has a media quota for, and their limits
#: (`usage::media_unit`).
MEDIA_LIMITS: Dict[str, Type[MediaLimits]] = {
    "audio_speech": AudioSpeechLimits,
    "audio_transcription": AudioTranscriptionLimits,
    "image_generation": ImageGenerationLimits,
    "video_generation": VideoGenerationLimits,
}


def _not_a_media_mode(mode: Any) -> str:
    if mode == "embedding":
        return release_scope.not_available(
            "Media limits of the embedding mode",
            why="embeddings are counted against the group's LLM limits, not media limits")
    return (f"{mode!r} is not a media mode: a group's media limits are keyed by "
            + ", ".join(MEDIA_LIMITS) + " (the other modes are held by its LLM limits)")


class MediaGlobalLimitsDocument(_Closed):
    """A resource group's media limits: each media mode's limits, keyed by
    the mode (`usage::collect_effective_media_limits` reads
    `media_global_limits[mode]` for the mode of the call and holds it with
    the mode's quota, `usage::enforce_media_quota`)."""

    audio_speech: Optional[AudioSpeechLimits] = None
    audio_transcription: Optional[AudioTranscriptionLimits] = None
    image_generation: Optional[ImageGenerationLimits] = None
    video_generation: Optional[VideoGenerationLimits] = None

    @model_validator(mode="wrap")
    @classmethod
    def _modes_named(cls, value: Any, handler: Any) -> Any:
        """`handler(value)`, a key that is not a media mode refused with what
        the group's media limits are keyed by, a mode's limit of another
        mode with the modes it is a limit of."""
        try:
            return handler(value)
        except ValidationError as e:
            errors = []
            for err in validation_errors.problems(e, value, cls):
                loc = tuple(err["loc"])
                message, kind = err["msg"], err["type"]
                if err["type"] == "extra_forbidden" and len(loc) == 1:
                    message, kind = _not_a_media_mode(loc[0]), "not_a_media_mode"
                elif err["type"] == "extra_forbidden" and len(loc) == 2 and _owners(loc[1]):
                    owners = _owners(loc[1])
                    names = ", ".join(owners[:-1]) + (" and " if len(owners) > 1 else "") + owners[-1]
                    message, kind = f"a media limit of {names}, not of {loc[0]}", "media_limit_of_another_mode"
                errors.append(InitErrorDetails(type=PydanticCustomError(kind, "{message}", {"message": message}),
                                               loc=loc, input=err.get("input")))
            raise ValidationError.from_exception_data(cls.__name__, errors) from None


def _owners(key: str) -> Tuple[str, ...]:
    return tuple(mode for mode, model in MEDIA_LIMITS.items() if key in model.model_fields)


def _with_other_modes_named(model: type, mode: Optional[str], value: Any, handler: Any) -> Any:
    """`handler(value)`, a media limit of another mode (or on a model that is
    not a media model) refused with the modes it is a limit of, every other
    problem as it is."""
    try:
        return handler(value)
    except ValidationError as e:
        errors = []
        for err in validation_errors.problems(e, value, model):
            loc = tuple(err["loc"])
            owners = _owners(loc[0]) if err["type"] == "extra_forbidden" and len(loc) == 1 else ()
            if owners:
                names = ", ".join(owners[:-1]) + (" and " if len(owners) > 1 else "") + owners[-1]
                message = f"a media limit of {names} models; " + (
                    f"this model's mode is {mode}" if mode else
                    "this model is not a media model: its limits are an LLM limits document")
                kind = "media_limit_of_another_mode"
            else:
                message, kind = err["msg"], err["type"]
            errors.append(InitErrorDetails(type=PydanticCustomError(kind, "{message}", {"message": message}),
                                           loc=loc, input=err.get("input")))
        raise ValidationError.from_exception_data(model.__name__, errors) from None


class ModelLlmLimits(LlmLimitsDocument):
    """A model's tenant-wide limits, for a model that is not a media model:
    an LLM limits document."""

    @model_validator(mode="wrap")
    @classmethod
    def _no_media(cls, value: Any, handler: Any) -> Any:
        return _with_other_modes_named(cls, None, value, handler)


def _media_model(mode: str, media: Type[MediaLimits]) -> type:
    from pydantic import create_model

    name = "".join(p.title() for p in mode.split("_")) + "ModelLimits"
    model = create_model(
        name, __base__=(LlmLimitsDocument, media),
        __doc__=f"A {mode} model's tenant-wide limits: the LLM limits document's sections and, beside them, "
                f"the mode's media limits.",
        __validators__={"_no_other_mode": model_validator(mode="wrap")(
            classmethod(lambda cls, value, handler: _with_other_modes_named(cls, mode, value, handler)))},
    )
    return model


MODEL_LIMITS: Dict[str, type] = {mode: _media_model(mode, media) for mode, media in MEDIA_LIMITS.items()}


def model_tenant_limits(mode: Optional[str]) -> type:
    """The model of a `tenant_limits` of a model of `mode`."""
    return MODEL_LIMITS.get(getattr(mode, "value", mode), ModelLlmLimits)


#: Every form of a model's `tenant_limits`, for the API description.
ModelTenantLimitsDocument = Union[(ModelLlmLimits, *MODEL_LIMITS.values())]


def model_tenant_limits_problem(mode: Optional[str], limits: Any) -> Optional[str]:
    """The first problem of a model's `tenant_limits` (`<path>: <message>`), or None."""
    if limits is None:
        return None
    return problem(model_tenant_limits(mode), limits)


def problem(model: type, limits: Any) -> Optional[str]:
    """The first problem of `limits` under `model` as one sentence
    (`<path>: <message>`), or None."""
    from pydantic import ValidationError

    try:
        model.model_validate(limits)
    except ValidationError as e:
        err = validation_errors.problems(e, limits, model)[0]
        path = ".".join(str(p) for p in err["loc"])
        message = err["msg"].removeprefix("Value error, ")
        return f"{path}: {message}" if path else message
    return None


__all__ = [
    "AudioSpeechLimits", "AudioTranscriptionLimits", "ImageGenerationLimits", "LlmBudgetLimits",
    "LlmConcurrencyLimits", "LlmLimitsDocument", "LlmRequestLimits", "LlmThroughputLimits",
    "LlmTokenLimits", "MEDIA_LIMITS", "MODEL_LIMITS", "MediaGlobalLimitsDocument", "MediaLimits", "ModelLlmLimits", "ModelTenantLimitsDocument",
    "SkillExecutionLimits", "SkillLimitsDocument", "VideoGenerationLimits", "model_tenant_limits",
    "model_tenant_limits_problem", "problem",
]

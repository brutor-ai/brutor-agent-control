# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The run-policy grammar as a closed model: a rule is one of its kinds
(`requires`, `forbids_after`, `at_most`, `sum_at_most`, `exclusive`,
`once_per`, `consumes`, `confines`), told apart by `kind`, each with its own
members and nothing else, every member of its type, its bounds and (where
the grammar has one) its pattern.

Configuration as code's `RunPolicy` kind validates `spec.rule` through it
when it reads the document, and publishes its JSON Schema, so `brutor
validate` refuses offline what the plan refuses: a member a kind does not
have, a misspelt kind, a value of the wrong type. The checks that need the
AI System (a fact its extractors declare, a dependency, the argument schema
of a tool, the families of actions an extension registers) and the exact
grammar of an action, a pointer or a duration stay `run_policies.
validate_rule`'s, which the plan runs next, as the admin API does.
`tests/test_closed_config_schemas.py` holds the two to each other: every
kind and every member, valid and misspelt.

A rule here has no `id` (a document's is its `metadata.name`) and no
`enabled` (it is `spec.enabled`).
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, TypeAdapter, model_validator
from app.core.model_base import BrutorModel

from app.constants.run_policies import RUN_POLICY_EFFECTS, RUN_POLICY_MODES
from app.services.run_policies import (
    CONFINES_ALLOW_MAX,
    IN_COUNT,
    MAX_AGE_RANGE,
    MESSAGE_LEN,
    N_RANGE,
    PAIRS_MAX,
    RULESET_PATTERNS,
    WHERE_COUNT,
)
from app.services.run_policy_conditions import MAX_EXPRESSION_BYTES
from app.services.run_policy_grammar import ACTION_MAX, GLOB_MAX, POINTER_MAX_CHARS

# --- scalars ----------------------------------------------------------------

#: An action (`mcp:crm/get_order`), exact; its family is checked by the plan.
Action = Annotated[StrictStr, Field(min_length=1, max_length=ACTION_MAX)]
#: An action or a glob of one (`mcp:crm/*`).
ActionGlob = Annotated[StrictStr, Field(min_length=1, max_length=max(ACTION_MAX, GLOB_MAX))]
#: A JSON Pointer into a call's arguments (`/order_id`).
Pointer = Annotated[StrictStr, Field(pattern=r"^/", max_length=POINTER_MAX_CHARS)]
#: A fact an extractor declares.
FactName = Annotated[StrictStr, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
#: A duration from PT1S to PT24H.
Within = Annotated[StrictStr, Field(pattern=r"^PT([0-9]+H([0-9]+M)?([0-9]+S)?|[0-9]+M([0-9]+S)?|[0-9]+S)$")]
#: A condition over facts (its grammar is the condition language's).
Condition = Annotated[StrictStr, Field(min_length=1, max_length=MAX_EXPRESSION_BYTES, pattern=r"\S")]
#: What a refusal says, without control characters.
Message = Annotated[StrictStr, Field(min_length=MESSAGE_LEN[0], max_length=MESSAGE_LEN[1],
                                     pattern=r"^[^\x00-\x1F\x7F-\x9F]*$")]
#: A plain scalar operand.
Scalar = Union[StrictStr, StrictBool, StrictInt, StrictFloat]

Effect = Literal[RUN_POLICY_EFFECTS]  # type: ignore[valid-type]
#: `consumes` refuses or holds: it never only warns.
ConsumesEffect = Literal[tuple(e for e in RUN_POLICY_EFFECTS if e != "warn")]  # type: ignore[valid-type]
Mode = Literal[RUN_POLICY_MODES]  # type: ignore[valid-type]
Phase = Literal["request", "response", "error"]


class _Closed(BrutorModel):
    model_config = ConfigDict(extra="forbid")


def _exactly_one(model: BaseModel, members: tuple, what: str) -> None:
    named = [m for m in members if m in model.model_fields_set]
    if len(named) != 1:
        raise ValueError(f"{what}: exactly one of {', '.join(members)}")


def _distinct(value: Optional[List[Any]]) -> Optional[List[Any]]:
    if value is not None and len(set(value)) != len(value):
        raise ValueError("each item once")
    return value


#: A list whose items are distinct (`uniqueItems`).
def _unique(item: Any, **bounds: Any) -> Any:
    return Annotated[List[item], Field(json_schema_extra={"uniqueItems": True}, **bounds), AfterValidator(_distinct)]


def _one_of(*members: str) -> Dict[str, Any]:
    """A schema's `oneOf` of `members`: exactly one is present."""
    return {"oneOf": [{"required": [m]} for m in members]}


# --- a matcher --------------------------------------------------------------


class FactCondition(_Closed):
    """A condition on a fact: `fact` and exactly one operator."""

    model_config = ConfigDict(extra="forbid", populate_by_name=False, json_schema_extra=_one_of("eq", "ne", "in", "glob"))

    fact: FactName
    eq: Scalar = None  # type: ignore[assignment]
    ne: Scalar = None  # type: ignore[assignment]
    in_: Annotated[List[Scalar], Field(min_length=IN_COUNT[0], max_length=IN_COUNT[1])] = Field(None, alias="in")
    glob: Annotated[StrictStr, Field(max_length=GLOB_MAX)] = None  # type: ignore[assignment]

    @model_validator(mode="after")
    def _operator(self) -> "FactCondition":
        named = [m for m in ("eq", "ne", "in_", "glob") if m in self.model_fields_set]
        if len(named) != 1:
            raise ValueError("a condition has exactly one operator: eq, ne, in or glob")
        return self


Where = Union[FactCondition, Annotated[List[FactCondition], Field(min_length=WHERE_COUNT[0], max_length=WHERE_COUNT[1])]]


class FreshUntil(_Closed):
    """The event holds until the timestamp fact `fact`."""

    fact: FactName


class MaxAge(_Closed):
    """The event holds `seconds` after the timestamp fact `from_fact`."""

    from_fact: FactName
    seconds: Annotated[StrictInt, Field(ge=MAX_AGE_RANGE[0], le=MAX_AGE_RANGE[1])]


class Pair(_Closed):
    """A correlation: a fact or an input of the event, and an argument of the action."""

    model_config = ConfigDict(extra="forbid", json_schema_extra=_one_of("event_fact", "event_input"))

    event_fact: FactName = None  # type: ignore[assignment]
    event_input: Pointer = None  # type: ignore[assignment]
    action_arg: Pointer
    sensitive: StrictBool = None  # type: ignore[assignment]

    @model_validator(mode="after")
    def _side(self) -> "Pair":
        _exactly_one(self, ("event_fact", "event_input"), "a pair names the event's side once")
        return self


Correlate = Union[Pair, Annotated[List[Pair], Field(min_length=1, max_length=PAIRS_MAX)]]


class Matcher(_Closed):
    """An event: an action at a phase, what it came from, conditions on its facts."""

    action: Action
    phase: Phase
    provenance: _unique(StrictStr, min_length=1) = None  # type: ignore[valid-type]
    where: Where = None  # type: ignore[assignment]
    condition: Condition = None  # type: ignore[assignment]
    fresh_until: FreshUntil = None  # type: ignore[assignment]
    max_age: MaxAge = None  # type: ignore[assignment]


class Invalidation(Matcher):
    """An event that undoes the prerequisite, correlated on the rule's own arguments."""

    correlate: Correlate = None  # type: ignore[assignment]


class AppliesTo(_Closed):
    action: ActionGlob


class During(_Closed):
    """Only while the run is inside a skill (a name or a glob of one), of one version."""

    skill: Annotated[StrictStr, Field(pattern=r"^[a-z0-9*?-]{1,128}$")]
    content_hash: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")] = None  # type: ignore[assignment]


# --- the kinds --------------------------------------------------------------


class _Rule(_Closed):
    effect: Effect
    mode: Mode = None  # type: ignore[assignment]
    message: Message = None  # type: ignore[assignment]
    condition: Condition = None  # type: ignore[assignment]
    during: During = None  # type: ignore[assignment]


class RequiresRule(_Rule):
    """The action needs an earlier event."""

    kind: Literal["requires"]
    applies_to: AppliesTo
    event: Matcher
    correlate: Correlate = None  # type: ignore[assignment]
    within: Within = None  # type: ignore[assignment]
    invalidated_by: Invalidation = None  # type: ignore[assignment]


class ForbidsAfterRule(_Rule):
    """The action is refused after an event."""

    kind: Literal["forbids_after"]
    applies_to: AppliesTo
    event: Matcher
    correlate: Correlate = None  # type: ignore[assignment]
    within: Within = None  # type: ignore[assignment]


class AtMostRule(_Rule):
    """The action at most `n` times an event happened."""

    kind: Literal["at_most"]
    applies_to: AppliesTo
    event: Matcher
    n: Annotated[StrictInt, Field(ge=N_RANGE[0], le=N_RANGE[1])]
    correlate: Correlate = None  # type: ignore[assignment]
    within: Within = None  # type: ignore[assignment]


class SumAtMostRule(_Rule):
    """The sum of an argument across the run's calls stays at most `max`."""

    kind: Literal["sum_at_most"]
    applies_to: AppliesTo
    event: Matcher
    sum: Pointer
    max: Union[Annotated[StrictStr, Field(pattern=r"^-?[0-9]{1,13}(\.[0-9]{1,18})?$")], StrictInt, StrictFloat]
    correlate: Correlate = None  # type: ignore[assignment]
    within: Within = None  # type: ignore[assignment]


class ExclusiveRule(_Rule):
    """Two actions never in the same run (or for the same correlated value)."""

    kind: Literal["exclusive"]
    sides: Annotated[List[Matcher], Field(min_length=2, max_length=2)]
    correlate: Correlate = None  # type: ignore[assignment]


class OncePerRule(_Rule):
    """The action once per event."""

    kind: Literal["once_per"]
    applies_to: AppliesTo
    per: Matcher
    correlate: Correlate = None  # type: ignore[assignment]
    within: Within = None  # type: ignore[assignment]


class ConsumedOutcome(_Closed):
    """A dependency's outcome the action relies on."""

    dependency: Annotated[StrictStr, Field(min_length=1)]
    id: Annotated[StrictStr, Field(min_length=1)]


class RecordMatch(_Closed):
    kind: Annotated[StrictStr, Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")]
    action_arg: Pointer
    version_arg: Pointer = None  # type: ignore[assignment]


class ConsumesMatch(_Closed):
    """How the action's arguments match the outcome's basis."""

    record: RecordMatch
    ruleset: Annotated[List[Annotated[StrictStr, Field(min_length=1, max_length=GLOB_MAX)]],
                       Field(min_length=RULESET_PATTERNS[0], max_length=RULESET_PATTERNS[1])] = None  # type: ignore[assignment]


class ConsumesRule(_Rule):
    """The action relies on a shared service's outcome, matched to its record."""

    kind: Literal["consumes"]
    effect: ConsumesEffect  # type: ignore[assignment]
    applies_to: AppliesTo
    outcome: ConsumedOutcome
    match: ConsumesMatch
    max_age_seconds: Annotated[StrictInt, Field(ge=MAX_AGE_RANGE[0], le=MAX_AGE_RANGE[1])] = None  # type: ignore[assignment]


class ConfinesRule(_Closed):
    """While inside a skill, only the listed actions (judged on the step alone: no condition)."""

    kind: Literal["confines"]
    effect: Effect
    mode: Mode = None  # type: ignore[assignment]
    message: Message = None  # type: ignore[assignment]
    applies_to: AppliesTo
    during: During
    allow: _unique(ActionGlob, min_length=1, max_length=CONFINES_ALLOW_MAX)  # type: ignore[valid-type]


#: A rule: one of the kinds, told apart by `kind`.
Rule = Annotated[
    Union[RequiresRule, ForbidsAfterRule, AtMostRule, SumAtMostRule, ExclusiveRule, OncePerRule, ConsumesRule,
          ConfinesRule],
    Field(discriminator="kind"),
]

#: Each kind's model.
KIND_MODELS: Dict[str, type] = {
    m.model_fields["kind"].annotation.__args__[0]: m  # type: ignore[union-attr]
    for m in (RequiresRule, ForbidsAfterRule, AtMostRule, SumAtMostRule, ExclusiveRule, OncePerRule, ConsumesRule,
              ConfinesRule)
}

RULE = TypeAdapter(Rule)


def member_names(model: type) -> List[str]:
    """A model's members as a rule writes them (`in`, not `in_`)."""
    return sorted(f.alias or name for name, f in model.model_fields.items())


__all__ = ["KIND_MODELS", "RULE", "Rule", "member_names"]

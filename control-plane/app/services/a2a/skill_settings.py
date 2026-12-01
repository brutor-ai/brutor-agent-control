# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The gateway's settings of an agent card's skills (`agent_cards.skill_settings`).

    {"<card skill id>": {"handler_type": "skill", "handler_ref": "lookup-skill",
                         "timeout_secs": 20, "rate_limit_per_hour": 60,
                         "data_classification": ["pii"], "risk_classes": ["read_only"],
                         "enabled": true}}

They are the administrator's record of how the gateway runs and governs each
skill, kept beside the card and never in it: the card the agent publishes is
exactly an A2A v1.0 AgentCard (`card_signing.strict_card`). The capability
rows the Core Gateway enforces from are derived from the card's skills and
these settings (`card_signing.sync_capabilities`).

A settings entry names a skill the card publishes, by its id; any other is
refused with 422 `skill_settings_invalid` (problem `unknown_skill`), without
the id that was sent (a skill id is the request's text, not a word of the
schema). That is checked first, so an unknown id is never judged by its entry.
An entry that does not validate is refused with 422 `skill_settings_invalid`
(problem `invalid_entry`) whose `problems` locate each error by the entry's
position in the map sent (`["body", "skill_settings", 0, "timeout_secs"]`),
never by its id, and a member the schema does not have by `[redacted]`: no
skill id, member name or value sent is repeated.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from pydantic import ValidationError
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core import validation_errors
from app.core.refusal import Refusal
from app.database.models.agent_card_capability import HANDLER_TYPE_SKILL

REFUSAL_CODE = "skill_settings_invalid"
UNKNOWN_SKILL = "unknown_skill"
INVALID_ENTRY = "invalid_entry"
UNKNOWN_HANDLER_SKILL = "unknown_handler_skill"

#: Where the settings are in the request.
LOC = ("body", "skill_settings")


def stored(settings: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Dict[str, Any]]]:
    """The stored form of validated settings (request models or dicts):
    each entry without its unset members; no entry: None."""
    if not settings:
        return None
    out: Dict[str, Dict[str, Any]] = {}
    for skill_id, entry in settings.items():
        if hasattr(entry, "model_dump"):
            entry = entry.model_dump(exclude_none=True)
        out[skill_id] = {k: v for k, v in dict(entry).items() if v is not None}
    return out


def checked(db: Session, tenant_id: str, skill_ids, sent: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Dict[str, Any]]]:
    """The stored form of `skill_settings` as a request sent them (an object,
    its entries unchecked), checked in this order: every entry names a skill
    of the card (`skill_ids`), every entry validates, every skill handler
    names a skill of the tenant. Raises a 422 `Refusal` that repeats nothing
    the request sent."""
    if not sent:
        return None
    known = set(skill_ids)
    unknown = sum(1 for skill_id in sent if skill_id not in known)
    if unknown:
        raise Refusal(
            422, REFUSAL_CODE,
            f"skill_settings names {unknown} skill id(s) the card does not publish; settings are keyed "
            "by the id of a skill in the card's skills",
            field="skill_settings", problem=UNKNOWN_SKILL, count=unknown,
        )
    settings = stored(_entries(sent))
    _handlers_exist(db, tenant_id, settings)
    return settings


def _entries(sent: Mapping[str, Any]) -> Dict[str, Any]:
    """Each entry of `sent` validated as `AgentCardSkillSettings`; or the
    refusal of every entry that does not validate, located by position."""
    from app.api.v1.models.admin.agent_card import AgentCardSkillSettings

    fields = set(AgentCardSkillSettings.model_fields)
    out: Dict[str, Any] = {}
    problems: List[Dict[str, Any]] = []
    bad = 0
    for position, (skill_id, entry) in enumerate(sent.items()):
        try:
            out[skill_id] = AgentCardSkillSettings.model_validate(entry)
        except ValidationError as exc:
            bad += 1
            for error in validation_errors.problems(exc, entry, AgentCardSkillSettings):
                error["loc"] = [*LOC, position, *_located(error.get("loc") or (), fields)]
                problems.append(error)
    if problems:
        raise Refusal(
            422, REFUSAL_CODE,
            f"skill_settings has {bad} entr{'y that does' if bad == 1 else 'ies that do'} not validate; each "
            "problem names the entry by its position in the map sent",
            field="skill_settings", problem=INVALID_ENTRY, count=bad, problems=problems,
        )
    return out


def _located(loc, fields) -> List[Any]:
    """A location inside an entry, with what the schema does not name (a
    member it does not have) as `[redacted]`: a member of the entry is a
    field of the model, and under it only a list position."""
    out: List[Any] = []
    for depth, part in enumerate(loc):
        if isinstance(part, int) and not isinstance(part, bool) and depth > 0:
            out.append(part)
        elif depth == 0 and part in fields:
            out.append(part)
        else:
            out.append(validation_errors.REDACTED)
    return out


def _handlers_exist(db: Session, tenant_id: str, settings: Optional[Dict[str, Dict[str, Any]]]) -> None:
    """Every enabled skill handler names an Agent Skill of the tenant."""
    if not settings:
        return
    from app.database.models.agent_skill import AgentSkill

    missing = 0
    for entry in settings.values():
        if entry.get("handler_type") != HANDLER_TYPE_SKILL or not entry.get("enabled", True):
            continue
        ref = entry.get("handler_ref")
        found = db.query(AgentSkill.id).filter(
            AgentSkill.tenant_id == tenant_id,
            or_(AgentSkill.id == ref, AgentSkill.name == ref),
        ).first()
        if found is None:
            missing += 1
    if missing:
        raise Refusal(
            422, REFUSAL_CODE,
            f"skill_settings binds {missing} enabled skill(s) to an Agent Skill the tenant does not have; "
            "a capability is never published bound to a handler that is not there",
            field="skill_settings", problem=UNKNOWN_HANDLER_SKILL, count=missing,
        )


def kept_for(settings: Optional[Dict[str, Dict[str, Any]]], skill_ids) -> Optional[Dict[str, Dict[str, Any]]]:
    """The settings of the skills a card (now) publishes: those of a skill
    its body no longer has go with the skill."""
    if not settings:
        return None
    known = set(skill_ids)
    return {k: v for k, v in settings.items() if k in known} or None

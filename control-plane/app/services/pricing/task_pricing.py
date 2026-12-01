# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An agent card's task prices (`agent_cards.task_pricing`): what one A2A task
created at the agent costs, per card skill or by default, declared in any
ISO 4217 currency and stored in US dollars (`_numbers`).

    {
      "currency": "USD",
      "default_per_task": 0.50,
      "skills": {"fraud_screen": {"per_task": 1.20}, "ping": {}},
      "source": "Partner rate card 2026"
    }

A task is charged once, on the request that creates it; every later message
on the task, status reads and cancels are not priced. The skill priced is the
one the request names, or the card's only skill when it has exactly one. The
price is the operator's commercial term: it is not part of the card the agent
publishes, nor of its signed payload.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

from app.services.pricing import _numbers as n

REFUSAL_CODE = "task_pricing_invalid"

MEMBERS = ("currency", "default_per_task", "skills", "source")

SKILLS_NOT_AN_OBJECT = "skills_not_an_object"
TOO_MANY_SKILLS = "too_many_skills"
SKILL_ID_INVALID = "skill_id_invalid"
SKILL_ENTRY_INVALID = "skill_entry_invalid"


@dataclass
class TaskPricing:
    default_per_task: Optional[int] = None
    skills: Dict[str, n.Entry] = field(default_factory=dict)
    source: Optional[str] = None
    conv: n.Conversion = field(default_factory=lambda: n.Conversion(n.CURRENCY, n.USD_RATE))

    def stored(self, *, as_declared: bool = False) -> Optional[Dict[str, Any]]:
        """The stored form (US dollars, with `declared` for another
        currency); `as_declared`: the table as declared, in its currency."""
        declared = as_declared and not self.conv.is_usd

        def number(key: str, micros: int) -> Any:
            if declared:
                text_ = n.decimal_of(self.conv.declared[key])
                return int(text_) if "." not in text_ else float(text_)
            return n.json_number(micros)

        out: Dict[str, Any] = {"currency": self.conv.currency if as_declared else n.CURRENCY}
        if self.default_per_task is not None:
            out["default_per_task"] = number(KEY_DEFAULT, self.default_per_task)
        skills = n.kept_entries(self.skills, self.default_per_task is not None)
        if skills:
            out["skills"] = {}
            for sid, (price, when) in skills.items():
                entry: Dict[str, Any] = {}
                if price is not None:
                    entry["per_task"] = number(skill_key(sid), price)
                    if when is not None:
                        entry[n.CHARGE_ON] = when
                out["skills"][sid] = entry
        if len(out) == 1:
            return None
        if self.source is not None:
            out["source"] = self.source
        if not as_declared:
            block = self.conv.declared_block(self.mirror(self.conv.amount))
            if block is not None:
                out[n.DECLARED] = block
        return out

    def mirror(self, leaf) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if self.default_per_task is not None:
            out["default_per_task"] = leaf(KEY_DEFAULT)
        skills = {sid: leaf(skill_key(sid)) for sid in sorted(self.skills) if self.skills[sid][0] is not None}
        if skills:
            out["skills"] = skills
        return out

    def task(self, skill_id: Optional[str]) -> Optional[n.Price]:
        if skill_id is not None and skill_id in self.skills:
            return n.Price.of(self.skills[skill_id], self.conv, skill_key(skill_id))
        return n.Price.default(self.default_per_task, self.conv, KEY_DEFAULT)


KEY_DEFAULT = "default_per_task"


def skill_key(skill_id: str) -> str:
    return n.join(n.join("skills", skill_id), "per_task")


def read(table: Any, rates: Optional[n.RateBook] = None) -> Optional[TaskPricing]:
    """Validate and read a task price table as declared, every price
    converted to US dollars at `rates`; raise `PricingRefused`."""
    if table is None:
        return None
    table = n.check_object(table, "", n.NOT_AN_OBJECT, "task_pricing")
    n.check_members(table, MEMBERS, "", n.UNKNOWN_MEMBER, "task_pricing")
    conv = n.check_currency(table, rates)
    out = TaskPricing(conv=conv)
    if "default_per_task" in table:
        out.default_per_task = n.micros(table["default_per_task"], "default_per_task", conv)
    if "skills" in table:
        out.skills = n.map_entries(
            table["skills"], "skills", price_member="per_task",
            not_an_object=SKILLS_NOT_AN_OBJECT, too_many=TOO_MANY_SKILLS,
            name_invalid=SKILL_ID_INVALID, entry_invalid=SKILL_ENTRY_INVALID, what="skills", conv=conv,
        )
    out.source = n.check_source(table)
    return out


def normalise(table: Any, rates: Optional[n.RateBook] = None) -> Optional[Dict[str, Any]]:
    pricing = read(table, rates)
    return pricing.stored() if pricing is not None else None


def declared_view(stored: Any) -> Optional[Dict[str, Any]]:
    """A stored table as it was declared (its currency and amounts)."""
    pricing = read_stored(stored)
    return pricing.stored(as_declared=True) if pricing is not None else None


def read_stored_strict(stored: Any) -> Optional[TaskPricing]:
    body, conv, mirror = n.split_stored(stored)
    pricing = read(body, n.STORED)
    if pricing is None or conv is None:
        return pricing
    n.mirror_amounts(mirror, pricing.mirror(lambda key: key), conv)
    pricing.conv = conv
    return pricing


def read_stored(stored: Any) -> Optional[TaskPricing]:
    try:
        return read_stored_strict(stored)
    except n.PricingRefused:
        return None


def skill_id_for(card_skills: Iterable[str], request_skill_id: Optional[str]) -> Optional[str]:
    """The card skill a task-creating request is priced as: the one it names,
    else the card's only skill when it has exactly one, else none."""
    if request_skill_id is not None:
        return request_skill_id
    skills = list(card_skills)
    return skills[0] if len(skills) == 1 else None


def resolve_task(table: Any, skill_id: Optional[str]) -> Optional[n.Price]:
    """The price of one task; None = unpriced."""
    pricing = read_stored(table)
    return pricing.task(skill_id) if pricing is not None else None


def card_skill_ids(card: Optional[Mapping[str, Any]]) -> List[str]:
    """The skill ids an agent card publishes (`skills[*].id`)."""
    skills = (card or {}).get("skills") or []
    return [s["id"] for s in skills if isinstance(s, Mapping) and isinstance(s.get("id"), str)]


def unknown_skills(stored: Any, card_skills: Iterable[str]) -> List[str]:
    """Card skill ids the table prices that the card does not publish."""
    pricing = read_stored(stored)
    if pricing is None:
        return []
    known = set(card_skills)
    return n.reported([sid for sid in pricing.skills if sid not in known])


def closure_form(stored: Any) -> Optional[Dict[str, Any]]:
    pricing = read_stored(stored)
    if pricing is None:
        return None
    out: Dict[str, Any] = {
        "default_per_task_micros": pricing.default_per_task,
        "skills": {sid: pricing.skills[sid][0] for sid in sorted(pricing.skills)},
        "source": pricing.source,
    }
    success = sorted(sid for sid, (_, when) in pricing.skills.items() if when)
    if success:
        out["charge_on_success"] = success
    if not pricing.conv.is_usd:
        out["declared"] = {"currency": pricing.conv.currency,
                           "usd_per_unit": pricing.conv.rate.usd_per_unit_text,
                           "amounts": pricing.mirror(pricing.conv.amount)}
    return out

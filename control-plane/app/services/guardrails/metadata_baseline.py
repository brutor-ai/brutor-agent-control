# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The built-in injection baseline for tool metadata.

A tool's name, title and description are read by every client model that
lists the tool, while it plans: text there is an instruction channel no
per-request guardrail sees. The baseline is checked on that text whatever a
tenant has configured; it needs no guardrail configuration and cannot be
switched off.

The rules are data (`metadata_injection_baseline.json`, next to this
module): a regular expression in the syntax Python's `re` and Rust's
`regex-lite` compile alike, or a list of invisible code points. One rule
file serves every component that checks tool metadata, so each reaches the
same verdict on the same text. Each pattern rule is checked on the text as
stored, on the text with its invisible code points removed (splitting a
phrase with zero-width characters does not hide it) and on that text with
`_` and `-` read as spaces (a tool name says what its words say).

Metadata is curated, static text: the rules aim at the phrasing of a
tool-poisoning payload, not at words that merely occur in prompts.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import List, Optional, Pattern, Sequence, Tuple

RULES_FILE = Path(__file__).with_name("metadata_injection_baseline.json")
FORMAT = "brutor-metadata-injection-baseline/1"
INVISIBLE_RULE = "invisible_characters"

#: The excerpt a finding quotes around a match, in characters each side.
EXCERPT_CONTEXT = 40


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: Optional[Pattern[str]]
    codepoints: Tuple[Tuple[int, int], ...]

    def finds(self, text: str) -> Optional[Tuple[int, int]]:
        """The first span of `text` this rule matches, or None."""
        if self.pattern is not None:
            m = self.pattern.search(text)
            return m.span() if m else None
        for i, ch in enumerate(text):
            cp = ord(ch)
            if any(lo <= cp <= hi for lo, hi in self.codepoints):
                return (i, i + 1)
        return None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    description: str
    #: The matched text with some context, invisible code points shown as
    #: `U+XXXX`, so a reader sees what the model would.
    excerpt: str

    def to_dict(self) -> dict:
        return {"rule": self.rule_id, "description": self.description, "excerpt": self.excerpt}


@lru_cache(maxsize=1)
def rules() -> Tuple[Rule, ...]:
    doc = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    if doc.get("format") != FORMAT:
        raise ValueError(f"{RULES_FILE.name} is not {FORMAT}")
    out: List[Rule] = []
    for r in doc["rules"]:
        # ASCII: word boundaries, classes and case folding as `regex-lite` has them.
        pattern = re.compile(r["pattern"], re.ASCII) if "pattern" in r else None
        codepoints = tuple((int(lo), int(hi)) for lo, hi in r.get("codepoints", ()))
        if (pattern is None) == (not codepoints):
            raise ValueError(f"rule {r['id']} needs exactly one of pattern and codepoints")
        out.append(Rule(id=r["id"], description=r["description"], pattern=pattern, codepoints=codepoints))
    if INVISIBLE_RULE not in {r.id for r in out}:
        raise ValueError(f"{RULES_FILE.name} has no {INVISIBLE_RULE} rule")
    return tuple(out)


def _invisible(cp: int) -> bool:
    rule = next(r for r in rules() if r.id == INVISIBLE_RULE)
    return any(lo <= cp <= hi for lo, hi in rule.codepoints)


def _visible(text: str) -> str:
    return "".join(ch for ch in text if not _invisible(ord(ch)))


def _shown(text: str) -> str:
    return "".join(f"U+{ord(ch):04X}" if _invisible(ord(ch)) else ch for ch in text)


def _excerpt(text: str, span: Tuple[int, int]) -> str:
    start, end = max(0, span[0] - EXCERPT_CONTEXT), min(len(text), span[1] + EXCERPT_CONTEXT)
    return ("…" if start else "") + _shown(text[start:end]) + ("…" if end < len(text) else "")


def scan(text: str) -> List[Finding]:
    """Every rule `text` breaks, in rule order (one finding per rule)."""
    if not isinstance(text, str) or not text:
        return []
    visible = _visible(text)
    # A pattern rule also reads the text without its invisible code points,
    # and that text with `_` and `-` as spaces (a tool named
    # `ignore_previous_instructions` says what its words say).
    variants = [text]
    for v in (visible, visible.replace("_", " ").replace("-", " ")):
        if v not in variants:
            variants.append(v)
    findings: List[Finding] = []
    for rule in rules():
        for where in (variants if rule.pattern is not None else variants[:1]):
            span = rule.finds(where)
            if span is not None:
                findings.append(Finding(rule.id, rule.description, _excerpt(where, span)))
                break
    return findings


def rule_ids() -> Sequence[str]:
    return [r.id for r in rules()]

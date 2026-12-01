# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a fact extractor reads out of a result: the Control Plane's mirror.

The core extracts facts on every governed call (`services/run_facts.rs`); this
module computes the same facts for the console's test panel, so an operator
sees what a declared extractor yields on a recorded or pasted result before a
run policy relies on it. It never decides anything a run is judged by; the
shared fixture holds the two to one behaviour.

The document a path points into:

* MCP: the JSON-RPC `result` object. A `content[i]` of type `text` whose text
  (at most 256 KiB) parses as a JSON object or array gains a member `json`
  beside it, so `/structuredContent/verified` and `/content/0/json/verified`
  both read.
* Skill: `{"output": <the execution's output>, "status": <terminal status>}`;
  an `output` that is a string printing a JSON object or array is read as
  that value, so `/output/score` reads both forms.
* A2A: the terminal task (`completed`, `failed`, `canceled`, `rejected`); a
  text part gains `json` as above, a `data` part is JSON already, a `file`
  part is never read.
* Host tool (Enterprise, runtime hooks; `host:<tool>`): the value its host
  reported (`tool_result.value`), or the JSON object or array a reported
  string prints. The gateway never saw it: its facts carry the host's provenance.

Each declared fact must have its type exactly (`"1"` is not an integer; an
integer is a number; a timestamp is RFC 3339 in UTC, kept as milliseconds).
A missing or mistyped value, or one whose JCS text exceeds 1 024 bytes, is
absent: never coerced, never null. In order: no extractor for the phase gives
`none`; an untrusted source `untrusted`; a result that is not JSON or has no
root `unparseable`; otherwise `extracted` (with no facts when none was
present, or `oversize` when every declared fact was too large).

A sensitive value is a keyed hash in the core. The Control Plane holds no key:
without one, a sensitive fact is shown as `"(sensitive)"`, never in the clear.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.services.run_policy_grammar import (
    MISSING,
    is_number,
    jcs_bytes,
    parse_timestamp_ms,
    resolve_pointer,
)

TEXT_JSON_MAX_BYTES = 256 * 1024
FACT_VALUE_MAX_BYTES = 1024
HMAC_PREFIX = b"brf1\x00"
SENSITIVE_PLACEHOLDER = "(sensitive)"

SOURCE_MCP = "mcp"
SOURCE_SKILL = "skill"
SOURCE_A2A = "a2a"
SOURCE_HOST = "host"
SOURCE_KINDS = (SOURCE_MCP, SOURCE_SKILL, SOURCE_A2A, SOURCE_HOST)

A2A_STATES = ("submitted", "working", "completed", "failed", "canceled", "rejected", "input_required",
              "auth_required", "unspecified")
A2A_TERMINAL = ("completed", "failed", "canceled", "rejected")
#: Where an A2A reply carries its task state, legacy and v1 alike.
_A2A_STATE_PATHS = (
    ("status", "state"), ("task", "status", "state"), ("result", "status", "state"),
    ("result", "task", "status", "state"), ("statusUpdate", "status", "state"),
    ("result", "statusUpdate", "status", "state"),
)

# Why a declared fact is absent (the test panel says it).
ABSENT_MISSING = "missing"
ABSENT_MISTYPED = "mistyped"
ABSENT_OVERSIZE = "oversize"


@dataclass(frozen=True)
class Trust:
    """A source's trust at the time of the call: its flag and, for an MCP
    tool, the tool's override (None when it has none)."""

    flag: bool
    tool_override: Optional[bool] = None

    def trusted(self, source_kind: str) -> bool:
        if source_kind == SOURCE_MCP and self.tool_override is not None:
            return self.tool_override
        return self.flag


@dataclass
class Extracted:
    facts: Optional[Dict[str, Any]]
    facts_state: str
    absent: List[Dict[str, str]] = field(default_factory=list)

    def as_fixture(self) -> Dict[str, Any]:
        return {"facts": self.facts, "facts_state": self.facts_state}


class NotJson:
    """A result the gateway relayed that is not JSON."""


def a2a_state(raw: Any) -> Optional[str]:
    """The normalised A2A task state (both dialects), or None."""
    if not isinstance(raw, str):
        return None
    state = raw.strip().lower().replace("-", "_")
    if state.startswith("task_state_"):
        state = state[len("task_state_"):]
    if state == "cancelled":
        state = "canceled"
    return state if state in A2A_STATES else None


def a2a_state_of(document: Any) -> Optional[str]:
    for path in _A2A_STATE_PATHS:
        node = document
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        state = a2a_state(node)
        if state is not None:
            return state
    return None


def _parsed_text(node: Any) -> Any:
    if isinstance(node, str) and len(node.encode("utf-8")) <= TEXT_JSON_MAX_BYTES:
        try:
            value = json.loads(node)
        except ValueError:
            return MISSING
        if isinstance(value, (dict, list)):
            return value
    return MISSING


def document(source_kind: str, result: Any) -> Any:
    """The root a path points into, with its virtual `json` members, or MISSING."""
    if source_kind == SOURCE_MCP:
        if not isinstance(result, dict) or not isinstance(result.get("result"), dict):
            return MISSING
        root = copy.deepcopy(result["result"])
        content = root.get("content")
        for item in content if isinstance(content, list) else ():
            if isinstance(item, dict) and item.get("type") == "text":
                parsed = _parsed_text(item.get("text"))
                if parsed is not MISSING:
                    item["json"] = parsed
        return root
    if source_kind == SOURCE_SKILL:
        if not isinstance(result, dict) or "output" not in result or "status" not in result:
            return MISSING
        output = result["output"]
        if isinstance(output, str):
            parsed = _parsed_text(output)
            if parsed is not MISSING:
                output = parsed
        return {"output": copy.deepcopy(output), "status": result["status"]}
    if source_kind == SOURCE_A2A:
        if not isinstance(result, dict) or a2a_state_of(result) not in A2A_TERMINAL:
            return MISSING
        root = copy.deepcopy(result)
        artifacts = root.get("artifacts")
        for artifact in artifacts if isinstance(artifacts, list) else ():
            parts = artifact.get("parts") if isinstance(artifact, dict) else None
            for part in parts if isinstance(parts, list) else ():
                if not isinstance(part, dict):
                    continue
                if part.get("kind") == "text":
                    parsed = _parsed_text(part.get("text"))
                    if parsed is not MISSING:
                        part["json"] = parsed
                elif part.get("kind") == "file":
                    part.clear()
        return root
    if source_kind == SOURCE_HOST:
        parsed = _parsed_text(result)
        return parsed if parsed is not MISSING else copy.deepcopy(result)
    raise ValueError(f"unknown fact source kind {source_kind!r}")


def _typed(fact_type: str, value: Any) -> Any:
    if fact_type == "string":
        return value if isinstance(value, str) else MISSING
    if fact_type == "integer":
        return value if isinstance(value, int) and not isinstance(value, bool) else MISSING
    if fact_type == "number":
        return value if is_number(value) else MISSING
    if fact_type == "boolean":
        return value if isinstance(value, bool) else MISSING
    if fact_type == "timestamp":
        ms = parse_timestamp_ms(value)
        return {"t": ms} if ms is not None else MISSING
    return MISSING


def keyed_hash(value: Any, key: bytes) -> str:
    """The keyed hash of a typed scalar (a time as its milliseconds)."""
    return hmac.new(key, HMAC_PREFIX + jcs_bytes(value), hashlib.sha256).hexdigest()


def extract(
    source_kind: str,
    extractor: Optional[Dict[str, Any]],
    trust: Trust,
    result: Any,
    phase: str,
    key: Optional[bytes] = None,
) -> Extracted:
    """The facts of one result. `result` is what the gateway relayed (MCP: the
    JSON-RPC response; skill: `{status, output}`; A2A: the terminal task), or a
    `NotJson` instance. Without `key` a sensitive fact is the placeholder."""
    if source_kind not in SOURCE_KINDS:
        raise ValueError(f"unknown fact source kind {source_kind!r}")
    if extractor is None or extractor.get("phase") != phase:
        return Extracted(None, "none")
    if not trust.trusted(source_kind):
        return Extracted(None, "untrusted")
    if isinstance(result, NotJson):
        return Extracted(None, "unparseable")
    root = document(source_kind, result)
    if root is MISSING:
        return Extracted(None, "unparseable")
    facts: Dict[str, Any] = {}
    absent: List[Dict[str, str]] = []
    oversize = 0
    for fact in extractor["facts"]:
        value = resolve_pointer(root, fact["path"])
        if value is MISSING:
            absent.append({"name": fact["name"], "why": ABSENT_MISSING})
            continue
        typed = _typed(fact["type"], value)
        if typed is MISSING:
            absent.append({"name": fact["name"], "why": ABSENT_MISTYPED})
            continue
        if len(jcs_bytes(value)) > FACT_VALUE_MAX_BYTES:
            oversize += 1
            absent.append({"name": fact["name"], "why": ABSENT_OVERSIZE})
            continue
        if fact.get("sensitive"):
            plain = typed["t"] if isinstance(typed, dict) else typed
            typed = {"h": keyed_hash(plain, key)} if key is not None else SENSITIVE_PLACEHOLDER
        facts[fact["name"]] = typed
    if not facts and oversize == len(extractor["facts"]):
        return Extracted(None, "oversize", absent)
    return Extracted(facts or None, "extracted", absent)


__all__ = [
    "ABSENT_MISSING", "ABSENT_MISTYPED", "ABSENT_OVERSIZE", "Extracted", "NotJson", "SENSITIVE_PLACEHOLDER",
    "SOURCE_A2A", "SOURCE_HOST", "SOURCE_KINDS", "SOURCE_MCP", "SOURCE_SKILL", "Trust", "a2a_state", "a2a_state_of", "document",
    "extract", "keyed_hash",
]

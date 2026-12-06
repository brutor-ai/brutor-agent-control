# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The two objects of an A2A card that the specification leaves open: an
extension's `params` (`AgentExtension.params`, whatever the extension
defines) and a card signature's unprotected JWS header
(`AgentCardSignature.header`, RFC 7515). Their members are the extension's
or the signer's, so they are kept as written, and bounded:

* a JSON object, nested at most `MAX_DEPTH` levels deep (the object itself
  is the first level; a list counts as a level);
* at most `MAX_MEMBERS` members in each object;
* at most `MAX_BYTES` bytes once serialized.

The gateway serves a card's body as stored, so the bound is what keeps a
card a card: the admin API (`card_signing.validate_card_json`), a partner
card's import and the `AgentCard` kind hold the same type.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Dict, List

from pydantic import AfterValidator, WithJsonSchema
from pydantic_core import PydanticCustomError

MAX_MEMBERS = 64
MAX_DEPTH = 8
MAX_BYTES = 16 * 1024

BOUND = (f"at most {MAX_MEMBERS} members in each object, {MAX_DEPTH} levels deep and {MAX_BYTES // 1024} KiB "
         "serialized")


#: The error type of a value over the bound.
ERROR_TYPE = "open_object_bound"


def over_bound(value: Any, what: str) -> List[str]:
    """Why `value` is not a bounded open object, each sentence naming the
    bound (never a member's name or value); none for one that is."""
    if not isinstance(value, dict):
        return [f"{what} is a JSON object"]
    out: List[str] = []

    def walk(node: Any, depth: int) -> None:
        if not isinstance(node, (dict, list)) or out:
            return
        if depth > MAX_DEPTH:
            out.append(f"{what} is nested more than {MAX_DEPTH} levels deep")
            return
        if isinstance(node, dict) and len(node) > MAX_MEMBERS:
            out.append(f"an object in {what} has more than {MAX_MEMBERS} members")
            return
        for item in (node.values() if isinstance(node, dict) else node):
            walk(item, depth + 1)

    walk(value, 1)
    if not out:
        size = len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        if size > MAX_BYTES:
            out.append(f"{what} is more than {MAX_BYTES // 1024} KiB serialized")
    return out


def bounded_object(what: str, description: str) -> Any:
    """The annotation of an open object the A2A format defines: any members,
    within the bound; published as an object with `maxProperties` and a
    description stating the bound."""
    text = f"{description}: open by design, {BOUND}"

    def check(value: Dict[str, Any]) -> Dict[str, Any]:
        found = over_bound(value, what)
        if found:
            raise PydanticCustomError(ERROR_TYPE, "{message}", {"message": f"{found[0]}; {BOUND}"})
        return value

    schema = {"type": "object", "additionalProperties": True, "maxProperties": MAX_MEMBERS, "description": text}
    return Annotated[Dict[str, Any], AfterValidator(check), WithJsonSchema(schema)]


__all__ = ["BOUND", "ERROR_TYPE", "MAX_BYTES", "MAX_DEPTH", "MAX_MEMBERS", "bounded_object", "over_bound"]

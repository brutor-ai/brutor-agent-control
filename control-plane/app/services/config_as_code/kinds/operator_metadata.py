# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Operator metadata: the free-form object an operator keeps on a model
(`modelMetadata`), a provider (`metadata`) and a routing group
(`customMetadata`).

The product never reads it (`tests/test_operator_metadata.py` greps the
gateway and the control plane for a read of these columns): it is stored,
exported and shown as written, its member names included (they are the
operator's, not the product's, so they are never renamed). It is open by
design, and bounded:

* an object (a JSON value the operator writes, nested at most `MAX_DEPTH`
  levels deep);
* at most `MAX_MEMBERS` members in each object, each name 1 to
  `MAX_NAME` characters;
* at most `MAX_BYTES` bytes once serialized;
* no member named like a credential (`is_secret_name`: `password`,
  `apiKey`, `token`, ...): metadata is exported in plain text, and a secret
  is stated by reference where the kind has a place for one.

The admin API's request models and the kinds hold the same type, so a
value one takes the other takes.
"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Dict, List, Optional

from pydantic import AfterValidator, WithJsonSchema

# Words that make a member name a credential's when they are one of its
# words (`new_password`, `clientSecret`, `x-api-key`, `temp_token`)...
_SECRET_WORDS = frozenset({
    "password", "passwd", "pwd", "passphrase", "pass",
    "secret", "secrets",
    "token", "tokens", "jwt", "bearer",
    "key", "keys", "apikey",
    "credential", "credentials", "cred", "creds",
    "authorization", "auth", "cookie", "cookies", "session",
    "otp", "totp", "code", "codes", "pin",
    "signature", "sig", "hmac", "salt", "nonce",
    "dsn", "private",
    "handle",
})
# ... and fragments that do it wherever they occur (`newpassword`, `mysecretvalue`).
_SECRET_FRAGMENTS = ("password", "passwd", "secret", "token", "apikey", "credential", "passphrase")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[^a-z0-9]+")


def is_secret_name(name: Any) -> bool:
    """Whether a member of this name would carry a credential."""
    if not isinstance(name, str) or not name:
        return False
    lowered = _CAMEL.sub("_", name).lower()
    if any(fragment in lowered.replace("_", "").replace("-", "") for fragment in _SECRET_FRAGMENTS):
        return True
    return any(word in _SECRET_WORDS for word in _SEPARATORS.split(lowered) if word)

MAX_MEMBERS = 64
MAX_DEPTH = 4
MAX_BYTES = 16 * 1024
MAX_NAME = 128

BOUND = (
    f"at most {MAX_MEMBERS} members in each object, {MAX_DEPTH} levels deep and {MAX_BYTES // 1024} KiB "
    f"serialized; member names 1 to {MAX_NAME} characters, none named like a credential"
)
SECRET_MESSAGE = ("metadata is exported in plain text; state a secret as a secretRef where the kind has one, "
                  "never in metadata")


def metadata_problems(value: Any) -> List[str]:
    """Why `value` is not operator metadata (each sentence names the member
    at its path); none for a value that is."""
    if not isinstance(value, dict):
        return ["metadata is an object"]
    out: List[str] = []

    def walk(node: Any, path: str, depth: int) -> None:
        if isinstance(node, list):
            if depth > MAX_DEPTH:
                out.append(f"{path or 'metadata'} is nested more than {MAX_DEPTH} levels deep")
                return
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]", depth + 1)
            return
        if not isinstance(node, dict):
            return
        if depth > MAX_DEPTH:
            out.append(f"{path or 'metadata'} is nested more than {MAX_DEPTH} levels deep")
            return
        if len(node) > MAX_MEMBERS:
            out.append(f"{path or 'metadata'} has {len(node)} members; at most {MAX_MEMBERS}")
        for key, item in node.items():
            at = f"{path}.{key}" if path else str(key)
            if not isinstance(key, str) or not 1 <= len(key) <= MAX_NAME:
                out.append(f"{at}: a member name is 1 to {MAX_NAME} characters")
                continue
            if is_secret_name(key):
                out.append(f"{at}: {SECRET_MESSAGE}")
                continue
            walk(item, at, depth + 1)

    walk(value, "", 1)
    if not out:
        size = len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        if size > MAX_BYTES:
            out.append(f"metadata is {size} bytes serialized; at most {MAX_BYTES}")
    return out


def _check(value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    found = metadata_problems(value)
    if found:
        raise ValueError("; ".join(found))
    return value


def schema(description: str) -> Dict[str, Any]:
    """The published schema of an operator metadata member."""
    return {
        "type": "object",
        "maxProperties": MAX_MEMBERS,
        "propertyNames": {"minLength": 1, "maxLength": MAX_NAME},
        "additionalProperties": True,
        "description": f"{description}. Never read by the product; {BOUND}.",
    }


def annotation(description: str) -> Any:
    """The type of an operator metadata member (`description` says whose)."""
    return Annotated[Dict[str, Any], AfterValidator(_check), WithJsonSchema(schema(description))]


#: A model's, a provider's and a routing group's metadata.
ModelMetadata = annotation("Metadata the operator keeps on the model")
ProviderMetadata = annotation("Metadata the operator keeps on the provider")
RoutingGroupMetadata = annotation("Metadata the operator keeps on the routing group")


__all__ = ["BOUND", "MAX_BYTES", "MAX_DEPTH", "MAX_MEMBERS", "MAX_NAME", "ModelMetadata", "ProviderMetadata",
           "RoutingGroupMetadata", "SECRET_MESSAGE", "annotation", "metadata_problems", "schema"]

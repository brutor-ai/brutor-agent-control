# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Virtual MCP capabilities normalization

A virtual server's `capabilities` JSON carries the operator's intent (which
upstream tools, resources and prompts to expose, under which names, with which
descriptions) and the runtime data the core reads on every list and every
call. The runtime data is computed from the intent here, at save time: the
core reads one fixed shape and never re-derives it, and a name collision is
refused when the operator saves, not discovered when one entry silently
shadows another at the next call.

# Input (what the Admin Console sends)

    {
      "tools":     [{"server_id", "capability_name", "exposed_name"?, "description_override"?}],
      "resources": [ same ],    # capability_name and exposed_name are URIs
      "prompts":   [ same ],
      "name_prefix": "<optional>"
    }

# Output (stored on `virtual_servers.capabilities`)

    {
      "tools":     [{"server_id", "capability_name", "exposed_name",
                     "description_override"?, "tool_def"?}],
      "resources": [{..., "def"?}],
      "prompts":   [{..., "def"?}],
      "name_prefix": "...",                         # when set
      "mappings": {
        "tools":     {"<exposed_name>": {"server_id", "capability_name"}},
        "resources": { ... },
        "prompts":   { ... }
      }
    }

Every kind gets the same treatment:

- The exposed name is the explicit `exposed_name`, else `name_prefix` + the
  upstream name, else the upstream name. The prefix names tools and prompts;
  a resource is named by its URI, and a prefix in front of a URI makes no URI,
  so a resource is renamed only explicitly, and to an absolute URI.
- The upstream definition is snapshotted (`tool_def` for a tool, `def` for a
  resource or a prompt) so the core lists full MCP objects; the snapshot is
  refreshed on every save. The core serves it under the exposed name, with
  the description override when there is one.
- `mappings.<kind>` routes a call of an exposed name to its upstream server
  and its upstream name. Two entries of one kind with one exposed name are
  refused, naming both. Names of different kinds never collide: a tool, a
  resource and a prompt are called by different methods.
- What a caller is shown and served is decided per upstream server by that
  server's own access rules, and every call runs that server's pipeline
  (access, guardrails, approvals, audit): the virtual server only renames.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.database.models.mcp_server import MCPServer


log = logging.getLogger("brutor-vmcp-normalizer")


KINDS = ("tools", "resources", "prompts")

# The field an upstream item is named by, and the key its snapshot is
# stored under, per kind.
_NAME_FIELD = {"tools": "name", "resources": "uri", "prompts": "name"}
_SNAPSHOT_KEY = {"tools": "tool_def", "resources": "def", "prompts": "def"}
_SINGULAR = {"tools": "tool", "resources": "resource", "prompts": "prompt"}

# The keys of the input; a normalized result is a valid input too.
_ACCEPTED_KEYS = frozenset((*KINDS, "name_prefix", "mappings"))

# RFC 3986 §3.1: an absolute URI starts with a scheme and a colon.
_ABSOLUTE_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:\S+$")


class VMCPNormalizationError(ValueError):
    """The capabilities cannot be normalized: an unknown key, a malformed
    entry, an exposed name claimed twice, an upstream server that is not the
    tenant's. The API endpoint answers it with 400."""


def normalize_capabilities(
    *,
    db: Session,
    tenant_id: str,
    capabilities_input: Dict[str, Any],
) -> Dict[str, Any]:
    """Normalize a virtual server's capabilities for storage.

    Upstream servers are looked up in `tenant_id` only. Idempotent: the
    result normalizes to itself (snapshots refreshed).
    """
    capabilities_input = capabilities_input or {}
    unknown = sorted(set(capabilities_input) - _ACCEPTED_KEYS)
    if unknown:
        raise VMCPNormalizationError(
            f"Unknown capabilities key(s): {', '.join(unknown)}. "
            f"Accepted: {', '.join(sorted(_ACCEPTED_KEYS))}."
        )
    prefix = (capabilities_input.get("name_prefix") or "").strip()

    upstream_cache: Dict[str, Optional[MCPServer]] = {}

    def get_upstream(server_id: str) -> Optional[MCPServer]:
        if server_id not in upstream_cache:
            upstream_cache[server_id] = (
                db.query(MCPServer)
                .filter(MCPServer.id == server_id, MCPServer.tenant_id == tenant_id)
                .first()
            )
        return upstream_cache[server_id]

    out: Dict[str, Any] = {}
    mappings: Dict[str, Dict[str, Dict[str, str]]] = {}
    for kind in KINDS:
        out[kind], mappings[kind] = _normalize_kind(
            kind=kind,
            items=capabilities_input.get(kind) or [],
            prefix=prefix,
            get_upstream=get_upstream,
        )
    if prefix:
        out["name_prefix"] = prefix
    out["mappings"] = mappings
    return out


def _normalize_kind(
    *,
    kind: str,
    items: List[Any],
    prefix: str,
    get_upstream: Callable[[str], Optional[MCPServer]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, str]]]:
    singular = _SINGULAR[kind]
    if not isinstance(items, list):
        raise VMCPNormalizationError(f"'{kind}' must be a list")
    normalized: List[Dict[str, Any]] = []
    mapping: Dict[str, Dict[str, str]] = {}

    for raw in items:
        if not isinstance(raw, dict):
            raise VMCPNormalizationError(
                f"A {singular} entry must be an object, got {type(raw).__name__}"
            )
        server_id = raw.get("server_id")
        capability_name = raw.get("capability_name")
        if not isinstance(server_id, str) or not server_id or not isinstance(
            capability_name, str
        ) or not capability_name:
            raise VMCPNormalizationError(
                f"A {singular} entry needs server_id and capability_name: {raw}"
            )

        exposed_name = _exposed_name(kind, raw, capability_name, prefix)

        claimed = mapping.get(exposed_name)
        if claimed is not None:
            raise VMCPNormalizationError(
                f"Exposed {singular} name '{exposed_name}' is claimed by two entries: "
                f"server '{claimed['server_id']}' and server '{server_id}'. Give one "
                "of them an explicit exposed name."
            )

        upstream = get_upstream(server_id)
        if upstream is None:
            raise VMCPNormalizationError(
                f"Upstream MCP server '{server_id}' not found in tenant. Remove the "
                f"{singular} entry or add the server again."
            )

        entry: Dict[str, Any] = {
            "server_id": server_id,
            "capability_name": capability_name,
            "exposed_name": exposed_name,
        }
        description_override = (raw.get("description_override") or "").strip()
        if description_override:
            entry["description_override"] = description_override
        snapshot = _find_in_upstream(upstream.capabilities or {}, kind, capability_name)
        if snapshot is None:
            # Kept: the server may list it again at its next discovery. The
            # core lists the entry by name until then.
            log.warning(
                "The virtual server's %s is not in the upstream's capability snapshot",
                singular,
                extra={"server_id": server_id, "capability_name": capability_name},
            )
        else:
            entry[_SNAPSHOT_KEY[kind]] = snapshot

        normalized.append(entry)
        mapping[exposed_name] = {"server_id": server_id, "capability_name": capability_name}

    return normalized, mapping


def _exposed_name(kind: str, raw: Dict[str, Any], capability_name: str, prefix: str) -> str:
    explicit = (raw.get("exposed_name") or "").strip()
    if kind == "resources":
        if explicit and not _ABSOLUTE_URI.match(explicit):
            raise VMCPNormalizationError(
                f"Exposed resource name '{explicit}' must be an absolute URI "
                "(a scheme, a colon, then the rest: file:///docs/readme.md)."
            )
        return explicit or capability_name
    if explicit:
        return explicit
    return f"{prefix}{capability_name}" if prefix else capability_name


def _find_in_upstream(
    upstream_capabilities: Dict[str, Any], kind: str, capability_name: str
) -> Optional[Dict[str, Any]]:
    """The upstream's own definition of the named item: its stored discovery
    result lists tools and prompts by `name`, resources by `uri`."""
    items = upstream_capabilities.get(kind)
    if not isinstance(items, list):
        return None
    field = _NAME_FIELD[kind]
    for item in items:
        if isinstance(item, dict) and item.get(field) == capability_name:
            return item
    return None

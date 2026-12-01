# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The providers a stored guardrail configuration names that the gateway does
not have.

A configuration is validated when it is saved, but a stored row can still
name something else (written before a provider was removed, or by hand).
In the gateway such a provider is a check that cannot be built; a test that
reported it as a pass would tell the operator the check works. The lists are
the save-time ones, which `tests/test_guardrail_selectors_are_the_gateways.py`
holds to the gateway's source.
"""

from __future__ import annotations

from typing import Any, Dict, List

from app.api.v1.models.admin.guardrail import (
    ALLOWED_JAILBREAK_PROVIDERS,
    ALLOWED_PII_PROVIDERS,
    ALLOWED_PROMPT_INJECTION_PROVIDERS,
    ALLOWED_PROVIDERS,
    ALLOWED_TOXIC_CONTENT_PROVIDERS,
)

#: check -> (selector column, its per-surface column, the selectors it may hold)
_SELECTORS = {
    "pii": ("pii_provider", "pii_per_surface", ALLOWED_PII_PROVIDERS),
    "prompt_injection": ("prompt_injection_provider", "prompt_injection_per_surface", ALLOWED_PROMPT_INJECTION_PROVIDERS),
    "jailbreak": ("jailbreak_provider", "jailbreak_per_surface", ALLOWED_JAILBREAK_PROVIDERS),
    "toxic_content": ("toxic_content_provider", "toxic_content_per_surface", ALLOWED_TOXIC_CONTENT_PROVIDERS),
}


def unknown_providers(config: Any, surface: str) -> List[Dict[str, str]]:
    """Every provider `config` names, for a call on `surface`, that the
    gateway does not have: `[{"where": <field>, "provider": <name>}]`, in
    field order. An entry of `providers[]` counts whether or not it is
    enabled: a disabled entry is one switch away from a check that cannot
    run."""
    out: List[Dict[str, str]] = []
    for i, entry in enumerate(getattr(config, "providers", None) or []):
        name = entry.get("provider") if isinstance(entry, dict) else None
        if not isinstance(name, str) or name.lower() not in ALLOWED_PROVIDERS:
            out.append({"where": f"providers[{i}].provider", "provider": str(name)})
    for column, per_surface_column, allowed in _SELECTORS.values():
        selector = getattr(config, column, None)
        if selector is not None and selector not in allowed:
            out.append({"where": column, "provider": str(selector)})
        override = (getattr(config, per_surface_column, None) or {}).get(surface)
        if isinstance(override, dict) and override.get("provider") is not None and override["provider"] not in allowed:
            out.append({"where": f"{per_surface_column}.{surface}.provider", "provider": str(override["provider"])})
    return out

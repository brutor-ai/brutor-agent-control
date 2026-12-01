# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A complete `surfaces` map for guardrail requests in tests: every surface
off unless named (the API refuses a partial map)."""

from typing import Dict

from app.api.v1.models.admin.guardrail import GuardrailSurfaceToggles


def surfaces(**on: bool) -> Dict[str, bool]:
    unknown = sorted(set(on) - set(GuardrailSurfaceToggles.model_fields))
    assert not unknown, f"not surfaces: {unknown}"
    return {name: bool(on.get(name, False)) for name in GuardrailSurfaceToggles.model_fields}


def toggles(**on: bool) -> GuardrailSurfaceToggles:
    return GuardrailSurfaceToggles(**surfaces(**on))

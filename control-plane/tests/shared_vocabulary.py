# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The values of the shared vocabulary that only an Enterprise feature writes.

They are names in the one schema (a grant's action type, an argument
policy's surface, a guardrail check's surface token) that the Community
Edition never accepts from a request, never publishes in its API document
and never names in its source; the feature that writes them registers them
at a value point (`app/composition/hooks.py`). The tests hold the Community
validators, the Community document and the gateway's lists to them.

Read from the boundary file (`editions.yaml`, `shared_vocabulary`, at the
repository root above this directory): the one list every plane is held to.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Tuple

import pytest
import yaml

from app.composition import hooks
from tests import siblings

_EDITIONS_YAML = Path(__file__).resolve().parents[2] / "editions.yaml"

if not _EDITIONS_YAML.is_file():
    _reason = f"editions.yaml is not at the repository root above this directory: {_EDITIONS_YAML} does not exist"
    if siblings.required():
        pytest.fail(f"{_reason} ({siblings.SIBLINGS_ENV}=required)", pytrace=False)
    pytest.skip(_reason, allow_module_level=True)

#: subject -> its row of `shared_vocabulary`
SHARED_VOCABULARY: Dict[str, dict] = yaml.safe_load(_EDITIONS_YAML.read_text(encoding="utf-8"))["shared_vocabulary"]

# The subject each value point's values are the values of.
_POINT_SUBJECTS = {
    hooks.GRANT_ACTION_TYPES: "agent_grants.action_type",
    hooks.ARGUMENT_POLICY_SURFACES: "argument_policies.surface",
    hooks.GUARDRAIL_SURFACES: "guardrail_configs.surfaces",
    hooks.RUN_POLICY_PROVENANCES: "run_event_facts.provenance",
}

# value point -> the values its Enterprise feature registers
HOST_VALUES: Dict[str, Tuple[str, ...]] = {
    point: tuple(SHARED_VOCABULARY[subject]["values"]) for point, subject in _POINT_SUBJECTS.items()
}

HOST_GUARDRAIL_SURFACES = HOST_VALUES[hooks.GUARDRAIL_SURFACES]

#: The rows the edition guard checks (`edition_guard: value`), as
#: `subject -> (feature, values)`.
GUARDED_VALUES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    subject: (row["feature"], tuple(row["values"]))
    for subject, row in SHARED_VOCABULARY.items()
    if row.get("edition_guard") == "value"
}

# Every value no Community source may spell: the compound names of every
# row. A one-word value (`hooks`, `host`) is an ordinary word Community code
# has, a prefix (`host:`) is not a name, and the feature's own name is a
# Community constant (`app/composition/features.py`).
ALL_HOST_VALUES = tuple(
    sorted(
        {
            value
            for row in SHARED_VOCABULARY.values()
            for value in row["values"]
            if "_" in value and ":" not in value and value != row["feature"]
        }
    )
)

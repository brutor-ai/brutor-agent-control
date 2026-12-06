# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The assurance report standard's enums are the code's own sets.

An enum the standard declares short of what the code emits makes a valid
report fail validation (`reported_telemetry` verdicts, `catalogue_change`
epochs did). Each enum here is read from the vendored schema and from the
answer model's Literal and must equal the code's constants, so a value added
to the code without the standard (or the model) fails this test.
"""

from typing import get_args

import pytest

from app.api.v1.models.admin import assurance_report, drift_resolution
from app.constants.drift_resolution import EPOCH_KINDS, INCIDENT_CAUSE_CATEGORIES
from app.services.ai_system_assurance import VERDICT_BASES
from app.standards import REPORT_SPEC, load_schema


def _at(node, *path):
    for step in path:
        node = node[step]
    return node


def _schema_enum(*path):
    return _at(load_schema(REPORT_SPEC), *path)["enum"]


def _literal(model, member):
    return get_args(model.model_fields[member].annotation)


EPOCH_KIND_PATH = (
    "properties", "judgement_exclusions", "properties", "baseline_epochs", "items", "properties", "kind",
)
BASIS_PATH = ("properties", "verdict", "properties", "basis")
CAUSE_PATH = (
    "properties", "judgement_exclusions", "properties", "incident_windows", "items", "properties",
    "cause_category",
)

CASES = {
    "verdict.basis": (BASIS_PATH, assurance_report.ReportVerdict, "basis", VERDICT_BASES),
    "baseline epoch kind": (
        EPOCH_KIND_PATH, assurance_report.BaselineEpoch, "kind", EPOCH_KINDS,
    ),
    "incident window cause": (
        CAUSE_PATH, assurance_report.IncidentWindow, "cause_category", INCIDENT_CAUSE_CATEGORIES,
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_standard_the_model_and_the_code_agree(name):
    path, model, member, constants = CASES[name]
    assert set(_schema_enum(*path)) == set(constants), "the standard's enum"
    assert set(_literal(model, member)) == set(constants), "the answer model's literal"


def test_the_two_values_the_standard_once_omitted_are_declared():
    assert "reported_telemetry" in _schema_enum(*BASIS_PATH)
    assert "catalogue_change" in _schema_enum(*EPOCH_KIND_PATH)


def test_the_drift_resolution_epoch_kind_is_the_same_set():
    assert set(get_args(drift_resolution.EpochKind)) == set(EPOCH_KINDS)

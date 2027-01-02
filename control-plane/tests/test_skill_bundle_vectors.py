# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The portable bundle digest, over vectors the core gateway and the CLI read too.

`brutor skills check` sends the digest the CLI computed of a copy's files, and
the gateway looks for the one the control plane stored. The three compute it
each on its own: `core-gateway/tests/fixtures/skill_bundle_vectors.json` is
read by this test, by `services/skill_bundle.rs` and by the CLI's
`skill_files.rs`.
"""

import base64
import json
from pathlib import Path

import pytest

from app.services.agent_skill_format.skill_md import parse_skill_md
from app.services.agent_skill_identity import bundle_digest_of_bytes
from app.services.agent_skill_original import copy_digest, original_of

VECTORS = json.loads(
    (Path(__file__).parents[2] / "core-gateway/tests/fixtures/skill_bundle_vectors.json").read_text(encoding="utf-8")
)["vectors"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["what"] for v in VECTORS])
def test_the_digest(vector):
    files = [(path, base64.b64decode(content)) for path, content in vector["files"].items()]
    assert bundle_digest_of_bytes(files) == vector["digest"]


def test_an_import_keeps_the_digest_of_what_came_and_of_our_form():
    came = next(v for v in VECTORS if "our_form" in v)
    ours = next(v for v in VECTORS if v["what"] == came["our_form"])
    assert came["digest"] != ours["digest"]
    files = {path: base64.b64decode(content) for path, content in came["files"].items()}
    skill_md = files.pop("SKILL.md")
    parsed = parse_skill_md(skill_md, directory="pdf-forms")
    # What a computer has beside them and no digest counts.
    beside = [("brutor.skill.yaml", b"version: \"1.0.0\"\n"), ("scripts/.DS_Store", b"\x00\x00\x00\x01Bud1\x00")]
    assert copy_digest([("SKILL.md", skill_md), *files.items(), *beside]) == came["digest"]
    assert copy_digest([("SKILL.md", skill_md), *files.items(), ("scripts/.DS_Store", b"#!/bin/sh")]) != came["digest"]
    assert original_of(skill_md, parsed.fields, parsed.body, list(files.items())) == (came["digest"], ours["digest"])


def test_there_are_vectors():
    assert len(VECTORS) >= 5

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rules a recovered sighting is derived with, held to the cases the Core
Gateway's recorder is held to (`tests/fixtures/source_network_cases.json` of
the core, read at its committed HEAD): the client label of a user agent and
the sighting key of a credential, in Python and in the SQL the detector
groups audit rows with. The network, class and label are never derived
here: the rescan reads what the core stamped on the row.
"""

from __future__ import annotations

import json

import pytest

from sqlalchemy import create_engine, text

from app.services.identity_detection import source_network
from app.services.identity_detection.source_network import client_label, sighting_key, sighting_key_sql
from tests.core_repo import core_repo_path, core_revision


def _section(name):
    path = core_repo_path() / "tests" / "fixtures" / "source_network_cases.json"
    if not path.is_file():
        pytest.fail(f"no shared cases at {path} ({core_revision()})")
    fixture = json.loads(path.read_text())
    assert fixture["schema"] == "brutor/source-network-cases/1"
    assert fixture[name], name
    return fixture[name]


def test_every_client_label_case():
    for case in _section("client_label_cases"):
        assert client_label(case["user_agent"]) == case["client_label"], case


def test_every_sighting_key_case():
    for case in _section("sighting_key_cases"):
        assert sighting_key(case["credential_kind"], case["credential_ref"]) == case["sighting_key"], case


def test_the_sql_sighting_key_is_the_python_one():
    """The detector partitions audit rows by `sighting_key_sql`: on SQLite
    (and the same functions' Postgres spellings, held by the detector's
    fixture run on Postgres) it gives every case's key."""
    engine = create_engine("sqlite://")

    class _Db:
        def get_bind(self):
            return engine

    expr = sighting_key_sql(_Db(), "p")
    with engine.connect() as c:
        for case in _section("sighting_key_cases"):
            if case["sighting_key"] is None:
                continue
            got = c.execute(
                text(f"SELECT {expr} FROM (SELECT :kind AS credential_kind, :ref AS credential_ref) p"),
                {"kind": case["credential_kind"], "ref": case["credential_ref"]},
            ).scalar()
            assert got == case["sighting_key"], case


def test_this_plane_derives_no_network():
    assert not hasattr(source_network, "network_of")

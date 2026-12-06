# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision that lets an agent identity approve builds beside versions.

* Its id is the Agent Identity's own (`aid1_`), so no other track's numbered
  revision can take it; it follows `pb1_policy_bundle_versions`.
* The chain stays linear: the revision after it names it, and there is one head.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "aid1_approved_builds"
PREVIOUS = "pb1_policy_bundle_versions"


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_policy_bundle_revision_on_one_linear_chain():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    script = ScriptDirectory.from_config(config)
    (head,) = script.get_heads()
    chain = [r.revision for r in script.walk_revisions("base", head)]
    assert chain.index(PREVIOUS) == chain.index(REVISION) + 1
    assert [r.down_revision for r in script.walk_revisions() if r.down_revision == PREVIOUS] == [PREVIOUS]


def test_the_model_carries_the_column_it_adds():
    from app.database.models.agent_identity import AgentIdentity

    assert "approved_builds" in AgentIdentity.__table__.columns


def test_every_revision_id_fits_the_version_table():
    # alembic_version.version_num is VARCHAR(32): a longer id migrates every
    # table and then fails to record that it did.
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    too_long = [r.revision for r in ScriptDirectory.from_config(config).walk_revisions() if len(r.revision) > 32]
    assert too_long == []

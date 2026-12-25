# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The sibling-worker sentinel of `init_database` is per database.

Sibling Gunicorn workers share their master's PID, and the first one to
initialise the database leaves a marker so the others skip the migrate and
seed pass. Keyed on the parent PID alone, two control planes started by one
parent process (a test harness, an IDE, two `python main.py` under one
supervisor) on two different databases shared the marker: the second one
skipped the migrations of its own fresh database and failed at start
(`relation "keyring_versions" does not exist`). Found by the CLI's live
contract run, which starts a Community and an Enterprise control plane side by
side.
"""

from app.database import _init_sentinel_path


def test_two_databases_under_one_parent_have_two_sentinels():
    a = _init_sentinel_path("postgresql://u:p@127.0.0.1:1/one")
    b = _init_sentinel_path("postgresql://u:p@127.0.0.1:1/two")
    assert a != b


def test_one_database_has_one_sentinel_for_its_sibling_workers():
    url = "postgresql://u:p@127.0.0.1:1/one"
    assert _init_sentinel_path(url) == _init_sentinel_path(url)


def test_the_sentinel_does_not_carry_the_database_credentials():
    path = _init_sentinel_path("postgresql://user:s3cret-pass@db.internal:5432/brutor")
    assert "s3cret-pass" not in path and "db.internal" not in path


def test_a_restarted_container_initialises_again(tmp_path, monkeypatch):
    """The master of a container is always process 1, and a restarted container
    keeps its /tmp: the mark of the start before must not skip this one."""
    import ast
    import glob
    import os
    import tempfile
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "gunicorn.conf.py").read_text(encoding="utf-8")
    functions = {n.name: n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)}
    assert "_forget_an_earlier_start()" in ast.unparse(functions["on_starting"])
    space = {"glob": glob, "os": os, "tempfile": tempfile}
    exec(ast.unparse(functions["_forget_an_earlier_start"]), space)  # noqa: S102 - the file's own function

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(os, "getppid", os.getpid)  # a worker of this master
    from app.database import _init_sentinel_path

    mine = Path(_init_sentinel_path("postgresql://h/db"))
    other = tmp_path / f"brutor-init-{os.getpid()}9-abc.done"
    for mark in (mine, other):
        mark.write_text("1")
    space["_forget_an_earlier_start"]()
    assert not mine.exists() and other.exists()

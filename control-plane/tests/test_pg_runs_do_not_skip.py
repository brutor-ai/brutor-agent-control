# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run with `BRUTOR_PG_TESTS=1` says Postgres is there: a test that skips
there for want of Postgres has not run where it was meant to, so the run
fails it (`tests/conftest.py`, `pytest_runtest_makereport`). Without the
variable the same skip stays a skip.

Each case runs pytest on a throwaway test file whose conftest takes the hook
from this suite's conftest, as the Enterprise suite's conftest does.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.conftest import wants_postgres

REPO = Path(__file__).resolve().parents[1]

PLANTED = textwrap.dedent(
    """
    import pytest

    def test_skips_for_want_of_postgres():
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")

    @pytest.mark.skipif(True, reason="concurrent writers need Postgres")
    def test_marked_for_want_of_postgres():
        pass

    def test_skips_for_another_reason():
        pytest.skip("an installation without a system administrator")

    def test_runs():
        pass
    """
)


def _run(tmp_path: Path, pg: str | None) -> subprocess.CompletedProcess:
    (tmp_path / "conftest.py").write_text("from tests.conftest import pytest_runtest_makereport  # noqa: F401\n")
    (tmp_path / "test_planted.py").write_text(PLANTED)
    env = {k: v for k, v in os.environ.items() if k not in ("BRUTOR_PG_TESTS", "PYTEST_ADDOPTS")}
    env["PYTHONPATH"] = str(REPO)
    if pg is not None:
        env["BRUTOR_PG_TESTS"] = pg
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rfs", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
         "-c", os.devnull, str(tmp_path / "test_planted.py")],
        capture_output=True, text=True, cwd=tmp_path, env=env, timeout=300,
    )


def test_with_postgres_promised_a_skip_for_want_of_it_fails(tmp_path):
    run = _run(tmp_path, "1")
    assert run.returncode == 1, run.stdout + run.stderr
    # A skip in the test is a failed test; a skip of its mark, at set-up, an error: both fail the run.
    assert "1 failed, 1 passed, 1 skipped" in run.stdout and "1 error" in run.stdout, run.stdout
    assert "BRUTOR_PG_TESTS=1 and the test skipped for want of Postgres" in run.stdout


@pytest.mark.parametrize("pg", [None, "0"])
def test_without_postgres_promised_the_skips_stay_skips(tmp_path, pg):
    run = _run(tmp_path, pg)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "1 passed, 3 skipped" in run.stdout, run.stdout


@pytest.mark.parametrize(
    "reason, expected",
    [
        ("needs Postgres; set BRUTOR_PG_TESTS=1", True),
        ("needs PostgreSQL: BRUTOR_PG_TESTS=1 and BRUTOR_PG_TEST_URL", True),
        ("raw PostgreSQL SQL (date_bin): runs on Postgres with BRUTOR_PG_TESTS=1", True),
        ("Skipped: compliance resolvers use Postgres-only SQL", True),
        ("an installation without a system administrator", False),
        ("Docker reachable on this host; nothing to assert", False),
    ],
)
def test_what_counts_as_a_skip_for_want_of_postgres(reason, expected):
    assert wants_postgres(reason) is expected

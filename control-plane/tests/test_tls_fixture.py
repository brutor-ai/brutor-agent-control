# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run with `BRUTOR_TEST_TLS=required` (the CI) says the TLS fixture is there:
no TLS test may pass it by not running.

* `tls_fixture.fixture()` fails the test there when the fixture is missing,
  and skips it elsewhere, saying so.
* Any other skip for want of the fixture (a `skipif` that names it) fails the
  run there too (`tests/conftest.py`, `pytest_runtest_makereport`); checked on
  a throwaway test file whose conftest takes the hook, as the Enterprise
  suite's does.
* No code but `tests/tls_fixture.py` reads the fixture's variables: a test
  that read them itself could decide on its own to skip. The variables of
  the earlier tests (`BRUTOR_TEST_REDIS_TLS_*`, `BRUTOR_TEST_EXTRA_CA_*`) are
  gone and forbidden too. Proven against a planted read.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import List

import pytest

from tests import tls_fixture

REPO = Path(__file__).resolve().parents[1]
FORBIDDEN = ("BRUTOR_TEST_TLS", "BRUTOR_TEST_REDIS_TLS", "BRUTOR_TEST_EXTRA_CA")
ALLOWED = {"tests/tls_fixture.py", "tests/test_tls_fixture.py"}


def test_without_the_fixture_a_test_skips_unless_the_run_requires_it(monkeypatch):
    for name in tls_fixture.NAMES:
        monkeypatch.delenv(name, raising=False)
    for flag in (None, "", "optional"):
        if flag is None:
            monkeypatch.delenv(tls_fixture.REQUIRED_ENV, raising=False)
        else:
            monkeypatch.setenv(tls_fixture.REQUIRED_ENV, flag)
        with pytest.raises(pytest.skip.Exception, match=tls_fixture.SKIP_MARK):
            tls_fixture.fixture()
    monkeypatch.setenv(tls_fixture.REQUIRED_ENV, "required")
    with pytest.raises(pytest.fail.Exception, match="BRUTOR_TEST_TLS=required and BRUTOR_TEST_TLS_REDIS_URL"):
        tls_fixture.fixture()
    monkeypatch.setenv(tls_fixture.REQUIRED_ENV, "sometimes")
    with pytest.raises(ValueError, match="neither optional nor required"):
        tls_fixture.required()


def test_a_fixture_that_names_no_file_is_refused(tmp_path):
    environ = {name: str(tmp_path / "absent.pem") for name in tls_fixture.NAMES}
    environ["BRUTOR_TEST_TLS_REDIS_URL"] = "rediss://localhost:1/0"
    with pytest.raises(ValueError, match="absent.pem"):
        tls_fixture.fixture_from(environ)


def test_the_cases_cover_trust_refusal_and_addition():
    shapes = {(c.system_roots, c.extra_ca, c.trusted) for c in tls_fixture.CASES}
    assert (None, "installation", True) in shapes
    assert (None, None, False) in shapes
    assert (None, "other", False) in shapes
    assert ("installation", "other", True) in shapes


def test_where_the_run_requires_tls_the_fixture_is_there():
    if not tls_fixture.required():
        pytest.skip("the run does not require the TLS fixture (BRUTOR_TEST_TLS)")
    assert tls_fixture.fixture().redis_url.startswith("rediss://")


# --- the hook --------------------------------------------------------------

PLANTED = textwrap.dedent(
    """
    import pytest
    from tests import tls_fixture

    def test_reads_the_fixture():
        tls_fixture.fixture()

    @pytest.mark.skipif(True, reason="BRUTOR_TEST_TLS_REDIS_URL is not set")
    def test_marked_for_want_of_the_fixture():
        pass

    def test_skips_for_another_reason():
        pytest.skip("an installation without a system administrator")

    def test_runs():
        pass
    """
)


def _run(tmp_path: Path, flag) -> subprocess.CompletedProcess:
    (tmp_path / "conftest.py").write_text("from tests.conftest import pytest_runtest_makereport  # noqa: F401\n")
    (tmp_path / "test_planted.py").write_text(PLANTED)
    drop = set(tls_fixture.NAMES) | {tls_fixture.REQUIRED_ENV, "PYTEST_ADDOPTS", "BRUTOR_PG_TESTS"}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env["PYTHONPATH"] = str(REPO)
    if flag is not None:
        env[tls_fixture.REQUIRED_ENV] = flag
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rfs", "-p", "no:cacheprovider", "--rootdir", str(tmp_path),
         "-c", os.devnull, str(tmp_path / "test_planted.py")],
        capture_output=True, text=True, cwd=tmp_path, env=env, timeout=300,
    )


def test_where_tls_is_required_a_skip_for_want_of_the_fixture_fails(tmp_path):
    run = _run(tmp_path, "required")
    assert run.returncode == 1, run.stdout + run.stderr
    # fixture() fails the test; the skip of a mark (at set-up) is an error.
    assert "1 failed, 1 passed, 1 skipped" in run.stdout and "1 error" in run.stdout, run.stdout
    assert "BRUTOR_TEST_TLS=required and BRUTOR_TEST_TLS_REDIS_URL" in run.stdout
    assert "BRUTOR_TEST_TLS=required and the test skipped for want of the TLS fixture" in run.stdout


@pytest.mark.parametrize("flag", [None, "optional"])
def test_where_tls_is_not_required_the_skips_stay_skips(tmp_path, flag):
    run = _run(tmp_path, flag)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "1 passed, 3 skipped" in run.stdout, run.stdout


# --- the source scan --------------------------------------------------------


def reads_outside_the_fixture(root: Path, under: Path) -> List[str]:
    """`file:line` of every string literal that starts with one of the
    fixture's variable names in the Python files of `under`, outside
    `ALLOWED` (paths relative to `root`). A docstring that mentions a
    variable is no read; a literal that is the name is."""
    found = []
    for path in sorted(under.rglob("*.py")):
        relative = path.relative_to(root).as_posix()
        if relative in ALLOWED or "/node_modules/" in relative:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith(FORBIDDEN):
                found.append(f"{relative}:{node.lineno}")
    return found


def test_every_tls_test_reads_the_fixture_through_tls_fixture():
    found = []
    for directory in ("app", "tests", "scripts", "enterprise"):
        if (REPO / directory).is_dir():
            found += reads_outside_the_fixture(REPO, REPO / directory)
    assert found == [], "the TLS fixture is read outside tests/tls_fixture.py (use tls_fixture.fixture()):\n" + "\n".join(found)


def test_the_scan_notices_a_planted_read(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text('import os\nURL = os.environ.get("BRUTOR_TEST_TLS_REDIS_URL")\n')
    (tmp_path / "tests" / "test_b.py").write_text('import os\n\n\nCA = os.environ["BRUTOR_TEST_REDIS_TLS_CA"]\n')
    (tmp_path / "tests" / "test_c.py").write_text('"""Fails where `BRUTOR_TEST_TLS=required`."""\n')
    (tmp_path / "tests" / "tls_fixture.py").write_text('REQUIRED_ENV = "BRUTOR_TEST_TLS"\n')
    assert reads_outside_the_fixture(tmp_path, tmp_path / "tests") == ["tests/test_a.py:2", "tests/test_b.py:4"]

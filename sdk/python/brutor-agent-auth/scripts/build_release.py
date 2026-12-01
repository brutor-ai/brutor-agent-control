# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A release build of the SDK: the same commit gives byte-identical archives.

    python scripts/build_release.py [--outdir DIR] [--wheel-only]

It builds the committed tree of this directory at HEAD (read with `git
archive`, so no uncommitted file and no cache enters an archive), with the
build tools build-requirements.txt pins (install them with --require-hashes;
their versions are checked here, and the build runs without build isolation,
which would fetch the newest backend), and with SOURCE_DATE_EPOCH fixed. It
prints each archive's sha256. The publish workflow uploads what it builds, CI
builds twice and compares, and the sample agent of the spire profile pins the
wheel's sha256 (deploy/compose/spire/sample-agent/sdk.txt).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
BUILD_REQUIREMENTS = HERE / "build-requirements.txt"
# The archives' timestamp: the same for every build of every commit (1980-01-01T00:00:00Z, the
# earliest a zip records). A value read from the commit would change when a merge rewrites it, and
# the sample agent pins the wheel's sha256 in the same commit as the change it is built from.
SOURCE_DATE_EPOCH = "315532800"
PYTHON = (3, 14)


def pinned(path: Path = BUILD_REQUIREMENTS) -> dict[str, str]:
    """{name: version} of the build requirements, names normalised."""
    found = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", path.read_text(), re.M)
    return {re.sub(r"[-_.]+", "-", name).lower(): version for name, version in found}


def wrong_tools(wanted: dict[str, str]) -> list[str]:
    """The pinned build tools this Python does not have at their pinned version."""
    problems = []
    for name, version in sorted(wanted.items()):
        try:
            have = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            have = "none"
        if have != version:
            problems.append(f"{name} {have}, pinned {version}")
    return problems


def _git(where: Path, *args: str) -> bytes:
    git = shutil.which("git")
    if git is None:
        raise SystemExit("git is needed: the build reads the committed tree")
    return subprocess.run([git, "-C", str(where), *args], check=True, capture_output=True).stdout


def committed_tree(into: Path) -> Path:
    """This directory as committed at HEAD, written under `into`; its path there."""
    top = Path(_git(HERE, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    relative = HERE.relative_to(top).as_posix()
    archive = _git(top, "archive", "--format=tar", "HEAD", "--", relative)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(into, filter="data")
    return into / relative


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--outdir", type=Path, default=HERE / "dist")
    parser.add_argument("--wheel-only", action="store_true")
    args = parser.parse_args(argv)
    if sys.version_info[:2] != PYTHON:
        raise SystemExit(f"a release build runs on Python {PYTHON[0]}.{PYTHON[1]}, the build tools' pins are for it")
    problems = wrong_tools(pinned())
    if problems:
        raise SystemExit(
            "the build tools are not the pinned ones (python -m pip install --require-hashes -r "
            f"build-requirements.txt): {'; '.join(problems)}"
        )
    out = args.outdir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="brutor-agent-auth-release-") as work:
        source = committed_tree(Path(work))
        command = [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out), str(source)]
        if args.wheel_only:
            command.insert(-1, "--wheel")
        subprocess.run(command, check=True, env={**os.environ, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH})
    for archive in sorted([*out.glob("brutor_agent_auth-*.whl"), *out.glob("brutor_agent_auth-*.tar.gz")]):
        print(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

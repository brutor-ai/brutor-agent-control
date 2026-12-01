#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The SDK wheel the sample agent's image installs.

From the root of a clone of the source repository, with the SDK's build tools
installed (python -m pip install --require-hashes -r
sdk/python/brutor-agent-auth/build-requirements.txt, Python 3.14):

    python3 deploy/compose/spire/sample-agent/wheels/build.py
    python3 deploy/compose/enterprise/spire/sample-agent/wheels/build.py

runs the SDK's release build, sdk/python/brutor-agent-auth/
scripts/build_release.py --wheel-only, into this directory, after removing a
wheel of it already here. The build is reproducible: the wheel is byte for byte the one
whose sha256 ../sdk.txt pins, or the image's build stops. The wheel is ignored
by git.

Standard library only (and the release build it runs).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK_DIR = Path("sdk") / "python" / "brutor-agent-auth"
# The root of the clone: the nearest folder above that holds the SDK (this
# file is at the same place in the Community and the Enterprise package).
SDK = next((parent / SDK_DIR for parent in HERE.parents if (parent / SDK_DIR).is_dir()), HERE.parents[4] / SDK_DIR)


def main() -> int:
    release = SDK / "scripts/build_release.py"
    if not release.is_file():
        raise SystemExit(f"the SDK's release build is not at {release}: run this in a clone of the source repository")
    for old in HERE.glob("brutor_agent_auth-*.whl"):
        old.unlink()
    subprocess.run([sys.executable, str(release), "--wheel-only", "--outdir", str(HERE)], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

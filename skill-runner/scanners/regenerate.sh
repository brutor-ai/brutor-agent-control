#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Writes each scanner's committed THIRD_PARTY_LICENSES, as the image's build
# stage `scanners` (skill-runner/Dockerfile) generates and checks it.
#
#     skill-runner/scanners/regenerate.sh            (needs Docker)
#
# Run it after every change of a scanner's constraints.txt (and after
# `python3 scripts/hash_pins.py write <its constraints.txt>`).
# =============================================================================
set -eu

cd "$(dirname "$0")"
IMAGE=python:3.14-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b
# SkillSpector's yara-python is built from source, as the image's stage
# `scanner-wheels` builds it: Debian's C compiler is added for that. (`pip
# wheel` takes no --root-user-action: the options are the stage's.)

for scanner in cisco-skill-scanner skillspector; do
  wheels=""
  if [ "$scanner" = skillspector ]; then
    wheels="
apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null
python -m venv /opt/build
/opt/build/bin/pip install \$q --no-deps --require-hashes --only-binary=:all: -r skillspector/build.hashes.txt
/opt/build/bin/pip wheel --quiet --no-cache-dir --disable-pip-version-check --no-deps --require-hashes --no-binary=:all: --no-build-isolation -r skillspector/sdist.hashes.txt -w /wheels
"
  fi
  extra=""
  if [ "$scanner" = skillspector ]; then
    extra="/opt/venv/bin/pip install \$q --no-deps --no-index --no-build-isolation /wheels/yara_python-4.5.4-cp314-cp314-linux_*.whl"
  fi
  tar -cf - . | docker run --rm -i "$IMAGE" sh -c "
set -e
mkdir /s && cd /s && tar -xf -
q='--quiet --no-cache-dir --root-user-action=ignore --disable-pip-version-check'
$wheels
python -m venv /opt/pip-licenses
/opt/pip-licenses/bin/pip install \$q --no-deps --require-hashes -r third_party_licenses_tool.txt
python -m venv /opt/venv
/opt/venv/bin/pip install \$q --no-deps --require-hashes --only-binary=:all: -r $scanner/constraints.hashes.txt
$extra
/opt/venv/bin/pip uninstall \$q --yes pip
python3 -I third_party_licenses.py --scanner $scanner --pip-licenses /opt/pip-licenses/bin/pip-licenses --python /opt/venv/bin/python --out /tmp/out
cat /tmp/out" > "$scanner/THIRD_PARTY_LICENSES"
  echo "wrote $scanner/THIRD_PARTY_LICENSES"
done

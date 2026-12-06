# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The platform service key (`BRUTOR_GATEWAY_SERVICE_API_KEY`) is a Brutor API
key: the Core Gateway reads only keys that start with `sk_brutor_api_` and
answers `401` to any other.

* The registry refuses a value that is not one at start (the packages' own
  check: `sk_brutor_api_` and at least 32 letters, digits, `-` or `_`).
* The recipe the registry documents (and the generated `.env.example` and
  README repeat) makes such a key.
* The prefix is the Core Gateway's (`core-gateway/src/constants.rs`) and the
  Control Plane's, and the packages mint and check the same format.
"""

from __future__ import annotations

import re
import secrets
import subprocess
from pathlib import Path

import pytest

from app import env_vars
from app.constants.http import HttpHeaders

VAR = env_vars.BRUTOR_GATEWAY_SERVICE_API_KEY
PREFIX = "sk_brutor_api_"
CONTROL = Path(__file__).resolve().parents[1]
REPO = CONTROL.parent


def _recipe() -> str:
    """The shell command the example names, as written there."""
    m = re.fullmatch(r"sk_brutor_api_<output of: (openssl rand -hex \d+)>", VAR.example)
    assert m, f"the example names no recipe: {VAR.example!r}"
    return m.group(1)


def test_the_documented_recipe_makes_a_key_the_gateway_reads():
    cmd = _recipe().split()
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except FileNotFoundError:
        # No openssl here: what `openssl rand -hex N` prints, N random bytes as hex.
        out = secrets.token_hex(int(cmd[-1]))
    key = PREFIX + out
    assert VAR.mismatch(key) is None
    assert key.startswith(HttpHeaders.BEARER_API_KEY_PREFIX.value)


@pytest.mark.parametrize("value", [
    secrets.token_hex(32),                      # the old recipe: no prefix
    "sk_brutor_api_",                          # nothing after it
    "sk_brutor_api_" + "a" * 31,               # too short
    "sk_brutor_api_" + "a" * 31 + "!",         # a character outside the set
    "SK_BRUTOR_API_" + "a" * 40,               # the prefix in another case
    " sk_brutor_api_" + "a" * 40,              # a stray space
# Named ids: a random value in an id makes each xdist worker collect a different test.
], ids=["no-prefix", "nothing-after", "too-short", "outside-the-set", "other-case", "stray-space"])
def test_a_value_that_is_not_a_brutor_key_is_refused_at_start(value):
    problem = VAR.mismatch(value)
    assert problem and PREFIX in problem


def test_the_prefix_is_the_core_gateways():
    constants = (REPO / "core-gateway" / "src" / "constants.rs").read_text(encoding="utf-8")
    assert f'pub const BEARER_API_KEY_PREFIX: &str = "{PREFIX}";' in constants
    assert HttpHeaders.BEARER_API_KEY_PREFIX.value == PREFIX


# The Enterprise package's start script is held where the Enterprise tree is; a Community tree alone has neither.
PACKAGE_SCRIPTS = ["deploy/compose/docker-start.sh"] + (
    ["deploy/compose/enterprise/docker-start.sh"] if (CONTROL / "enterprise").is_dir() else []
)


@pytest.mark.parametrize("script", PACKAGE_SCRIPTS)
def test_the_packages_mint_and_check_the_same_format(script):
    text = (REPO / script).read_text(encoding="utf-8")
    assert re.search(r'mint BRUTOR_GATEWAY_SERVICE_API_KEY\s+"sk_brutor_api_\$\(rand_hex 24\)"', text)
    assert "check BRUTOR_GATEWAY_SERVICE_API_KEY" in text and "'sk_brutor_api_[A-Za-z0-9_-]{32,}'" in text


def test_the_generated_files_repeat_the_recipe_and_no_bare_one():
    for name in (".env.example", "README.md", "enterprise/.env.example"):
        if name.startswith("enterprise/") and not (CONTROL / "enterprise").is_dir():
            continue  # a Community tree alone has no Enterprise files to hold
        text = (CONTROL / name).read_text(encoding="utf-8")
        for line in text.splitlines():
            if "BRUTOR_GATEWAY_SERVICE_API_KEY" in line and "openssl rand" in line:
                assert "sk_brutor_api_<output of: openssl rand -hex" in line, (name, line)

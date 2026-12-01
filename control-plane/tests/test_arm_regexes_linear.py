# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The parity guards read `"a" | "b" => Some(...)` match arms out of the Rust
source with regular expressions that are linear: one way to match each
input, so a long run of quoted names that is not an arm is rejected at once
(CodeQL py/redos, public alerts 25 and 26: the input is the repository's
own source, so this was never reachable; the patterns are unambiguous now).
They read the same arms as before from every Rust file of the core
(checked when they were rewritten).
"""

from __future__ import annotations

import signal

import pytest

from tests.test_model_destination_rule import _arm_providers
from tests import test_python_rust_merge_parity as parity


@pytest.fixture()
def within_two_seconds():
    def expired(*_):
        raise TimeoutError("the arm pattern backtracks")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(2)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


def test_provider_arms_reject_a_non_arm_at_once(within_two_seconds):
    assert _arm_providers('"!" ' * 40 + "x") == set()
    assert _arm_providers('"openai" | "azure" => Some(x)') == {"openai", "azure"}


def test_media_rule_arms_reject_a_non_arm_at_once(within_two_seconds):
    rules = parity.TestMediaGovernanceParity()._rust_rules
    body = 'fn media_field_rule(name: &str) {\n    match name {\n' + ' "_"' * 40 + ' x\n' + \
        '        | "size" | "quality" => Some(MediaMergeRule::Whitelist),\n    }\n}'
    assert rules(body) == {"size": "whitelist", "quality": "whitelist"}

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The host tools a test runs (`siblings.needs`) are checked before it: one
missing skips the test, or fails it under BRUTOR_TEST_SIBLINGS=required."""

import siblings


def pytest_runtest_setup(item):
    for mark in item.iter_markers("needs_tools"):
        siblings.check_tools(mark.args)

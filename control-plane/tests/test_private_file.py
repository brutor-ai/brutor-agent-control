# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The live suite keeps the API key it minted in a file only its owner can
read, from the moment the file exists: created with mode 0600, never
written first and narrowed after (CodeQL py/clear-text-storage-sensitive-data,
public alert 6: the key is a test credential in the git-ignored secrets
directory; the window between write and chmod is what this closes).
"""

from __future__ import annotations

import os
import stat

from tests.private_file import write_private


def test_a_new_file_is_created_owner_only_whatever_the_umask(tmp_path):
    target = tmp_path / "e2e_api_key.env"
    previous = os.umask(0)
    try:
        write_private(target, "E2E_API_KEY=sk_test\n")
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text() == "E2E_API_KEY=sk_test\n"


def test_an_existing_wider_file_is_narrowed_before_it_is_written(tmp_path):
    target = tmp_path / "e2e_api_key.env"
    target.write_text("old")
    target.chmod(0o644)
    write_private(target, "E2E_API_KEY=sk_new\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text() == "E2E_API_KEY=sk_new\n"

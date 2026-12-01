# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A key id travels inside every run handle, whose grammar carries at most 16
characters of it: the keyring makes and accepts no longer one (the core's
`document::valid_kid` and `LocalBackend::bootstrap_version`)."""

from __future__ import annotations

import json

import pytest

from app.services.keyring import service
from app.services.keyring.document import BOOTSTRAP_KID_PREFIX, MAX_KID_LEN, valid_kid
from app.services.keyring.keyring import Keyring
from app.services.keyring.local import LocalBackend
from tests.core_repo import core_repo_path


@pytest.mark.parametrize(
    "kid", ["kr-", "kr-0123456789ab", "boot-0123456789a", "abcdefghijklmnop"]
)
def test_a_key_id_of_3_to_16_characters_is_valid(kid):
    assert valid_kid(kid)


@pytest.mark.parametrize(
    "kid", ["abcdefghijklmnopq", "boot-0123456789abcdef", "ab", "1kr-0123", "Kr-0123", ""]
)
def test_any_other_key_id_is_not(kid):
    assert not valid_kid(kid)


def test_the_bootstrap_key_id_is_boot_and_11_hex_digits():
    kid = LocalBackend(b"keyring-vector-master-secret-do-not-use-0001").bootstrap_version().kid
    assert kid.startswith("boot-") and len(kid) == 16
    int(kid[5:], 16)
    assert valid_kid(kid)


def _published_kids(value):
    """Every key id the core's published keyring vectors carry."""
    if isinstance(value, dict):
        for name, item in value.items():
            if isinstance(item, str) and name.endswith("kid"):
                yield item
            else:
                yield from _published_kids(item)
    elif isinstance(value, list):
        for item in value:
            yield from _published_kids(item)


def test_every_key_id_the_keyring_makes_fits_a_run_handle():
    """Every producer of a key id: the bootstrap version (as the local
    backend derives it, as the in-memory keyring holds it before the table has
    a row, and as the first rotation records it) and a rotation's new version,
    over many master secrets and many draws, and every key id of the published
    vectors."""
    kids = {}
    for i in range(256):
        master = b"kid-producer-master-secret-%04d-0123456789" % i
        backend = LocalBackend(master)
        kids[f"bootstrap_version[{i}]"] = backend.bootstrap_version().kid
        kids[f"bootstrap(key_ref)[{i}]"] = backend.bootstrap(backend.key_ref).kid
        kids[f"Keyring.bootstrap[{i}]"] = Keyring.bootstrap(backend).encrypting_kid(0)
        kids[f"stage's bootstrap row[{i}]"] = service._bootstrap_row(backend).kid
    for i in range(1024):
        kids[f"new_kid[{i}]"] = service.new_kid()
    vectors = json.loads(
        (core_repo_path() / "crates" / "brutor-keyring" / "vectors" / "keyring-v2.json").read_text(encoding="utf-8")
    )
    for i, kid in enumerate(_published_kids(vectors)):
        kids[f"vectors[{i}]"] = kid
    too_long = {where: kid for where, kid in kids.items() if len(kid) > MAX_KID_LEN or not valid_kid(kid)}
    assert not too_long, f"key ids over {MAX_KID_LEN} characters or off the grammar: {too_long}"
    boots = {kid for where, kid in kids.items() if not where.startswith(("new_kid", "vectors"))}
    assert all(kid.startswith(BOOTSTRAP_KID_PREFIX) and len(kid) == MAX_KID_LEN for kid in boots)

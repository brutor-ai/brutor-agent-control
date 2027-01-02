# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the isolation sweep takes for the same answer (`route_isolation._same`).

A request that makes a key is answered with random letters, and random
letters can look like anything the comparison leaves out: an id, a number of
seconds, a code. Then a key was blanked in pieces, and two answers that say the
same were told apart now and then. The values here are fixed, so the comparison
is held to every such shape at each run, and to what it must go on seeing.
"""

from __future__ import annotations

import pytest

from tests.route_isolation import _same

ULID = "01HV3K8Q2M7ZN4R6T9WXCB5DEF"
PLAIN = "x" * 43
#: 43 characters of a random secret, by what a piece of them looks like.
LOOKS_LIKE = {
    "an id": f"Ab3dEf6hIj9kLmN-{ULID}",
    "an id in small letters": f"Ab3dEf6hIj9kLmN-{ULID.lower()}",
    "an id between two dashes": f"Ab3dEf6-{ULID}-Kl0mNo",
    "a number of seconds": "Ab3dEf6hIj9kLmN-1700000000-pQ2rSt5uVw8xYz0a",
    "a code": "Ab3dEf6hIj9kLmN-ABCD-EFGH-pQ2rSt5uVw8xYz0aB",
    "hexadecimal": "Ab3dEf6hIj9kLmN-0123456789abcdef-pQ2rSt5uVw",
}
PREFIXES = ("sk_brutor_api", "brutor_int", "bsa", "bdc", "bdcr")


def _key_made(secret: str) -> str:
    return f'{{"id":"apikey-{ULID}","key":"{secret}","key_prefix":"{secret[:20]}...","name":"n"}}'


@pytest.mark.parametrize("shape", LOOKS_LIKE)
@pytest.mark.parametrize("prefix", PREFIXES)
def test_a_secret_is_one_word_whatever_its_letters_look_like(prefix, shape):
    assert _same(f'"key":"{prefix}_{LOOKS_LIKE[shape]}"') == '"key":"<secret>"'
    assert _same(_key_made(f"{prefix}_{LOOKS_LIKE[shape]}")) == _same(_key_made(f"{prefix}_{PLAIN}"))


@pytest.mark.parametrize("shape", LOOKS_LIKE)
def test_a_signature_is_one_word_too(shape):
    assert _same(f'"plan":"boot-0123456789abcdef.{LOOKS_LIKE[shape]}"') == '"plan":"<signature>"'


def test_what_stands_beside_a_secret_is_still_seen():
    key = f"sk_brutor_api_{LOOKS_LIKE['an id']}"
    answers = [
        _key_made(key),
        _key_made(key).replace('"name":"n"', '"name":"another"'),
        _key_made(key).replace(f'"{key}"', "null"),
        _key_made(key).replace(f"apikey-{ULID}", "apikey-b-has-this-one"),
        _key_made(key).replace(f'"{key}"', f'"{key} {ULID}"'),
        _key_made(key).replace(f'"{key}"', f'"{ULID}"'),
        _key_made(key).replace("}", ',"owner":"b"}'),
    ]
    assert len({_same(answer) for answer in answers}) == len(answers)


@pytest.mark.parametrize("text, word", [
    (ULID, "<ulid>"),
    ("1700000000", "<seconds>"),
    ("ABCD-EFGH", "<code>"),
    ("0123456789abcdef", "<hex>"),
    ("boot-0123456789abcdef", "boot-<hex>"),
    ("0f8fad5b-d9cb-469f-a165-70867728950e", "<uuid>"),
    ("2026-12-29T07:39:00Z", "<time>"),
])
def test_outside_a_secret_each_is_what_it_was(text, word):
    assert _same(f'"of":"{text}"') == f'"of":"{word}"'

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The password rule, stated once.

Every path that sets a password applies it: creating an administrator,
updating one, an administrator changing its own, the accounts a tenant is
created with, the accounts the installation creates from its configured
passwords, and a Portal user an administrator creates. The request models
use `NewPassword`; code that receives a password another way calls
`check_password`; and the places a password becomes a stored hash call it
again, so that a path added later cannot store one the rule refuses.

A sign-in does not apply the rule: it compares what it is given, through
`password_matches`, which never lets a password longer than bcrypt reads
match (bcrypt compares only the first 72 bytes, so the stored password
followed by anything would).
"""

from __future__ import annotations

import hashlib
from typing import Annotated, Any

import bcrypt

from pydantic import AfterValidator, Field

MIN_PASSWORD_LENGTH = 8
#: The most bytes of a password bcrypt reads; a longer one would be stored as
#: its first 72 bytes, and every password with that beginning would sign in.
MAX_PASSWORD_BYTES = 72
PASSWORD_RULE = (
    f"a password has at least {MIN_PASSWORD_LENGTH} characters, is not only spaces, and is at most "
    f"{MAX_PASSWORD_BYTES} bytes long ({MAX_PASSWORD_BYTES} letters or digits; fewer with accented "
    "letters or symbols)"
)


class PasswordRefused(ValueError):
    """The password does not meet the rule. The message never holds it."""


#: SHA-256 of passwords everyone knows: the stock password of earlier
#: releases. Kept as digests so that no file holds the password itself
#: (CLAUDE.md, "No default credentials").
KNOWN_PASSWORD_DIGESTS = frozenset({
    "3eb3fe66b31e3b4d10fa70b5cad49c7112294af6ae4e476a1c405155d45aa121",
})


def check_password(password: Any, what: str = "The password") -> str:
    """`password`, when it meets the rule; `PasswordRefused` otherwise.

    `what` names the password in the message (a field, a variable)."""
    if (
        not isinstance(password, str)
        or len(password) < MIN_PASSWORD_LENGTH
        or not password.strip()
        or len(password.encode("utf-8")) > MAX_PASSWORD_BYTES
    ):
        raise PasswordRefused(f"{what} is refused: {PASSWORD_RULE}.")
    if hashlib.sha256(password.encode("utf-8")).hexdigest() in KNOWN_PASSWORD_DIGESTS:
        raise PasswordRefused(
            f"{what} is refused: it is the stock password of earlier releases, which is publicly known."
        )
    return password


def password_matches(password: Any, password_hash: str) -> bool:
    """Whether `password` is the one `password_hash` was made from.

    A password longer than bcrypt reads never matches: no stored password is
    longer (`check_password`), and bcrypt would compare only its first 72
    bytes. It still costs one bcrypt, so the refusal takes the time a wrong
    password takes. A malformed hash matches nothing."""
    if not isinstance(password, str) or not isinstance(password_hash, str):
        return False
    candidate = password.encode("utf-8")
    too_long = len(candidate) > MAX_PASSWORD_BYTES
    try:
        matched = bcrypt.checkpw(candidate[:MAX_PASSWORD_BYTES], password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False
    return matched and not too_long


# A password a request sets.
NewPassword = Annotated[
    str,
    AfterValidator(check_password),
    Field(
        description=(
            f"The password to set: at least {MIN_PASSWORD_LENGTH} characters, not only spaces "
            f"(or other blank characters), and at most {MAX_PASSWORD_BYTES} bytes of UTF-8. "
            "Anything else is refused (422)."
        ),
        # The rule for a client generated from the API description. It is
        # applied by `check_password`, whose refusal never holds the password.
        json_schema_extra={"minLength": MIN_PASSWORD_LENGTH, "pattern": r"\S"},
    ),
]

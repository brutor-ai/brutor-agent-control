# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What somebody typed, as a mail of ours may say it.

The name of a company, of a person or of a passkey is chosen by who has it,
and a mail with it goes to people who trust us. So a name in a mail is a name
and nothing else (`typed`): one line, no letter that is not seen or that turns
others round, no longer than a name is, and no mail program makes a link of
it. Every mail passes its names through here, and `EmailService` every
subject.

A dot inside a word gets a space without width before it, and so does the
second of two slashes: it reads the same and is no address. An operator's console does
the same in its own mails (`mailing/html.py`), and its public sign-up takes no
name longer than `LONGEST`.
"""

from __future__ import annotations

import re
import unicodedata
from html import escape
from typing import Optional

#: Of a name.
LONGEST = 60
#: Of a sentence that somebody wrote to others, and of a subject.
LONGEST_NOTE, LONGEST_SUBJECT = 500, 200
#: What a mail says in place of a name that has nothing to show.
NO_NAME = "(no name)"

#: Seen as nothing, or as a space, although Unicode calls them letters, signs or marks.
_UNSEEN = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")
_MOST_ACCENTS = 2
_NOTHING = "\u200b"
#: A dot, also one of another width or script that a browser takes for one, before a word goes on.
_DOT = re.compile(r"(?<=\S)([.\u2024\u3002\uff0e\uff61])(?=\w)")
_SLASHES = re.compile(r"/(?=/)")


def _seen(value: str) -> str:
    """`value` in one line, without what is not seen."""
    out, accents = [], 0
    for letter in unicodedata.normalize("NFC", value):
        kind = unicodedata.category(letter)
        if kind in ("Cc", "Zl", "Zp", "Zs"):
            letter = " "
        elif kind in ("Cf", "Cn", "Co", "Cs") or letter in _UNSEEN or "\ufe00" <= letter <= "\ufe0f" or letter >= "\U000e0000":
            continue
        accents = accents + 1 if kind in ("Mn", "Me") else 0
        if accents <= _MOST_ACCENTS:  # a heap of them covers the lines above and below
            out.append(letter)
    return " ".join("".join(out).split())


def typed(value: Optional[str], *, longest: int = LONGEST, empty: str = NO_NAME) -> str:
    """`value` as plain text of a mail: for a subject, or to be escaped."""
    text = _seen(value or "")
    if len(text) > longest:
        text = text[:longest - 1].rstrip() + "\u2026"
    return _DOT.sub(_NOTHING + r"\1", _SLASHES.sub("/" + _NOTHING, text)) or empty


def typed_html(value: Optional[str], *, longest: int = LONGEST, empty: str = NO_NAME) -> str:
    """`value` in the HTML of a mail."""
    return escape(typed(value, longest=longest, empty=empty))


def username_html(value: str) -> str:
    """A username in the HTML of a mail. It is copied into a sign-in, so nothing
    is put into it: an element of its own holds each dot and slash apart."""
    return re.sub(r"[./\u2024\u3002\uff0e\uff61]", lambda found: f"<span>{found[0]}</span>", escape(_seen(value)[:100]))


def address_html(value: str) -> str:
    """An e-mail address in the HTML of a mail: whole, because somebody is to
    recognise it."""
    return escape(_seen(value)[:254])


def subject_line(value: str) -> str:
    return typed(value, longest=LONGEST_SUBJECT)


__all__ = ["LONGEST", "LONGEST_NOTE", "NO_NAME", "address_html", "subject_line", "typed", "typed_html", "username_html"]

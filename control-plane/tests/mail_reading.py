# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A mail as a mail program shows it, for the tests of what somebody can put
into one by choosing a name.
"""

from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser
from typing import List, Tuple

#: Names that carry something: each of them, and what is wrong with it.
HOSTILE = {
    "a link": "Your bank https://evil.example/pay",
    "an address of a page": "Pay at evil.example/x now",
    "an address with other dots": "evil\u3002example and evil\uff0eexample",
    "markup": '<a href="https://evil.example">Pay</a><img src=x onerror=alert(1)><style>*{display:none}</style>',
    "an attribute": '" onclick="x" href="https://evil.example',
    "a line break": "Acme\r\nBcc: victim@evil.example\r\n\r\nPay now",
    "another line break": "Acme\u2028Pay\u2029now\x0bhere\x85there",
    "turned round": "Acme \u202egnp.exe\u202c \u2066x\u2069",
    "not seen": "Ac\u200bme\u00ad\u2060\ufeff\u3164\u115f\u2800\U000e0041",
    "length": "Acme " + "and your account is blocked call us " * 10,
    "accents": "A" + "\u0301" * 40 + "cme",
}

#: What a mail program makes a link of by itself. (`example` and `exe` stand for every ending.)
_LINK = re.compile(r"[a-z][a-z0-9+]*://|\bwww\.|[^\s@]*\w[.\u2024\u3002\uff0e\uff61]\w[^\s]*", re.IGNORECASE)


class Read(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: List[Tuple[str, str]] = []
        self.links: List[str] = []
        self.text: List[str] = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag != "span" or attrs:  # one without a word about it only holds letters apart
            self.tags.append((tag, repr(sorted(attrs))))
        self.links += [value for name, value in attrs if name == "href"]

    def handle_data(self, data):
        self.text.append(data)


def linked_by_itself(text: str) -> List[str]:
    return [found[0] for found in _LINK.finditer(text)]


def wrong_with(subject: str, html: str, plain_html: str, own: Tuple[str, ...] = (), room: int = 400) -> List[str]:
    """What a hostile name brought into a mail. `plain_html` is the same mail
    with harmless names; `own` is what we wrote ourselves and looks like a link, and
    `room` how much longer than those the hostile ones may make it."""
    mail, plain = Read(html), Read(plain_html)
    wrong = []
    if mail.tags != plain.tags:
        wrong.append("it has other tags")
    ours = {*plain.links, *own}
    words = [word for piece in mail.text for word in piece.split()]
    for place, said in (("subject", subject.split()), ("body", words)):
        wrong += [f"a link in the {place}: {word!a}" for word in said if word.strip(".,:;()") not in ours and linked_by_itself(word)]
    for place, said in (("subject", subject), ("body", "".join(mail.text))):
        for letter in said:
            if letter != "\u200b" and unicodedata.category(letter) in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp") and not (place == "body" and letter == "\n"):
                wrong.append(f"{letter!a} in the {place}")
        if re.search("[\u115f\u1160\u2800\u3164\U000e0000-\U000e0fff]", said) or re.search("[\u0300-\u036f]{3}", said):
            wrong.append(f"letters in the {place} that are not seen or cover others")
    if len(subject) > 200:
        wrong.append("the subject is too long")
    if len("".join(mail.text)) > len("".join(plain.text)) + room:
        wrong.append("the body is much longer")
    return sorted(set(wrong))

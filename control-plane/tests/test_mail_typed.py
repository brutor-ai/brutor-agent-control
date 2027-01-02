# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What somebody typed is a name in a mail and nothing else (`email/typed.py`):
no link, no second line, no markup, nothing unseen, no message.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest

from app.services.email import EmailService
from app.services.email.port import Sender
from app.services.email.typed import LONGEST, address_html, subject_line, typed, typed_html, username_html
from tests.mail_reading import HOSTILE, Read, linked_by_itself, wrong_with


class Kept(Sender):
    settings = ()

    def __init__(self):
        self.mails = []

    async def send(self, message):
        self.mails.append(message)
        return "kept"


def sent(call):
    kept = Kept()
    asyncio.run(call(EmailService(sender=kept, portal_url="https://portal.example.com")))
    (mail,) = kept.mails
    return mail


@pytest.mark.parametrize("name", ["Acme Ltd", "Müller & Söhne", "日本 株式会社", "O'Neill, Smith and Co", "Ελλάδα ΑΕ", "St. Mary's"])
def test_a_plain_name_stays_as_it_is(name):
    assert typed(name) == name


@pytest.mark.parametrize("why", HOSTILE)
def test_a_name_is_a_name(why):
    name = typed(HOSTILE[why])
    assert linked_by_itself(name) == [] and "\n" not in name and len(name.replace("\u200b", "")) <= LONGEST
    assert typed(name) == name == subject_line(name)
    assert "<" not in typed_html(HOSTILE[why]) and '"' not in typed_html(HOSTILE[why])


def test_a_dotted_name_reads_the_same():
    assert typed("acme.example").replace("\u200b", "") == "acme.example"
    assert typed("a///b").count("//") == 0


def test_a_name_of_nothing_says_so():
    assert typed("\u200b\u3164 ") == typed(None) == "(no name)" and typed(None, empty="") == ""


def test_an_address_stays_whole_and_loses_what_is_not_seen():
    assert address_html("ada@acme.example") == "ada@acme.example"
    assert address_html("ada\u202e@acme.example\n<b>") == "ada@acme.example &lt;b&gt;"


def test_a_username_can_be_copied_and_is_no_link():
    shown = Read(username_html("ada.smith@acme.example"))
    assert "".join(shown.text) == "ada.smith@acme.example" and not any(linked_by_itself(piece) for piece in shown.text)


#: The fields of the two mails of this module that somebody typed.
def welcome(typed_as):
    return lambda service: service.send_welcome_email("olive@customer.example", typed_as, typed_as, typed_as, "acme")


def notice(typed_as):
    return lambda service: service.security_notice("olive@customer.example", typed_as, "passkey_added", typed_as)


@pytest.mark.parametrize("why", HOSTILE)
@pytest.mark.parametrize("mail", [welcome, notice])
def test_no_mail_of_the_service_carries_what_a_name_brings(mail, why):
    hostile, plain = sent(mail(HOSTILE[why])), sent(mail("Acme"))
    assert wrong_with(hostile.subject, hostile.html, plain.html) == []


@pytest.mark.parametrize("why", HOSTILE)
def test_every_subject_is_one_line_without_a_link(why):
    """Also of a mail that an extension built and forgot."""
    mail = sent(lambda service: service.deliver("olive@customer.example", f"Welcome to {HOSTILE[why]}", "<p>x</p>"))
    assert wrong_with(mail.subject, "<p>x</p>", "<p>x</p>") == []


def test_the_two_mails_are_all_that_the_service_builds():
    """A new one is added above."""
    builds = {name for name, member in vars(EmailService).items() if inspect.iscoroutinefunction(member) and not name.startswith("_")}
    assert builds == {"deliver", "send_message", "send_welcome_email", "security_notice"}

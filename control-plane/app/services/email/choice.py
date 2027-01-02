# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which mail service sends: one at a time, by `BRUTOR_MAIL_SENDER`.

Unset, it is Resend when its key is there, and otherwise no mail is sent. A
setting that is wrong or half made is refused at start (`start_problems`, by
`create_app`): a mail that never leaves because of a forgotten line would
only be noticed by whoever waits for it.
"""

from __future__ import annotations

import threading
from typing import List, Optional, Tuple

from app import env_vars as E
from app.env_registry import EnvVar, Problem
from app.services.email.port import DOWN, Sender
from app.services.email.resend import ResendSender
from app.services.email.ses import SesSender

RESEND, SES = E.MAIL_SENDERS
_OF_RESEND = (E.BRUTOR_RESEND_API_KEY, E.BRUTOR_RESEND_FROM_EMAIL)
_OF_SES = (E.BRUTOR_SES_REGION, E.BRUTOR_SES_FROM_EMAIL, E.BRUTOR_SES_CONFIGURATION_SET)


def start_problems() -> List[Problem]:
    """Why this process must not start: a sentence for each setting, which
    says what to do."""
    chosen, name = E.BRUTOR_MAIL_SENDER.string(), E.BRUTOR_MAIL_SENDER.name
    given = [var.name for var in _OF_SES if var.is_set()]
    if chosen is None:
        if not given:
            return []
        return [Problem("missing", name, f"{', '.join(given)} is set: say {SES} to send with Amazon SES, or remove it")]
    why = f"{name} is {chosen}"
    others: Tuple[EnvVar, ...] = _OF_SES if chosen == RESEND else _OF_RESEND
    problems = [
        Problem("invalid", var.name, f"unset while {why}, because one service sends at a time: remove it, or change {name}")
        for var in others if var.is_set()
    ]
    if chosen == RESEND:
        needed: Tuple[Tuple[EnvVar, str], ...] = ((E.BRUTOR_RESEND_API_KEY, "set the API key of your Resend account"),)
    else:
        needed = ((E.BRUTOR_SES_REGION, "set the AWS region your sending domain is verified in, for example eu-west-1"),
                  (E.BRUTOR_SES_FROM_EMAIL, "set an address at a domain that is verified in Amazon SES"))
    problems += [Problem("missing", var.name, f"{why}: {what}") for var, what in needed if not var.is_set()]
    if chosen == SES:
        from app.services.aws_role import role_problems

        problems += role_problems(why)
    return problems


_lock = threading.Lock()
#: The SES sender and the settings it was made from. It is kept because it
#: holds the keys of the role and what SES said of the account.
_ses: Optional[Tuple[tuple, SesSender]] = None


def sender() -> Optional[Sender]:
    """The mail service that sends; None when mail is switched off."""
    global _ses
    if E.BRUTOR_MAIL_SENDER.string() != SES:
        key = E.BRUTOR_RESEND_API_KEY.exact()
        return ResendSender(key, E.BRUTOR_RESEND_FROM_EMAIL.require()) if key else None
    settings = (E.BRUTOR_SES_REGION.require(), E.BRUTOR_SES_FROM_EMAIL.require(), E.BRUTOR_SES_CONFIGURATION_SET.string())
    with _lock:
        if _ses is None or _ses[0] != settings:
            _ses = (settings, SesSender(*settings))
        return _ses[1]


def settings_to_check() -> str:
    """The names an alert about unsent mail points at."""
    chosen = sender()
    return ", ".join((E.BRUTOR_MAIL_SENDER.name, *chosen.settings) if chosen else (E.BRUTOR_MAIL_SENDER.name, *(v.name for v in _OF_RESEND)))


def health() -> str:
    """Whether mail can leave: `ok`, `degraded` or `down`. Off is `down`."""
    chosen = sender()
    return DOWN if chosen is None else chosen.health()

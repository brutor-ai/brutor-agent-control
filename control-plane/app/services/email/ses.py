# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Amazon SES, over its API (v2), with the role of this process
(`app/services/aws_role.py`).

**Once.** SES takes no key that would make a second call harmless. So a call
is repeated here only when SES certainly did not take the mail: no connection
was made, SES said "too fast", or it refused keys that had just run out. No
answer, and an error of SES's own (5xx), are `MailOutcomeUnknown`: the caller
decides, and writes down that the mail may go twice.

**What is said of a mail.** SES's own words for a refusal can name the
address, so only the name of its error is kept.

**Links.** Each call switches the tracking of opens and clicks off: SES would
otherwise lead a link, and the code in it, through an address of its own.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from html.parser import HTMLParser
from typing import List, Optional, Tuple

import httpx

from app import env_vars as E
from app.services import aws_role
from app.services.email.port import DEGRADED, DOWN, OK, MailNotSent, MailOutcomeUnknown, Message, Sender

log = logging.getLogger("brutor-email")

#: Before the second and the third call; none is begun after `_BEGUN_WITHIN`
#: seconds, because somebody may be waiting for the answer.
_PAUSES = (0.5, 1.5)
_BEGUN_WITHIN = 20.0
_TOO_FAST = frozenset({"TooManyRequestsException", "ThrottlingException", "Throttling"})
_KEYS_ENDED = frozenset({"ExpiredTokenException", "ExpiredToken", "UnrecognizedClientException", "InvalidClientTokenId"})

#: How long what SES says of our account is used; trouble is asked about sooner.
_KEPT, _TROUBLE_KEPT = 300.0, 60.0
_HEALTH_TIMES = httpx.Timeout(5.0, connect=3.0)


def ses_address(region: str) -> str:
    return f"https://email.{region}.amazonaws.com"


class _Again(Exception):
    """Certainly not sent, and a second call may do better."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SesSender(Sender):
    settings = (E.BRUTOR_SES_REGION.name, E.BRUTOR_SES_FROM_EMAIL.name, E.BRUTOR_SES_CONFIGURATION_SET.name)

    def __init__(self, region: str, from_email: str, configuration_set: Optional[str]) -> None:
        self._region = region
        self._from_email = from_email
        self._configuration_set = configuration_set
        self._role = aws_role.MachineRole(region)
        #: Until when what SES said of our account holds, and what it was.
        self._account: Tuple[float, str] = (0.0, OK)

    def _call(self, method: str, path: str, **more) -> aws_role.Answer:
        return aws_role.call(self._role, "ses", self._region, ses_address(self._region), method, path, **more)

    # --- sending ------------------------------------------------------------------

    async def send(self, message: Message) -> str:
        return await asyncio.to_thread(self._send, message)

    def _send(self, message: Message) -> str:
        content = self._content(message)
        begun = time.monotonic()
        for pause in (*_PAUSES, None):
            try:
                return self._once(content)
            except _Again as again:
                if pause is None or time.monotonic() - begun + pause > _BEGUN_WITHIN:
                    raise MailNotSent(again.code) from None
                time.sleep(pause)
        raise AssertionError("the last pause is None")

    def _content(self, message: Message) -> dict:
        content = {
            "FromEmailAddress": f"Brutor AI <{self._from_email}>",
            "Destination": {"ToAddresses": [message.to]},
            "Content": {"Simple": {
                "Subject": {"Data": message.subject, "Charset": "UTF-8"},
                "Body": {
                    "Text": {"Data": as_text(message.html), "Charset": "UTF-8"},
                    "Html": {"Data": message.html, "Charset": "UTF-8"},
                },
                # No answer of a machine to a mail of a machine.
                "Headers": [{"Name": "Auto-Submitted", "Value": "auto-generated"}],
            }},
            "ConfigurationOverrides": {
                "Tracking": {"OpenTrackingEnabled": "DISABLED", "ClickTrackingEnabled": "DISABLED"},
            },
        }
        if self._configuration_set:
            content["ConfigurationSetName"] = self._configuration_set
        return content

    def _once(self, content: dict) -> str:
        try:
            answer = self._call("POST", "/v2/email/outbound-emails", content=content)
        except aws_role.NoRole as error:
            raise MailNotSent(f"no_aws_role:{error}") from None
        except aws_role.NotReached as error:
            raise _Again(f"not_reached:{error}") from None
        except aws_role.NoAnswer as error:
            raise MailOutcomeUnknown(str(error)) from None
        if not answer.error:
            taken = answer.content.get("MessageId")
            if not isinstance(taken, str) or not taken:
                raise MailOutcomeUnknown("no_message_id")
            return taken
        if answer.status == 429 or answer.error in _TOO_FAST:
            # The limit of a day does not pass in a second.
            if "quota" in str(answer.content.get("message", "")).lower():
                raise MailNotSent("daily_limit_reached")
            raise _Again("too_fast")
        if answer.error in _KEYS_ENDED:
            raise _Again(answer.error)
        if answer.status >= 500:
            # It may have taken the mail before it fell.
            raise MailOutcomeUnknown(answer.error)
        raise MailNotSent(answer.error)

    # --- health ---------------------------------------------------------------------

    def health(self) -> str:
        until, state = self._account
        if time.monotonic() >= until:
            state = self._ask()
            self._account = (time.monotonic() + (_KEPT if state == OK else _TROUBLE_KEPT), state)
        return state

    def _ask(self) -> str:
        """What SES says of our account: whether a mail could leave now."""
        try:
            answer = self._call("GET", "/v2/email/account", timeout=_HEALTH_TIMES)
        except aws_role.NoRole as error:
            log.error("Amazon SES: this process gets no keys for its AWS role (%s): no mail can leave", error)
            return DOWN
        except (aws_role.NotReached, aws_role.NoAnswer) as error:
            log.error("Amazon SES does not answer (%s)", error)
            return DOWN
        if answer.error:
            log.warning("Amazon SES does not say how our account stands (%s): the role needs ses:GetAccount", answer.error)
            return DEGRADED
        if answer.content.get("SendingEnabled") is not True or answer.content.get("EnforcementStatus") == "SHUTDOWN":
            log.error("Amazon SES has stopped the sending of our account")
            return DOWN
        if answer.content.get("ProductionAccessEnabled") is not True:
            log.warning("Amazon SES sends to confirmed addresses only: the account is still in its sandbox")
            return DEGRADED
        if answer.content.get("EnforcementStatus") != "HEALTHY":
            log.error("Amazon SES has put our account under review")
            return DEGRADED
        return OK


# --- the text beside the HTML ---------------------------------------------------------


class _Text(HTMLParser):
    """The words of one of our mails, a line for each block, and behind a
    link's words where it leads."""

    _BLOCKS = frozenset({"p", "div", "br", "tr", "table", "li", "h1", "h2", "h3"})
    _HIDDEN = frozenset({"head", "style", "script", "title"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._hidden = 0
        self._link: Optional[str] = None

    def handle_starttag(self, tag, attrs) -> None:
        if tag in self._HIDDEN:
            self._hidden += 1
        elif tag == "a":
            self._link = dict(attrs).get("href")
        elif tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag) -> None:
        if tag in self._HIDDEN:
            self._hidden = max(0, self._hidden - 1)
        elif tag == "a" and self._link:
            self.parts.append(f" \n{self._link}\n")
            self._link = None
        elif tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data) -> None:
        if not self._hidden:
            # A run of white space is one space, at the ends too; lines are the blocks'.
            self.parts.append(re.sub(r"\s+", " ", data))


def as_text(html: str) -> str:
    reader = _Text()
    reader.feed(html)
    reader.close()
    lines = (" ".join(line.split()) for line in "".join(reader.parts).split("\n"))
    return "\n\n".join(line for line in lines if line) + "\n"

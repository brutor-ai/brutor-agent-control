# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a mail service is to the Control Plane: one `Sender`, chosen by
setting (`choice.py`). `EmailService` is the only caller."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import NamedTuple, Tuple

OK, DEGRADED, DOWN = "ok", "degraded", "down"


class Message(NamedTuple):
    to: str
    subject: str
    html: str


class MailError(Exception):
    """`code` says what happened, for a log, an alert or a row: never an
    address, a link or a text of the mail."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class MailNotSent(MailError):
    """The mail service has not taken the mail. Sending it again is safe."""


class MailOutcomeUnknown(MailError):
    """No answer, or one that settles nothing: the mail may have left. Sending
    it again may send it twice, so a caller that does writes down why."""

    def __init__(self, code: str) -> None:
        super().__init__(f"outcome_unknown:{code}")


def describe(error: BaseException) -> str:
    """What a log, an alert or a row may say of `error`. The message of any
    other error may quote what was sent, so it is only named."""
    if isinstance(error, MailError):
        return error.code
    status = getattr(getattr(error, "response", None), "status_code", None)
    return type(error).__name__ + (f" (HTTP {status})" if isinstance(status, int) else "")


class Sender(ABC):
    #: The settings to look at when mails do not go, for whoever reads an alert.
    settings: Tuple[str, ...]

    @abstractmethod
    async def send(self, message: Message) -> str:
        """The mail service's id of the message. Raises when it did not take
        it, or did not say."""

    def health(self) -> str:
        """Whether mails can leave, as far as the mail service can be asked:
        `ok`, `degraded` or `down`. May call out; called from a thread."""
        return OK

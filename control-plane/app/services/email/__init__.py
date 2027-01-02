# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The mails the Control Plane sends, and the one mail service that sends
them (`choice.py`). Everything goes through `EmailService`."""

from .email_service import EmailService
from .port import MailError, MailNotSent, MailOutcomeUnknown, describe

__all__ = ["EmailService", "MailError", "MailNotSent", "MailOutcomeUnknown", "describe"]

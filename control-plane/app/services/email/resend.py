# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Resend, over its API."""

from __future__ import annotations

from app import env_vars as E
from app.services.email.port import Message, Sender
from app.services.outbound_http import outbound_async_client
from app.services.outbound_policy import as_ourselves

RESEND_API_URL = "https://api.resend.com/emails"


class ResendSender(Sender):
    settings = (E.BRUTOR_RESEND_API_KEY.name, E.BRUTOR_RESEND_FROM_EMAIL.name)

    def __init__(self, api_key: str, from_email: str) -> None:
        self._api_key = api_key
        self._from_email = from_email

    async def send(self, message: Message) -> str:
        payload = {
            "from": f"Brutor AI <{self._from_email}>",
            "to": [message.to],
            "subject": message.subject,
            "html": message.html,
        }
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"}
        # The installation's own mail: no tenant's rules of private networks hold for it.
        with as_ourselves(RESEND_API_URL):
            async with outbound_async_client(timeout=10.0) as client:
                resp = await client.post(RESEND_API_URL, json=payload, headers=headers)
                resp.raise_for_status()
                return resp.json().get("id", "")

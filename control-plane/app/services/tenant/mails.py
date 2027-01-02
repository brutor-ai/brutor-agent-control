# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whether a mail that a tenant's own action causes may go. Where many tenants
that nobody knows share one sender address, each has a number of mails (the
hook point `TENANT_MAIL`); everywhere else every mail goes.
"""

from __future__ import annotations

from typing import Any, Optional

from app.composition.hooks import HOOKS, TENANT_MAIL


def _counts() -> Any:
    hook = HOOKS.one(TENANT_MAIL)
    return hook() if hook is not None else None


def may_send(tenant_id: str) -> Optional[Any]:
    """Take one mail to an address that somebody of the tenant typed. None:
    send it; else why not (`message`), and from when on (`again_at`)."""
    counts = _counts()
    return counts.may_send(tenant_id) if counts is not None else None


def may_tell(tenant_id: str, admin_id: str) -> bool:
    """Take one mail for something every administrator has to hear of."""
    counts = _counts()
    return counts is None or counts.may_tell(tenant_id, admin_id).held is None


def may_sign_up(tenant_id: str) -> bool:
    """Take one mail to somebody who signs up at the tenant's Portal."""
    counts = _counts()
    return counts is None or bool(counts.may_sign_up(tenant_id))


def may_notify(tenant_id: Optional[str], account: str) -> bool:
    """Take one notice about the sign-in of the account it goes to."""
    counts = _counts() if tenant_id else None
    return counts is None or bool(counts.may_notify(tenant_id, account))


__all__ = ["may_notify", "may_send", "may_sign_up", "may_tell"]

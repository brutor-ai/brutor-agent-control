# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Admin Console reads a refusal of a private address from its sentence
(`admin-console/src/lib/allowedAddresses.ts`) to say what can be done. Both
kinds of refusal say it in the words the console looks for, and a refusal that
nobody can lift does not.
"""

from __future__ import annotations

import re

import pytest

from app.services import outbound_policy as policy
from app.services.outbound_http import OutboundRefused

CAN_BE_ALLOWED, LOCKED = "Private addresses are refused by default", "is locked here"
REFUSED = re.compile(r"'([^']+)' (?:is )?refused by")


@pytest.mark.parametrize("said, named", [
    (lambda reason: policy.refusal_message("http://10.0.0.5:9000/mcp", "MCP server base URL", reason), "http://10.0.0.5:9000/mcp"),
    (lambda reason: str(OutboundRefused("mcp.corp.example", f"mcp.corp.example resolves to a {reason}")), "mcp.corp.example"),
])
def test_a_refusal_that_can_be_lifted_says_so_in_the_words_the_console_reads(monkeypatch, said, named):
    monkeypatch.delenv("BRUTOR_OUTBOUND_LIST_LOCK_ENABLED", raising=False)
    text = said(policy.REASON_RFC1918)
    assert CAN_BE_ALLOWED in text and LOCKED not in text and REFUSED.search(text).group(1) == named
    monkeypatch.setenv("BRUTOR_OUTBOUND_LIST_LOCK_ENABLED", "true")
    assert LOCKED in said(policy.REASON_RFC1918)
    for reason in (policy.REASON_LINK_LOCAL, policy.REASON_OWN_SERVICE):
        assert CAN_BE_ALLOWED not in said(reason)

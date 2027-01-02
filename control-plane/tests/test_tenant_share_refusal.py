# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A tenant whose share is in use is told so by the gateway, and its administrator by the control plane."""

from __future__ import annotations

import httpx
import pytest

from app.core.refusal import Refusal
from app.services import run_policy_core_client
from app.services.assurance_checks import core_client

SAID = {"error": {"code": "plan_capacity_in_use", "message": "Your plan allows 1 backtest at a time.", "type": "plan"}}


@pytest.fixture()
def gateway(monkeypatch):
    answers = {}

    def ask(_service, method, url, **_):
        return httpx.Response(request=httpx.Request(method, url), **answers)

    for client in (core_client, run_policy_core_client):
        monkeypatch.setattr(client, "first_party_request", ask)
        monkeypatch.setattr(client, "proxy_internal_url", lambda: "http://gateway")
    return answers


def test_the_gateways_words_reach_the_administrator(gateway):
    gateway.update(status_code=429, json=SAID, headers={"Retry-After": "5"})
    for ask in (lambda: core_client.backtest("t1", "c", 1, 7),
                lambda: run_policy_core_client._request("x", "POST", "/backtest-jobs", "t1", timeout=1, ok=(202,))):
        with pytest.raises(Refusal) as refused:
            ask()
        assert (refused.value.status_code, refused.value.headers["Retry-After"]) == (429, "5")
        assert refused.value.detail == {"code": "plan_capacity_in_use", "message": SAID["error"]["message"]}


def test_a_busy_gateway_is_no_share(gateway):
    gateway.update(status_code=429, json={"ok": False, "error": "2 backtests are already running; retry shortly"})
    with pytest.raises(core_client.CoreUnavailable):
        core_client.backtest("t1", "c", 1, 7)
    with pytest.raises(run_policy_core_client.RunPolicyCoreBusy):
        run_policy_core_client._request("x", "POST", "/backtest-jobs", "t1", timeout=1, ok=(202,))

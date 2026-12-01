# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The compile assist's answer says what failed, never an exception's text: an
HTTP error from the judge call names the gateway's internal URL, and the
answer goes to the Admin Console (CodeQL py/stack-trace-exposure, public
alert 17). The text goes to the log.
"""

from __future__ import annotations

import types
from unittest.mock import MagicMock

import httpx
import pytest

from app.core.logging_system import BrutorLogger
from app.services.assurance_checks import core_client, nl_assist

INTERNAL = "http://10.20.30.40:8100/v1/proxy/llm/chat/completions"


def _db():
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = types.SimpleNamespace(
        default_judge_model_id="judge-model"
    )
    return db


class _Executor:
    def __init__(self, outcome):
        self.outcome = outcome

    def judge_call(self, *_a):
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome, 10


def _assist(outcome):
    return nl_assist.compile_assist(
        _db(), "t1", "Flag runs over a dollar", BrutorLogger("test-assist"), executor=_Executor(outcome)
    )


def _status_error(status: int) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", INTERNAL)
    response = httpx.Response(status, request=request, text="upstream said: key sk-live-hunter2 refused")
    return httpx.HTTPStatusError(f"Server error '{status}' for url '{INTERNAL}'", request=request, response=response)


@pytest.mark.parametrize(
    "outcome, says",
    [
        (_status_error(502), "HTTP 502"),
        (httpx.ConnectError(f"connect to {INTERNAL} failed"), "ConnectError"),
        (KeyError("choices"), "no completion"),
    ],
)
def test_a_failed_judge_call_answers_without_the_exception_text(outcome, says):
    result = _assist(outcome)
    assert result["proposal"] is None
    assert says in result["error"]
    assert "10.20.30.40" not in result["error"] and "hunter2" not in result["error"]


def test_bad_json_names_the_position_only():
    result = _assist('{"tier": "deterministic", oops}')
    assert result["proposal"] is None
    assert result["error"].startswith("assist model returned bad JSON")
    assert "line 1" in result["error"]


def test_an_unreachable_evaluator_is_said_in_a_fixed_text(monkeypatch):
    def unreachable(*_a, **_k):
        raise core_client.CoreUnavailable(f"evaluator at {INTERNAL} (ConnectError)")

    monkeypatch.setattr(core_client, "compile_expression", unreachable)
    result = _assist('{"tier": "deterministic", "evaluator": {"expression": "run.x > 1"}, "output": "boolean"}')
    assert result["compile"]["ok"] is False
    (error,) = result["compile"]["errors"]
    assert "10.20.30.40" not in error
    assert "could not be reached" in error

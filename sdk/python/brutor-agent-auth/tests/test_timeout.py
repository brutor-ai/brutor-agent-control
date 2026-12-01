# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Every request the SDK makes ends within its timeout.

The timeout is a deadline for the whole request (connection, answer and
body), not a limit per socket read: a server that trickles its answer a byte
at a time does not hold a call longer than the timeout. It is the
`timeout=` argument, else `BRUTOR_WORKLOAD_TIMEOUT_SECS`, else 10 seconds;
anything but a positive, finite number of seconds is refused.
"""

from __future__ import annotations

import math
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError, _http


@pytest.fixture
def trickler() -> Iterator[str]:
    """A server that answers 200 and then sends its body a byte every 0.1 s."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            with conn:
                try:
                    conn.recv(65536)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
                    for _ in range(1000):
                        if stop.is_set():
                            return
                        conn.sendall(b"x")
                        time.sleep(0.1)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.getsockname()[1]}/token"
    stop.set()
    srv.close()


@pytest.fixture
def silent() -> Iterator[str]:
    """A server that accepts and never answers."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    yield f"http://127.0.0.1:{srv.getsockname()[1]}/token"
    srv.close()


def test_a_trickling_answer_is_cut_at_the_deadline(trickler: str) -> None:
    started = time.monotonic()
    with pytest.raises(WorkloadTokenError, match=r"did not answer within 0\.5 s"):
        _http.request("GET", trickler, what="test endpoint", timeout=0.5)
    assert time.monotonic() - started < 1.0


def test_a_silent_server_is_cut_at_the_deadline(silent: str) -> None:
    started = time.monotonic()
    with pytest.raises(WorkloadTokenError, match="test endpoint"):
        _http.request("GET", silent, what="test endpoint", timeout=0.3)
    assert time.monotonic() - started < 0.8


@pytest.mark.parametrize("bad", [0, -1, math.inf, math.nan, "10"])
def test_the_request_refuses_a_timeout_that_is_not_one(bad: object) -> None:
    with pytest.raises(WorkloadTokenError, match="timeout"):
        _http.request("GET", "http://127.0.0.1:9/", what="x", timeout=bad)  # type: ignore[arg-type]


def _auth(tmp_path: Path, **kw: object) -> WorkloadAuth:
    token = tmp_path / "t"
    token.write_text("x")
    return WorkloadAuth(source="file", token_file=str(token), **kw)  # type: ignore[arg-type]


def test_the_default_is_ten_seconds(tmp_path: Path) -> None:
    assert _auth(tmp_path).timeout == 10.0


def test_the_variable_sets_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BRUTOR_WORKLOAD_TIMEOUT_SECS", "2.5")
    assert _auth(tmp_path).timeout == 2.5


def test_the_argument_wins_over_the_variable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BRUTOR_WORKLOAD_TIMEOUT_SECS", "2.5")
    assert _auth(tmp_path, timeout=4).timeout == 4.0


@pytest.mark.parametrize("raw", ["0", "-3", "inf", "nan", "ten", "1e999"])
def test_a_variable_that_is_not_a_timeout_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("BRUTOR_WORKLOAD_TIMEOUT_SECS", raw)
    with pytest.raises(WorkloadTokenError, match="BRUTOR_WORKLOAD_TIMEOUT_SECS"):
        _auth(tmp_path)


@pytest.mark.parametrize("bad", [0, -1, math.inf, math.nan])
def test_an_argument_that_is_not_a_timeout_is_refused(tmp_path: Path, bad: float) -> None:
    with pytest.raises(WorkloadTokenError, match="timeout"):
        _auth(tmp_path, timeout=bad)


def test_the_documented_examples_pass_a_timeout() -> None:
    """The module docstring and the README never show a request without one."""
    import re

    import brutor.auth as package

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    for text in (package.__doc__ or "", readme):
        for call in re.findall(
            r"(?:requests|httpx)\.(?:get|post|put|patch|delete|request)\((?:[^()]|\([^()]*\))*\)", text, re.S
        ):
            assert "timeout=" in call, call

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""When a token is reused, refreshed, kept after a failed refresh, or refused."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError

from conftest import Clock, FakeServer, make_jwt

GITHUB_PATH = "/_apis/token"


def _github(monkeypatch: pytest.MonkeyPatch, server: FakeServer) -> None:
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{server.url}{GITHUB_PATH}?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")


def _write(path: Path, clock: Clock, lifetime: int, sub: str = "w") -> str:
    token = make_jwt({"sub": sub, "iat": int(clock.now), "exp": int(clock.now) + lifetime})
    path.write_text(token + "\n")
    return token


def test_a_token_is_reused_until_half_its_lifetime(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    first = _write(f, clock, 600)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.token() == first
    second = _write(f, clock, 600, sub="w2")
    clock.advance(299)
    assert auth.token() == first
    clock.advance(1)
    assert auth.token() == second


def test_a_short_token_is_refreshed_when_60_s_remain(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    first = _write(f, clock, 100)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.token() == first
    second = _write(f, clock, 100, sub="w2")
    clock.advance(39)
    assert auth.token() == first
    clock.advance(1)
    assert auth.token() == second


def test_the_projected_file_is_read_again_after_the_kubelet_rotates_it(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    first = _write(f, clock, 3600)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.token() == first
    clock.advance(1800)
    rotated = _write(f, clock, 3600, sub="rotated")
    assert auth.token() == rotated
    assert auth.expires_at == clock.now + 3600


def test_a_failed_refresh_keeps_a_token_with_30_s_left(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    first = _write(f, clock, 100)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.token() == first
    f.unlink()
    clock.advance(70)  # 30 s left: due, the refresh fails, the current token stands
    assert auth.token() == first
    second = _write(f, clock, 100, sub="w2")
    assert auth.token() == second  # the next call retried


def test_a_failed_refresh_under_30_s_left_fails_closed(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    _write(f, clock, 100)
    auth = WorkloadAuth(source="file", token_file=str(f))
    auth.token()
    f.unlink()
    clock.advance(71)
    with pytest.raises(WorkloadTokenError):
        auth.token()


def test_an_expired_token_is_never_returned(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) - 1}))
    auth = WorkloadAuth(source="file", token_file=str(f))
    with pytest.raises(WorkloadTokenError, match="expired"):
        auth.token()


def test_a_token_without_an_expiry_is_refused(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w"}))
    with pytest.raises(WorkloadTokenError, match="exp"):
        WorkloadAuth(source="file", token_file=str(f)).token()


def test_a_value_that_is_not_a_jwt_is_refused(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    f.write_text("not-a-jwt")
    with pytest.raises(WorkloadTokenError):
        WorkloadAuth(source="file", token_file=str(f)).token()


def test_invalidate_drops_the_cached_token(clock: Clock, tmp_path: Path) -> None:
    f = tmp_path / "token"
    first = _write(f, clock, 600)
    auth = WorkloadAuth(source="file", token_file=str(f))
    assert auth.token() == first
    second = _write(f, clock, 600, sub="w2")
    auth.invalidate()
    assert auth.expires_at == 0.0
    assert auth.token() == second


def test_sixteen_threads_cause_one_fetch(monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock) -> None:
    _github(monkeypatch, server)
    token = make_jwt({"sub": "repo:o/r", "exp": int(clock.now) + 300})

    def slow(_r: object) -> tuple[int, dict[str, str], bytes]:
        time.sleep(0.2)
        return 200, {"Content-Type": "application/json"}, json.dumps({"value": token}).encode()

    server.route("GET", GITHUB_PATH, slow)
    auth = WorkloadAuth(source="github_actions")
    start = threading.Barrier(16)
    results: list[str] = []

    def call() -> None:
        start.wait()
        results.append(auth.token())

    threads = [threading.Thread(target=call) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [token] * 16
    assert len(server.to(GITHUB_PATH)) == 1

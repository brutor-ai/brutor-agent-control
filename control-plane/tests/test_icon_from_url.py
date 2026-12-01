# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's icon fetched from an administrator's URL (CodeQL
py/full-ssrf, public alert 2: a false positive, the fetch goes through the
outbound policy's client, which judges every address it connects to):

* a host that resolves to a private address is refused when it is
  fetched, and the answer names the setting that would allow it;
* the body is read up to the icon limit and no further, whatever the
  server declares or sends;
* the answer to a failed fetch names a status or the failure's class,
  never an exception's text.
"""

from __future__ import annotations

import httpx
import pytest

from app.core.logging_system import BrutorLogger
from app.services.mcp.server import icon_manager as module
from app.services.mcp.server.icon_manager import IconManager, icon_url_failure
from app.services.outbound_http import OutboundRefused

SETTING = "BRUTOR_OUTBOUND_ALLOW_HOSTS"


@pytest.fixture(autouse=True)
def _no_allow_list(monkeypatch):
    monkeypatch.delenv(SETTING, raising=False)


async def test_a_private_destination_is_refused_by_the_policy():
    manager = IconManager(BrutorLogger("test-icon"))
    with pytest.raises(OutboundRefused) as refused:
        await manager.save_icon_from_url("srv-1", "http://localhost:9/icon.png", db=None)
    status, detail = icon_url_failure(refused.value, "http://localhost:9/icon.png")
    assert status == 400 and SETTING in detail


def _client_sending(chunks, sent, headers=None):
    async def body():
        for chunk in chunks:
            sent.append(len(chunk))
            yield chunk

    def handler(request):
        return httpx.Response(200, headers=headers or {"content-type": "image/png"}, content=body())

    return lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_the_body_is_read_up_to_the_limit_and_no_further(monkeypatch):
    manager = IconManager(BrutorLogger("test-icon"))
    sent = []
    chunk = b"\0" * (1024 * 1024)
    monkeypatch.setattr(module, "outbound_async_client", _client_sending([chunk] * 50, sent))
    with pytest.raises(ValueError, match="too large"):
        await manager.save_icon_from_url("srv-1", "https://icons.example/big.png", db=None)
    assert sum(sent) <= manager.MAX_FILE_SIZE + len(chunk)


async def test_a_declared_length_over_the_limit_is_refused_unread(monkeypatch):
    manager = IconManager(BrutorLogger("test-icon"))
    sent = []
    headers = {"content-type": "image/png", "content-length": str(manager.MAX_FILE_SIZE + 1)}
    monkeypatch.setattr(module, "outbound_async_client", _client_sending([b"x"], sent, headers))
    with pytest.raises(ValueError, match="too large"):
        await manager.save_icon_from_url("srv-1", "https://icons.example/big.png", db=None)
    assert sent == []


INTERNAL = "http://10.20.30.40:8100/secret"


@pytest.mark.parametrize(
    "error, status, says",
    [
        (
            httpx.HTTPStatusError(
                "boom", request=httpx.Request("GET", INTERNAL),
                response=httpx.Response(404, request=httpx.Request("GET", INTERNAL)),
            ),
            502,
            "HTTP 404",
        ),
        (httpx.ConnectError(f"connect to {INTERNAL} failed"), 502, "ConnectError"),
        (httpx.ReadTimeout(f"read from {INTERNAL} timed out"), 504, "timed out"),
        (ValueError("Downloaded icon too large"), 400, "Downloaded icon too large"),
        (RuntimeError(f"pool for {INTERNAL} closed"), 500, "Failed to upload icon"),
    ],
)
def test_a_failed_fetch_answers_without_the_exception_text(error, status, says):
    got_status, detail = icon_url_failure(error, "https://icons.example/i.png")
    assert got_status == status and says in detail
    if not isinstance(error, ValueError):
        assert "10.20.30.40" not in detail


def test_a_corrupt_image_is_said_without_the_decoders_text():
    manager = IconManager(BrutorLogger("test-icon"))
    with pytest.raises(ValueError) as refused:
        manager._validate_image(b"\x89PNG not really")
    assert str(refused.value).startswith("Invalid or corrupted image")
    assert "BytesIO" not in str(refused.value) and " at 0x" not in str(refused.value)


def test_the_icon_upload_endpoint_maps_through_the_helper():
    """The endpoint answers what `icon_url_failure` says (no other mapping
    of a fetch error, so no exception text, reaches the client)."""
    import inspect

    from app.api.v1.endpoints.admin import mcp_servers

    source = inspect.getsource(mcp_servers)
    assert "icon_url_failure(" in source
    assert 'detail=f"Failed to upload icon: {str(e)}"' not in source

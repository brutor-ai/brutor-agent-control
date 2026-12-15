# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's `extra_headers` may not set a credential or another header the gateway owns.

The gateway adds a model's extra headers after the provider's authentication. Unfiltered,
`{"Authorization": "Bearer …"}` on a model replaced its credential, and `OpenAI-Organization`
the organisation the request is billed to. The gateway drops such a header; the control
plane refuses it at write, 422, naming the header and never its value. The two lists are
one list: `test_the_list_is_the_gateways` reads the core's.
"""

from __future__ import annotations

import os
import re

import pytest

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.core import validation_errors
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.services.llm import extra_headers as eh
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.core_repo import core_revision, core_source

SECRET = "sk-extra-header-SENTINEL"


class Cipher:
    def seal_row(self, row, value):
        return self.encrypt(value)

    def open_row(self, row, value):
        return self.decrypt(value)

    def reseal_row(self, source, destination, value):
        return self.encrypt(self.decrypt(value))

    def encrypt(self, value: str) -> str:
        return "enc:" + value[::-1]

    def decrypt(self, value: str) -> str:
        assert value.startswith("enc:"), value
        return value[len("enc:"):][::-1]


@pytest.fixture()
def h():
    log = BrutorLogger("extra-headers")
    cipher = Cipher()
    manager = LLModelsManager(logger=log, encryption_service=cipher)
    harness = build_admin_harness(
        [create_llm_models_router(manager, log, encryption_service=cipher)], logger_name="extra-headers"
    )

    def fn(s):
        s.add(LlmProvider(id="prov-openai", tenant_id="t1", key="openai", display_name="openai"))

    # The one 422 handler of every route, as `create_app` installs it: no submitted value comes back.
    validation_errors.install(harness.app)
    harness.seed(fn)
    yield harness
    harness.close()


def _create(h, **over):
    body = {
        "name": "gpt",
        "provider_id": "prov-openai",
        "model_name": "gpt-5.2",
        "mode": "chat",
        "enabled": True,
        "api_key": "sk-the-models-own",
    }
    body.update(over)
    return h.client.post("/v1/admin/llms", json=body, headers=h.headers())


def _patch(h, model_id, **body):
    return h.client.patch(f"/v1/admin/llms/{model_id}", json=body, headers=h.headers())


DENIED = [
    "Authorization",
    "authorization",
    " AUTHORIZATION ",
    "Proxy-Authorization",
    "x-api-key",
    "Api-Key",
    "x-goog-api-key",
    "anthropic-api-key",
    "xi-api-key",
    "OpenAI-Organization",
    "openai-project",
    "x-goog-user-project",
    "X-Amz-Date",
    "x-amz-security-token",
    "x-amz-content-sha256",
    "Host",
    "content-length",
    "Cookie",
    "Connection",
    "keep-alive",
    "proxy-connection",
    "TE",
    "trailer",
    "Transfer-Encoding",
    "upgrade",
    "x-brutor-delegation-sig",
]

ALLOWED = ["X-Custom-Header", "anthropic-version", "anthropic-beta", "OpenAI-Beta", "x-goog-api-client"]


@pytest.mark.parametrize("name", DENIED)
def test_a_denied_header_is_refused_on_create_naming_it_not_its_value(h, name):
    r = _create(h, extra_headers={name: SECRET, "X-Kept": "v"})
    assert r.status_code == 422, r.text
    # Named, except where the name is also a value this request sent: the test client sends
    # `Connection: keep-alive`, and no submitted value comes back in a 422 (`validation_errors`).
    assert name in r.text or name == "keep-alive", r.text
    assert SECRET not in r.text, r.text
    with h.Factory() as s:
        assert s.query(LLModel).count() == 0


@pytest.mark.parametrize("name", DENIED[:4] + ["x-amz-date", "openai-project"])
def test_a_denied_header_is_refused_on_update(h, name):
    r = _create(h, extra_headers={"X-Custom": "v"})
    assert r.status_code == 201, r.text
    mid = r.json()["model"]["id"]
    r = _patch(h, mid, extra_headers={name: SECRET})
    assert r.status_code == 422, r.text
    assert name in r.text and SECRET not in r.text, r.text
    with h.Factory() as s:
        assert s.get(LLModel, mid).extra_headers == {"X-Custom": "v"}


def test_allowed_headers_are_saved(h):
    headers = {name: "v" for name in ALLOWED}
    r = _create(h, extra_headers=headers)
    assert r.status_code == 201, r.text
    with h.Factory() as s:
        assert s.get(LLModel, r.json()["model"]["id"]).extra_headers == headers


@pytest.mark.parametrize("name", DENIED)
def test_the_rule_denies(name):
    assert eh.extra_header_denied(name)


@pytest.mark.parametrize("name", ALLOWED)
def test_the_rule_allows(name):
    assert not eh.extra_header_denied(name)


def test_the_list_is_the_gateways():
    read = f" [the gateway's source read: {core_revision()}]"
    providers = core_source("services", "providers.rs").read_text(encoding="utf-8")

    def rust_list(const: str):
        found = re.search(rf"pub const {const}: &\[&str\] = &\[(.*?)\];", providers, re.S)
        assert found, f"providers::{const} is gone" + read
        body = "\n".join(line.split("//")[0] for line in found.group(1).splitlines())
        return tuple(re.findall(r'"([^"]*)"', body))

    assert rust_list("EXTRA_HEADER_DENIED") == eh.EXTRA_HEADER_DENIED, (
        "the gateway's extra-header deny-list changed: bring app/services/llm/extra_headers.py into line" + read
    )
    assert rust_list("EXTRA_HEADER_DENIED_PREFIXES") == eh.EXTRA_HEADER_DENIED_PREFIXES, read
    rule = re.search(r"pub fn extra_header_denied\(name: &str\) -> bool \{(.*?)\n\}", providers, re.S)
    assert rule, "providers::extra_header_denied is gone" + read
    assert re.sub(r"\s+", " ", rule.group(1)).strip() == (
        "let name = name.trim().to_ascii_lowercase(); EXTRA_HEADER_DENIED.contains(&name.as_str()) "
        "|| EXTRA_HEADER_DENIED_PREFIXES .iter() .any(|prefix| name.starts_with(prefix))"
    ), "the gateway's extra-header rule changed: bring app/services/llm/extra_headers.py into line" + read

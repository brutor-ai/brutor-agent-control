# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`credential_configured` of a model response: whether the model has the
credential the gateway authenticates its requests with.

The gateway's rule, row by row (`providers::dispatch_refusal`,
`llm_router::open_model_credentials`, `azure_entra::config` of
brutor-gateway-core):

* a stored credential the gateway cannot decrypt is none
  (`provider_credential_missing`), whatever the row;
* Amazon Bedrock signs with the row's own access key id and secret access
  key, Vertex AI with the row's own service account: nothing else counts,
  an `api_key` included;
* `azure_ad` on Azure OpenAI and Azure AI Foundry: the Entra sign-in in
  `provider_config` (a client secret, a certificate, or the gateway's own
  managed or workload identity);
* `aws_iam`, `gcp_service_account` and `azure_ad` anywhere else: refused
  (`provider_auth_unsupported`), so no credential;
* `none` (a local Ollama, vLLM): needs none, so configured;
* every other row: its `api_key`.

A routing-group row has no credential of its own (its members do): null.
The setup scripts read the field to assign only models a call can reach
(`deploy/compose/spire/register.sh`). The value of a credential is never in
the response.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.api.v1.models.admin.llm_model import LLModelResponse
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.services.llm import provider_config as pc
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness

API_KEY = "sk-credential-configured-SENTINEL"
SECRET = "wJalr-secret-access-key-SENTINEL"
KEY_ID = "AKIAEXAMPLEKEYID"
TENANT_GUID = "11111111-2222-3333-4444-555555555555"
CLIENT_GUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


class Cipher:
    """Stands for the encryption service: what it returns is what is stored."""

    def seal_row(self, row, value):
        return self.encrypt(value)

    def open_row(self, row, value):
        return self.decrypt(value)

    def reseal_row(self, source, destination, value):
        return self.encrypt(self.decrypt(value))

    def encrypt(self, value: str) -> str:
        return "enc:" + value[::-1]

    def decrypt(self, value: str) -> str:
        if not value.startswith("enc:"):
            raise ValueError("not a ciphertext of this key")
        return value[len("enc:"):][::-1]


@pytest.fixture()
def h():
    cipher = Cipher()
    log = BrutorLogger("model-credential-configured")
    manager = LLModelsManager(logger=log, encryption_service=cipher)
    harness = build_admin_harness(
        [create_llm_models_router(manager, log, encryption_service=cipher)],
        logger_name="model-credential-configured",
    )

    def providers(s):
        for key in ("openai", "ollama", "bedrock", "azure"):
            s.add(LlmProvider(id=f"prov-{key}", tenant_id="t1", key=key, display_name=key))

    harness.seed(providers)
    try:
        yield harness
    finally:
        harness.close()


def _create(h, **body):
    full = {"name": body.get("model_name", "m"), "mode": "chat", "enabled": True}
    full.update(body)
    r = h.client.post("/v1/admin/llms", json=full, headers=h.headers())
    assert r.status_code == 201, r.text
    return r.json()["model"]["id"]


def _answers(h, model_id):
    """The model as every read and write of it answers."""
    detail = h.client.get(f"/v1/admin/llms/{model_id}", headers=h.headers())
    listed = h.client.get("/v1/admin/llms", headers=h.headers())
    patched = h.client.patch(f"/v1/admin/llms/{model_id}", json={"description": "d"}, headers=h.headers())
    for answer in (detail, listed, patched):
        assert answer.status_code == 200, answer.text
        for secret in (API_KEY, API_KEY[::-1], SECRET, SECRET[::-1], KEY_ID):
            assert secret not in answer.text
    return [detail.json()["model"], listed.json()["models"][model_id], patched.json()["model"]]


def _configured(h, model_id):
    values = {answer["credential_configured"] for answer in _answers(h, model_id)}
    assert len(values) == 1, values
    return values.pop()


# --- through the API ---------------------------------------------------------


def test_an_api_key_model_with_its_key_is_configured(h):
    mid = _create(h, provider_id="prov-openai", model_name="gpt-stub", api_key=API_KEY)
    assert _configured(h, mid) is True


def test_an_api_key_model_without_a_key_is_not(h):
    # As the seed and the catalog import leave a provider's models: enabled,
    # with no key until somebody gives one.
    mid = _create(h, provider_id="prov-openai", model_name="gpt-keyless")
    assert _configured(h, mid) is False


def test_giving_the_key_and_clearing_it_change_the_answer(h):
    mid = _create(h, provider_id="prov-openai", model_name="gpt-later")
    assert _configured(h, mid) is False
    r = h.client.patch(f"/v1/admin/llms/{mid}", json={"api_key": API_KEY}, headers=h.headers())
    assert r.status_code == 200, r.text
    assert r.json()["model"]["credential_configured"] is True
    assert _configured(h, mid) is True


def test_a_model_that_needs_no_credential_is_configured(h):
    mid = _create(h, provider_id="prov-ollama", model_name="llama-local", auth_type="none",
                  api_url="http://ollama:11434")
    assert _configured(h, mid) is True


def test_a_bedrock_model_is_configured_by_its_own_aws_credential_only(h):
    signed = _create(h, provider_id="prov-bedrock", model_name="anthropic.claude-sonnet-5-5-v1:0",
                     auth_type="aws_iam", provider_config={"aws_access_key_id": KEY_ID,
                                                           "aws_secret_access_key": SECRET,
                                                           "aws_region": "eu-west-1"})
    assert _configured(h, signed) is True
    # Saved switched off, as the seed holds such rows until they get one.
    bare = _create(h, provider_id="prov-bedrock", model_name="amazon.nova-pro-v1:0", auth_type="aws_iam",
                   enabled=False)
    assert _configured(h, bare) is False


def test_an_azure_model_signing_in_as_the_gateway_s_own_identity_is_configured(h):
    mid = _create(h, provider_id="prov-azure", model_name="gpt-azure", auth_type="azure_ad",
                  api_url="https://x.openai.azure.com",
                  provider_config={"azure_auth_method": "managed_identity"})
    assert _configured(h, mid) is True


def test_an_azure_model_with_its_client_secret_is_configured(h):
    mid = _create(h, provider_id="prov-azure", model_name="gpt-azure-secret", auth_type="azure_ad",
                  api_url="https://x.openai.azure.com",
                  provider_config={"azure_auth_method": "client_secret", "azure_tenant_id": TENANT_GUID,
                                   "azure_client_id": CLIENT_GUID, "azure_client_secret": SECRET})
    assert _configured(h, mid) is True


def test_a_stored_key_the_control_plane_cannot_open_is_no_credential(h):
    mid = _create(h, provider_id="prov-openai", model_name="gpt-other-key", api_key=API_KEY)

    def corrupt(s):
        s.get(LLModel, mid).api_key = "sealed-under-another-key"

    h.seed(corrupt)
    assert _configured(h, mid) is False


def test_an_unreadable_provider_config_makes_a_keyed_row_unusable_too(h):
    # The gateway refuses a row with any stored credential it cannot open
    # (`credential_unreadable`), even one whose api_key is fine.
    mid = _create(h, provider_id="prov-openai", model_name="gpt-two-values", api_key=API_KEY)

    def corrupt(s):
        s.get(LLModel, mid).provider_config = "sealed-under-another-key"

    h.seed(corrupt)
    assert _configured(h, mid) is False


def test_the_response_schema_carries_the_field():
    field = LLModelResponse.model_fields["credential_configured"]
    assert field.description and "credential" in field.description


# --- the rule, row by row ----------------------------------------------------

BEDROCK_KEYS = {"aws_access_key_id": KEY_ID, "aws_secret_access_key": SECRET}


@pytest.mark.parametrize(
    ("provider", "auth_type", "mode", "api_key", "config", "expected"),
    [
        # Every other row: its api_key.
        ("openai", "api_key", "chat", API_KEY, None, True),
        ("openai", "api_key", "chat", None, None, False),
        ("openai", "api_key", "chat", "   ", None, False),
        ("openai", None, "chat", API_KEY, None, True),
        ("anthropic", "oauth", "chat", API_KEY, None, True),
        ("anthropic", "oauth", "chat", None, None, False),
        ("openai", "api_key", "embedding", API_KEY, None, True),
        # No credential needed.
        ("ollama", "none", "embedding", None, None, True),
        ("vllm", "none", "chat", None, None, True),
        # Bedrock: its own AWS credential, both halves; never an api_key.
        ("bedrock", "aws_iam", "chat", None, BEDROCK_KEYS, True),
        ("bedrock_converse", "aws_iam", "chat", None, BEDROCK_KEYS, True),
        ("bedrock", "aws_iam", "chat", None, {"aws_access_key_id": KEY_ID}, False),
        ("bedrock", "aws_iam", "chat", None, {"aws_region": "eu-west-1"}, False),
        ("bedrock", "api_key", "chat", API_KEY, None, False),
        ("bedrock", "none", "chat", None, None, False),
        # Vertex AI: its own service account; never an api_key.
        ("vertex_ai", "gcp_service_account", "chat", None, {"gcp_credentials_json": "{...}"}, True),
        ("vertex", "gcp_service_account", "chat", None, {"gcp_credentials_json": "{...}"}, True),
        ("vertex_ai", "gcp_service_account", "chat", None, {"gcp_project_id": "p"}, False),
        ("vertex_ai", "api_key", "chat", API_KEY, None, False),
        # Azure with Entra ID: the sign-in in provider_config.
        ("azure", "azure_ad", "chat", None, {"azure_auth_method": "managed_identity"}, True),
        ("azure_ai", "azure_ad", "chat", None, {"azure_auth_method": "workload_identity"}, True),
        ("azure", "azure_ad", "chat", None, {"azure_auth_method": "client_secret", "azure_tenant_id": TENANT_GUID,
                                             "azure_client_id": CLIENT_GUID, "azure_client_secret": SECRET}, True),
        ("azure", "azure_ad", "chat", None, {"azure_auth_method": "client_secret", "azure_tenant_id": TENANT_GUID,
                                             "azure_client_id": CLIENT_GUID}, False),
        ("azure", "azure_ad", "chat", None, None, False),
        ("azure", "azure_ad", "chat", API_KEY, None, False),
        # Azure with an API key: an ordinary keyed row.
        ("azure", "api_key", "chat", API_KEY, None, True),
        # A cloud auth type on a provider whose forwarder cannot use it.
        ("openai", "aws_iam", "chat", API_KEY, BEDROCK_KEYS, False),
        ("openai", "gcp_service_account", "chat", API_KEY, {"gcp_credentials_json": "{...}"}, False),
        ("openai", "azure_ad", "chat", API_KEY, {"azure_auth_method": "managed_identity"}, False),
        # A routing-group row: its members carry the credentials.
        ("openai", "api_key", "routing", None, None, None),
    ],
)
def test_the_rule(provider, auth_type, mode, api_key, config, expected):
    assert pc.credential_configured(
        provider=provider, auth_type=auth_type, mode=mode, api_key=api_key, config=config,
        unreadable=False,
    ) is expected


@pytest.mark.parametrize(("provider", "auth_type"), [("openai", "api_key"), ("ollama", "none"),
                                                      ("bedrock", "aws_iam")])
def test_an_unreadable_stored_value_is_no_credential_on_any_row(provider, auth_type):
    assert pc.credential_configured(
        provider=provider, auth_type=auth_type, mode="chat", api_key=API_KEY, config=BEDROCK_KEYS,
        unreadable=True,
    ) is False

# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A Google Cloud Speech-to-Text model (provider `google`, `google_cloud`;
mode `audio_transcription`) as the control plane saves it.

The gateway transcribes short audio (about a minute, 10 MB) synchronously,
with the model's API key or its Google service account. Longer audio is
recognised from Cloud Storage: the gateway uploads it to the model's staging
bucket (`gcs_staging_bucket` of `provider_config`), which takes the service
account only (`auth_type: gcp_service_account`, the `gcp_credentials_json`
of `provider_config`). Every other route refuses a Google row that
authenticates with a service account (`provider_auth_unsupported`):
`audio_transcribe.rs` and `providers::dispatch_refusal` of the gateway.

So the control plane:

* stores the service-account key encrypted, and says only whether one is
  stored (`provider_config_keys`);
* refuses a key the gateway could not make a token of, and a config key the
  gateway does not read for such a row;
* refuses an enabled row that authenticates with a service account and has
  none, and a service account on a Google row that is no transcription row;
* refuses a staging bucket that is not a Cloud Storage bucket name: the name
  becomes part of the upload URL.
"""

from __future__ import annotations

import json
import os

import pytest

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.api.v1.endpoints.admin.llm_models import create_llm_models_router
from app.core.logging_system import BrutorLogger
from app.database.models.llm_model import LLModel
from app.database.models.llm_provider import LlmProvider
from app.services.llm import provider_config as pc
from app.services.llm.model.llm_models_manager import LLModelsManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.test_cloud_model_save_rules import PEM, Cipher, _account

SA = _account()
API_KEY = "AIza-google-stt-api-key-SENTINEL"


@pytest.fixture()
def h():
    cipher = Cipher()
    log = BrutorLogger("google-stt-save")
    manager = LLModelsManager(logger=log, encryption_service=cipher)
    harness = build_admin_harness(
        [create_llm_models_router(manager, log, encryption_service=cipher)], logger_name="google-stt-save"
    )

    def fn(s):
        for key in ("google", "google_cloud", "openai"):
            s.add(LlmProvider(id=f"prov-{key}", tenant_id="t1", key=key, display_name=key))

    harness.seed(fn)
    harness.cipher = cipher
    yield harness
    harness.close()


def _create(h, provider="google", **over):
    body = {
        "name": f"stt-{provider}",
        "provider_id": f"prov-{provider}",
        "model_name": "latest_long",
        "mode": "audio_transcription",
        "enabled": True,
        "auth_type": "gcp_service_account",
        "provider_config": {"gcp_credentials_json": SA},
    }
    body.update(over)
    return h.client.post("/v1/admin/llms", json=body, headers=h.headers())


def _patch(h, model_id, **body):
    return h.client.patch(f"/v1/admin/llms/{model_id}", json=body, headers=h.headers())


def _row(h, model_id):
    with h.Factory() as s:
        row = s.get(LLModel, model_id)
        return row.provider_config, row.model_metadata, row.enabled


def _count(h):
    with h.Factory() as s:
        return s.query(LLModel).count()


def _refused(r, *words):
    assert r.status_code == 422, r.text
    text = r.text
    for word in words:
        assert word in text, text
    assert PEM[40:80] not in text and API_KEY not in text
    return text


# --- the service account ------------------------------------------------------


@pytest.mark.parametrize("provider", ["google", "google_cloud"])
def test_a_transcription_row_with_its_service_account_is_saved_encrypted(h, provider):
    r = _create(h, provider)
    assert r.status_code == 201, r.text
    mid = r.json()["model"]["id"]
    stored, _, _ = _row(h, mid)
    assert stored.startswith("enc:") and PEM[40:80] not in stored
    assert json.loads(h.cipher.decrypt(stored)) == {"gcp_credentials_json": SA}


def test_the_responses_say_a_key_is_stored_and_never_show_it(h):
    r = _create(h)
    mid = r.json()["model"]["id"]
    answers = [
        r,
        h.client.get(f"/v1/admin/llms/{mid}", headers=h.headers()),
        _patch(h, mid, description="d"),
        h.client.get("/v1/admin/llms", headers=h.headers()),
    ]
    for answer in answers:
        assert answer.status_code in (200, 201), answer.text
        assert PEM[40:80] not in answer.text and "private_key" not in answer.text
        assert "gateway@acme-prod" not in answer.text
    for answer in answers[:3]:
        model = answer.json()["model"]
        assert model["auth_type"] == "gcp_service_account"
        assert model["provider_config_keys"]["gcp_credentials_json"] is True
        assert model["credential_configured"] is True
        assert model["gcp_project_id"] is None and model["gcp_location"] is None


def test_a_replaced_key_is_merged_into_what_is_stored(h):
    mid = _create(h).json()["model"]["id"]
    other = _account(client_email="other@acme-prod.iam.gserviceaccount.com")
    r = _patch(h, mid, provider_config={"gcp_credentials_json": other})
    assert r.status_code == 200, r.text
    assert json.loads(h.cipher.decrypt(_row(h, mid)[0])) == {"gcp_credentials_json": other}


@pytest.mark.parametrize(
    "config, why",
    [
        ({"gcp_credentials_json": "not json"}, "not JSON"),
        ({"gcp_credentials_json": "[1]"}, "not a JSON object"),
        ({"gcp_credentials_json": "{}"}, "private_key"),
        ({"gcp_credentials_json": ""}, "gcp_credentials_json"),
        ({"gcp_credentials_json": _account(token_uri="file:///etc/token")}, "token_uri"),
        ({"gcp_credentials_json": _account(private_key="not a key")}, "private_key"),
        # The gateway reads nothing else of a Speech-to-Text row's config.
        ({"gcp_credentials_json": SA, "gcp_project_id": "acme-prod"}, "'gcp_project_id'"),
        ({"gcp_credentials_json": SA, "gcp_location": "europe-west4"}, "'gcp_location'"),
        ({"gcp_credentials_json": SA, "aws_region": "eu-west-1"}, "'aws_region'"),
    ],
)
@pytest.mark.parametrize("provider", ["google", "google_cloud"])
def test_a_config_the_gateway_could_not_use_is_refused(h, provider, config, why):
    _refused(_create(h, provider, provider_config=config), "provider_config", why)
    assert _count(h) == 0


def test_the_merged_config_is_what_is_validated(h):
    mid = _create(h).json()["model"]["id"]
    _refused(_patch(h, mid, provider_config={"gcp_location": "eu"}), "'gcp_location'")
    _refused(_patch(h, mid, provider_config={"gcp_credentials_json": "{}"}), "private_key")
    assert json.loads(h.cipher.decrypt(_row(h, mid)[0])) == {"gcp_credentials_json": SA}


@pytest.mark.parametrize("config", [None, {}])
def test_an_enabled_row_that_authenticates_with_a_service_account_needs_one(h, config):
    _refused(_create(h, provider_config=config), "gcp_credentials_json", "provider_credential_missing")
    assert _count(h) == 0


def test_a_disabled_one_is_saved_without_and_is_enabled_with_its_key(h):
    r = _create(h, provider_config=None, enabled=False)
    assert r.status_code == 201, r.text
    mid = r.json()["model"]["id"]
    assert r.json()["model"]["credential_configured"] is False
    _refused(_patch(h, mid, enabled=True), "gcp_credentials_json")
    r = _patch(h, mid, enabled=True, provider_config={"gcp_credentials_json": SA})
    assert r.status_code == 200, r.text
    assert _row(h, mid)[2] is True


def test_an_enabled_row_does_not_lose_its_key(h):
    mid = _create(h).json()["model"]["id"]
    _refused(_patch(h, mid, provider_config={"gcp_credentials_json": None}), "gcp_credentials_json")
    _refused(_patch(h, mid, provider_config=None), "gcp_credentials_json")


@pytest.mark.parametrize("mode", ["chat", "embedding", "audio_speech"])
def test_a_service_account_on_a_google_row_that_is_no_transcription_row_is_refused(h, mode):
    # The gateway authenticates a Google row with a service account on the
    # transcription route only, and refuses it everywhere else.
    # (An address of its own, so that the row has a destination.)
    r = _create(h, mode=mode, model_name="gemini-2.5-pro", api_url="https://speech.example.test",
                api_url_auto_discovered=False)
    _refused(r, "gcp_service_account", "provider_auth_unsupported")
    assert _count(h) == 0


def test_a_transcription_row_cannot_be_moved_to_another_mode_with_its_service_account(h):
    mid = _create(h).json()["model"]["id"]
    _refused(_patch(h, mid, mode="chat", api_url="https://speech.example.test", api_url_auto_discovered=False),
             "provider_auth_unsupported")
    # With an API key it may be.
    r = _patch(h, mid, mode="chat", api_url="https://speech.example.test", api_url_auto_discovered=False,
               auth_type="api_key", api_key=API_KEY)
    assert r.status_code == 200, r.text


def test_the_api_key_path_stays_valid_for_short_audio(h):
    r = _create(h, auth_type="api_key", provider_config=None, api_key=API_KEY)
    assert r.status_code == 201, r.text
    model = r.json()["model"]
    assert model["credential_configured"] is True
    assert model["provider_config_keys"]["gcp_credentials_json"] is False
    assert API_KEY not in r.text


# --- the staging bucket -------------------------------------------------------

GOOD_BUCKETS = [
    "brutor-stt-staging",
    "abc",
    "a" * 63,
    "my_bucket.example.com",
    "0-bucket-9",
]

BAD_BUCKETS = [
    "ab",                     # under 3
    "a" * 64,                 # a name without dots: at most 63
    "Brutor-Staging",         # upper case
    "-bucket",                # starts with a dash
    "bucket-",                # ends with a dash
    "_bucket",
    "bucket.",
    "my..bucket",             # an empty component
    ("a" * 64) + ".example",  # a component over 63
    ".".join(["a" * 63] * 4),  # over 222
    "192.168.5.4",            # an IP address
    "goog-staging",           # "goog" prefix
    "my-google-bucket",       # contains "google"
    "my-g00gle-bucket",       # a close misspelling
    "bucket/o/other",         # a path: the name is part of the upload URL
    "bucket?x=1",
    "bucket%2Fx",
    " bucket ",
    "",
    "bück",
]


def _config(h, model_id):
    stored, _, _ = _row(h, model_id)
    return json.loads(h.cipher.decrypt(stored)) if stored else None


@pytest.mark.parametrize("bucket", GOOD_BUCKETS)
def test_a_staging_bucket_name_is_saved_in_the_provider_config(h, bucket):
    r = _create(h, provider_config={"gcp_credentials_json": SA, "gcs_staging_bucket": bucket})
    assert r.status_code == 201, r.text
    mid = r.json()["model"]["id"]
    assert _config(h, mid) == {"gcp_credentials_json": SA, "gcs_staging_bucket": bucket}
    assert r.json()["model"]["gcs_staging_bucket"] == bucket


@pytest.mark.parametrize("bucket", BAD_BUCKETS)
def test_a_staging_bucket_that_is_no_bucket_name_is_refused_on_create(h, bucket):
    _refused(_create(h, provider_config={"gcp_credentials_json": SA, "gcs_staging_bucket": bucket}),
             "gcs_staging_bucket")
    assert _count(h) == 0


@pytest.mark.parametrize("bucket", ["Bad", "bucket/o/x", 7, ["b"]])
def test_a_staging_bucket_that_is_no_bucket_name_is_refused_on_update(h, bucket):
    mid = _create(h, provider_config={"gcp_credentials_json": SA, "gcs_staging_bucket": "good-bucket"}).json()["model"]["id"]
    _refused(_patch(h, mid, provider_config={"gcs_staging_bucket": bucket}), "gcs_staging_bucket")
    assert _config(h, mid) == {"gcp_credentials_json": SA, "gcs_staging_bucket": "good-bucket"}


def test_a_staging_bucket_is_refused_on_a_row_that_stages_no_audio(h):
    r = _create(h, "openai", mode="chat", auth_type="api_key", provider_config={"gcs_staging_bucket": "brutor-stt"},
                api_key="sk-x", model_name="gpt-5")
    _refused(r, "gcs_staging_bucket", "Speech-to-Text")


def test_the_operator_metadata_is_never_the_staging_bucket(h):
    # The metadata is the operator's own: the gateway never reads it, so a
    # bucket written there is no bucket of the model.
    r = _create(h, model_metadata={"gcs_staging_bucket": "brutor-stt"})
    assert r.status_code == 201, r.text
    assert r.json()["model"]["gcs_staging_bucket"] is None


def test_a_staging_bucket_works_with_the_api_key_too(h):
    # Long audio then still needs the service account; the gateway says so.
    r = _create(h, auth_type="api_key", provider_config={"gcs_staging_bucket": "brutor-stt"}, api_key=API_KEY)
    assert r.status_code == 201, r.text


# --- the rules -----------------------------------------------------------------


@pytest.mark.parametrize("bucket", GOOD_BUCKETS)
def test_good_bucket_names(bucket):
    assert pc.gcs_bucket_problem(bucket) is None


@pytest.mark.parametrize("bucket", BAD_BUCKETS)
def test_bad_bucket_names(bucket):
    problem = pc.gcs_bucket_problem(bucket)
    assert problem and "gcs_staging_bucket" in problem


@pytest.mark.parametrize(
    "provider, auth_type, mode, api_key, config, expected",
    [
        ("google", "gcp_service_account", "audio_transcription", None, {"gcp_credentials_json": "{...}"}, True),
        ("google_cloud", "gcp_service_account", "audio_transcription", None, {"gcp_credentials_json": "{...}"}, True),
        ("google-cloud", "gcp_service_account", "audio_transcription", None, {"gcp_credentials_json": "{...}"}, True),
        ("google", "gcp_service_account", "audio_transcription", API_KEY, None, False),
        ("google", "gcp_service_account", "chat", None, {"gcp_credentials_json": "{...}"}, False),
        ("google", "api_key", "audio_transcription", API_KEY, None, True),
        ("google", "api_key", "audio_transcription", None, {"gcp_credentials_json": "{...}"}, False),
    ],
)
def test_credential_configured(provider, auth_type, mode, api_key, config, expected):
    assert pc.credential_configured(
        provider=provider, auth_type=auth_type, mode=mode, api_key=api_key, config=config, unreadable=False,
    ) is expected


def test_the_google_providers_are_the_gateways():
    from tests.core_repo import core_source

    source = core_source("services", "providers.rs").read_text()
    assert '"google" | "google_cloud" | "google-cloud"' in source
    assert set(pc.GOOGLE_STT_PROVIDERS) == {"google", "google_cloud", "google-cloud"}

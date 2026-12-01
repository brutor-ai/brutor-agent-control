# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's `provider_config`: the cloud credential of the row.

One JSON object, stored encrypted. The gateway decrypts it into
`ProviderCredentials` (`brutor-gateway-core/src/services/cloud_auth.rs`) and
authenticates with it: SigV4 for Amazon Bedrock, the Google access token for
Vertex AI and for Google Cloud Speech-to-Text (`auth_type =
gcp_service_account` on a `google` transcription row, which needs it for
long audio staged in Cloud Storage), the Microsoft Entra ID token for Azure
OpenAI and Azure AI Foundry (`auth_type = azure_ad`), and the S3 / Cloud
Storage locations of a Bedrock or Vertex AI batch job.

* `merge`: an update is a patch of the stored object. A key present
  replaces, a key sent as `null` removes, a key absent is kept. (An update
  used to replace the whole value: changing the region dropped the secret.)
* `problem`: why the gateway could not use a config, for Amazon Bedrock
  and Vertex AI: a key it does not read, a region, location or project that
  is not a name (`cloud_hosts`), half of an AWS credential, a service
  account the gateway could not make a token of (`vertex::ServiceAccount::parse`).
* `enabled_row_problem`: what an enabled cloud row must have besides: its
  credential, its region (Bedrock), its project and location (Vertex AI).
* `api_key_problem`: a cloud row carries no `api_key`.
* `public_view`: what a response may say: the region, the project, the
  location, and for each secret key whether one is stored. Never a value
  of a secret key.

The names and the region rule are the gateway's;
`tests/test_model_provider_config.py` reads its source and fails when they
differ.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse
from typing import Any, Dict, Mapping, Optional

# `ProviderCredentials`: every key the gateway reads from the object.
AWS_BATCH_KEYS = (
    "aws_batch_role_arn",
    "aws_batch_input_s3_uri",
    "aws_batch_output_s3_uri",
    "aws_batch_output_kms_key_id",
)
AWS_KEYS = ("aws_access_key_id", "aws_secret_access_key", "aws_region", "aws_session_token", *AWS_BATCH_KEYS)
AZURE_KEYS = (
    "azure_auth_method",
    "azure_client_id",
    "azure_client_secret",
    "azure_client_certificate",
    "azure_tenant_id",
    "azure_authority_host",
    "azure_scope",
)
GCP_BATCH_KEYS = ("gcp_batch_input_gcs_uri", "gcp_batch_output_gcs_uri")
GCP_KEYS = ("gcp_project_id", "gcp_location", "gcp_credentials_json", *GCP_BATCH_KEYS)
KNOWN_KEYS = (*AWS_KEYS, *AZURE_KEYS, *GCP_KEYS)

# Microsoft Entra ID (`services::azure_entra` of the gateway).
AZURE_SECRET_KEYS = ("azure_client_secret", "azure_client_certificate")
AZURE_METHODS = ("client_secret", "client_certificate", "managed_identity", "workload_identity")
AZURE_AUTHORITY_HOSTS = ("login.microsoftonline.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn")
AZURE_PROVIDERS = frozenset({"azure", "azure_ai"})

# The AWS keys whose values are secret: reported as stored or not.
AWS_SECRET_KEYS = ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")
AWS_REGION_KEY = "aws_region"

# The GCP keys whose values are secret: reported as stored or not.
GCP_SECRET_KEYS = ("gcp_credentials_json",)
GCP_PROJECT = "gcp_project_id"
GCP_LOCATION = "gcp_location"
GCP_CREDENTIALS = "gcp_credentials_json"
# The gateway's `ServiceAccountKey` (anthropic_adapter/backend/vertex.rs):
# the fields a service account must have, all strings.
SERVICE_ACCOUNT_FIELDS = ("private_key", "client_email", "token_uri")

# The providers whose config is validated: the gateway authenticates their
# requests with it, or refuses the row.
BEDROCK_PROVIDERS = frozenset({"bedrock", "bedrock_converse"})
VERTEX_PROVIDERS = frozenset({"vertex_ai", "vertex"})
CLOUD_PROVIDERS = BEDROCK_PROVIDERS | VERTEX_PROVIDERS
# Google Cloud Speech-to-Text (`providers::google_stt_service_account` of the
# gateway): a transcription row of these providers may authenticate with its
# own service account instead of an API key. It is the only Google key the
# gateway reads of such a row.
GOOGLE_STT_PROVIDERS = frozenset({"google", "google_cloud", "google-cloud"})
GOOGLE_STT_KEYS = (GCP_CREDENTIALS,)
GOOGLE_STT_MODE = "audio_transcription"
GCP_SERVICE_ACCOUNT = "gcp_service_account"
# Where the gateway stages long audio for Google Speech-to-Text
# (`model_metadata.gcs_staging_bucket`, `audio_transcribe.rs`).
GCS_STAGING_BUCKET = "gcs_staging_bucket"


def is_host_label(name: str) -> bool:
    """`cloud_hosts::is_host_label`: 1 to 32 of `a-z 0-9 -`, not starting or
    ending with `-`. Every AWS region and Google Cloud location is one."""
    return (
        1 <= len(name) <= 32
        and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name)
        and not name.startswith("-")
        and not name.endswith("-")
    )


def is_gcp_project(project: str) -> bool:
    """`cloud_hosts::gcp_project`: 1 to 63 of `a-z 0-9 - . :`, starting with
    a letter or digit, without `..`."""
    return (
        1 <= len(project) <= 63
        and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-.:" for c in project)
        and project[0] in "abcdefghijklmnopqrstuvwxyz0123456789"
        and ".." not in project
    )


def service_account_problem(document: Any) -> Optional[str]:
    """Why `document` is not a service account the gateway can obtain a
    token for (`vertex::ServiceAccount::parse`): JSON, an object with
    `private_key`, `client_email` and `token_uri` as strings, `token_uri` an
    http(s) URL with a host (the gateway posts the signed assertion there,
    through its outbound policy), the private key a PEM `PRIVATE KEY`
    (PKCS#8) holding an RSA key of 2048 to 8192 bits. Nothing else is
    checked, as there. Never quotes a value."""
    what = "provider_config: gcp_credentials_json"
    if not isinstance(document, str) or not document.strip():
        return f"{what} must be a non-empty string: the service-account key file, as JSON."
    try:
        account = json.loads(document)
    except ValueError:
        return f"{what} is not JSON. Paste the service-account key file as it was downloaded."
    if not isinstance(account, dict):
        return f"{what} is not a JSON object. Paste the service-account key file as it was downloaded."
    for field in SERVICE_ACCOUNT_FIELDS:
        if not isinstance(account.get(field), str):
            return (
                f"{what} has no {field}. A service-account key file has "
                f"{', '.join(SERVICE_ACCOUNT_FIELDS)}; the gateway cannot authenticate without them "
                "(provider_credential_missing)."
            )
    token_uri = urlparse(account["token_uri"].strip())
    if token_uri.scheme not in ("http", "https") or not token_uri.hostname:
        return (
            f"{what}: token_uri is not an http(s) URL with a host, so the gateway cannot ask it for a "
            "token (provider_credential_missing)."
        )
    if account.get("project_id") is not None and not isinstance(account["project_id"], str):
        return f"{what}: project_id must be a string."
    if not _is_rsa_pkcs8_pem(account["private_key"]):
        return (
            f"{what}: private_key is not a PEM-encoded PKCS#8 RSA private key "
            "(-----BEGIN PRIVATE KEY-----) of 2048 to 8192 bits, so the gateway cannot sign with it "
            "(provider_credential_missing)."
        )
    return None


def _is_rsa_pkcs8_pem(pem: str) -> bool:
    """True for a PEM `PRIVATE KEY` section that is a PKCS#8 RSA key of 2048
    to 8192 bits: what the gateway signs its assertion with (an RS256 JWT).
     Read from the DER itself, with nothing but
    the standard library: the algorithm and the size of the modulus."""
    import base64
    import binascii

    begin, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    start = pem.find(begin)
    stop = pem.find(end, start)
    if start < 0 or stop < 0:
        return False
    try:
        der = base64.b64decode("".join(pem[start + len(begin): stop].split()), validate=True)
        # PrivateKeyInfo ::= SEQUENCE { version, algorithm, privateKey OCTET STRING }
        info = _der_children(_der_value(der, 0x30))
        algorithm = _der_children(info[1][1])
        if info[0] != (0x02, b"\x00") or algorithm[0] != (0x06, _RSA_ENCRYPTION_OID) or info[2][0] != 0x04:
            return False
        # RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, ... }
        key = _der_children(_der_value(info[2][1], 0x30))
        if len(key) < 9 or any(tag != 0x02 for tag, _ in key[:9]):
            return False
        bits = int.from_bytes(key[1][1], "big").bit_length()
    except (ValueError, IndexError, binascii.Error):
        return False
    return 2048 <= bits <= 8192


# 1.2.840.113549.1.1.1 (rsaEncryption), DER-encoded.
_RSA_ENCRYPTION_OID = bytes.fromhex("2a864886f70d010101")


def _der_element(data: bytes, offset: int) -> tuple:
    """(tag, value, next offset) of the DER element at `offset`."""
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("DER length")
        length = int.from_bytes(data[offset: offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("DER element runs past the end")
    return tag, data[offset: offset + length], offset + length


def _der_value(data: bytes, tag: int) -> bytes:
    """The value of `data`, which is one DER element of `tag` and nothing
    after it."""
    found, value, end = _der_element(data, 0)
    if found != tag or end != len(data):
        raise ValueError("DER tag")
    return value


def _der_children(data: bytes) -> list:
    """The (tag, value) elements `data` is made of."""
    children, offset = [], 0
    while offset < len(data):
        tag, value, offset = _der_element(data, offset)
        children.append((tag, value))
    return children


def _is_guid(value: str) -> bool:
    groups = value.split("-")
    return len(groups) == 5 and all(
        len(g) == n and all(c in "0123456789abcdefABCDEF" for c in g) for g, n in zip(groups, (8, 4, 4, 4, 12))
    )


def _is_tenant(value: str) -> bool:
    """`azure_entra::is_tenant`: a GUID or a domain name."""
    return (
        1 <= len(value) <= 253
        and all(c.isascii() and (c.isalnum() or c in "-.") for c in value)
        and value[0] not in "-."
        and value[-1] not in "-."
    )


def _is_scope(value: str) -> bool:
    """`azure_entra::is_scope`: `https://<host>[/<path>]/.default`."""
    from urllib.parse import urlsplit

    if not value.endswith("/.default"):
        return False
    u = urlsplit(value[: -len("/.default")])
    return u.scheme == "https" and bool(u.hostname) and not u.query and not u.fragment and not u.username


def _azure_problem(config: Mapping[str, Any]) -> Optional[str]:
    """`azure_entra::config` of the gateway, for what can be decided here: the
    keys, their shapes, and what each sign-in method needs. The operator's
    grant of the gateway's own identity (BRUTOR_AZURE_AMBIENT_IDENTITY_TENANTS)
    is the gateway's to check."""
    wrong = _key_problems(config, AZURE_KEYS, "an Azure")
    if wrong:
        return wrong
    method = config.get("azure_auth_method")
    if method is None:
        if any(key in config for key in AZURE_KEYS):
            return (
                "provider_config: azure_auth_method is missing. It says how the gateway signs in to "
                f"Microsoft Entra ID: {', '.join(AZURE_METHODS)}."
            )
        return None
    if method not in AZURE_METHODS:
        return f"provider_config: azure_auth_method must be one of {', '.join(AZURE_METHODS)}."
    tenant, client = config.get("azure_tenant_id"), config.get("azure_client_id")
    if tenant is not None and not _is_tenant(tenant.strip()):
        return "provider_config: azure_tenant_id is not a tenant id (a GUID) or a domain name."
    if client is not None and not _is_guid(client.strip()):
        return "provider_config: azure_client_id is not an application (client) id: a GUID."
    host = config.get("azure_authority_host")
    if host is not None and host.strip() not in AZURE_AUTHORITY_HOSTS:
        return f"provider_config: azure_authority_host must be one of {', '.join(AZURE_AUTHORITY_HOSTS)}."
    scope = config.get("azure_scope")
    if scope is not None and not _is_scope(scope.strip()):
        return "provider_config: azure_scope is not a scope of the form https://<resource>/.default."
    has_secret, has_cert = "azure_client_secret" in config, "azure_client_certificate" in config
    if method in ("client_secret", "client_certificate"):
        for key, what in (("azure_tenant_id", "Entra tenant"), ("azure_client_id", "application")):
            if key not in config:
                return f"provider_config: {method} needs the {what} ({key})."
    if method == "client_secret":
        if has_cert:
            return "provider_config: client_secret signs in with azure_client_secret; remove azure_client_certificate."
        if not has_secret:
            return "provider_config: client_secret needs the application's client secret (azure_client_secret)."
    if method == "client_certificate":
        if has_secret:
            return "provider_config: client_certificate signs in with azure_client_certificate; remove azure_client_secret."
        if not has_cert:
            return (
                "provider_config: client_certificate needs the application's certificate and private key "
                "(azure_client_certificate, PEM)."
            )
        pem = config["azure_client_certificate"]
        begin = "-----BEGIN "
        if f"{begin}CERTIFICATE-----" not in pem or not any(
            f"{begin}{label}-----" in pem for label in ("PRIVATE KEY", "RSA PRIVATE KEY")
        ):
            return (
                "provider_config: azure_client_certificate must hold the PEM certificate (a CERTIFICATE "
                "section) and its RSA private key (a PRIVATE KEY or RSA PRIVATE KEY section)."
            )
    if method in ("managed_identity", "workload_identity") and (has_secret or has_cert):
        return f"provider_config: {method} signs in as the gateway's own identity and takes no secret or certificate."
    if method == "managed_identity" and tenant is not None:
        return "provider_config: managed_identity takes no azure_tenant_id (the identity's own tenant is used)."
    return None


def _location_problem(config: Mapping[str, Any], key: str, scheme: str) -> Optional[str]:
    """`cloud_batch::ObjectLocation::parse` of the gateway."""
    import re

    value = config.get(key)
    if value is None:
        return None
    match = re.fullmatch(rf"{scheme}://([a-z0-9][a-z0-9.\-_]{{2,62}})(/.*)?", value.strip())
    prefix = (match.group(2) or "").strip("/") if match else ""
    if (
        not match
        or len(prefix) > 512
        or any(seg in ("..", ".") for seg in prefix.split("/"))
        or any(c in prefix for c in "\\?#")
    ):
        return f"provider_config: {key} is not a location of the form {scheme}://bucket/prefix."
    return None


def merge(stored: Optional[Mapping[str, Any]], patch: Mapping[str, Any]) -> Dict[str, Any]:
    """`stored` with `patch` applied: present replaces, `None` removes,
    absent is kept."""
    merged = dict(stored or {})
    for key, value in patch.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    return merged


def _key_problems(config: Mapping[str, Any], keys: tuple, cloud: str) -> Optional[str]:
    unknown = sorted(key for key in config if key not in keys)
    if unknown:
        return (
            f"provider_config: {', '.join(repr(k) for k in unknown)} "
            f"{'is' if len(unknown) == 1 else 'are'} not read by the gateway for {cloud} model. "
            f"The keys are {', '.join(keys)}."
        )
    for key in keys:
        if key in config and (not isinstance(config[key], str) or not config[key].strip()):
            return f"provider_config: {key} must be a non-empty string."
    return None


def problem(provider: Optional[str], config: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Why `config` cannot be the credential of a row of `provider`; `None`
    for one the gateway can use, for no config and for a provider whose
    config is not validated here. What a row that is enabled must have
    besides is `enabled_row_problem`. Never quotes a value."""
    if not config:
        return None
    if provider in VERTEX_PROVIDERS:
        return _vertex_problem(config)
    if provider in AZURE_PROVIDERS:
        return _azure_problem(config)
    if provider in GOOGLE_STT_PROVIDERS:
        wrong = _key_problems(config, GOOGLE_STT_KEYS, "a Google Cloud Speech-to-Text")
        if wrong:
            return wrong
        return service_account_problem(config[GCP_CREDENTIALS]) if GCP_CREDENTIALS in config else None
    if provider not in BEDROCK_PROVIDERS:
        return None
    wrong = _key_problems(config, AWS_KEYS, "an Amazon Bedrock")
    if wrong:
        return wrong
    if AWS_REGION_KEY in config and not is_host_label(config[AWS_REGION_KEY]):
        return (
            "provider_config: aws_region is not an AWS region name (lower-case letters, digits and '-', "
            "such as eu-west-1). The gateway would refuse every request for the model "
            "(provider_endpoint_invalid)."
        )
    for key in ("aws_batch_input_s3_uri", "aws_batch_output_s3_uri"):
        located = _location_problem(config, key, "s3")
        if located:
            return located
    role = config.get("aws_batch_role_arn")
    if role is not None and not _is_role_arn(role.strip()):
        return "provider_config: aws_batch_role_arn is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)."
    has_id, has_secret = "aws_access_key_id" in config, "aws_secret_access_key" in config
    if has_id != has_secret:
        missing = "aws_secret_access_key" if has_id else "aws_access_key_id"
        return (
            f"provider_config: {missing} is missing. The gateway signs with the access key id and the "
            "secret access key together, and refuses a model that has one without the other "
            "(provider_credential_missing)."
        )
    return None


def _is_role_arn(arn: str) -> bool:
    """`cloud_batch::is_role_arn` of the gateway."""
    parts = arn.split(":", 5)
    if len(parts) != 6:
        return False
    head, partition, service, region, account, resource = parts
    return (
        head == "arn"
        and partition.startswith("aws")
        and service == "iam"
        and region == ""
        and len(account) == 12
        and account.isdigit()
        and resource.startswith("role/")
        and 5 < len(resource) <= 512
        and all(c.isascii() and (c.isalnum() or c in "+=,.@_-/") for c in resource)
    )


def _vertex_problem(config: Mapping[str, Any]) -> Optional[str]:
    wrong = _key_problems(config, GCP_KEYS, "a Vertex AI")
    if wrong:
        return wrong
    for key in GCP_BATCH_KEYS:
        located = _location_problem(config, key, "gs")
        if located:
            return located
    if GCP_LOCATION in config and not is_host_label(config[GCP_LOCATION]):
        return (
            "provider_config: gcp_location is not a Google Cloud location name (lower-case letters, digits "
            "and '-', such as europe-west4). The gateway would refuse every request for the model "
            "(provider_endpoint_invalid)."
        )
    if GCP_PROJECT in config and not is_gcp_project(config[GCP_PROJECT].strip()):
        return (
            "provider_config: gcp_project_id is not a Google Cloud project id (lower-case letters, digits, "
            "'-', '.' and ':', starting with a letter or digit). The gateway would refuse every request "
            "for the model (provider_endpoint_invalid)."
        )
    if GCP_CREDENTIALS in config:
        return service_account_problem(config[GCP_CREDENTIALS])
    return None


def gcs_bucket_problem(bucket: Any) -> Optional[str]:
    """Why `bucket` is not a Cloud Storage bucket name the gateway may stage
    audio in (`audio_transcribe::is_gcs_bucket_name` of the gateway; Google's
    bucket naming rules): 3 to 63 of `a-z 0-9 - _ .`, starting and ending
    with a letter or digit; a name with dots at most 222, each dot-separated
    part 1 to 63; not an IP address; not starting with `goog`; not containing
    `google` or `g00gle`. The name becomes part of the upload URL, so nothing
    else is let through. Never quotes the value."""
    what = f"model_metadata.{GCS_STAGING_BUCKET}"
    if not isinstance(bucket, str):
        return f"{what} must be a string: the name of a Cloud Storage bucket. Remove the key to have none."
    if not is_gcs_bucket_name(bucket):
        return (
            f"{what} is not a Cloud Storage bucket name: 3 to 63 lower-case letters, digits, '-', '_' "
            "and '.' (up to 222 with dots, each part at most 63), starting and ending with a letter or "
            "digit; not an IP address, not starting with 'goog' and not containing 'google'. Give the "
            "bare name (my-stt-staging), not a gs:// URL or a path."
        )
    return None


def is_gcs_bucket_name(name: str) -> bool:
    """`audio_transcribe::is_gcs_bucket_name` of the gateway."""
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_."
    edge = "abcdefghijklmnopqrstuvwxyz0123456789"
    if not 3 <= len(name) <= 222 or any(c not in allowed for c in name):
        return False
    if name[0] not in edge or name[-1] not in edge:
        return False
    parts = name.split(".")
    if len(parts) == 1 and len(name) > 63:
        return False
    if any(not 1 <= len(part) <= 63 for part in parts):
        return False
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return False
    return not (name.startswith("goog") or "google" in name or "g00gle" in name)


def metadata_problem(model_metadata: Any) -> Optional[str]:
    """Why `model_metadata` holds what the gateway could not use: a staging
    bucket that is no bucket name. Checked on every row: only a Google
    Speech-to-Text row reads it, and a value that is no name is refused
    wherever it is."""
    if isinstance(model_metadata, dict) and GCS_STAGING_BUCKET in model_metadata:
        return gcs_bucket_problem(model_metadata[GCS_STAGING_BUCKET])
    return None


def is_google_stt_service_account(provider: Optional[str], auth_type: Optional[str], mode: Optional[str]) -> bool:
    """`providers::google_stt_service_account` of the gateway: a Google
    transcription row that authenticates with its own service account."""
    return provider in GOOGLE_STT_PROVIDERS and auth_type == GCP_SERVICE_ACCOUNT and mode == GOOGLE_STT_MODE


def auth_type_problem(provider: Optional[str], auth_type: Optional[str], mode: Optional[str]) -> Optional[str]:
    """Why the gateway would refuse every request of a Google row for its
    `auth_type`: a service account on a row that is no transcription row
    (`provider_auth_unsupported`). `None` for every other row."""
    if provider in GOOGLE_STT_PROVIDERS and auth_type == GCP_SERVICE_ACCOUNT and mode != GOOGLE_STT_MODE:
        return (
            "auth_type: a Google model authenticates with a Google service account (gcp_service_account) "
            "for Speech-to-Text only (mode audio_transcription). On any other route the gateway would "
            "refuse every request for it (provider_auth_unsupported). Use an API key, or Vertex AI for "
            "the model with a service account."
        )
    return None


def api_key_problem(provider: Optional[str], api_key: Any) -> Optional[str]:
    """Why a row of `provider` cannot carry `api_key`: the gateway reads no
    `api_key` of an Amazon Bedrock or Vertex AI row (
    `ACCESS_KEY_ID:SECRET_ACCESS_KEY` and the base64 service account in it
    went out in an API-key header), so one stored there is a credential
    kept for nothing. `None` for every other row and for no key."""
    if provider not in CLOUD_PROVIDERS or not (isinstance(api_key, str) and api_key.strip()):
        return None
    if provider in VERTEX_PROVIDERS:
        return (
            "api_key: a Vertex AI model has no API key. The gateway authenticates it with the model's own "
            "service account and reads its api_key nowhere: put the service-account key file in "
            "provider_config.gcp_credentials_json and send no api_key (null clears a stored one)."
        )
    return (
        "api_key: an Amazon Bedrock model has no API key. The gateway signs its requests with the model's "
        "own AWS credential and reads its api_key nowhere: put the credential in provider_config "
        "(aws_access_key_id, aws_secret_access_key) and send no api_key (null clears a stored one)."
    )


def enabled_row_problem(
    provider: Optional[str],
    model_name: Optional[str],
    api_url: Optional[str],
    config: Optional[Mapping[str, Any]],
    model_metadata: Any = None,
    *,
    auth_type: Optional[str] = None,
    mode: Optional[str] = None,
) -> Optional[str]:
    """Why the gateway would refuse every request for an ENABLED cloud row
    with this config (`BedrockBackend::row_problem`,
    `bedrock_runtime::row_problem`, `VertexBackend::row_problem`): no
    credential of its own (501 `provider_credential_missing`), or, on Vertex
    AI, no project or a location that is not one (501
    `provider_endpoint_invalid`). `None` for a row it can authenticate and
    for a row of another provider. A row that is switched off is never
    dispatched and may be saved without (the catalog and the seed hold such
    rows until somebody gives them a credential)."""
    config = config or {}
    metadata = model_metadata if isinstance(model_metadata, dict) else {}
    if is_google_stt_service_account(provider, auth_type, mode):
        if not config.get(GCP_CREDENTIALS):
            return (
                "provider_config: an enabled Google Cloud Speech-to-Text model that authenticates with a "
                "Google service account (auth_type gcp_service_account) needs it (gcp_credentials_json). "
                "The gateway would refuse every request for it (provider_credential_missing). Give the "
                "service-account key file, use an API key instead, or save the model disabled."
            )
        return None
    if provider in BEDROCK_PROVIDERS:
        if not (config.get("aws_access_key_id") and config.get("aws_secret_access_key")):
            return (
                "provider_config: an enabled Amazon Bedrock model needs its own AWS credential "
                "(aws_access_key_id and aws_secret_access_key). The gateway signs with the model's "
                "credential and no other, and would refuse every request for it "
                "(provider_credential_missing). Give the credential, or save the model disabled."
            )
        # `BedrockBackend::region`: the config, then the metadata, then the
        # host of a Bedrock Runtime `api_url`. There is no default,
        # and the region is asked with an `api_url` too: it is part of the
        # signature.
        region = config.get(AWS_REGION_KEY)
        if region is None and isinstance(metadata.get("aws_region"), str):
            region = metadata["aws_region"]
        if region is None and "bedrock-runtime." in (api_url or ""):
            after = api_url.split("bedrock-runtime.", 1)[1]
            if "." in after:
                region = after.split(".", 1)[0]
        if region is None:
            return (
                "provider_config: an enabled Amazon Bedrock model needs its AWS region (aws_region). "
                "The gateway has no default region and would refuse every request for the model "
                "(provider_endpoint_invalid)."
            )
        if not is_host_label(region):
            return (
                "The model's AWS region (model_metadata.aws_region, or the host of api_url) is not a region "
                "name. The gateway would refuse every request for the model (provider_endpoint_invalid). "
                "Set provider_config.aws_region."
            )
        return None
    if provider not in VERTEX_PROVIDERS:
        return None
    if not config.get(GCP_CREDENTIALS):
        return (
            "provider_config: an enabled Vertex AI model needs its own service account "
            "(gcp_credentials_json). The gateway authenticates with the model's service account and no "
            "other, and would refuse every request for it (provider_credential_missing). Give the "
            "service-account key file, or save the model disabled."
        )
    # `VertexBackend::row_problem`: a Claude row with an `api_url` is sent
    # there and builds no host.
    if "claude" in (model_name or "").lower() and (api_url or ""):
        return None
    project = config.get(GCP_PROJECT)
    if project is None and isinstance(metadata.get("project"), str):
        project = metadata["project"]
    project = (project or "").strip()
    if not project:
        return (
            "provider_config: an enabled Vertex AI model needs a Google Cloud project (gcp_project_id). "
            "The gateway has no default project and would refuse every request for the model "
            "(provider_endpoint_invalid)."
        )
    if not is_gcp_project(project):
        return (
            "The model's Google Cloud project (model_metadata.project) is not a project id. The gateway "
            "would refuse every request for the model (provider_endpoint_invalid). Set "
            "provider_config.gcp_project_id."
        )
    location = config.get(GCP_LOCATION)
    if location is None and isinstance(metadata.get("region"), str):
        location = metadata["region"]
    location = (location or "").strip()
    if not location:
        return (
            "provider_config: an enabled Vertex AI model needs a location (gcp_location: a region such as "
            "europe-west4, or global, us or eu). The gateway has no default location and would refuse "
            "every request for the model (provider_endpoint_invalid)."
        )
    if not is_host_label(location):
        return (
            "The model's Google Cloud location (model_metadata.region) is not a location name. The gateway "
            "would refuse every request for the model (provider_endpoint_invalid). Set "
            "provider_config.gcp_location."
        )
    return None


def public_view(config: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """What a response says of a config: the region, the project and the
    location, and which secret keys are stored."""
    config = config or {}

    def text(key: str) -> Optional[str]:
        return config[key] if isinstance(config.get(key), str) else None

    public = (
        AWS_REGION_KEY, GCP_PROJECT, GCP_LOCATION, *AWS_BATCH_KEYS, *GCP_BATCH_KEYS,
        "azure_auth_method", "azure_tenant_id", "azure_client_id", "azure_authority_host", "azure_scope",
    )
    return {
        **{key: text(key) for key in public},
        "provider_config_keys": {
            key: bool(config.get(key)) for key in (*AWS_SECRET_KEYS, *GCP_SECRET_KEYS, *AZURE_SECRET_KEYS)
        },
    }


#: The auth types a forwarder that authenticates with an API key cannot use
#: (`providers::cloud_auth_refusal` of the gateway: `provider_auth_unsupported`).
CLOUD_AUTH_TYPES = frozenset({"aws_iam", "gcp_service_account", "azure_ad"})


def credential_configured(
    *,
    provider: Optional[str],
    auth_type: Optional[str],
    mode: Optional[str],
    api_key: Optional[str],
    config: Optional[Mapping[str, Any]],
    unreadable: bool,
) -> Optional[bool]:
    """Whether a model row has the credential the gateway authenticates its
    requests with: the gateway's rule (`providers::dispatch_refusal`,
    `llm_router::open_model_credentials`, `azure_entra::config`).

    `api_key` and `config` are the row's values opened (`None` for none);
    `unreadable` is true when a stored value could not be opened, which the
    gateway refuses whatever else the row holds (`provider_credential_missing`).
    `None` for a routing-group row: it has no credential of its own, its
    members do. A credential the gateway signs in with as its own identity
    (an Azure managed or workload identity) counts; whether the operator
    granted that identity is the gateway's to check at the call. Whether the
    provider accepts the credential is not known here: the health check says."""
    if mode == "routing":
        return None
    if unreadable:
        return False
    config = config or {}
    if provider in BEDROCK_PROVIDERS:
        return bool(config.get("aws_access_key_id") and config.get("aws_secret_access_key"))
    if provider in VERTEX_PROVIDERS or is_google_stt_service_account(provider, auth_type, mode):
        return bool(config.get(GCP_CREDENTIALS))
    if auth_type == "azure_ad" and provider in AZURE_PROVIDERS:
        return bool(config.get("azure_auth_method")) and _azure_problem(config) is None
    if auth_type in CLOUD_AUTH_TYPES:
        return False
    if auth_type == "none":
        return True
    return bool(isinstance(api_key, str) and api_key.strip())


def opened(stored: Optional[str], encryption_service: Any, row: Any) -> tuple:
    """`(value, unreadable)` of a stored secret of `row`: `(None, False)` for
    none, `(None, True)` for one this process cannot open (no encryption
    service, another key, another row)."""
    if not stored:
        return None, False
    if encryption_service is None:
        return None, True
    try:
        return encryption_service.open_row(row, stored), False
    except Exception:  # noqa: BLE001 - a value this process cannot read
        return None, True


def api_key_row(model_id: str, tenant_id: str) -> Any:
    """The row a model's `api_key` is sealed for."""
    from app.services.keyring.context import Row

    return Row("llm_model", "api_key", model_id, tenant_id)


def model_row(model_id: str, tenant_id: str) -> Any:
    """The row a model's `provider_config` is sealed for."""
    from app.services.keyring.context import Row

    return Row("llm_model", "provider_config", model_id, tenant_id)


def read(stored: Optional[str], encryption_service: Any, row: Any) -> Optional[Dict[str, Any]]:
    """The object in a stored value of `row`; `None` for no value and for
    one that cannot be read (no encryption service, another key, another
    row, not an object)."""
    if not stored or encryption_service is None:
        return None
    try:
        value = json.loads(encryption_service.open_row(row, stored))
    except Exception:  # noqa: BLE001 - a value this process cannot read
        return None
    return value if isinstance(value, dict) else None

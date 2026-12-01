# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The keyring's provider backends in the Control Plane, without a cloud:

* the published vectors the core's crate reads too (`crates/brutor-keyring/
  vectors/backends-v1.json`): the variables, the AWS encryption context, the
  Key Vault bound value and challenge rule, PKCS#11 URIs, CRC32C;
* every variable in the Control Plane's registry;
* the configuration's rules, the core's (`providers::Settings::read`);
* Cloud KMS and Google's token services against the API as recorded in
  `vectors/api-contract-v1.json`: a server that refuses every request whose
  path, authorization, fields or checksums are not the API's (Cloud KMS has
  no emulator; the live scenario runs it for real);
* the first-party client of a backend reaches its configured origins only.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs

import httpx
import pytest

from app.services.keyring import providers
from app.services.keyring.errors import BackendError
from app.services.keyring.keyring import root_aad
from app.services.keyring.providers import _common as c
from app.services.keyring.providers import aws_kms, azure_kv
from app.services.keyring.providers.gcp_kms import GcpKms, parse_credentials

CRATE = Path(__file__).resolve().parents[2] / "core-gateway" / "crates" / "brutor-keyring"
VECTORS = json.loads((CRATE / "vectors" / "backends-v1.json").read_text())
CONTRACT = json.loads((CRATE / "vectors" / "api-contract-v1.json").read_text())


# --- the published vectors --------------------------------------------------------------------


def test_the_variables_and_names_are_the_published_ones():
    assert list(providers.ENV_NAMES) == VECTORS["env_names"]
    assert list(providers.NAMES) == VECTORS["backend_names"]


def test_every_variable_is_in_the_registry():
    from app import env_vars

    registered = {v.name for v in env_vars.REGISTRY.vars} if hasattr(env_vars.REGISTRY, "vars") else None
    for name in providers.ENV_NAMES:
        var = getattr(env_vars, name, None)
        assert var is not None and var.name == name, name
        if registered is not None:
            assert name in registered, name


def test_the_root_aad_and_the_aws_context():
    aad = root_aad(VECTORS["root_aad"]["kid"])
    assert aad.hex() == VECTORS["root_aad"]["aad_hex"]
    assert aws_kms.CONTEXT_KEY == VECTORS["aws_kms"]["context_key"]
    assert aws_kms.context_value(aad) == VECTORS["aws_kms"]["context_value"]
    assert aws_kms.arn_region("arn:aws:kms:eu-west-1:1:key/x") == "eu-west-1"
    assert aws_kms.arn_region("alias/brutor") is None


def test_the_key_vault_bound_value_and_challenges():
    aad = bytes.fromhex(VECTORS["root_aad"]["aad_hex"])
    az = VECTORS["azure_key_vault"]
    plain = bytes.fromhex(az["plaintext_hex"])
    bound = azure_kv.bound_value(plain, aad)
    assert bound.hex() == az["bound_value_hex"]
    assert azure_kv.unbind(bound, aad) == plain
    assert azure_kv.unbind(bound, b"other") is None
    for case in az["challenges"]:
        assert azure_kv.challenge_scope(case["challenge"], case["vault_host"]) == case["scope"], case


def test_pkcs11_uris_and_crc32c():
    for case in VECTORS["pkcs11"]["uris"]:
        assert c.Pkcs11Uri.parse(case["in"]).canonical() == case["canonical"]
    for bad in VECTORS["pkcs11"]["refused"]:
        with pytest.raises(ValueError):
            c.Pkcs11Uri.parse(bad)
    for case in VECTORS["crc32c"]:
        assert c.crc32c(bytes.fromhex(case["hex"])) == case["crc"]


def test_azure_key_ids_cover_their_versions():
    k = c.AzureKeyId.parse("https://Brutor.vault.azure.net/keys/root")
    v = c.AzureKeyId.parse("https://brutor.vault.azure.net/keys/root/0123abcd")
    assert k.vault == "https://brutor.vault.azure.net" and k.covers(v) and not v.covers(k)
    assert not k.covers(c.AzureKeyId.parse("https://evil.vault.azure.net/keys/root/0123abcd"))
    for bad in ("http://v.vault.azure.net/keys/k", "https://v.vault.azure.net/secrets/k",
                "https://v.vault.azure.net/keys/k/v/x", "https://user@v.vault.azure.net/keys/k"):
        assert c.AzureKeyId.parse(bad) is None, bad


# --- the configuration -----------------------------------------------------------------------


def read(**pairs) -> providers.Settings:
    return providers.Settings.read(lambda name: pairs.get(name))


def test_nothing_set_is_the_local_backend():
    s = read()
    assert s.active == "local" and s.configured() == [] and s.health_every == 60


def test_an_unknown_or_unconfigured_backend_is_refused():
    with pytest.raises(providers.ConfigError, match="one of"):
        read(BRUTOR_KEYRING_BACKEND="kms")
    with pytest.raises(providers.ConfigError, match="BRUTOR_KEYRING_AWS_KMS_KEY_ID"):
        read(BRUTOR_KEYRING_BACKEND="aws-kms")
    with pytest.raises(providers.ConfigError, match="local"):
        read(BRUTOR_KEYRING_REQUIRE_HSM_ENABLED="true")
    with pytest.raises(providers.ConfigError):
        read(BRUTOR_KEYRING_BACKEND_HEALTH_SECS="5")


def test_a_providers_variable_without_its_key_is_refused_and_no_secret_is_echoed():
    with pytest.raises(providers.ConfigError, match="BRUTOR_KEYRING_VAULT_TRANSIT_KEY"):
        read(BRUTOR_KEYRING_VAULT_ADDR="https://vault:8200")
    with pytest.raises(providers.ConfigError) as e:
        read(BRUTOR_KEYRING_AZURE_CLIENT_SECRET="hunter2-secret")
    assert "hunter2" not in str(e.value)


def test_aws_gcp_azure_vault_rules():
    s = read(BRUTOR_KEYRING_BACKEND="aws-kms", BRUTOR_KEYRING_AWS_KMS_KEY_ID="alias/brutor",
             BRUTOR_KEYRING_AWS_KMS_ENDPOINT="http://localstack:4566/")
    assert s.aws_kms.endpoint == "http://localstack:4566"
    with pytest.raises(providers.ConfigError):
        read(BRUTOR_KEYRING_AWS_KMS_KEY_ID="k", BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS="alias/x")
    with pytest.raises(providers.ConfigError):
        read(BRUTOR_KEYRING_GCP_KMS_KEY="projects/p/keyRings/r")
    key = "https://v.vault.azure.net/keys/k"
    assert read(BRUTOR_KEYRING_AZURE_KEY_ID=key).azure_key_vault.credential.kind == "managed_identity"
    with pytest.raises(providers.ConfigError, match="BRUTOR_KEYRING_AZURE_TENANT_ID"):
        read(BRUTOR_KEYRING_AZURE_KEY_ID=key, BRUTOR_KEYRING_AZURE_CLIENT_SECRET="s")
    with pytest.raises(providers.ConfigError, match="set one"):
        read(BRUTOR_KEYRING_AZURE_KEY_ID=key, BRUTOR_KEYRING_AZURE_TENANT_ID="t", BRUTOR_KEYRING_AZURE_CLIENT_ID="c",
             BRUTOR_KEYRING_AZURE_CLIENT_SECRET="s", BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE="/f")
    with pytest.raises(providers.ConfigError):
        read(BRUTOR_KEYRING_AZURE_KEY_ID=key, IDENTITY_ENDPOINT="http://x")
    base = dict(BRUTOR_KEYRING_VAULT_TRANSIT_KEY="brutor", BRUTOR_KEYRING_VAULT_ADDR="https://vault:8200")
    with pytest.raises(providers.ConfigError, match="exactly one"):
        read(**base)
    with pytest.raises(providers.ConfigError):
        read(**base, BRUTOR_KEYRING_VAULT_TOKEN="t", BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE="r")
    v = read(**base, BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE="brutor").vault_transit
    assert v.mount == "transit" and v.auth.kind == "kubernetes" and v.auth.mount == "kubernetes"
    assert providers.vault_transit_ref_parts("org/transit/keys/k") == ("org/transit", "k")
    assert providers.vault_transit_ref_parts("transit/k") is None


def test_the_process_lookup_hands_over_only_what_is_set():
    """A variable's default (the Transit mount, the GCP endpoint) is the
    reader's own: the registry's lookup gives only what the environment sets,
    so an unconfigured backend's defaults are not 'set without its key'."""
    s = providers.Settings.read(providers.process_lookup)
    assert s.configured() == [] or s.active in providers.NAMES


def test_credentials_files_are_read_by_type():
    ext = {"type": "external_account", "audience": "//iam.googleapis.com/x", "subject_token_type": "jwt",
           "credential_source": {"url": "https://token.example/id", "headers": {"Authorization": "Bearer x"},
                                 "format": {"type": "json", "subject_token_field_name": "value"}}}
    assert parse_credentials(json.dumps(ext))["field"] == "value"
    for bad, why in ((dict(ext, credential_source={"environment_id": "aws1"}), "AWS-sourced"),
                     (dict(ext, credential_source={"executable": {"command": "x"}}), "executable"),
                     ({"type": "impersonated_service_account"}, "is not service_account")):
        with pytest.raises(ValueError, match=why):
            parse_credentials(json.dumps(bad))


# --- Cloud KMS against the recorded API ------------------------------------------------------


class _Mock:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.kek = bytes([9]) * 32
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.token = "contract-access-token"
        self.fail: Optional[tuple] = None
        self.tamper = False
        self.calls = []

    def rsa_pem(self) -> str:
        from cryptography.hazmat.primitives import serialization

        return self.rsa.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode()

    def verify(self, jwt: str) -> Optional[dict]:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        try:
            signing_input, sig = jwt.rsplit(".", 1)
            self.rsa.public_key().verify(c.b64url_decode(sig), signing_input.encode(), padding.PKCS1v15(),
                                         hashes.SHA256())
            return json.loads(c.b64url_decode(signing_input.split(".")[1]))
        except (InvalidSignature, ValueError):
            return None


def _serve(mock: _Mock):
    from Crypto.Cipher import AES

    gcp = CONTRACT["gcp_kms"]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence
            pass

        def reply(self, status: int, body) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def body(self) -> bytes:
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def kms(self, payload: Optional[dict]) -> None:
            path = self.path[len("/kms"):]
            mock.calls.append(path)
            if self.headers.get("Authorization") != f"Bearer {mock.token}":
                return self.reply(401, {"error": {"code": 401, "message": "Request had invalid authentication credentials."}})
            if mock.fail:
                return self.reply(*mock.fail)
            name, _, verb = path[len("/v1/"):].partition(":")
            if name != gcp["key"]:
                return self.reply(404, {"error": {"code": 404, "message": "CryptoKey not found."}})
            if not verb:
                return self.reply(200, gcp["responses"]["get"])
            spec = gcp["requests"][verb]
            for f in spec["required"]:
                if f not in payload:
                    return self.reply(400, {"error": {"code": 400, "message": f"missing {f}"}})
            for crc_field, data_field in spec["crc"].items():
                if int(payload[crc_field]) != c.crc32c(base64.b64decode(payload[data_field])):
                    return self.reply(400, {"error": {"code": 400, "message": f"The checksum in field {crc_field} did not match"}})
            aad = base64.b64decode(payload["additionalAuthenticatedData"])
            if verb == "encrypt":
                nonce = bytes([7]) * 12
                cipher = AES.new(mock.kek, AES.MODE_GCM, nonce=nonce)
                cipher.update(aad)
                ct, tag = cipher.encrypt_and_digest(base64.b64decode(payload["plaintext"]))
                blob = nonce + ct + tag
                r = dict(gcp["responses"]["encrypt"], ciphertext=base64.b64encode(blob).decode(),
                         ciphertextCrc32c=str(c.crc32c(blob) ^ int(mock.tamper)))
                return self.reply(200, r)
            blob = base64.b64decode(payload["ciphertext"])
            try:
                cipher = AES.new(mock.kek, AES.MODE_GCM, nonce=blob[:12])
                cipher.update(aad)
                plain = cipher.decrypt_and_verify(blob[12:-16], blob[-16:])
            except ValueError:
                return self.reply(400, gcp["responses"]["decrypt_failed"])
            return self.reply(200, dict(gcp["responses"]["decrypt"], plaintext=base64.b64encode(plain).decode(),
                                        plaintextCrc32c=str(c.crc32c(plain))))

        def do_GET(self):
            if self.path.startswith("/kms/"):
                return self.kms(None)
            if self.path == "/subject":
                if self.headers.get("Authorization") != "Bearer runner-request-token":
                    return self.reply(401, {})
                return self.reply(200, {"count": 1, "value": "github-oidc-token"})
            self.reply(404, {})

        def do_POST(self):
            raw = self.body()
            if self.path.startswith("/kms/"):
                return self.kms(json.loads(raw or b"{}"))
            if self.path == "/token":
                form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                spec = CONTRACT["google_oauth"]["jwt_bearer"]
                ok = False
                if form.get("grant_type") == spec["form"]["grant_type"]:
                    claims = mock.verify(form.get("assertion", ""))
                    ok = bool(claims) and all(k in claims for k in spec["assertion_claims"]) and \
                        claims["scope"] == spec["scope"]
                elif form.get("grant_type") == "refresh_token":
                    ok = form.get("refresh_token") == "contract-refresh-token"
                if not ok:
                    return self.reply(400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
                return self.reply(200, dict(spec["response"], access_token=mock.token))
            if self.path == "/v1/token":
                form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                spec = CONTRACT["google_oauth"]["sts"]
                if any(form.get(k) != v for k, v in spec["form"].items()) or form.get("subject_token") != "github-oidc-token":
                    return self.reply(400, {"error": "invalid_grant", "error_description": "The subject token is invalid."})
                return self.reply(200, dict(spec["response"], access_token="federated-token"))
            if self.path.startswith("/iam/v1/projects/-/serviceAccounts/"):
                body = json.loads(raw)
                if self.headers.get("Authorization") != "Bearer federated-token" or \
                        body.get("scope") != ["https://www.googleapis.com/auth/cloudkms"]:
                    return self.reply(403, {"error": {"code": 403, "message": "The caller does not have permission"}})
                return self.reply(200, dict(CONTRACT["google_oauth"]["generate_access_token"]["response"],
                                            accessToken=mock.token))
            self.reply(404, {})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def gcp(tmp_path):
    mock = _Mock()
    server, base = _serve(mock)
    try:
        yield mock, base, tmp_path
    finally:
        server.shutdown()


def _settings(base: str, tmp_path, credentials: Optional[dict]) -> providers.GcpKmsSettings:
    path = None
    if credentials is not None:
        path = str(tmp_path / "credentials.json")
        Path(path).write_text(json.dumps(credentials))
    return providers.GcpKmsSettings(CONTRACT["gcp_kms"]["key"], f"{base}/kms", path)


def _round_trip(backend: GcpKms) -> None:
    key = backend.default_key_ref()
    aad = root_aad("kr-contract001")
    w = backend.wrap(key, bytes([5]) * 32, aad)
    assert w.key_ref == key
    assert backend.unwrap(w, aad) == bytes([5]) * 32
    with pytest.raises(BackendError, match="Decryption failed"):
        backend.unwrap(w, root_aad("kr-contract002"))


def test_cloud_kms_with_a_service_account_key(gcp):
    mock, base, tmp = gcp
    backend = GcpKms(_settings(base, tmp, {
        "type": "service_account", "private_key": mock.rsa_pem(),
        "client_email": "brl-keyring@brl-contract.iam.gserviceaccount.com", "token_uri": f"{base}/token"}))
    _round_trip(backend)
    h = backend.health()
    assert h.healthy and h.protection == c.HSM and "primary version 3" in h.detail and "service account" in h.detail


def test_cloud_kms_with_an_authorized_user(gcp):
    mock, base, tmp = gcp
    _round_trip(GcpKms(_settings(base, tmp, {"type": "authorized_user", "client_id": "c", "client_secret": "s",
                                             "refresh_token": "contract-refresh-token",
                                             "token_uri": f"{base}/token"})))


def test_cloud_kms_by_workload_identity_federation(gcp):
    mock, base, tmp = gcp
    backend = GcpKms(_settings(base, tmp, {
        "type": "external_account", "audience": "//iam.googleapis.com/projects/1/locations/global/x",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_url": f"{base}/v1/token",
        "service_account_impersonation_url":
            f"{base}/iam/v1/projects/-/serviceAccounts/brl-keyring@brl-contract.iam.gserviceaccount.com:generateAccessToken",
        "credential_source": {"url": f"{base}/subject", "headers": {"Authorization": "Bearer runner-request-token"},
                              "format": {"type": "json", "subject_token_field_name": "value"}}}))
    _round_trip(backend)
    assert "workload identity federation" in backend.health().detail


def test_cloud_kms_answers_are_checked(gcp):
    mock, base, tmp = gcp
    backend = GcpKms(_settings(base, tmp, None), fixed_token="contract-access-token")
    key = backend.default_key_ref()
    mock.tamper = True
    with pytest.raises(BackendError, match="checksum"):
        backend.wrap(key, b"x" * 32, b"a")
    mock.tamper = False
    mock.fail = (403, CONTRACT["gcp_kms"]["responses"]["permission_denied"])
    with pytest.raises(BackendError, match="useToEncrypt") as e:
        backend.wrap(key, b"x" * 32, b"a")
    assert not e.value.unavailable
    mock.fail = (429, CONTRACT["gcp_kms"]["responses"]["quota"])
    with pytest.raises(BackendError) as e:
        backend.wrap(key, b"x" * 32, b"a")
    assert e.value.unavailable
    assert not backend.health().healthy
    mock.fail = None
    calls = len(mock.calls)
    from app.services.keyring.backend import WrappedKey

    with pytest.raises(BackendError, match="neither the configured"):
        backend.unwrap(WrappedKey("gcp-kms", "projects/x/locations/y/keyRings/z/cryptoKeys/attacker", b"1" * 40), b"a")
    assert len(mock.calls) == calls


def test_a_wrong_token_is_refused_by_the_api(gcp):
    mock, base, tmp = gcp
    backend = GcpKms(_settings(base, tmp, None), fixed_token="another-token")
    with pytest.raises(BackendError, match="401|refused twice"):
        backend.wrap(backend.default_key_ref(), b"x" * 32, b"a")


# --- the first-party client ------------------------------------------------------------------


def test_a_backends_client_reaches_its_configured_origins_only(gcp):
    mock, base, tmp = gcp
    backend = GcpKms(_settings(base, tmp, None), fixed_token="contract-access-token")
    from app.services.first_party_http import FirstPartyDestinationRefused

    with pytest.raises(FirstPartyDestinationRefused):
        backend._http.get("http://169.254.169.254/computeMetadata/v1/")
    assert backend._http.get(f"{base}/kms/v1/{CONTRACT['gcp_kms']['key']}",
                             headers={"Authorization": "Bearer contract-access-token"}).status_code == 200


def test_the_health_cache_checks_at_most_once_per_interval():
    class Probe:
        name = "vault-transit"
        checks = 0

        def health(self):
            Probe.checks += 1
            return c.BackendHealth("vault-transit", "transit/keys/k", True, c.SOFTWARE, "ok")

    providers.configure(providers.ConfiguredBackends(providers.Settings(), [Probe()]))
    try:
        providers.health()
        providers.health()
        assert Probe.checks == 1
        providers.health(max_age=0)
        assert Probe.checks == 2
    finally:
        providers.configure(None)


def test_check_at_start_names_each_failing_backend_and_requires_hsm():
    class Down:
        name = "aws-kms"

        def health(self):
            return c.BackendHealth("aws-kms", "arn", False, c.UNKNOWN, "AccessDeniedException: no")

    class Soft:
        name = "vault-transit"

        def health(self):
            return c.BackendHealth("vault-transit", "transit/keys/k", True, c.SOFTWARE, "ok")

    with pytest.raises(providers.ConfigError, match="aws-kms: AccessDeniedException"):
        providers.ConfiguredBackends(providers.Settings(), [Down()]).check_at_start()
    strict = providers.Settings(active="vault-transit", require_hsm=True)
    with pytest.raises(providers.ConfigError, match="software.*BRUTOR_KEYRING_REQUIRE_HSM_ENABLED"):
        providers.ConfiguredBackends(strict, [Soft()]).check_at_start()
    assert providers.ConfiguredBackends(providers.Settings(), [Soft()]).check_at_start()[0].healthy

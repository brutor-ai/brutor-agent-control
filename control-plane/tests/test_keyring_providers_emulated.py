# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's provider backends against the emulators: LocalStack (AWS
KMS), a Vault dev server (Transit), Lowkey Vault (Azure Key Vault, and Entra
ID's client credentials against a server this test serves) and SoftHSM
(PKCS#11). The core's `crates/brutor-keyring/tests/providers_emulated.rs`
makes the same checks; `crates/brutor-keyring/interop/run.sh` starts the
emulators, sets the variables read here, and runs both.

Without the variables a test is skipped, unless the run says the emulators
are there (`BRUTOR_TEST_KEYRING_BACKENDS=required`): then it fails. With
`BRUTOR_TEST_KEYRING_INTEROP_DIR`, each test unwraps the root the core's
backend wrapped (`rust-<backend>.json`, required under
`BRUTOR_TEST_KEYRING_INTEROP=required`) and writes one for the core to
unwrap (`python-<backend>.json`).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List, Optional
from urllib.parse import parse_qs

import httpx
import pytest

from app.services.keyring import crypto, providers
from app.services.keyring.backend import Backends, WrappedKey
from app.services.keyring.document import FORMAT, KeyringDocument, RootProtection, VersionRecord, VersionState
from app.services.keyring.errors import BackendError
from app.services.keyring.keyring import Keyring, check_value, root_aad
from app.services.keyring.local import LocalBackend
from app.services.keyring.providers import _common as c

MASTER = b"0123456789abcdef0123456789abcdef-providers-emulated"


def fixture(backend: str, names: List[str]) -> Optional[List[str]]:
    values = [os.environ.get(n) or None for n in names]
    if all(values):
        return values  # type: ignore[return-value]
    missing = [n for n, v in zip(names, values) if not v]
    if os.environ.get("BRUTOR_TEST_KEYRING_BACKENDS") == "required":
        pytest.fail(f"BRUTOR_TEST_KEYRING_BACKENDS=required and the {backend} emulator is not set up: {missing}")
    pytest.skip(f"the {backend} emulator is not set up ({missing}); run crates/brutor-keyring/interop/run.sh")


def _suffix() -> str:
    return secrets.token_hex(4)


def exercise(backend, untrusted: WrappedKey, protection: str, trusting) -> None:
    """The checks every backend passes (the core's `exercise`)."""
    key_ref = backend.default_key_ref()
    health = backend.health()
    assert health.healthy, health
    assert health.protection == protection, health
    aad = root_aad("kr-emulated01")
    wrapped = backend.wrap(key_ref, b"thirty-two bytes of root key ok!", aad)
    assert wrapped.backend == backend.name
    assert backend.unwrap(wrapped, aad) == b"thirty-two bytes of root key ok!"
    with pytest.raises(BackendError):
        backend.unwrap(wrapped, root_aad("kr-emulated02"))
    blob = bytearray(wrapped.blob)
    blob[len(blob) // 2] ^= 1
    with pytest.raises(BackendError):
        backend.unwrap(WrappedKey(wrapped.backend, wrapped.key_ref, bytes(blob)), aad)
    with pytest.raises(BackendError, match="neither the configured"):
        backend.unwrap(untrusted, aad)

    # A keyring whose one version the backend wrapped loads with the local
    # backend beside it, and refuses to load without the provider.
    root, kid = crypto.random_bytes(32), "kr-" + secrets.token_hex(6)
    w = backend.wrap(key_ref, root, root_aad(kid))
    doc = KeyringDocument(format=FORMAT, versions=[VersionRecord(kid=kid, state=VersionState.ACTIVE, created_at=1,
                                                  salt=crypto.random_bytes(32), check=check_value(kid, root),
                                                  root=RootProtection.wrapped_by(w))])
    ring = Keyring.load(doc, Backends([LocalBackend(MASTER), backend]), "test")
    assert ring.encrypting_kid(2) == kid
    with pytest.raises(BackendError):
        Keyring.load(doc, Backends([LocalBackend(MASTER)]), "test")
    interop(backend, trusting)


def interop(backend, trusting) -> None:
    """`trusting(key_ref)`: a backend of the same configuration that also
    trusts the key the core's test wrapped its vector under."""
    out_dir = os.environ.get("BRUTOR_TEST_KEYRING_INTEROP_DIR")
    if not out_dir:
        return
    d = Path(out_dir)
    theirs = d / f"rust-{backend.name}.json"
    if not theirs.exists():
        if os.environ.get("BRUTOR_TEST_KEYRING_INTEROP") == "required":
            pytest.fail(f"{theirs} is missing (the core's pass did not run)")
    else:
        v = json.loads(theirs.read_text())
        wrapped = WrappedKey(v["backend"], v["key_ref"], base64.b64decode(v["blob"]))
        assert trusting(wrapped.key_ref).unwrap(wrapped, base64.b64decode(v["aad"])) == base64.b64decode(v["root"]), \
            backend.name
        print(f"INTEROP: {backend.name}: unwrapped the core's root ({wrapped.key_ref})")
    aad, root = root_aad("kr-interop0001"), crypto.random_bytes(32)
    w = backend.wrap(backend.default_key_ref(), root, aad)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"python-{backend.name}.json").write_text(json.dumps({
        "backend": w.backend, "key_ref": w.key_ref, "blob": base64.b64encode(w.blob).decode(),
        "aad": base64.b64encode(aad).decode(), "root": base64.b64encode(root).decode()}, indent=2))


# --- AWS KMS (LocalStack) --------------------------------------------------------------------


def test_aws_kms_on_localstack():
    (endpoint,) = fixture("AWS KMS", ["BRUTOR_TEST_KEYRING_AWS_ENDPOINT"])
    import boto3

    def client(region=None):
        return boto3.client("kms", region_name=region or "us-east-1", endpoint_url=endpoint,
                            aws_access_key_id="test", aws_secret_access_key="test")

    admin = client()
    key = admin.create_key()["KeyMetadata"]["Arn"]
    nxt = admin.create_key()["KeyMetadata"]["Arn"]
    alias = f"alias/brutor-k2-{_suffix()}"
    admin.create_alias(AliasName=alias, TargetKeyId=key)
    from app.services.keyring.providers.aws_kms import AwsKms

    def settings(key_id, previous=()):
        return providers.AwsKmsSettings(key_id, "us-east-1", endpoint, tuple(previous))

    backend = AwsKms(settings(alias), client_factory=client)
    assert backend.key_arn == key
    untrusted = AwsKms(settings(nxt), client_factory=client).wrap(nxt, b"\x07" * 32, root_aad("kr-emulated01"))
    listed = AwsKms(settings(alias, [nxt]), client_factory=client)
    assert listed.unwrap(untrusted, root_aad("kr-emulated01")) == b"\x07" * 32
    exercise(backend, untrusted, c.HSM, lambda k: AwsKms(settings(alias, [k]), client_factory=client))
    admin.disable_key(KeyId=key)
    try:
        h = backend.health()
        assert not h.healthy and "Disabled" in h.detail, h
    finally:
        admin.enable_key(KeyId=key)


# --- Vault Transit ---------------------------------------------------------------------------


def _vault(addr: str, root: str, method: str, path: str, body: Optional[dict] = None) -> dict:
    with httpx.Client(timeout=10) as client:
        r = client.request(method, f"{addr}/v1/{path}", headers={"X-Vault-Token": root}, json=body or {})
    assert r.is_success or "path is already in use" in r.text, (path, r.status_code, r.text)
    return r.json() if r.content else {}


def test_vault_transit_on_a_dev_server(tmp_path):
    addr, root = fixture("Vault", ["BRUTOR_TEST_KEYRING_VAULT_ADDR", "BRUTOR_TEST_KEYRING_VAULT_ROOT_TOKEN"])
    s = _suffix()
    mount = f"k2pytransit{s}"
    _vault(addr, root, "POST", f"sys/mounts/{mount}", {"type": "transit"})
    for name, body in (("root", {"type": "aes256-gcm96"}), ("next", {"type": "aes256-gcm96"}),
                       ("exportable", {"type": "aes256-gcm96", "exportable": True})):
        _vault(addr, root, "POST", f"{mount}/keys/{name}", body)
    _vault(addr, root, "POST", "sys/auth/approle", {"type": "approle"})
    _vault(addr, root, "PUT", f"sys/policies/acl/k2py-{s}",
           {"policy": f'path "{mount}/*" {{ capabilities = ["create", "read", "update"] }}'})
    _vault(addr, root, "POST", f"auth/approle/role/k2py-{s}", {"token_policies": [f"k2py-{s}"], "token_ttl": "20m"})
    role_id = _vault(addr, root, "GET", f"auth/approle/role/k2py-{s}/role-id")["data"]["role_id"]
    secret_id = _vault(addr, root, "POST", f"auth/approle/role/k2py-{s}/secret-id")["data"]["secret_id"]
    secret_file = tmp_path / "secret-id"
    secret_file.write_text(secret_id)
    from app.services.keyring.providers.vault_transit import VaultTransit

    def settings(key):
        return providers.VaultTransitSettings(addr, key, providers.VaultAuth("approle", file=str(secret_file),
                                                                              mount="approle", role=role_id), mount)

    backend = VaultTransit(settings("root"))
    untrusted = VaultTransit(settings("next")).wrap(f"{mount}/keys/next", b"\x07" * 32, root_aad("kr-emulated01"))
    exercise(backend, untrusted, c.SOFTWARE, lambda k: VaultTransit(providers.VaultTransitSettings(
        addr, "root", providers.VaultAuth("token", token=root), mount, previous=(k,))))
    before = backend.wrap(f"{mount}/keys/root", b"\x01" * 32, b"a")
    _vault(addr, root, "POST", f"{mount}/keys/root/rotate")
    after = backend.wrap(f"{mount}/keys/root", b"\x01" * 32, b"a")
    assert before.blob.startswith(b"vault:v1:") and after.blob.startswith(b"vault:v2:")
    assert backend.unwrap(before, b"a") == b"\x01" * 32
    h = VaultTransit(settings("exportable")).health()
    assert not h.healthy and "exportable" in h.detail, h


# --- Azure Key Vault (Lowkey Vault) ----------------------------------------------------------


def _lowkey(monkeypatch):
    vault, identity, ca = fixture("Azure Key Vault", ["BRUTOR_TEST_KEYRING_AZURE_VAULT",
                                                      "BRUTOR_TEST_KEYRING_AZURE_IDENTITY_ENDPOINT",
                                                      "BRUTOR_TEST_KEYRING_AZURE_CA"])
    monkeypatch.setenv("BRUTOR_EXTRA_CA_FILE", ca)
    return vault, identity, ca


def _create(vault: str, ca: str, name: str, body: dict) -> dict:
    with httpx.Client(verify=ca, timeout=10) as client:
        r = client.post(f"{vault}/keys/{name}/create", params={"api-version": "7.4"},
                        headers={"Authorization": "Bearer emulator"}, json=body)
    assert r.is_success, r.text
    return r.json()


# Lowkey Vault checks the encrypt and decrypt operations on wrapKey and unwrapKey.
_WRAP_OPS = ["wrapKey", "unwrapKey", "encrypt", "decrypt"]


def test_azure_key_vault_on_lowkey_vault(monkeypatch):
    vault, identity, ca = _lowkey(monkeypatch)
    s = _suffix()
    _create(vault, ca, f"root-{s}", {"kty": "RSA-HSM", "key_size": 2048, "key_ops": _WRAP_OPS})
    _create(vault, ca, f"next-{s}", {"kty": "RSA", "key_size": 2048, "key_ops": _WRAP_OPS})
    _create(vault, ca, f"signonly-{s}", {"kty": "RSA", "key_size": 2048, "key_ops": ["sign", "verify"]})
    from app.services.keyring.providers.azure_kv import AzureKeyVault

    def settings(name):
        return providers.AzureKeyVaultSettings(
            f"{vault}/keys/{name}", providers.AzureCredential("managed_identity", endpoint=(identity, "emulator")))

    backend = AzureKeyVault(settings(f"root-{s}"))
    untrusted = AzureKeyVault(settings(f"next-{s}")).wrap(f"{vault}/keys/next-{s}", b"\x07" * 32,
                                                          root_aad("kr-emulated01"))
    assert untrusted.key_ref.startswith(f"{vault}/keys/next-{s}/")
    exercise(backend, untrusted, c.HSM, lambda k: AzureKeyVault(providers.AzureKeyVaultSettings(
        f"{vault}/keys/root-{s}", providers.AzureCredential("managed_identity", endpoint=(identity, "emulator")),
        previous=(k,))))
    h = AzureKeyVault(settings(f"signonly-{s}")).health()
    assert not h.healthy and "wrapKey" in h.detail, h


def _authority(contract: dict, cert_der: bytes, public_key):
    """A server that answers as Entra ID's v2.0 token endpoint."""
    grants: List[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding

            form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
            ok = self.path == "/contract-tenant/oauth2/v2.0/token" and form.get("client_id") == "contract-client" \
                and form.get("scope", "").endswith("/.default")
            if ok and "client_secret" in form:
                grants.append("secret")
                ok = form["client_secret"] == "contract-secret"
            elif ok and form.get("client_assertion") == "federated-assertion-from-file":
                grants.append("federated")
            elif ok and form.get("client_assertion_type") == contract["entra"]["assertion_form"]["client_assertion_type"]:
                grants.append("certificate")
                jwt = form.get("client_assertion", "")
                try:
                    signing_input, sig = jwt.rsplit(".", 1)
                    public_key.verify(c.b64url_decode(sig), signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
                    header = json.loads(c.b64url_decode(signing_input.split(".")[0]))
                    claims = json.loads(c.b64url_decode(signing_input.split(".")[1]))
                    ok = header.get("x5t") == c.x5t_sha1(cert_der) and claims["iss"] == claims["sub"] == "contract-client" \
                        and all(k in claims for k in contract["entra"]["assertion_claims"])
                except (InvalidSignature, ValueError, KeyError):
                    ok = False
            else:
                ok = False
            body = dict(contract["entra"]["response"], access_token="entra-access-token") if ok \
                else contract["entra"]["invalid_client"]
            data = json.dumps(body).encode()
            self.send_response(200 if ok else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", grants


def test_key_vault_with_entra_client_credentials(monkeypatch, tmp_path):
    vault, _identity, ca = _lowkey(monkeypatch)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.services.keyring.providers.azure_kv import AzureKeyVault

    contract = json.loads((Path(__file__).resolve().parents[2] / "core-gateway/crates/brutor-keyring/vectors/"
                           "api-contract-v1.json").read_text())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert_der = b"contract client certificate (DER)"
    server, base, grants = _authority(contract, cert_der, key.public_key())
    try:
        name = f"entra-{_suffix()}"
        _create(vault, ca, name, {"kty": "RSA", "key_size": 2048, "key_ops": _WRAP_OPS})
        pem = (b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(cert_der) + b"-----END CERTIFICATE-----\n"
               + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
        (tmp_path / "client.pem").write_bytes(pem)
        (tmp_path / "token").write_text("federated-assertion-from-file\n")
        for cred in (providers.AzureCredential("client_secret", "contract-tenant", "contract-client", secret="contract-secret"),
                     providers.AzureCredential("client_certificate", "contract-tenant", "contract-client",
                                               file=str(tmp_path / "client.pem")),
                     providers.AzureCredential("federated_token", "contract-tenant", "contract-client",
                                               file=str(tmp_path / "token"))):
            backend = AzureKeyVault(providers.AzureKeyVaultSettings(f"{vault}/keys/{name}", cred, base))
            w = backend.wrap(backend.default_key_ref(), b"\x03" * 32, b"aad")
            assert backend.unwrap(w, b"aad") == b"\x03" * 32
            assert cred.words in backend.health().detail
        assert grants == ["secret", "certificate", "federated"]
        wrong = AzureKeyVault(providers.AzureKeyVaultSettings(
            f"{vault}/keys/{name}", providers.AzureCredential("client_secret", "contract-tenant", "contract-client",
                                                              secret="wrong-secret"), base))
        with pytest.raises(BackendError, match="AADSTS7000215") as e:
            wrong.wrap(f"{vault}/keys/{name}", b"\x03" * 32, b"aad")
        assert "wrong-secret" not in str(e.value)
    finally:
        server.shutdown()


# --- PKCS#11 (SoftHSM) -----------------------------------------------------------------------


def test_pkcs11_on_softhsm():
    module, token, pin = fixture("PKCS#11", ["BRUTOR_TEST_KEYRING_PKCS11_MODULE", "BRUTOR_TEST_KEYRING_PKCS11_TOKEN",
                                             "BRUTOR_TEST_KEYRING_PKCS11_PIN"])
    from app.services.keyring.providers.pkcs11 import Pkcs11

    def settings(obj):
        return providers.Pkcs11Settings(module, c.Pkcs11Uri.parse(f"pkcs11:token={token};object={obj}"), pin)

    backend = Pkcs11(settings("brutor-root"))
    untrusted = Pkcs11(settings("brutor-next")).wrap(f"pkcs11:token={token};object=brutor-next", b"\x07" * 32,
                                                     root_aad("kr-emulated01"))
    exercise(backend, untrusted, c.SOFTWARE, lambda k: Pkcs11(providers.Pkcs11Settings(
        module, c.Pkcs11Uri.parse(f"pkcs11:token={token};object=brutor-root"), pin, (c.Pkcs11Uri.parse(k),))))
    extractable = Pkcs11(settings("brutor-extractable"))
    h = extractable.health()
    assert not h.healthy and "extractable" in h.detail, h
    with pytest.raises(BackendError, match="extractable"):
        extractable.wrap(f"pkcs11:token={token};object=brutor-extractable", b"\x01" * 32, b"a")

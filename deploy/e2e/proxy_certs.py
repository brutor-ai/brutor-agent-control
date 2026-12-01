# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The certificates of the spire-pop job's proxy step (CI only), under the
installation's CA, minted inside the install-ca container (its image is the
Control Plane's: app.services.install_ca and cryptography are there; the CA
is on /tls/ca):

  /tls/ci/proxy   for the Core Gateway's proxy listener (uid 1000 reads it):
                  server.crt/server.key (the name core), ca.crt (the CA of
                  Envoy's client certificate: the installation's), pins
                  (dns:envoy, BRUTOR_GATEWAY_PROXY_CLIENT_IDS_FILE)
  /tls/ci/envoy   for Envoy (uid 101 reads it): server.crt/server.key (the
                  name envoy), client.crt/client.key (the name envoy, with
                  the clientAuth usage the proxy listener requires), ca.crt
                  (to verify the gateway's certificate)

    python -I /e2e/proxy_certs.py [--other-ca]

--other-ca signs Envoy's client certificate with a throwaway CA instead (the
proxy listener must refuse that handshake). No key is printed.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.services import install_ca as tls

CA = Path("/tls/ca")
PROXY = Path("/tls/ci/proxy")
ENVOY = Path("/tls/ci/envoy")
CORE_UID = 1000
ENVOY_UID = 101


def _client(ca_key, ca_cert, name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def main(argv: list[str]) -> int:
    if argv not in ([], ["--other-ca"]):
        print("usage: proxy_certs.py [--other-ca]", file=sys.stderr)
        return 2
    ca_key = serialization.load_pem_private_key((CA / "ca.key").read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate((CA / "ca.crt").read_bytes())
    core_key, core_cert = tls.make_server(ca_key, ca_cert, ["core"])
    tls._write(PROXY / "server.key", tls._key_pem(core_key), 0o400, CORE_UID)
    tls._write(PROXY / "server.crt", _pem(core_cert), 0o444, CORE_UID)
    tls._write(PROXY / "ca.crt", _pem(ca_cert), 0o444, CORE_UID)
    tls._write(PROXY / "pins", b"# The proxy the gateway's proxy listener admits (CI).\ndns:envoy\n", 0o444, CORE_UID)
    envoy_key, envoy_cert = tls.make_server(ca_key, ca_cert, ["envoy"])
    tls._write(ENVOY / "server.key", tls._key_pem(envoy_key), 0o400, ENVOY_UID)
    tls._write(ENVOY / "server.crt", _pem(envoy_cert), 0o444, ENVOY_UID)
    signer_key, signer_cert = (ca_key, ca_cert) if not argv else tls.make_ca("A throwaway CA of the e2e job")
    client_key, client_cert = _client(signer_key, signer_cert, "envoy")
    tls._write(ENVOY / "client.key", tls._key_pem(client_key), 0o400, ENVOY_UID)
    tls._write(ENVOY / "client.crt", _pem(client_cert), 0o444, ENVOY_UID)
    tls._write(ENVOY / "ca.crt", _pem(ca_cert), 0o444, ENVOY_UID)
    which = "a throwaway CA" if argv else "the installation's CA"
    print(f"   proxy listener certificate (core) and Envoy's certificates minted; Envoy's client certificate under {which}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

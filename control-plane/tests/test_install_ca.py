# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's CA and the server certificates it signs
(`app/services/install_ca.py`, the one-shot job `install-ca` of both Compose
packages).

One CA of the installation's own, made once and kept; a certificate for each
named server (Valkey; the SPIRE OIDC Discovery Provider likewise), made again
when it is missing, due within 30 days, names other hosts or was not signed
by the CA; the CA certificate alone in `trust/`, which the clients mount as
BRUTOR_EXTRA_CA_FILE. Strict X.509, so that Python's default verification
(and rustls) accept them; keys 0400.
"""

from __future__ import annotations

import datetime as dt
import ssl
import stat

from cryptography import x509

from app.services import install_ca as valkey_tls


def _cert(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def test_the_first_run_makes_a_ca_a_server_certificate_and_the_trust_file(tmp_path):
    assert valkey_tls.ensure(tmp_path, {"valkey": ["redis", "brutor-redis"]}) == ["ca", "valkey"]
    ca, server = _cert(tmp_path / "ca/ca.crt"), _cert(tmp_path / "servers/valkey/server.crt")
    server.verify_directly_issued_by(ca)
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    names = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sorted(names.get_values_for_type(x509.DNSName)) == ["brutor-redis", "redis"]
    assert server.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert (tmp_path / "trust/ca.crt").read_bytes() == (tmp_path / "ca/ca.crt").read_bytes()
    assert b"PRIVATE KEY" not in (tmp_path / "trust/ca.crt").read_bytes()
    for key in ("ca/ca.key", "servers/valkey/server.key"):
        assert stat.S_IMODE((tmp_path / key).stat().st_mode) == 0o400


def test_pythons_strict_verification_accepts_the_chain(tmp_path):
    valkey_tls.ensure(tmp_path, {"valkey": ["redis"]})
    context = ssl.create_default_context(cafile=str(tmp_path / "trust/ca.crt"))
    assert context.verify_flags & ssl.VERIFY_X509_STRICT
    store = context.get_ca_certs()
    assert store and store[0]["subject"]


def test_a_second_run_keeps_everything(tmp_path):
    valkey_tls.ensure(tmp_path, {"valkey": ["redis"]})
    before = {p: (tmp_path / p).read_bytes() for p in ("ca/ca.crt", "servers/valkey/server.crt")}
    assert valkey_tls.ensure(tmp_path, {"valkey": ["redis"]}) == []
    assert before == {p: (tmp_path / p).read_bytes() for p in before}


def test_other_hosts_or_a_certificate_due_soon_get_a_new_server_certificate(tmp_path, monkeypatch):
    valkey_tls.ensure(tmp_path, {"valkey": ["redis"]})
    ca = (tmp_path / "ca/ca.crt").read_bytes()
    assert valkey_tls.ensure(tmp_path, {"valkey": ["redis", "brutor-redis"]}) == ["valkey"]
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=valkey_tls.SERVER_DAYS - 10)
    monkeypatch.setattr(valkey_tls, "_now", lambda: later)
    assert valkey_tls.ensure(tmp_path, {"valkey": ["redis", "brutor-redis"]}) == ["valkey"]
    assert (tmp_path / "ca/ca.crt").read_bytes() == ca, "the CA is kept"


def test_a_server_certificate_of_another_ca_is_replaced(tmp_path):
    valkey_tls.ensure(tmp_path / "a", {"valkey": ["redis"]})
    valkey_tls.ensure(tmp_path / "b", {"valkey": ["redis"]})
    (tmp_path / "a/servers/valkey/server.crt").chmod(0o644)
    (tmp_path / "a/servers/valkey/server.crt").write_bytes((tmp_path / "b/servers/valkey/server.crt").read_bytes())
    assert valkey_tls.ensure(tmp_path / "a", {"valkey": ["redis"]}) == ["valkey"]
    _cert(tmp_path / "a/servers/valkey/server.crt").verify_directly_issued_by(_cert(tmp_path / "a/ca/ca.crt"))


def test_one_ca_signs_every_server_named(tmp_path):
    """Valkey and the SPIRE OIDC Discovery Provider under one CA: one trust
    file verifies both."""
    made = valkey_tls.ensure(tmp_path, {"valkey": ["redis"], "spire-oidc": ["spire-oidc"]})
    assert made == ["ca", "valkey", "spire-oidc"]
    ca = _cert(tmp_path / "trust/ca.crt")
    for server in ("valkey", "spire-oidc"):
        _cert(tmp_path / f"servers/{server}/server.crt").verify_directly_issued_by(ca)
    # A server added later gets a certificate of the same CA.
    assert valkey_tls.ensure(tmp_path, {"valkey": ["redis"], "other": ["x"]}) == ["other"]
    _cert(tmp_path / "servers/other/server.crt").verify_directly_issued_by(ca)


def test_the_command_line_names_each_server_its_owner_and_hosts():
    assert valkey_tls.parse_server("valkey:999=redis,brutor-redis") == ("valkey", 999, ["redis", "brutor-redis"])
    assert valkey_tls.parse_server("spire-oidc=spire-oidc") == ("spire-oidc", None, ["spire-oidc"])
    import argparse
    import pytest
    for bad in ("valkey", "=redis", "Bad Name=x"):
        with pytest.raises(argparse.ArgumentTypeError):
            valkey_tls.parse_server(bad)


# -- Signing with an existing CA only, for a service outside the package -----


def test_with_existing_ca_a_server_is_signed_by_the_ca_that_is_there(tmp_path):
    valkey_tls.ensure(tmp_path, {"valkey": ["redis"]})
    ca = (tmp_path / "ca/ca.crt").read_bytes()
    made = valkey_tls.ensure(tmp_path, {"demo-oidc": ["demo-oidc", "localhost"]}, existing_ca=True)
    assert made == ["demo-oidc"]
    assert (tmp_path / "ca/ca.crt").read_bytes() == ca
    _cert(tmp_path / "servers/demo-oidc/server.crt").verify_directly_issued_by(_cert(tmp_path / "ca/ca.crt"))


def test_with_existing_ca_and_no_ca_nothing_is_made(tmp_path):
    import pytest

    with pytest.raises(valkey_tls.InstallCaError, match="no installation CA"):
        valkey_tls.ensure(tmp_path, {"demo-oidc": ["demo-oidc"]}, existing_ca=True)
    assert not list(tmp_path.rglob("*.crt")) and not list(tmp_path.rglob("*.key"))


# -- Extra trust roots: CAs of the operator's own, besides the installation's -


def _other_ca(name="Operator CA", **kwargs):
    key, cert = valkey_tls.make_ca(name)
    return cert.public_bytes(valkey_tls.serialization.Encoding.PEM)


def test_extra_cas_are_added_to_the_trust_file_after_the_installation_ca(tmp_path):
    extra = tmp_path / "extra"
    extra.mkdir()
    first, second = _other_ca("Corporate root"), _other_ca("Cluster CA")
    (extra / "b-cluster.crt").write_bytes(second)
    (extra / "a-corporate.pem").write_bytes(first)
    (extra / "README.md").write_text("Put CA certificates here.")
    valkey_tls.ensure(tmp_path / "tls", {"valkey": ["redis"]}, extra_trust=extra)
    trust = (tmp_path / "tls/trust/ca.crt").read_bytes()
    install = (tmp_path / "tls/ca/ca.crt").read_bytes()
    assert trust == install + first + second, "the installation's CA first, then the files by name"
    # Python and the core both read a bundle of several roots.
    context = ssl.create_default_context(cafile=str(tmp_path / "tls/trust/ca.crt"))
    assert len(context.get_ca_certs()) == 3
    # Removed from the directory: no longer trusted at the next run.
    (extra / "a-corporate.pem").unlink()
    valkey_tls.ensure(tmp_path / "tls", {"valkey": ["redis"]}, extra_trust=extra)
    assert (tmp_path / "tls/trust/ca.crt").read_bytes() == install + second


def test_an_empty_or_missing_extra_directory_trusts_the_installation_ca_alone(tmp_path):
    (tmp_path / "extra").mkdir()
    for directory in (tmp_path / "extra", tmp_path / "absent"):
        valkey_tls.ensure(tmp_path / "tls", {"valkey": ["redis"]}, extra_trust=directory)
        assert (tmp_path / "tls/trust/ca.crt").read_bytes() == (tmp_path / "tls/ca/ca.crt").read_bytes()


def test_an_extra_file_that_is_not_a_ca_certificate_is_refused_by_name_without_its_content(tmp_path):
    import pytest

    valkey_tls.ensure(tmp_path / "tls", {"valkey": ["redis"]})
    trusted = (tmp_path / "tls/trust/ca.crt").read_bytes()
    server_cert = (tmp_path / "tls/servers/valkey/server.crt").read_bytes()
    key = (tmp_path / "tls/ca/ca.key").read_bytes()
    expired_key, expired = valkey_tls.make_ca("Expired CA")
    import datetime as _dt
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    old = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired CA")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired CA")]))
        .public_key(expired_key.public_key()).serial_number(1)
        .not_valid_before(_dt.datetime(2020, 1, 1, tzinfo=_dt.timezone.utc))
        .not_valid_after(_dt.datetime(2021, 1, 1, tzinfo=_dt.timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(expired_key, hashes.SHA256())
    ).public_bytes(valkey_tls.serialization.Encoding.PEM)
    cases = {
        "a private key": (key, "holds something other than certificates"),
        "a server's certificate": (server_cert, "is not a certificate authority"),
        "an expired CA": (old, "has expired"),
        "no certificate": (b"not PEM at all\n", "holds no certificate"),
    }
    for what, (content, problem) in cases.items():
        extra = tmp_path / f"extra-{what.replace(' ', '-')}"
        extra.mkdir()
        (extra / "bad.crt").write_bytes(content)
        with pytest.raises(valkey_tls.InstallCaError) as refused:
            valkey_tls.ensure(tmp_path / "tls", {"valkey": ["redis"]}, extra_trust=extra)
        message = str(refused.value)
        assert "bad.crt" in message and problem in message, (what, message)
        assert "PRIVATE KEY" not in message and "BEGIN" not in message, what
        # Refused: the trust file is left as it was.
        assert (tmp_path / "tls/trust/ca.crt").read_bytes() == trusted, what


def test_the_command_line_signs_with_the_existing_ca_and_reads_the_extra_directory(tmp_path, capsys):
    import pytest

    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "corp.crt").write_bytes(_other_ca("Corporate root"))
    valkey_tls.main([str(tmp_path / "tls"), "--server", "valkey=redis", "--extra-trust", str(extra)])
    out = capsys.readouterr().out
    assert "install-ca: ca, valkey" in out and "trusted besides it: CN=Corporate root (corp.crt)" in out
    valkey_tls.main([str(tmp_path / "tls"), "--server", "demo=demo", "--existing-ca"])
    assert "install-ca: demo" in capsys.readouterr().out
    with pytest.raises(SystemExit) as stopped:
        valkey_tls.main([str(tmp_path / "none"), "--server", "demo=demo", "--existing-ca"])
    assert "no installation CA" in str(stopped.value)

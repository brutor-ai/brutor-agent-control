# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The health check of spire-tls-helper, and with `--gateway` a part of the
Core Gateway's (docker-compose.mtls.yml).

Healthy when all of these hold, else it says which one failed and exits 1:
  * spiffe-helper reports itself ready (http://127.0.0.1:8081/ready, its own
    health listener: the first X.509-SVID written and renewals succeeding);
  * svid.pem, svid_key.pem and svid_bundle.pem are in /run/brutor/mtls;
  * the key is no file anyone but its owner and group may read;
  * the leaf certificate of svid.pem is valid now (notBefore in the past,
    notAfter in the future) and names spiffe://brutor.local/brutor-core;
  * more than a third of its life is left. SPIRE renews it at half of its
    life, so less means that nobody renews it: for the package's one hour,
    this says so twenty minutes before the certificate ends (Docker calls the
    container unhealthy after three such answers, a minute and a half later).

`--gateway` is the same check from the gateway's container, without asking
spiffe-helper. spire-tls-helper lives in the SPIRE Agent's process namespace
and stops with it, and Docker does not start it again reliably; a stopped
container reports no health, so the gateway, which needs the certificate,
reports it. It also writes the reason into the gateway's own log.

Standard library only: the certificate's validity is read from its DER with a
minimal parser of the X.509 structure (RFC 5280, section 4.1). No key byte is
read. Nothing is printed on success.
"""

from __future__ import annotations

import base64
import datetime as dt
import os
import re
import stat
import sys
import urllib.request
from pathlib import Path

DIRECTORY = Path(os.environ.get("BRUTOR_TLS_HELPER_DIR", "/run/brutor/mtls"))
READY = os.environ.get("BRUTOR_TLS_HELPER_READY_URL", "http://127.0.0.1:8081/ready")
SPIFFE_ID = os.environ.get("BRUTOR_TLS_HELPER_SPIFFE_ID", "spiffe://brutor.local/brutor-core")
FILES = ("svid.pem", "svid_key.pem", "svid_bundle.pem")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


AGAIN = "run the package's start script again with --with-spire --with-mtls (Windows: -WithSpire -WithMtls)"
#: The container's own log: its first process's standard error.
LOG = Path(os.environ.get("BRUTOR_TLS_CHECK_LOG", "/proc/1/fd/2"))


class Unhealthy(Exception):
    pass


def _element(der: bytes, at: int) -> tuple[int, int, int]:
    """(tag, start of the content, end of the content) of the DER element at `at`."""
    if at + 2 > len(der):
        raise Unhealthy("the certificate is truncated")
    tag, length = der[at], der[at + 1]
    at += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or at + count > len(der):
            raise Unhealthy("the certificate has an unreadable length")
        length = int.from_bytes(der[at:at + count], "big")
        at += count
    if at + length > len(der):
        raise Unhealthy("the certificate is truncated")
    return tag, at, at + length


def _children(der: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    found, at = [], start
    while at < end:
        element = _element(der, at)
        found.append(element)
        at = element[2]
    return found


def _time(der: bytes, element: tuple[int, int, int]) -> dt.datetime:
    tag, start, end = element
    text = der[start:end].decode("ascii")
    if tag == 0x17:  # UTCTime, YYMMDDHHMMSSZ
        moment = dt.datetime.strptime(text, "%y%m%d%H%M%SZ")
    elif tag == 0x18:  # GeneralizedTime, YYYYMMDDHHMMSSZ
        moment = dt.datetime.strptime(text, "%Y%m%d%H%M%SZ")
    else:
        raise Unhealthy("the certificate's validity is not a time")
    return moment.replace(tzinfo=dt.timezone.utc)


def validity(der: bytes) -> tuple[dt.datetime, dt.datetime]:
    """notBefore and notAfter of a DER certificate."""
    _, start, end = _element(der, 0)                      # Certificate
    tbs = _children(der, start, end)[0]                   # TBSCertificate
    fields = _children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xA0:                   # [0] version
        fields = fields[1:]
    # serialNumber, signature, issuer, validity
    if len(fields) < 4:
        raise Unhealthy("the certificate has no validity")
    times = _children(der, fields[3][1], fields[3][2])
    if len(times) != 2:
        raise Unhealthy("the certificate's validity is malformed")
    return _time(der, times[0]), _time(der, times[1])


def leaf_der(pem: bytes) -> bytes:
    found = PEM.search(pem)
    if not found:
        raise Unhealthy("svid.pem holds no certificate")
    return base64.b64decode(b"".join(found.group(1).split()))


def check(now: dt.datetime | None = None, ready_url: str | None = READY) -> None:
    if ready_url:
        try:
            with urllib.request.urlopen(ready_url, timeout=3) as answer:  # noqa: S310 (a fixed loopback URL)
                if answer.status != 200:
                    raise Unhealthy(f"spiffe-helper is not ready (HTTP {answer.status})")
        except OSError as error:
            raise Unhealthy(f"spiffe-helper is not ready ({getattr(error, 'reason', error)})") from None
    for name in FILES:
        if not (DIRECTORY / name).is_file():
            raise Unhealthy(f"{name} is not in {DIRECTORY} yet")
    mode = stat.S_IMODE((DIRECTORY / "svid_key.pem").stat().st_mode)
    if mode & 0o007:
        raise Unhealthy(f"svid_key.pem may be read by anyone (mode {mode:04o})")
    der = leaf_der((DIRECTORY / "svid.pem").read_bytes())
    not_before, not_after = validity(der)
    now = now or dt.datetime.now(dt.timezone.utc)
    if not not_before <= now < not_after:
        raise Unhealthy(f"the server certificate is not valid now (valid {not_before:%FT%TZ} to {not_after:%FT%TZ})")
    if SPIFFE_ID.encode() not in der:
        raise Unhealthy(f"the server certificate does not name {SPIFFE_ID}")
    if not_after - now < (not_after - not_before) / 3:
        raise Unhealthy(f"the server certificate is not being renewed: it ends at {not_after:%FT%TZ}, and SPIRE renews "
                        "it at half of its life. Do spire-agent and spire-tls-helper run?")


def gateway() -> int:
    try:
        check(ready_url=None)
    except Unhealthy as unhealthy:
        reason = str(unhealthy)
        text = f"WARNING: the mutual-TLS listener: {reason}{'' if reason.endswith('?') else '.'} To repair it, {AGAIN}."
        print(text, file=sys.stderr)
        try:
            with LOG.open("a") as log:
                log.write(text + "\n")
        except OSError:
            pass  # the health check's own output has it
        return 1
    return 0


def main() -> int:
    if sys.argv[1:] == ["--gateway"]:
        return gateway()
    try:
        check()
    except Unhealthy as unhealthy:
        print(f"spire-tls-helper: {unhealthy}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

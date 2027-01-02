# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A person for the end-to-end runs: an administrator with an authenticator app.

A new installation gives an administrator no session without a second factor.
A script that needs no person uses a service account (`python main.py
automation-token`, or the Admin Console). These runs play the person: they
approve contracts, sign the CLI in and open the console, so they set up an
authenticator app as a person does, and keep its secret in a file of their own.

    person.py sign-in --base URL --username NAME --keep FILE [--kind system]
                            the password on standard input; prints the session
                            token. The first time it sets up the app.
    person.py code --keep FILE
                            prints a code that was not used before (waits for
                            the next one when it has to: up to 30 seconds)

FILE holds the secret of the app and the last code's time step, readable by its
owner alone. For test installations: whoever has the file has the factor.

Standard library only. As a module: `sign_in(...)`, `fresh_code(...)`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request

STEP = 30


class Refused(Exception):
    pass


def _post(base, path, body):
    request = urllib.request.Request(
        base.rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        raise Refused(f"POST {path}: HTTP {error.code}: {error.read().decode(errors='replace')[:300]}") from None


def _read(keep):
    try:
        with open(keep, encoding="utf-8") as kept:
            return json.load(kept)
    except FileNotFoundError:
        return None


def _write(keep, secret, step):
    fd = os.open(keep + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fresh:
        json.dump({"secret": secret, "step": step}, fresh)
    os.replace(keep + ".tmp", keep)


def code_at(secret, step):
    """The six digits of RFC 6238 for one time step."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def fresh_code(keep, *, secret=None):
    """A code of a time step later than the last one used: a code is good once."""
    kept = {"secret": secret, "step": 0} if secret else _read(keep)
    if not kept:
        raise Refused(f"{keep} holds no authenticator: sign in first")
    while (step := int(time.time()) // STEP) <= kept["step"]:
        time.sleep(1)
    _write(keep, kept["secret"], step)
    return code_at(kept["secret"], step)


def sign_in(base, username, password, keep, *, tenant_id="default", kind="tenant"):
    """The session token of a complete sign-in."""
    body = {"username": username, "password": password}
    if kind == "tenant":
        body["tenant_id"] = tenant_id
    said = _post(base, f"/v1/admin/users/{kind}/login", body)
    if said.get("requires_2fa_enrollment"):
        step = {"temp_token": said["temp_token"]}
        secret = _post(base, "/v1/admin/users/login/2fa/enroll/setup", step)["secret"]
        said = _post(base, "/v1/admin/users/login/2fa/enroll/verify", {**step, "code": fresh_code(keep, secret=secret)})
    elif said.get("requires_2fa"):
        said = _post(base, "/v1/admin/users/login/2fa", {"temp_token": said["temp_token"], "code": fresh_code(keep)})
    token = said.get("access_token") or said.get("token")
    if not token:
        raise Refused(f"the sign-in of {username} issued no session: {sorted(said)}")
    return token


def main(argv):
    parser = argparse.ArgumentParser(prog="person.py", description="An administrator with an authenticator app, for test runs.")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("sign-in")
    one.add_argument("--base", required=True)
    one.add_argument("--username", required=True)
    one.add_argument("--tenant", default="default")
    one.add_argument("--kind", choices=("tenant", "system"), default="tenant")
    one.add_argument("--keep", required=True)
    commands.add_parser("code").add_argument("--keep", required=True)
    given = parser.parse_args(argv)
    try:
        if given.command == "code":
            print(fresh_code(given.keep))
        else:
            print(sign_in(given.base, given.username, sys.stdin.readline().rstrip("\n"), given.keep,
                          tenant_id=given.tenant, kind=given.kind))
    except Refused as refused:
        print(f"person.py: {refused}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

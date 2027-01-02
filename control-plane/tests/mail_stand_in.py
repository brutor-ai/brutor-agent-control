# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Stand-ins for the mail services: Amazon SES with what gives a process its keys
(the agent of EKS Pod Identity, the ECS task endpoint, STS), served on
loopback; and Resend, as the transport of its client.

The AWS one checks every signature from what arrived on the wire, with a
calculation of its own, and keeps what it took. Nothing here has an address
of AWS or of Resend, and `aws()` takes every way to an AWS credential of the
person at this machine out of the environment.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs

import httpx

from app.services import aws_role
from app.services.email import choice, resend, ses

REGION = "eu-west-1"
FROM = "noreply@mail.example"
SETTINGS = {"BRUTOR_MAIL_SENDER": "ses", "BRUTOR_SES_REGION": REGION, "BRUTOR_SES_FROM_EMAIL": FROM}
ROLE_ARN = "arn:aws:iam::111122223333:role/mail"
#: Every name by which the AWS SDK or our code finds a credential.
CREDENTIAL_NAMES = (
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
    "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
)
MAIL_NAMES = ("BRUTOR_MAIL_SENDER", "BRUTOR_RESEND_API_KEY", "BRUTOR_RESEND_FROM_EMAIL", "BRUTOR_SES_REGION",
              "BRUTOR_SES_FROM_EMAIL", "BRUTOR_SES_CONFIGURATION_SET")


class Gone(Exception):
    """End the connection without an answer."""


@contextmanager
def _served(answer: Callable[[BaseHTTPRequestHandler, bytes], Tuple[int, bytes]]) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: Any) -> None: ...

        def _do(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            self.close_connection = True
            try:
                status, said = answer(self, body)
            except Gone:
                return
            self.send_response(status)
            self.send_header("content-length", str(len(said)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(said)

        do_GET = do_POST = _do

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, name="mail-stand-in")
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _sign(key: bytes, text: str) -> bytes:
    return hmac.digest(key, text.encode(), "sha256")


class Aws:
    def __init__(self, folder: Path) -> None:
        self.address = ""
        self.token_file = folder / "token"
        self.token_file.write_text("a-token-of-kubernetes\n")
        self.good_tokens = {"a-token-of-kubernetes"}
        self.keys = self.new_keys()
        self.keys_hold = timedelta(hours=6)
        #: How the keys were asked for, in order: pod, ecs, web-identity.
        self.asked: List[str] = []
        #: What SES took, in order.
        self.taken: List[Dict[str, Any]] = []
        #: Calls that reached SES to send, taken or not.
        self.calls = 0
        #: Answers to the next mails, before SES takes one again: status, error, message.
        self.refusals: List[Tuple[int, str, str]] = []
        #: End the connection without an answer, after the mail was taken.
        self.silent = False
        self.account: Dict[str, Any] = {
            "ProductionAccessEnabled": True, "SendingEnabled": True, "EnforcementStatus": "HEALTHY",
            "SendQuota": {"Max24HourSend": 50000.0, "MaxSendRate": 14.0, "SentLast24Hours": 3.0}}
        self.account_status = 200
        self.asked_for_account = 0
        self.badly_signed = 0

    def new_keys(self) -> Dict[str, str]:
        self.keys = {"id": "ASIA" + secrets.token_hex(8).upper(), "secret": secrets.token_urlsafe(30),
                     "token": secrets.token_urlsafe(40)}
        return self.keys

    # --- the services ------------------------------------------------------------------

    def answer(self, request: BaseHTTPRequestHandler, body: bytes) -> Tuple[int, bytes]:
        if request.path == "/v1/credentials":
            return self._give("pod", request.headers["authorization"] in self.good_tokens)
        if request.path == "/v2/credentials/task":
            return self._give("ecs", request.headers["authorization"] is None)
        if request.path == "/":
            return self._sts(parse_qs(body.decode()))
        status, said = self._ses(request, body)
        return status, json.dumps(said).encode()

    def _end(self) -> str:
        return f"{datetime.now(timezone.utc) + self.keys_hold:%Y-%m-%dT%H:%M:%SZ}"

    def _give(self, how: str, may: bool) -> Tuple[int, bytes]:
        if not may:
            return 401, b"{}"
        self.asked.append(how)
        return 200, json.dumps({"AccessKeyId": self.keys["id"], "SecretAccessKey": self.keys["secret"],
                                "Token": self.keys["token"], "Expiration": self._end()}).encode()

    def _sts(self, form: Dict[str, List[str]]) -> Tuple[int, bytes]:
        wanted = {"Action": ["AssumeRoleWithWebIdentity"], "Version": ["2011-06-15"], "RoleArn": [ROLE_ARN]}
        if {name: form.get(name) for name in wanted} != wanted or form["WebIdentityToken"][0] not in self.good_tokens:
            return 403, b"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>"
        self.asked.append("web-identity")
        return 200, (
            '<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            f"<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{self.keys['id']}</AccessKeyId>"
            f"<SecretAccessKey>{self.keys['secret']}</SecretAccessKey><SessionToken>{self.keys['token']}</SessionToken>"
            f"<Expiration>{self._end()}</Expiration></Credentials></AssumeRoleWithWebIdentityResult>"
            "</AssumeRoleWithWebIdentityResponse>").encode()

    def _ses(self, request: BaseHTTPRequestHandler, body: bytes) -> Tuple[int, Dict[str, Any]]:
        if not self._is_signed(request, body):
            self.badly_signed += 1
            return 403, {"__type": "InvalidSignatureException", "message": "no"}
        if (request.command, request.path) == ("GET", "/v2/email/account"):
            self.asked_for_account += 1
            return self.account_status, self.account if self.account_status == 200 else {"__type": "AccessDeniedException"}
        if (request.command, request.path) != ("POST", "/v2/email/outbound-emails"):
            return 404, {"__type": "UnknownOperationException"}
        self.calls += 1
        if self.refusals:
            status, error, says = self.refusals.pop(0)
            return status, {"__type": error, "message": says}
        self.taken.append(json.loads(body))
        if self.silent:
            raise Gone
        return 200, {"MessageId": f"0102-{len(self.taken)}"}

    def _is_signed(self, request: BaseHTTPRequestHandler, body: bytes) -> bool:
        """From what arrived on the wire, not with the code under test."""
        found = re.fullmatch(
            rf"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{{8}})/{REGION}/ses/aws4_request, "
            r"SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", request.headers.get("authorization", ""))
        if found is None:
            return False
        who, day, names, given = found.groups()
        at = request.headers["x-amz-date"]
        age = datetime.now(timezone.utc) - datetime.strptime(at, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        needed = {"host", "x-amz-date", "x-amz-security-token"} | ({"content-type"} if body else set())
        if (who != self.keys["id"] or not at.startswith(day) or abs(age) > timedelta(minutes=5)
                or not needed <= set(names.split(";")) or request.headers["x-amz-security-token"] != self.keys["token"]):
            return False
        lines = [f"{name}:{request.headers[name].strip()}" for name in names.split(";")]
        asked = "\n".join([request.command, request.path, "", *lines, "", names, hashlib.sha256(body).hexdigest()])
        text = f"AWS4-HMAC-SHA256\n{at}\n{day}/{REGION}/ses/aws4_request\n{hashlib.sha256(asked.encode()).hexdigest()}"
        key = b"AWS4" + self.keys["secret"].encode()
        for part in (day, REGION, "ses", "aws4_request"):
            key = _sign(key, part)
        return hmac.compare_digest(_sign(key, text).hex(), given)


def _clean(patch: Any) -> None:
    for name in (*CREDENTIAL_NAMES, *MAIL_NAMES):
        patch.delenv(name, raising=False)
    # The SDK would look into these files and ask the machine: neither is there.
    patch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
    patch.setenv("AWS_CONFIG_FILE", "/dev/null")
    patch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    patch.setattr(choice, "_ses", None)


def give_role(patch: Any, how: str, made: Aws) -> None:
    """The variables a platform sets for a process with a role."""
    for name in CREDENTIAL_NAMES:
        patch.delenv(name, raising=False)
    if how == "pod":
        patch.setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", aws_role.POD_IDENTITY[0])
        patch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", str(made.token_file))
    elif how == "ecs":
        patch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/task")
    elif how == "web-identity":
        patch.setenv("AWS_ROLE_ARN", ROLE_ARN)
        patch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(made.token_file))


@contextmanager
def aws(patch: Any, folder: Path, how: str = "pod") -> Iterator[Aws]:
    """Amazon SES chosen by setting, with a role, and the stand-in behind it."""
    made = Aws(folder)
    _clean(patch)
    with _served(made.answer) as address:
        made.address = address
        patch.setattr(aws_role, "POD_IDENTITY", (f"{address}/v1/credentials",))
        patch.setattr(aws_role, "ECS", address)
        patch.setattr(aws_role, "sts_address", lambda region: address)
        patch.setattr(ses, "ses_address", lambda region: address)
        patch.setattr(ses, "_PAUSES", (0.0, 0.0))
        patch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "127.0.0.1")
        # This file is on the stack of every connection: the suite's wall
        # (`tests/hermetic.py`) lets those through, and no other.
        real_call, real_ask = aws_role.call, aws_role.MachineRole._ask

        def call(*args: Any, **kwargs: Any) -> Any:
            return real_call(*args, **kwargs)

        def ask(role: Any) -> Any:
            return real_ask(role)

        patch.setattr(aws_role, "call", call)
        patch.setattr(aws_role.MachineRole, "_ask", ask)
        for name, value in SETTINGS.items():
            patch.setenv(name, value)
        give_role(patch, how, made)
        yield made


@contextmanager
def resend_service(patch: Any, key: Optional[str] = "re_a-key", status: int = 200) -> Iterator[List[Dict[str, Any]]]:
    """Resend with its key set and nothing else, as before there was a
    choice: what it was sent, header and body."""
    got: List[Dict[str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        got.append({"url": str(request.url), "authorization": request.headers["authorization"],
                    "type": request.headers["content-type"], "body": json.loads(request.content)})
        return httpx.Response(status, json={"id": "re-1"})

    _clean(patch)
    if key:
        patch.setenv("BRUTOR_RESEND_API_KEY", key)
    patch.setattr(resend, "outbound_async_client",
                  lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(answer), **kwargs))
    yield got

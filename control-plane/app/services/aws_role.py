# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Signed calls to AWS with the role the hosting gives this process, and with
nothing else.

Three ways a platform hands a process a role, all by environment variables:

* **web identity** (IRSA, or any OIDC issuer the account trusts):
  `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`. The token is exchanged
  for keys at the region's own STS address;
* **EKS Pod Identity**: `AWS_CONTAINER_CREDENTIALS_FULL_URI` and
  `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`. The agent on the pod's machine
  gives the keys;
* **the ECS task role**: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, on the
  task's own endpoint.

Where a platform sets more than one, the first of this list is used, as the
AWS SDKs do. The keys last hours at most and live in memory only. A
long-lived key (in the environment, a profile, a file) is never looked at,
whether there is a role or not: another feature may use one through the AWS
SDK, a caller of this module never does.

The agents' addresses are fixed here and are link-local, which the outbound
policy refuses for good reason; so they are a first-party service of three
known origins (`first_party_http`), and a variable that names another
address is refused. STS and the service itself are public addresses and go
through `outbound_http`: the outbound policy and BRUTOR_OUTBOUND_PROXY hold.

The signature is AWS Signature Version 4, from the standard library.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

import httpx

from app import env_vars as E
from app.env_registry import Problem
from app.services.first_party_http import first_party_client, register_service
from app.services.outbound_http import outbound_client
from app.services.outbound_policy import as_ourselves

#: The agent of EKS Pod Identity. The pod's token goes nowhere else.
POD_IDENTITY = ("http://169.254.170.23/v1/credentials", "http://[fd00:ec2::23]/v1/credentials")
#: The endpoint of an ECS task; the variable holds the path.
ECS = "http://169.254.170.2"


def sts_address(region: str) -> str:
    return f"https://sts.{region}.amazonaws.com"


register_service("aws-role", lambda: (*POD_IDENTITY, ECS))

#: New keys are asked for so long before the old ones end.
_RENEWED_BEFORE = timedelta(minutes=5)
_LARGEST_ANSWER = 1024 * 1024
_KEY_TIMES = httpx.Timeout(5.0, connect=3.0)
_CALL_TIMES = httpx.Timeout(15.0, connect=5.0)
_ERROR_NAME = re.compile(r"[A-Za-z0-9_.]{1,64}")


class NoRole(Exception):
    """The hosting gave no keys. Nothing was sent to the service."""


class NotReached(Exception):
    """No connection was made: the call did not arrive."""


class NoAnswer(Exception):
    """The call may have arrived. What became of it, nobody told us."""


@dataclass(frozen=True, repr=False)
class Keys:
    id: str
    secret: str
    token: str
    end: datetime


@dataclass(frozen=True, repr=False)
class Answer:
    status: int
    content: Dict[str, Any]
    #: AWS's name of the error, without its namespace; empty when it went well.
    error: str


def role_problems(why: str) -> List[Problem]:
    """What keeps this process from having a role of its own, for a setting
    that needs one (`why`). Names of variables only."""
    if E.AWS_ROLE_ARN.is_set() or E.AWS_WEB_IDENTITY_TOKEN_FILE.is_set():
        return [
            Problem("missing", var.name, f"{why}, and a web identity needs both {E.AWS_ROLE_ARN.name} and "
                                         f"{E.AWS_WEB_IDENTITY_TOKEN_FILE.name}: annotate the service account with its role")
            for var in (E.AWS_ROLE_ARN, E.AWS_WEB_IDENTITY_TOKEN_FILE) if not var.is_set()
        ]
    if E.AWS_CONTAINER_CREDENTIALS_FULL_URI.is_set():
        if E.AWS_CONTAINER_CREDENTIALS_FULL_URI.string() not in POD_IDENTITY:
            return [Problem("invalid", E.AWS_CONTAINER_CREDENTIALS_FULL_URI.name,
                            f"the address of the EKS Pod Identity agent, as Kubernetes sets it ({why})")]
        if not E.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE.is_set():
            return [Problem("missing", E.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE.name,
                            f"{why}, and EKS Pod Identity sets it beside {E.AWS_CONTAINER_CREDENTIALS_FULL_URI.name}")]
        return []
    if E.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.is_set():
        if not (E.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.string() or "").startswith("/"):
            return [Problem("invalid", E.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.name, f"a path, as ECS sets it ({why})")]
        return []
    return [Problem("missing", E.AWS_ROLE_ARN.name,
                    f"{why}, and this process has no AWS role: give its service account one with IRSA or EKS Pod "
                    "Identity, or its ECS task a task role. A long-lived access key is not used")]


class MachineRole:
    """The keys of this process's role, asked for when they are needed."""

    def __init__(self, region: str) -> None:
        self._region = region
        self._lock = threading.Lock()
        self._keys: Optional[Keys] = None

    def keys(self) -> Keys:
        with self._lock:
            now = datetime.now(timezone.utc)
            if self._keys is None or self._keys.end - _RENEWED_BEFORE <= now:
                try:
                    self._keys = self._ask()
                except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, KeyError, TypeError) as error:
                    # The old ones are good until their end.
                    if self._keys is None or self._keys.end <= now:
                        self._keys = None
                        # What went wrong may quote a token or an address: its type is enough.
                        raise NoRole(type(error).__name__) from None
            return self._keys

    def forget(self) -> None:
        """AWS refused the keys: the next call asks for new ones."""
        with self._lock:
            self._keys = None

    def _ask(self) -> Keys:
        if role_problems(""):
            raise ValueError("no role")
        if E.AWS_ROLE_ARN.is_set():
            return self._web_identity()
        return self._container()

    def _container(self) -> Keys:
        address, headers = E.AWS_CONTAINER_CREDENTIALS_FULL_URI.string(), {}
        if address:
            # Read each time: Kubernetes replaces it.
            token = Path(E.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE.require()).read_text(encoding="utf-8").strip()
            headers["Authorization"] = token
        else:
            address = ECS + E.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI.require()
        with first_party_client("aws-role", timeout=_KEY_TIMES) as http:
            answer = http.get(address, headers=headers)
        answer.raise_for_status()
        said = answer.json()
        return _keys(said["AccessKeyId"], said["SecretAccessKey"], said["Token"], said["Expiration"])

    def _web_identity(self) -> Keys:
        token = Path(E.AWS_WEB_IDENTITY_TOKEN_FILE.require()).read_text(encoding="utf-8").strip()
        address = sts_address(self._region)
        with as_ourselves(address), outbound_client(timeout=_KEY_TIMES) as http:
            answer = http.post(address + "/", data={
                "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": E.AWS_ROLE_ARN.require(),
                "RoleSessionName": "brutor-control-plane", "WebIdentityToken": token,
            })
        answer.raise_for_status()
        return _keys(*(_element(answer.text, name)
                       for name in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")))


def _keys(key_id: Any, secret: Any, token: Any, end: Any) -> Keys:
    if not all(isinstance(part, str) and part for part in (key_id, secret, token, end)):
        raise ValueError("not keys")
    until = datetime.fromisoformat(end)
    return Keys(key_id, secret, token, until if until.tzinfo else until.replace(tzinfo=timezone.utc))


def _element(xml: str, name: str) -> str:
    """The text of the one element `name`. Keys and times hold nothing XML
    would escape, so no parser is needed for four of them."""
    found = re.findall(rf"<{name}>([^<>&]+)</{name}>", xml)
    if len(found) != 1:
        raise ValueError(f"the answer has no {name}")
    return found[0].strip()


# --- the signature -------------------------------------------------------------------


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def signature(
    keys: Keys, service: str, region: str, at: datetime, method: str, path: str, headers: Mapping[str, str], body: bytes
) -> str:
    """The value of `Authorization` for a call without a query. `headers`: all
    that are signed, `host` and `x-amz-date` among them. `path`: of plain
    letters, as all of ours are."""
    lower = {name.lower(): " ".join(value.split()) for name, value in headers.items()}
    names = ";".join(sorted(lower))
    lines = "".join(f"{name}:{lower[name]}\n" for name in sorted(lower))
    request = "\n".join((method, path, "", lines, names, hashlib.sha256(body).hexdigest()))
    day = f"{at:%Y%m%d}"
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(("AWS4-HMAC-SHA256", lower["x-amz-date"], scope, hashlib.sha256(request.encode()).hexdigest()))
    key = f"AWS4{keys.secret}".encode()
    for part in (day, region, service, "aws4_request"):
        key = _hmac(key, part)
    return (f"AWS4-HMAC-SHA256 Credential={keys.id}/{scope}, SignedHeaders={names}, "
            f"Signature={_hmac(key, to_sign).hex()}")


def call(
    role: MachineRole, service: str, region: str, address: str, method: str, path: str,
    content: Optional[Mapping[str, Any]] = None, timeout: httpx.Timeout = _CALL_TIMES,
) -> Answer:
    """One signed call, made once. `content` goes as JSON. Raises `NoRole`,
    `NotReached` or `NoAnswer`; an error of the service is an `Answer`."""
    keys, at = role.keys(), datetime.now(timezone.utc)
    body = b"" if content is None else json.dumps(content).encode()
    headers = {
        "host": urlsplit(address).netloc,
        "x-amz-date": f"{at:%Y%m%dT%H%M%SZ}",
        "x-amz-security-token": keys.token,
        "accept-encoding": "identity",
    }
    if content is not None:
        headers["content-type"] = "application/json"
    headers["authorization"] = signature(keys, service, region, at, method, path, headers, body)
    said = b""
    try:
        with (
            as_ourselves(address),
            outbound_client(timeout=timeout) as http,
            http.stream(method, address + path, headers=headers, content=body) as answer,
        ):
            for part in answer.iter_bytes():
                said += part
                if len(said) > _LARGEST_ANSWER:
                    raise NoAnswer("the answer is too long")
            status, named = answer.status_code, answer.headers.get("x-amzn-errortype", "")
    # The policy's refusal is a ConnectError; a tunnel the egress proxy refuses, a ProxyError.
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ProxyError) as error:
        raise NotReached(type(error).__name__) from None
    except httpx.HTTPError as error:
        raise NoAnswer(type(error).__name__) from None
    try:
        parsed = json.loads(said) if said else {}
    except ValueError:
        parsed = {}
    found = parsed if isinstance(parsed, dict) else {}
    if status < 300:
        return Answer(status, found, "")
    if status in (401, 403):
        role.forget()
    # "com.amazonaws.ses#MessageRejected", "MessageRejected:http://..."
    name = str(named or found.get("__type") or found.get("code") or "").split("#")[-1].split(":")[0]
    return Answer(status, found, name if _ERROR_NAME.fullmatch(name) else f"http_{status}")

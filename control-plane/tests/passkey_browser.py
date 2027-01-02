# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A person at the Admin Console in the tests: a browser page, its session,
and the devices that hold the person's passkeys."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi.testclient import TestClient

from tests.authenticator import Device
from tests.totp_codes import next_code

USERS = "/v1/admin/users"
ME = f"{USERS}/me"
LOGIN = f"{USERS}/login"


class Page:
    """A browser at `origin`. What it sends carries its session and CSRF token."""

    def __init__(self, client: TestClient, origin: str, host: Optional[str] = None) -> None:
        self.client, self.origin = client, origin
        self.host = host or origin.split("://", 1)[1].split(":")[0]
        client.headers["Origin"] = origin

    def device(self, **about: Any) -> Device:
        return Device(self.origin, self.host, **about)

    def post(self, path: str, json: Any = None, method: str = "POST") -> Any:
        answer = self.client.request(method, path, json={} if json is None else json)
        if answer.status_code < 300 and "csrf_token" in answer.text:
            token = answer.json().get("csrf_token")
            if token:
                self.client.headers["X-CSRF-Token"] = token
        return answer

    def ok(self, path: str, json: Any = None, method: str = "POST") -> Dict[str, Any]:
        answer = self.post(path, json, method)
        assert answer.status_code in (200, 201), f"{method} {path}: {answer.status_code} {answer.text}"
        return answer.json()

    def password(self, username: str, password: str, tenant_id: Optional[str] = None, kind: str = "tenant") -> Any:
        body = {"username": username, "password": password}
        return self.post(f"{USERS}/{kind}/login", {**body, "tenant_id": tenant_id} if tenant_id else body)

    def signed_in(self) -> bool:
        return self.client.get(f"{ME}/2fa/status").status_code == 200

    # --- passkeys -------------------------------------------------------------------

    def options(self, path: str, json: Any = None) -> Dict[str, Any]:
        return self.ok(path, json)["options"]

    def enrol(self, device: Optional[Device] = None, **wrong: Any) -> Device:
        """After the password: set up a passkey as the first second factor."""
        device = device or self.device()
        made = device.create(self.options(f"{LOGIN}/2fa/enroll/passkey/options"), **wrong)
        self.ok(f"{LOGIN}/2fa/enroll/passkey", {"name": "Mac", "credential": made})
        return device

    def add(self, proof: Dict[str, Any], device: Optional[Device] = None, name: str = "Mac") -> Device:
        device = device or self.device()
        made = device.create(self.options(f"{ME}/passkeys/options", proof))
        self.ok(f"{ME}/passkeys", {"name": name, "credential": made})
        return device

    def proof(self, device: Device, act: str, about: Optional[str] = None, **wrong: Any) -> Dict[str, Any]:
        asked = {"act": act, **({"about": about} if about else {})}
        return {"passkey": device.get(self.options(f"{ME}/proof/passkey", asked), **wrong)}

    def with_passkey(self, device: Device, **wrong: Any) -> Any:
        """Sign in with a passkey alone."""
        asked = self.options(f"{LOGIN}/passkey/options")
        return self.post(f"{LOGIN}/passkey", {"credential": device.get(asked, **wrong)})

    def app(self, proof: Dict[str, Any]) -> str:
        """Set up an authenticator app; its secret."""
        secret = self.ok(f"{ME}/2fa/setup", proof)["secret"]
        self.ok(f"{ME}/2fa/verify", {"code": next_code(secret)})
        return secret

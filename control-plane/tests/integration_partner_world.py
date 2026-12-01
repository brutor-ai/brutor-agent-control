# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The world of the partner integration tests: the shared cases of
`tests/fixtures/external_finding_cases.json` made real.

`PartnerHarness` is the admin harness (`tests/admin_endpoint_harness.py`)
with the partner routes, the integration admin routes, tenant `default`, the
platform service key, a limiter of this process, a fixed clock, a partner issuer whose JWKS is served by the test,
and a stand-in of the core's mTLS listener built from the contract's forward
format (the core side is the core's own test). A case's `world` is seeded
into an emptied database; its request is sent; its `expect` is held.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from tests.admin_endpoint_harness import build_admin_harness

FIXTURE = Path(__file__).parent / "fixtures" / "external_finding_cases.json"
CASES: Dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
TENANT = "default"
SOURCE = "acme-sec"
PLATFORM_KEY = "sk_brutor_api_" + "test" * 10
INTERNAL_PATH = "/v1/internal/integrations/findings"
NOTICE_PATH = "/v1/internal/integrations/findings/refused"
PUBLIC_PATH = "/v1/integrations/findings"

#: The test secrets the fixture's hashes stand for.
TEST_SECRETS = (
    "brutor_int_TEST-ONLY-current-not-a-real-secret",
    "brutor_int_TEST-ONLY-previous-not-a-real-secret",
    "brutor_int_TEST-ONLY-second-credential-not-real",
    "brutor_int_TEST-ONLY-unknown-not-a-real-secret",
)
SECRET_BY_HASH = {hashlib.sha256(s.encode()).hexdigest(): s for s in TEST_SECRETS}


def parse_time(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return aware(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# The partner's issuer: keys, JWKS, tokens
# ---------------------------------------------------------------------------

_EC_KEY = ec.generate_private_key(ec.SECP256R1())
_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID_EC, KID_RSA = "partner-k1", "partner-k2"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int_b64(value: int, length: Optional[int] = None) -> str:
    length = length or (value.bit_length() + 7) // 8
    return _b64(value.to_bytes(length, "big"))


def jwks(algorithms: List[str]) -> Dict[str, Any]:
    """The issuer's published keys: an EC key for its ES algorithm, an RSA
    key for its RS one; each states the algorithm it signs with."""
    keys = []
    ec_pub = _EC_KEY.public_key().public_numbers()
    rsa_pub = _RSA_KEY.public_key().public_numbers()
    for alg in algorithms:
        if alg.startswith("ES"):
            keys.append({"kty": "EC", "crv": "P-256", "kid": KID_EC, "alg": alg, "use": "sig",
                         "x": _int_b64(ec_pub.x, 32), "y": _int_b64(ec_pub.y, 32)})
        else:
            keys.append({"kty": "RSA", "kid": KID_RSA, "alg": alg, "use": "sig",
                         "n": _int_b64(rsa_pub.n), "e": _int_b64(rsa_pub.e)})
    return {"keys": keys}


def sign_token(token: Dict[str, Any]) -> str:
    """The compact JWT a case's `token` stands for."""
    header, claims, signature = token["header"], token["claims"], token["signature"]
    signing_input = f"{_b64(json.dumps(header, separators=(',', ':')).encode())}.{_b64(json.dumps(claims, separators=(',', ':')).encode())}"
    data = signing_input.encode()
    alg = header.get("alg", "")
    if signature == "none":
        return signing_input + "."
    if signature == "hs256_with_a_test_key":
        return signing_input + "." + _b64(hmac.new(b"a-test-hmac-key", data, hashlib.sha256).digest())
    if alg.startswith("ES"):
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        der = _EC_KEY.sign(data, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg.startswith("PS"):
        raw = _RSA_KEY.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    else:
        raw = _RSA_KEY.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if signature == "altered":
        raw = bytes([raw[0] ^ 0x01]) + raw[1:]
    return signing_input + "." + _b64(raw)


# ---------------------------------------------------------------------------
# Bodies
# ---------------------------------------------------------------------------


def compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def evidence_of(recipe: Dict[str, Any]) -> Dict[str, Any]:
    return {f"p{i}": recipe.get("fill", "x") * n for i, n in enumerate(recipe["string_lengths"])}


def body_bytes(request: Dict[str, Any]) -> bytes:
    if "raw_body" in request:
        return request["raw_body"].encode()
    if "body_recipe" in request:
        recipe = request["body_recipe"]
        document = dict(recipe["json"])
        if "evidence_recipe" in recipe:
            document["evidence"] = evidence_of(recipe["evidence_recipe"])
        text = compact(document).encode()
        raw = text + recipe.get("pad_with", " ").encode() * (recipe["pad_to_bytes"] - len(text))
        assert len(raw) == request.get("body_bytes", len(raw))
        return raw
    document = dict(request["body"])
    if "evidence_recipe" in request:
        document["evidence"] = evidence_of(request["evidence_recipe"])
    return compact(document).encode()


# ---------------------------------------------------------------------------
# The harness
# ---------------------------------------------------------------------------

#: Cases whose world holds a credential row the schema refuses: a secret
#: expiring one second more than 90 days after its rotation
#: (`ck_integration_credentials_window`). Seeded at the ceiling instead; what
#: the case is about (the replaced secret after its overlap) is unchanged.
#: Reported to the fixture's owner.
FIXTURE_ROWS_OVER_THE_CEILING = frozenset({"a_previous_secret_after_the_overlap_is_refused"})

#: Tables a case empties before it seeds its world, children first.
WORLD_TABLES = (
    "notification_deliveries",
    "assurance_inbox_events",
    "external_findings",
    "assurance_inbox_items",
    "integration_token_uses",
    "integration_credentials",
    "integration_sources",
    "agent_identities",
    "api_keys",
    "idp_servers",
    "tenant_admin_audit_logs",
)


def _redis():
    """The HTTP harness counts in this process: the application answers on
    the test client's worker threads, where the suite's network wall sees no
    opted-in caller. The same counters on Redis, across two limiters as two
    workers would hold them, are `tests/test_integration_abuse_controls.py`'s."""
    return None


class Clock:
    """The fixed time of a case, read by everything under test."""

    def __init__(self) -> None:
        self.at = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)

    def now(self) -> datetime:
        return self.at


class PartnerHarness:
    def __init__(self, database_url: Optional[str] = None) -> None:
        from app.api.v1.endpoints.admin.integration_credentials import create_integration_credentials_router
        from app.api.v1.endpoints.admin.integration_sources import create_integration_sources_router
        from app.api.v1.endpoints.integrations.findings import create_integrations_router
        from app.api.v1.endpoints.integrations.internal import create_internal_integrations_router

        self.h = build_admin_harness(
            [
                create_integrations_router(),
                create_internal_integrations_router(),
                create_integration_credentials_router(),
                create_integration_sources_router(),
            ],
            extra_tenants=(TENANT,),
            database_url=database_url,
        )
        self.client = self.h.client
        self.app = self.h.app
        self.redis = _redis()
        self.clock = Clock()
        self.jwks_state: Dict[str, Any] = {}
        self._patches: List[Any] = []
        self.install_limiter()

    # -- process state -------------------------------------------------------
    def install_limiter(self) -> None:
        from app.middleware.rate_limit import RateLimiter
        from app.services.integrations import abuse

        self.app.state.rate_limiter = RateLimiter(self.redis)
        abuse._burst_limiters.clear()
        abuse._counters.clear()

    def start(self) -> None:
        from app.services.integrations import oidc_auth

        def fetch(uri: str) -> Dict[str, Any]:
            state = self.jwks_state.get(uri)
            if state is None or state.get("jwks") != "available":
                raise oidc_auth.IssuerUnavailable("the test issuer's JWKS is down")
            return jwks(state["algorithms"])

        self._patches = [
            mock.patch("app.services.integrations.clock.now", self.clock.now),
            mock.patch("app.services.assurance_inbox._now", self.clock.now),
            mock.patch.object(oidc_auth.JWKS, "fetch", fetch),
            # The key this control plane holds; the gateway presents the same.
            mock.patch.dict(os.environ, {"BRUTOR_GATEWAY_SERVICE_API_KEY": PLATFORM_KEY}),
        ]
        for p in self._patches:
            p.start()

    def stop(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._patches = []
        self.h.close()

    # -- a case's world ------------------------------------------------------
    def reset(self, clock: Optional[str] = None) -> None:
        from sqlalchemy import text

        from app.services.integrations import oidc_auth

        self.clock.at = parse_time(clock) if clock else datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)
        oidc_auth.JWKS.forget()
        self.jwks_state.clear()
        if self.redis is not None:
            self.redis.flushdb()
        self.install_limiter()
        with self.h.engine.begin() as c:
            for table in WORLD_TABLES:
                c.execute(text(f"DELETE FROM {table}"))
            c.execute(text("DELETE FROM resource_groups WHERE tenant_id = :t AND is_system = :f"),
                      {"t": TENANT, "f": False})
        self.seed_platform_key()

    def seed_platform_key(self) -> None:
        from app.database.models.api_key import APIKey

        def go(s):
            s.add(APIKey(
                id="key-platform-service", tenant_id=TENANT, name="system-health-check",
                key_hash=hashlib.sha256(PLATFORM_KEY.encode()).hexdigest(), key_prefix=PLATFORM_KEY[:20],
                scope="global", group_id=None, is_platform_service=True, enabled=True, created_by="system",
            ))

        self.h.seed(go)

    def seed_world(self, world: Dict[str, Any], case_name: Optional[str] = None) -> None:
        from app.database.models.agent_identity import AgentIdentity  # noqa: F401
        from app.database.models.api_key import APIKey
        from app.database.models.idp_server import IdPServer
        from app.database.models.resource_group import GroupType, ResourceGroup

        def go(s):
            for group in world.get("resource_groups", []):
                s.add(ResourceGroup(
                    id=group["id"], tenant_id=TENANT, name=group["id"], description=group["id"],
                    hierarchy_level=0, inherit_resources=True, is_active=True, is_system=False,
                    group_type=GroupType.AI_SYSTEM if group["is_ai_system"] else GroupType.CUSTOM,
                ))
            s.flush()
            for key in world.get("api_keys", []):
                s.add(APIKey(
                    id=key["id"], tenant_id=TENANT, name=key["id"], key_hash=f"hash-{key['id']}",
                    key_prefix="sk_test", scope="global", group_id=key.get("ai_system_id"), enabled=True,
                    created_by="admin",
                ))
            for idp in world.get("idp_servers", []):
                s.add(self.idp_row(idp))
            s.flush()

        self.h.seed(go)
        for idp in world.get("idp_servers", []):
            if idp.get("kind") == "jwt":
                self.jwks_state[self.jwks_uri(idp["id"])] = {
                    "jwks": idp.get("jwks", "available"), "algorithms": idp.get("algorithms", ["ES256"]),
                }
        if world.get("source_policy"):
            self.seed_source(world["source_policy"])
        self.seed_credentials(world.get("credentials", []), case_name)
        self.seed_token_uses(world.get("token_uses", []))

    @staticmethod
    def jwks_uri(idp_id: str) -> str:
        return f"https://issuer.partner.example/{idp_id}/jwks"

    def idp_row(self, idp: Dict[str, Any]):
        from app.database.models.idp_server import IdPServer

        common = dict(id=idp["id"], tenant_id=TENANT, name=idp["id"], type="manual", enabled=True,
                      protocol="oidc")
        if idp.get("kind") == "jwt":
            return IdPServer(**common, issuer=idp.get("issuer", f"https://{idp['id']}.example"),
                             workload_kind="generic_oidc", jwks_uri=self.jwks_uri(idp["id"]),
                             workload_audiences=["brutor-integrations:default"])
        # Two SPIFFE identity providers of one trust domain are refused by
        # the schema (one SPIFFE issuer per trust domain); the second bundle
        # of the shared cases only names which identity provider verified a
        # certificate, so it is seeded under a trust domain of its own.
        domain = idp.get("trust_domain", "partner.example")
        if idp["id"].endswith("-two"):
            domain = f"two.{domain}"
        return IdPServer(**common, issuer=f"spiffe://{domain}", workload_kind="spiffe",
                         spiffe_trust_domain=domain, jwks_uri=f"https://{domain}/jwks")

    def seed_source(self, policy: Dict[str, Any]) -> None:
        from app.database.models.integration_source import IntegrationSource

        def go(s):
            s.add(IntegrationSource(
                tenant_id=TENANT, updated_by="admin", updated_at=self.clock.at,
                **{k: v for k, v in policy.items()},
            ))

        self.h.seed(go)

    def seed_credentials(self, credentials: List[Dict[str, Any]], case_name: Optional[str] = None) -> None:
        from app.database.models.integration_credential import IntegrationCredential

        times = ("previous_key_expires_at", "created_at", "rotated_at", "expires_at", "revoked_at",
                 "suspended_at", "last_used_at")

        def go(s):
            for row in credentials:
                values = {k: (parse_time(v) if k in times else v) for k, v in row.items()}
                if case_name in FIXTURE_ROWS_OVER_THE_CEILING:
                    values["expires_at"] = values["rotated_at"] + timedelta(days=90)
                s.add(IntegrationCredential(**values))

        self.h.seed(go)

    def seed_token_uses(self, uses: List[Dict[str, Any]]) -> None:
        from app.database.models.integration_token_use import IntegrationTokenUse

        def go(s):
            for use in uses:
                s.add(IntegrationTokenUse(tenant_id=use["tenant_id"], credential_id=use["credential_id"],
                                          jti=use["jti"], expires_at=parse_time(use["expires_at"])))

        self.h.seed(go)

    def seed_item(self, *, fingerprint: str, category: str, severity: str, state: str, occurrences: int = 1,
                  title: str = "seeded", source: Optional[str] = None, health_exempt: bool = False,
                  item_id: Optional[str] = None, evidence: Optional[Dict[str, Any]] = None) -> str:
        import uuid

        from app.database.models.assurance_inbox import AssuranceInboxItem

        item_id = item_id or f"inbox-{uuid.uuid4().hex[:12]}"
        at = self.clock.at - timedelta(hours=2)

        def go(s):
            s.add(AssuranceInboxItem(
                id=item_id, tenant_id=TENANT, category=category, severity=severity, fingerprint=fingerprint,
                title=title, evidence=evidence or {}, occurrence_count=occurrences, first_seen_at=at,
                last_seen_at=at, state=state, source=source, health_exempt=health_exempt,
                disposition="fixed" if state == "resolved" else None,
                resolution_note="seeded" if state == "resolved" else None,
                resolved_at=at if state == "resolved" else None,
                resolved_by="admin" if state == "resolved" else None,
            ))

        self.h.seed(go)
        return item_id

    def seed_prior(self, world: Dict[str, Any], credential_id: str) -> None:
        """A world's prior findings and items, and what its limits count."""
        from app.database.models.external_finding import ExternalFinding

        policy = world.get("source_policy") or {}
        exempt = not policy.get("affects_health", False)
        for item in world.get("prior_items", []):
            self.seed_item(fingerprint=item["fingerprint"], category=item["category"], severity=item["severity"],
                           state=item["state"], occurrences=item.get("occurrences", 1),
                           title=item.get("title", "seeded"))
        for prior in world.get("prior_findings", []):
            self.seed_item(
                item_id=prior["inbox_item_id"], fingerprint=f"external_finding:{SOURCE}:{prior['external_id']}",
                category="external_finding", severity=prior["severity"], state=prior["item_state"],
                occurrences=prior.get("occurrences", 1), title=prior["title"], source=f"external:{SOURCE}",
                health_exempt=exempt,
            )
            at = self.clock.at - timedelta(hours=2)

            def go(s, prior=prior, at=at):
                s.add(ExternalFinding(
                    id=prior["id"], tenant_id=TENANT, credential_id=credential_id, source=f"external:{SOURCE}",
                    external_id=prior["external_id"], kind="credential_leak", severity_reported=prior["severity"],
                    severity=prior["severity"], title=prior["title"], evidence={}, received_count=prior["received_count"],
                    first_received_at=at, last_received_at=at, inbox_item_id=prior["inbox_item_id"],
                    ai_system_id="rg-loans-ai", credential_ref="api_key:key-01JTESTKEY",
                ))

            self.h.seed(go)
        counters = world.get("counters") or {}
        per_credential = counters.get("new_findings_last_hour_by_credential")
        if per_credential:
            self.seed_recent_findings(per_credential["count"], parse_time(per_credential["oldest_first_received_at"]),
                                      [credential_id], None)
        per_system = counters.get("new_findings_last_hour_naming_system")
        if per_system:
            self.seed_recent_findings(per_system["count"], parse_time(per_system["oldest_first_received_at"]),
                                      per_system["credential_ids"], per_system["ai_system_id"])
        open_items = counters.get("open_items_of_source")
        if open_items:
            self.seed_open_items(open_items, exempt)
        burst = counters.get("requests_this_minute_by_credential")
        if burst:
            self.charge_burst(credential_id, burst, policy.get("burst_per_minute", 60))

    def seed_recent_findings(self, count: int, oldest: datetime, credential_ids: List[str],
                             ai_system_id: Optional[str]) -> None:
        import uuid

        from app.database.models.external_finding import ExternalFinding

        span = (self.clock.at - oldest).total_seconds()

        def go(s):
            for i in range(count):
                at = oldest + timedelta(seconds=(span * i / count) if i else 0)
                if i and at <= oldest:
                    at = oldest + timedelta(microseconds=i)
                s.add(ExternalFinding(
                    id=f"xf-seed-{uuid.uuid4().hex[:20]}", tenant_id=TENANT,
                    credential_id=credential_ids[i % len(credential_ids)], source=f"external:{SOURCE}",
                    external_id=f"seed-{ai_system_id or 'none'}-{i}", kind="other", severity_reported="info",
                    severity="info", title="seeded", evidence={}, received_count=1, first_received_at=at,
                    last_received_at=at, ai_system_id=ai_system_id,
                ))

        self.h.seed(go)

    def seed_open_items(self, count: int, exempt: bool) -> None:
        import uuid

        from app.database.models.assurance_inbox import AssuranceInboxItem

        at = self.clock.at - timedelta(hours=3)

        def go(s):
            for i in range(count):
                s.add(AssuranceInboxItem(
                    id=f"inbox-seed-{uuid.uuid4().hex[:16]}", tenant_id=TENANT, category="external_finding",
                    severity="info", fingerprint=f"external_finding:{SOURCE}:open-{i}", title="seeded",
                    evidence={}, occurrence_count=1, first_seen_at=at, last_seen_at=at, state="open",
                    source=f"external:{SOURCE}", health_exempt=exempt,
                ))

        self.h.seed(go)

    def charge_burst(self, credential_id: str, times: int, per_minute: int) -> None:
        from app.services.integrations import abuse

        for _ in range(times):
            assert abuse.charge_burst(self.app, credential_id, per_minute).allowed

    def forget_burst(self) -> None:
        """A later minute: the burst limit is free again."""
        from app.services.integrations import abuse

        if self.redis is not None:
            for key in self.redis.scan_iter("brutor:cp:rl:*"):
                self.redis.delete(key)
        for limiter in list(abuse._burst_limiters.values()):
            limiter.reset_local()

    def note_abuse(self, credential_id: str, counted: Dict[str, Any]) -> None:
        from app.services.integrations import abuse

        counters = abuse.counters_of(self.app)
        for at in counted.get("prior_429_answers_at", []):
            counters.note_429(credential_id, parse_time(at))
        for at in counted.get("prior_rejections_in_last_10_minutes", []):
            counters.note_rejection(credential_id, parse_time(at))

    # -- requests ------------------------------------------------------------
    def post_public(self, request: Dict[str, Any], raw: Optional[bytes] = None):
        headers = dict(request.get("headers") or {})
        if headers.get("Authorization") == "Bearer <token>":
            headers["Authorization"] = "Bearer " + sign_token(request["token"])
        return self._post(PUBLIC_PATH, headers, raw if raw is not None else body_bytes(request),
                          request.get("transfer"))

    def _post(self, path: str, headers: Dict[str, str], raw: bytes, transfer: Optional[str]):
        if transfer == "chunked":
            def chunks() -> Iterator[bytes]:
                for i in range(0, len(raw), 4096):
                    yield raw[i:i + 4096]

            return self.client.post(path, content=chunks(), headers=headers)
        return self.client.post(path, content=raw, headers=headers)

    def core_mtls(self, world: Dict[str, Any], request: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Any]:
        """The core's mTLS listener, as the contract specifies it: verify the
        handshake, find the tenant's `mtls` credential of that SPIFFE ID and
        that identity provider, check revocation and expiry, cap the body
        (a body over the cap is not forwarded: the refusal notice is), and
        forward with the platform service key and the credential header.
        Returns `(the core's own answer, None)` or `(None, the control
        plane's response)`."""
        if not request["core_env"].get("BRUTOR_CONTROL_PLANE_INTERNAL_URL"):
            return {"status": 503, "code": "integration_mtls_unavailable"}, None
        cert = request["client_certificate"]
        if cert["handshake"] != "passes":
            return {"status": None, "code": None, "tls_handshake": "fails"}, None
        deny = {"status": 401, "code": "integration_credential_invalid", "www_authenticate": "Bearer"}
        tenant = request["headers"].get("X-Tenant-ID")
        if not tenant:
            return deny, None
        idps = {i["id"]: i for i in world["idp_servers"]}
        verifier = idps.get(cert["chains_to_bundle_of"])
        if verifier is None or verifier.get("trust_bundle_distrusted_at") is not None:
            return deny, None
        found = [c for c in world["credentials"] if c["tenant_id"] == tenant and c["auth_method"] == "mtls"
                 and c["mtls_spiffe_id"] == cert["spiffe_id"] and c["mtls_idp_server_id"] == verifier["id"]]
        if not found:
            return deny, None
        raw = body_bytes(request)
        headers = {k: v for k, v in request["headers"].items()}
        headers["Authorization"] = f"Bearer {PLATFORM_KEY}"
        headers["X-Brutor-Integration-Credential"] = found[0]["id"]
        if len(raw) > 64 * 1024:
            # Refused by the core, never forwarded: the fixed-shape notice
            # instead (sizes only), whose answer the core relays.
            chunked = request.get("transfer") == "chunked"
            notice = {"refused": "too_large", "cap_bytes": 64 * 1024,
                      "declared_bytes": None if chunked else len(raw),
                      "observed_bytes": len(raw) if chunked else None}
            notice_headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            notice_headers["Content-Type"] = "application/json"
            return None, self._post(NOTICE_PATH, notice_headers, compact(notice).encode(), None)
        return None, self._post(INTERNAL_PATH, headers, raw, None)

    # -- reading back --------------------------------------------------------
    def session(self):
        return self.h.Factory()

    def items(self, fingerprint: str):
        from app.database.models.assurance_inbox import AssuranceInboxItem

        s = self.session()
        try:
            return (
                s.query(AssuranceInboxItem)
                .filter(AssuranceInboxItem.tenant_id == TENANT, AssuranceInboxItem.fingerprint == fingerprint)
                .order_by(AssuranceInboxItem.first_seen_at.asc())
                .all()
            )
        finally:
            s.close()

    def finding(self, external_id: str):
        from app.database.models.external_finding import ExternalFinding

        s = self.session()
        try:
            return s.query(ExternalFinding).filter(ExternalFinding.tenant_id == TENANT,
                                                   ExternalFinding.external_id == external_id).first()
        finally:
            s.close()

    def credential(self, credential_id: str):
        from app.database.models.integration_credential import IntegrationCredential

        s = self.session()
        try:
            return s.query(IntegrationCredential).filter(IntegrationCredential.id == credential_id).first()
        finally:
            s.close()

    def audit(self) -> List[Any]:
        from app.database.models.admin import TenantAdminAuditLog

        s = self.session()
        try:
            return s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.tenant_id == TENANT).order_by(
                TenantAdminAuditLog.timestamp.asc()).all()
        finally:
            s.close()


@contextlib.contextmanager
def partner_harness(database_url: Optional[str] = None) -> Iterator[PartnerHarness]:
    harness = PartnerHarness(database_url)
    harness.start()
    try:
        yield harness
    finally:
        harness.stop()


# ---------------------------------------------------------------------------
# Holding an `expect`
# ---------------------------------------------------------------------------


def detail(response) -> Dict[str, Any]:
    body = response.json()
    d = body.get("detail") if isinstance(body, dict) else None
    return d if isinstance(d, dict) else {}


def hold_answer(response, expect: Dict[str, Any]) -> None:
    """The status, code, field, headers and body of an answer."""
    assert response.status_code == expect["status"], (response.status_code, response.text[:600])
    if expect.get("code"):
        assert detail(response).get("code") == expect["code"], response.text[:600]
    if "field" in expect:
        assert detail(response).get("field") == expect["field"], response.text[:600]
    if "limit" in expect:
        assert detail(response).get("limit") == expect["limit"], response.text[:600]
    if "www_authenticate" in expect:
        assert response.headers.get("www-authenticate") == expect["www_authenticate"]
    if "retry_after" in expect:
        got = int(response.headers["retry-after"])
        want = expect["retry_after"]
        if isinstance(want, dict):
            assert want["min"] <= got <= want["max"], got
        else:
            assert got == want, (got, want)
    if expect["status"] in (200, 201) and "body" in expect:
        body = response.json()
        for name, want in expect["body"].items():
            if want == "xf-<ULID>":
                assert isinstance(body[name], str) and body[name].startswith("xf-") and len(body[name]) == 29, body
            elif want == "inbox-<id>":
                assert isinstance(body[name], str) and body[name].startswith("inbox-"), body
            else:
                assert body[name] == want, (name, body[name], want)
    elif "body" in expect and isinstance(expect["body"], dict) and "detail" in expect["body"]:
        for name, want in expect["body"]["detail"].items():
            assert detail(response).get(name) == want, (name, response.text[:600])


def hold_item(harness: PartnerHarness, want: Dict[str, Any], *, answer: Optional[Dict[str, Any]] = None) -> None:
    from app.services.integrations import clock  # noqa: F401

    if "fingerprint" in want:
        items = harness.items(want["fingerprint"])
        assert items, f"no item {want['fingerprint']}"
        item = items[-1]
    else:
        s = harness.session()
        try:
            from app.database.models.assurance_inbox import AssuranceInboxItem

            item = s.query(AssuranceInboxItem).filter(AssuranceInboxItem.id == want["id"]).first()
        finally:
            s.close()
        assert item is not None
    for name, value in want.items():
        if name == "occurrences":
            assert item.occurrence_count == value, (item.occurrence_count, value)
        elif name == "evidence_except_id":
            evidence = dict(item.evidence or {})
            finding_id = evidence.pop("external_finding_id", None)
            assert evidence == value, (evidence, value)
            if answer is not None:
                assert finding_id == answer["id"]
        elif name == "evidence_includes":
            for key, v in value.items():
                assert (item.evidence or {}).get(key) == v, (key, (item.evidence or {}).get(key), v)
        elif name == "actions":
            assert (item.evidence or {}).get("actions") == value
        elif name == "action":
            assert (item.evidence or {}).get("action") == value
        elif name == "notified":
            assert value is True and _has_event(harness, item.id)
        else:
            assert getattr(item, name) == value, (name, getattr(item, name), value)


def _has_event(harness: PartnerHarness, item_id: str) -> bool:
    """The item has the event the notification dispatcher projects."""
    from app.database.models.assurance_inbox import AssuranceInboxEvent

    s = harness.session()
    try:
        return s.query(AssuranceInboxEvent).filter(
            AssuranceInboxEvent.item_id == item_id, AssuranceInboxEvent.event.in_(("created", "reoccurred"))
        ).first() is not None
    finally:
        s.close()


def hold_finding(harness: PartnerHarness, external_id: str, want: Dict[str, Any]) -> None:
    finding = harness.finding(external_id)
    assert finding is not None
    for name, value in want.items():
        assert getattr(finding, name) == value, (name, getattr(finding, name), value)


__all__ = [
    "CASES",
    "PLATFORM_KEY",
    "PartnerHarness",
    "SECRET_BY_HASH",
    "TENANT",
    "body_bytes",
    "detail",
    "hold_answer",
    "hold_finding",
    "hold_item",
    "iso",
    "parse_time",
    "partner_harness",
    "sign_token",
]

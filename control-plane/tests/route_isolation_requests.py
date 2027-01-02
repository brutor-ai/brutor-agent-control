# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a request of the isolation sweep needs beyond what its route's schema
says: the words a field takes, fields that go together, the state an object
has to be in. Every other request is made from the schema
(`tests/route_isolation.py`), and names A's own objects.

* `BODIES`: (method, path) -> fields of the body. A text field that takes one
  of a few words cannot be guessed; nor can two fields that go together.
* `SLOT_BODIES`: the same for one slot of the route, where that slot needs
  another body than the rest.
* `STATES`: (method, path) -> what A's and B's objects have to be like.
* `QUERIES`: (method, path) -> query parameters.

An entry for a route that is not mounted, or for a slot the route does not
have, fails the sweep: the list does not outlive what it describes.

The Enterprise Edition's routes have theirs in
`enterprise/tests/route_isolation_enterprise.py`.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple

from tests.two_tenant_world import A, B, NOBODY, SHARED, in_time, secret_of

Key = Tuple[str, str]
ADMIN = "/v1/admin"
SYSTEM = f"{ADMIN}/ai-systems/{{ai_system_id}}"
HEX64 = "c" * 64


def _soon() -> str:
    return in_time(days=1).isoformat()


_DCR_CLIENT = "/v1/auth/dcr/{tenant_id}/{idp_id}/register/{client_id}"
FILE = ("sweep.png", b"\x89PNG\r\n\x1a\n" + b"0" * 64, "image/png")

ACTION = "mcp:server/refund"
RULE = {
    "id": "sweep-rule", "kind": "forbids_after", "effect": "deny", "mode": "audit",
    "applies_to": {"action": ACTION}, "event": {"action": "mcp:server/verify", "phase": "response"}, "within": "PT24H",
}
EXTRACTOR = {"action": ACTION, "phase": "response", "facts": [{"name": "amount", "path": "/amount", "type": "number"}]}
REACH = {"scope_key": "customer", "group_by": "subject", "max_distinct": 1}
CARD = {
    "name": "Sweep", "description": "A card", "version": "1.0.0", "capabilities": {}, "skills": [],
    "supportedInterfaces": [{"url": "https://sweep.example/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
    "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
}
STACK = {"stack": "sweep-new", "documents": []}
NOTIFY = {"actions": [{"kind": "notify", "targets": ["inbox"]}], "signal_kind": "drift"}


def _policy() -> Dict[str, Any]:
    from app.services.agent_skill_admission.policy import DEFAULT_POLICY

    return {"policy": DEFAULT_POLICY.stored(), "expected_version": 1}


BODIES: Dict[Key, Any] = {
    ("PATCH", f"{ADMIN}/agent-identities/{{agent_id}}"): {"description": "sweep"},
    ("PATCH", f"{SYSTEM}/dependencies/{{edge_id}}"): {"fallback": "sweep"},
    ("PATCH", f"{SYSTEM}/reach-rules/{{rule_id}}"): {"enabled": True},
    ("PATCH", f"{ADMIN}/guardrails/config"): {"revision": 1},
    ("PATCH", f"{ADMIN}/guardrails/configs/{{config_id}}"): {"revision": 1},
    ("PATCH", f"{ADMIN}/idps/{{idp_id}}"): {"description": "sweep"},
    ("PATCH", f"{ADMIN}/incident-windows/{{window_id}}"): {"reason": "a reason of the sweep"},
    ("POST", f"{ADMIN}/agent-cards"): {"card_json": CARD},
    ("POST", f"{ADMIN}/agent-identities/{{agent_id}}/certificate-denials"): {"x5t_s256": "d" * 43},
    ("POST", f"{ADMIN}/agent-identities/{{agent_id}}/grants"): {
        "action_type": "llm_call", "effect": "allow", "target": "sweep-model",
    },
    ("POST", f"{ADMIN}/agent-skills/conformance"): {"files": FILE},
    ("POST", f"{ADMIN}/agent-skills/import"): {"files": FILE},
    ("POST", f"{ADMIN}/ai-systems/runs/{{root_task_id}}/abort"): {"reason": "a reason of the sweep"},
    ("POST", f"{SYSTEM}/dependencies"): {
        "role": "external", "agent_card_id": A.key, "supplier_legal_entity": "Sweep Ltd",
    },
    ("POST", f"{SYSTEM}/evidence"): {"kind": "other"},
    ("POST", f"{SYSTEM}/fact-extractors"): {**EXTRACTOR, "action": "mcp:server/other"},
    ("POST", f"{SYSTEM}/fact-extractors/test"): {"extractor": EXTRACTOR, "proxy_log_id": A.key},
    ("PUT", f"{SYSTEM}/fact-extractors/{{extractor_id}}"): EXTRACTOR,
    ("POST", f"{SYSTEM}/lifecycle"): {"to_stage": "deprecated"},
    ("POST", f"{SYSTEM}/reach-rules"): REACH,
    ("POST", f"{SYSTEM}/reach-rules/preview"): REACH,
    ("POST", f"{SYSTEM}/response-policies"): NOTIFY,
    ("POST", f"{SYSTEM}/response-policies/preview"): NOTIFY,
    ("POST", f"{SYSTEM}/run-policies"): RULE,
    ("PUT", f"{SYSTEM}/run-policies/{{policy_id}}"): lambda: {**RULE, "id": A.key},
    ("POST", f"{SYSTEM}/run-policies/backtest"): {"definition": RULE},
    ("POST", f"{SYSTEM}/run-policies/check"): {"definition": RULE},
    ("POST", f"{SYSTEM}/run-policies/propose"): {"metric_key": "total_cost_usd"},
    ("POST", f"{SYSTEM}/run-policies/{{policy_id}}/backtest"): {"definition": {**RULE, "id": A.key}},
    ("PUT", f"{SYSTEM}/run-continuity"): {"run_continuity": "optional"},
    ("POST", f"{ADMIN}/assets"): {"asset_kind": "llm_model"},
    ("POST", f"{ADMIN}/assurance-checks"): {
        "tier": "deterministic", "output": "boolean", "trigger": "on_finalize", "evaluator": {"expression": "true"},
    },
    ("POST", f"{ADMIN}/assurance-checks/{{check_id}}/reviews/{{review_id}}"): {"human_result": "met"},
    ("POST", f"{ADMIN}/assurance-inbox/{{item_id}}/assign"): {"assignee": "admin_t1"},
    ("POST", f"{ADMIN}/assurance-inbox/{{item_id}}/resolve"): {"disposition": "expected"},
    ("POST", f"{ADMIN}/audit-export-destinations"): {
        "destination_type": "webhook", "config": {"url": "https://sweep.example/hook"},
    },
    ("POST", f"{ADMIN}/compliance/incidents"): {
        "classification": "serious_incident", "severity": "high", "frameworks": ["eu-ai-act"],
    },
    ("POST", f"{ADMIN}/config/apply"): STACK,
    ("POST", f"{ADMIN}/config/plan"): STACK,
    ("POST", f"{ADMIN}/data-erasure"): {"end_user_id": A.number, "dry_run": True},
    ("POST", f"{ADMIN}/drift/{{event_id}}/false-positive"): {"kind": "false_positive"},
    ("POST", f"{ADMIN}/evidence/bundles"): lambda: {
        "selector": {"ai_system_id": A.key, "from": in_time(days=-1).isoformat(), "to": _soon()}},
    ("POST", f"{ADMIN}/evidence/verify"): {"record_id": A.key},
    ("POST", f"{ADMIN}/evidence/witnesses"): {"kind": "rfc3161"},
    ("POST", f"{ADMIN}/guardrails/providers/test"): {"provider": "lakera", "config_id": A.key},
    ("POST", f"{ADMIN}/idps"): {"issuer": "https://sweep.example", "type": "generic"},
    ("POST", f"{ADMIN}/integration-credentials"): lambda: {
        "source_name": "sweep-source", "auth_method": "secret", "expires_at": _soon(),
    },
    ("POST", f"{ADMIN}/llms"): {
        "mode": "chat", "provider_id": A.key, "model_name": "sweep-model", "api_url": "https://sweep.example/v1",
    },
    ("POST", f"{ADMIN}/llms/user-access"): {"user_id": str(A.number)},
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/members"): {"user_ids": [str(A.number)]},
    ("POST", f"{ADMIN}/mcp-catalog"): {"runtime": "remote", "auth_pattern": "none"},
    ("POST", f"{ADMIN}/llm-catalog/{{catalog_id}}/import"): {"api_url": "https://sweep.example/v1"},
    ("POST", f"{ADMIN}/compliance/reports"): {"framework_id": "eu-ai-act"},
    ("POST", f"{ADMIN}/idps/{{idp_id}}/trust-bundle-sources"): {"url": "https://sweep.example/bundle"},
    ("POST", f"{ADMIN}/mcp-catalog/{{entry_id}}/import"): {"name_override": "sweep-new"},
    ("POST", f"{ADMIN}/mcp-servers/{{server_id}}/discover-capabilities"): {"metadata_hash": HEX64},
    ("POST", f"{ADMIN}/mcp-servers/{{server_id}}/icon"): {"icon_url": "https://sweep.example/icon.png"},
    ("POST", f"{ADMIN}/mfa-resets"): {"admin_type": "tenant"},
    ("POST", f"{ADMIN}/notifications/channels"): {
        "kind": "webhook", "config": {"url": "https://sweep.example/hook"},
    },
    ("POST", f"{ADMIN}/oauth-app-clients"): {"app_type": "webapp", "client_type": "public", "client_id": "sweep-client"},
    ("POST", f"{ADMIN}/providers/{{provider_id}}/icon"): {"file": FILE},
    ("POST", f"{ADMIN}/proxy-logs/suggest"): {"field": "llm_provider"},
    ("POST", f"{ADMIN}/resource-groups/api-keys/{{key_id}}/rotate"): lambda: {"expires_at": _soon()},
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/api-keys"): lambda: {"allowed_cidrs": ["10.0.0.0/28"], "expires_at": _soon()},
    ("POST", f"{ADMIN}/server-configs"): {"mcp_server_id": A.key},
    ("POST", f"{ADMIN}/service-accounts"): {"permissions": ["resourcegroup:read"]},
    ("POST", f"{ADMIN}/skill-sources"): {"repo_url": "https://github.com/sweep/skills"},
    ("POST", f"{ADMIN}/skill-sources/{{source_id}}/sync-ingest"): {"commit_sha": "c" * 40},
    ("POST", f"{ADMIN}/system/counters/release-cooldown"): {"scope": "model", "id": A.key},
    ("POST", f"{ADMIN}/system/counters/reset"): {"scope": "group", "id": A.key},
    ("POST", f"{ADMIN}/system/caches/flush"): {"scope": "group", "id": A.key},
    ("POST", f"{ADMIN}/system/sessions/revoke"): {"kind": "api_key", "id": A.key},
    ("POST", f"{ADMIN}/users/audit-logs/suggest"): {"field": "action"},
    **{("POST", f"{ADMIN}/virtual-servers/{{server_id}}/capabilities/{kind}"): {"metadata_hash": HEX64}
       for kind in ("prompt", "resource", "tool")},
    ("POST", "/v1/auth/dcr/{tenant_id}/{idp_id}/register"): {"redirect_uris": ["https://sweep.example/callback"]},
    ("PUT", _DCR_CLIENT): {"client_id": A.key, "redirect_uris": ["https://sweep.example/callback"]},
    ("POST", "/v1/integrations/findings"): {"ai_system_id": A.key, "kind": "other", "severity": "info",
                                            "title": "a finding of the sweep", "external_id": "sweep-1"},
    ("PUT", f"{ADMIN}/currency-rates/{{currency}}"): {"usd_per_unit": "1.5"},
    ("PUT", f"{ADMIN}/iso42001/coverage/{{control_id}}"): {"status": "implemented"},
    ("PUT", f"{ADMIN}/resource-groups/{{group_id}}/identity-policy"): {
        "policy": {"mode": "audit", "min_assurance": "key", "allow_user_keys": False, "allowed_issuers": [A.key],
                   "max_token_lifetime_s": 60, "max_key_ttl_days": 1, "network_findings_include_workload": False,
                   "key_refused_network_classes": []},
    },
    ("PUT", f"{ADMIN}/skill-admission/policy"): _policy,
}

#: Where the console of the sweep is (`Sweep` lists it in BRUTOR_CORS_ORIGINS).
CONSOLE = "https://console.sweep.example"

# Routes that take a credential of their own and no administrator's session: A's.
CREDENTIALS: Dict[Key, Dict[str, str]] = {
    ("POST", "/v1/integrations/findings"): {
        "Authorization": f"Bearer {secret_of(A, 'integration')}", "X-Tenant-ID": A.tenant},
    **{(method, _DCR_CLIENT): {"Authorization": f"Bearer {secret_of(A, 'registration')}"}
       for method in ("GET", "PUT", "DELETE")},
    # A page of the console, by its origin: passkeys are of an address.
    **{key: {"Origin": CONSOLE} for key in (
        ("POST", f"{ADMIN}/users/login/passkey"), ("POST", f"{ADMIN}/users/login/passkey/options"),
        ("POST", f"{ADMIN}/users/me/passkeys"), ("POST", f"{ADMIN}/users/me/passkeys/options"),
        ("POST", f"{ADMIN}/users/me/proof/passkey"), ("PUT", f"{ADMIN}/tenants/current/passkeys-only"))},
}

# How a kind whose key has a form of its own is written, by tenant (`Person.letter`).
WRITTEN_AS: Dict[str, Dict[str, str]] = {
    "currency": {"a": "EUR", "b": "GBP", "n": "SEK"},
    "credential_ref": {person.letter: f"api_key:{person.key}" for person in (A, B, NOBODY)},
}

# What a path parameter that names no tenant's object is in A's own requests:
# by parameter, or by (method, path, parameter).
IN_PATHS: Dict[Any, Any] = {
    "version": 1,
    "catalog_id": SHARED.key,
    "framework_id": SHARED.key,
    "control_id": SHARED.key,
    "group_type": "division",
    (f"{ADMIN}/compliance/obligations/{{key}}", "key"): "art12-record-keeping",
    "issuer": "admin-session",
}

# The state A's and B's objects have to be in for the route to do its work on
# them: (method, path) -> [(table, columns)]. Both tenants' alike, and put back
# afterwards. A table with None has no rows.
_MANIFEST = f"a skill of the sweep\nbundle sha256:{HEX64}\n"
_PUBLISHED = ("agent_skills", {
    "status": "PUBLISHED", "content_manifest": _MANIFEST, "bundle_digest": f"sha256:{HEX64}",
    "content_hash": hashlib.sha256(_MANIFEST.encode()).hexdigest(),
})
_OIDC = {
    "auth_method": "oidc", "key_hash": None, "key_prefix": None, "oidc_idp_server_id": lambda p: p.key,
    "oidc_subject": "sweep", "oidc_audience": "sweep",
}
STATES: Dict[Key, List[Tuple[str, Optional[Dict[str, Any]]]]] = {
    ("POST", f"{ADMIN}/agent-skills/{{skill_id}}/admission/exceptions"): [_PUBLISHED],
    ("POST", f"{ADMIN}/agent-skills/{{skill_id}}/scans"): [_PUBLISHED],
    ("POST", f"{ADMIN}/agent-skills/{{skill_id}}/revoke"): [_PUBLISHED],
    ("POST", f"{ADMIN}/agent-skills/{{skill_id}}/deprecate"): [
        _PUBLISHED, ("resource_group_agent_skills", None), ("agent_skill_active_versions", None)],
    ("PUT", f"{ADMIN}/skill-versions/{{name}}/active"): [_PUBLISHED],
    ("PUT", f"{ADMIN}/skill-versions/{{name}}/pins/{{group_id}}"): [_PUBLISHED],
    ("POST", f"{SYSTEM}/gate-exceptions"): [("ai_system_gate_exceptions", None)],
    ("POST", f"{ADMIN}/assurance-inbox/{{item_id}}/reopen"): [("assurance_inbox_items", {"state": "resolved"})],
    ("POST", f"{ADMIN}/end-users/{{user_id}}/federation-links"): [("end_user_idp_links", None)],
    ("POST", f"{ADMIN}/evidence/keys/rotate"): [("evidence_settings", {"per_tenant_key": True})],
    ("POST", f"{ADMIN}/guardrails/break-glass"): [("guardrail_break_glass", None)],
    ("POST", f"{ADMIN}/integration-credentials/{{credential_id}}/reinstate"): [
        ("integration_credentials", {"suspended_at": lambda _person: in_time(), "suspended_reason": "administrator"})],
    ("POST", f"{ADMIN}/mfa-resets"): [("tenant_admins", {"totp_enabled": True}), ("admin_mfa_resets", None)],
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/llm-models"): [("resource_group_llm_models", None)],
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/server-configs"): [("resource_group_server_configs", None)],
    ("GET", f"{ADMIN}/a2a/delegation-graphs/{{root_task_id}}"): [("proxy_logs", {"proxy_type": "a2a"})],
    ("POST", f"{SYSTEM}/dependencies"): [("ai_system_dependencies", None)],
    ("POST", f"{ADMIN}/idps/{{idp_id}}/trust-bundle/retrust"): [("idp_servers", {
        "trust_bundle_distrusted_at": lambda _person: in_time(), "trust_bundle_distrusted_by": "admin", "trust_bundle_distrust_reason": "x"})],
    ("POST", f"{ADMIN}/integration-credentials/{{credential_id}}/renew"): [("integration_credentials", _OIDC)],
    ("PATCH", f"{SYSTEM}/evidence/{{evidence_id}}"): [("ai_system_evidence", {"kind": "supplier_information"})],
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/api-keys"): [("resource_groups", {"lifecycle_stage": "proposed"})],
    ("GET", f"{SYSTEM}/served-calls"): [("ai_system_run_segments", {
        "root_system_id": lambda p: f"group-default-{p.tenant}"})],
    ("POST", f"{ADMIN}/compliance/incidents/{{incident_id}}/submissions"): [
        ("compliance_incidents", {"frameworks": [SHARED.key]})],
}

SLOT_BODIES: Dict[Tuple[str, str, str], Any] = {
    ("POST", f"{ADMIN}/resource-groups/{{group_id}}/api-keys", "body:user_id"): {"access_mode": "user"},
    **{(m, p, "body:resource_id"): {"resource_type": "model", "reason": "a reason of the sweep"} for m, p in (
        ("PATCH", f"{ADMIN}/incident-windows/{{window_id}}"), ("POST", f"{ADMIN}/incident-windows"),
        ("POST", f"{SYSTEM}/incident-windows"))},
    ("PATCH", f"{ADMIN}/mcp-servers/{{server_id}}", "body:service_oauth_client_id"): {
        "auth_type": "oauth_client_credentials"},
    ("POST", f"{ADMIN}/mcp-servers", "body:service_oauth_client_id"): {"auth_type": "oauth_client_credentials"},
    ("PATCH", f"{SYSTEM}/dependencies/{{edge_id}}", "body:depends_on_system_id"): {"role": "shared_service"},
    ("POST", f"{SYSTEM}/dependencies", "body:depends_on_system_id"): {
        "role": "shared_service", "agent_card_id": None, "supplier_legal_entity": None},
    ("POST", f"{SYSTEM}/evidence", "body:dependency_id"): {"kind": "supplier_information"},
    ("POST", f"{ADMIN}/drift/{{event_id}}/resolve", "body:incident_window_id"): {"kind": "cause_fixed"},
    ("POST", f"{ADMIN}/integration-credentials", "body:oidc_idp_server_id"): {
        "auth_method": "oidc", "oidc_subject": "sweep", "oidc_audience": "sweep", "oidc_idp_server_id": A.key},
    ("POST", f"{ADMIN}/integration-credentials", "body:mtls_idp_server_id"): {
        "auth_method": "mtls", "mtls_spiffe_id": "spiffe://sweep.example/partner", "mtls_idp_server_id": A.key},
    ("POST", f"{ADMIN}/server-configs", "body:virtual_server_id"): {"mcp_server_id": None},
    ("POST", f"{ADMIN}/data-erasure", "body:records.[].id"): {"end_user_id": None, "records": [
        {"kind": "customer", "id": A.key}]},
    ("PUT", f"{ADMIN}/llm-router/routing-groups/{{group_id}}/tiers", "body:tiers.[].llm_model_id"): {
        "tiers": [{"tier": "simple", "llm_model_id": A.key}]},
    ("PUT", f"{ADMIN}/resource-groups/{{group_id}}/server-configs/{{config_id}}/capabilities",
     "body:capabilities.[].source_group_id"): {
        "capabilities": [{"capability_type": "tool", "capability_name": "refund", "source_group_id": A.key}]},
    **{("POST", f"{SYSTEM}/change-previews", f"body:changes.[].{field}"): {"changes": [change]} for field, change in {
        "llm_model_id": {"op": "unbind_llm_model", "llm_model_id": A.key},
        "server_config_id": {"op": "unbind_server_config", "server_config_id": A.key},
        "agent_id": {"op": "remove_agent", "agent_id": A.key},
        "grant_id": {"op": "remove_agent_grant", "grant_id": A.key},
    }.items()},
    ("POST", f"{ADMIN}/evidence/bundles", "body:selector.record_ids.[]"): {"selector": {"record_ids": [A.key]}},
    ("POST", f"{ADMIN}/evidence/bundles", "body:selector.root_task_id"): {"selector": {"root_task_id": A.key}},
}
QUERIES: Dict[Key, Dict[str, Any]] = {
    ("POST", f"{ADMIN}/providers/{{provider_id}}/rename"): {"new_key": "sweep-new"},
    # A photo's address holds a part of its hash: A's own here.
    **{("GET", path): {"h": A.digest} for path in (
        "/v1/assets/users/admin/{admin_id}/photo", "/v1/assets/users/end-user/{user_id}/photo",
        f"{ADMIN}/end-users/{{user_id}}/photo", f"{ADMIN}/users/tenant/{{admin_id}}/photo")},
    ("GET", f"{SYSTEM}/statement"): {"month": lambda: in_time().strftime("%Y-%m")},
    ("GET", f"{ADMIN}/llms/search/suggestions"): {"field": "name", "prefix": "sweep"},
}

# Slots with the name of an id, and path parameters, that name no object of a
# tenant: by name, or by (path, slot). The sweep asks about them all the same
# (with B's identifier, the answer must be the one an unknown value gets); it
# does not ask for a proof that the value was looked up.
_THIRD_PARTY = "an identifier another company gave out, stored as text and looked up nowhere here"
_SHARED_LIST = "a key of a list every tenant shares (a catalogue, a framework, a standard)"
_FILTER = "a filter over the caller's own rows, which this route does not apply to the field asked for"
_WHOLE_PLAN = "part of a plan the server made: the plan is made again under a lock and compared whole"
_THE_GATEWAYS = "handed to the gateway with the caller's tenant; the gateway looks it up, and its own tests hold that"
_NOTE = "filed as the caller wrote it, and looked up nowhere"
PLAN_IDS = (
    "tenant_id", "followups.[].resource.resource_id", "forgotten.[].resource_id", "resources.[].resource_id",
    "resources.[].dependents.[].resource_id", "retained.[].resource_id",
)
NAMES_NO_OBJECT: Dict[Any, str] = {
    **dict.fromkeys(("aws_access_key_id", "guardrail_id", "client_id", "portal_google_drive_client_id", "software_id",
                     "google_cx_id", "aws_server_id", "external_id"), _THIRD_PARTY),
    **dict.fromkeys(("endpoint_spiffe_id", "mtls_spiffe_id"), "a SPIFFE id: a name in a trust domain, not a row's id"),
    **dict.fromkeys(("catalog_id", "framework_id", "control_id", "scanner_id"), _SHARED_LIST),
    (f"{ADMIN}/compliance/obligations/{{key}}", "path:key"): _SHARED_LIST,
    (f"{ADMIN}/standards/{{slug}}/schema", "path:slug"): _SHARED_LIST,
    **{(f"{ADMIN}/proxy-logs/{route}", f"body:{name}"): _FILTER for route in ("facets", "suggest")
       for name in ("correlation_id", "idp_server_id", "parent_request_id", "request_id", "session_id")},
    (f"{ADMIN}/users/audit-logs/suggest", "body:admin_ids.[]"): _FILTER,
    **{(f"{ADMIN}/config/apply", f"body:plan.{at}"): _WHOLE_PLAN for at in PLAN_IDS},
    (f"{ADMIN}/agent-skills/{{skill_id}}/workflow/executions/{{execution_id}}", "path:execution_id"):
       "an execution kept inside the skill named in the path, which is the one looked up",
    (f"{ADMIN}/virtual-servers/{{server_id}}/capabilities/source/{{source_server_id}}", "path:source_server_id"):
       "compared with the sources kept inside the virtual server named in the path, which is the one looked up",
    (f"{ADMIN}/llm-router/test-history", "query:routing_group_id"):
       "compared with the caller's own test runs, which are read by tenant",
    (f"{ADMIN}/sessions/{{session_id}}/budget/reset", "path:session_id"):
       "a session a client made up: the reset is stored under the caller's tenant and the session's name",
    **{(f"{ADMIN}/agent-skills/{{skill_id}}/workflow{rest}", "path:skill_id"):
       "the workflow builder is not in this release: refused (422) before anything is read" for rest in
       ("", "/execute", "/publish")},
    **{(f"{SYSTEM}/run-policies/backtest-jobs/{{job_id}}{rest}", "path:job_id"): _THE_GATEWAYS
       for rest in ("", "/samples")},
    **{(f"{ADMIN}/evidence/bundles", f"body:selector.{at}"): _THE_GATEWAYS
       for at in ("ai_system_id", "record_ids.[]", "root_task_id")},
    **{(f"{ADMIN}/idps/{{idp_id}}/{route}", "body:resource_group_id"): _THE_GATEWAYS
       for route in ("verify-certificate", "verify-token")},
    (f"{ADMIN}/agent-skills/{{skill_id}}/deprecate", "body:skill_id"): "repeats the path's skill and is not read",
    (f"{SYSTEM}/restore", "body:drift_event_id"): _NOTE,
    (f"{ADMIN}/drift/{{event_id}}/false-positive", "body:incident_window_id"):
       "refused with this kind of resolution; the other route of the event takes it",
    (f"{ADMIN}/notifications/subscriptions", "body:ai_system_id"):
       "a filter: compared with the inbox items of the subscription's own tenant",
    (f"{ADMIN}/compliance/notice-configs", "body:exemption.declaration_record_id"):
       "the server's own: what a caller sends is replaced by the record sealed for it",
    **{(p, "body:resource_id"): "a model, provider or server by any name, kept with the window and compared with the "
       "calls of the window's tenant" for p in (f"{ADMIN}/incident-windows", f"{SYSTEM}/incident-windows",
                                                f"{ADMIN}/incident-windows/{{window_id}}")},
    (f"{ADMIN}/resource-groups/{{group_id}}/server-configs/{{config_id}}/capabilities",
     "body:capabilities.[].source_group_id"): _NOTE,
    (f"{ADMIN}/system/caches/flush", "body:id"):
       "sent to the gateways with the caller's tenant, which is the first part of the key of every cache it drops",
    (f"{ADMIN}/data-erasure", "body:records.[].id"):
       "a record of the customer's own system, hashed with the tenant's key",
    (f"{SYSTEM}/change-previews", "body:changes.[].grant_id"): "refused in every request but the server's own",
    (f"{ADMIN}/idps/{{idp_id}}/trust-bundle/retrust", "body:sources.[].id"):
       "compared with the sources of the issuer named in the path, once the trust domain is confirmed",
    "group_type": "a word of a closed list",
    "issuer": "one of the installation's three token issuers, whose public keys are public",
    "version": "a number inside the object named before it in the path, which is the one looked up",
    "handler_ref": "the name of a handler inside the card's own settings",
    "git_ref": "a branch or tag of the repository the caller names",
    "key_ref": "a key in the operator's key service, opened by the gateway",
}

# Routes whose answer about an object is for anybody, signed in or not: the
# sweep holds that a caller without a credential gets the same.
PUBLIC: Dict[Key, str] = {
    ("GET", f"{ADMIN}/providers/{{provider_id}}/icon"): "a picture an <img> element fetches, by an id nobody can guess",
    ("GET", f"{ADMIN}/mcp-servers/{{server_id}}/icon"): "a picture an <img> element fetches, by an id nobody can guess",
    ("POST", f"{ADMIN}/users/tenant/login"):
        "a sign-in is of whom it names: a wrong password counts against, and is filed with, the account's own tenant",
    ("POST", "/v1/auth/dcr/{tenant_id}/{idp_id}/register"):
        "a client registers itself with the provider it names, where that provider lets anybody do so",
}
# A route that answers 500 to A about its own object proves nothing. The ones
# that do, and why; any other fails the sweep.
_NO_HOST = "starts a container, a pod or a process, which the suite's walls do not let happen (tests/hermetic.py)"
_NO_SUCH_HOST = "asks a host of the caller's choice, which the suite's walls do not let happen (tests/hermetic.py)"
ANSWERS_500: Dict[Key, str] = {
    ("POST", f"{ADMIN}/oauth-app-clients/auto-register"): _NO_SUCH_HOST,
}
# Asked in Postgres's own SQL: these answer 500 on SQLite, and are swept in the
# run on Postgres (BRUTOR_PG_TESTS=1).
ON_POSTGRES: Set[Key] = {
    ("GET", f"{ADMIN}/actions"), ("GET", f"{ADMIN}/ai-systems/runs/live"), ("GET", f"{ADMIN}/compliance/dashboard"),
    ("GET", f"{ADMIN}/compliance/eu-ai-act/risk-classification"), ("GET", f"{ADMIN}/compliance/gdpr/article-30"),
    ("GET", f"{ADMIN}/compliance/hipaa/phi-access"), ("GET", f"{ADMIN}/compliance/iso-42001/activity"),
    ("GET", f"{ADMIN}/compliance/soc2/control-coverage"),
    *{("GET", f"{ADMIN}/metrics/timeseries/{what}") for what in ("error-rate", "latency", "requests")},
    ("GET", f"{ADMIN}/resource-groups/{{group_id}}/api-keys/usage"),
    ("GET", f"{ADMIN}/runs/{{run_id}}/consequences"), ("GET", f"{ADMIN}/runs/{{run_id}}/trajectory"),
}

# Differences the sweep found between another tenant's object and none, which
# are known and not repaired yet: (path, slot) -> what it is. An entry that no
# longer differs fails the sweep.
KNOWN: Dict[Tuple[str, str], str] = {}
# Routes that take a credential no caller of the sweep has.
_CONSOLE = (
    "the Admin Console's own session, signed in there: a person's code for a sign-in that is of no tenant until that "
    "person approves it (tests/test_cli_device_sign_in.py)"
)
ANOTHER_SERVICES: Dict[Key, str] = {
    ("GET", f"{ADMIN}/auth/device/{{user_code}}"): _CONSOLE,
    ("POST", f"{ADMIN}/auth/device/{{user_code}}/approve"): _CONSOLE,
    ("POST", f"{ADMIN}/auth/device/{{user_code}}/deny"): _CONSOLE,
    ("POST", "/v1/internal/integrations/findings"): "the platform's service key",
    ("POST", "/v1/internal/integrations/findings/refused"): "the platform's service key",
}

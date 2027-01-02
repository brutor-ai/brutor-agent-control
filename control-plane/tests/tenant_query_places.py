# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The places of the product that reach rows of tenants without naming one, each
with its reason (`tests/tenant_query_guard.py`).

Write the tenant into the query if you can: `app/database/tenant_rows.py` has
the row by its id. A place belongs here only when somebody has looked at who
gives it its values.

`reason -> file -> "function:tables ..."`. The same function on another table is
asked again; `*` is every table, for what goes over the whole schema. The
Enterprise Edition's places are in
`enterprise/tests/tenant_query_places_enterprise.py`, which joins them.

To see all there are, the listed ones too, run the suites with
BRUTOR_TENANT_QUERY_LOG=/a/file (one is written per process).
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Set

START = (
    "A start, or the first set-up of a tenant: it asks whether the row it would make is there, by an id "
    "made of the tenant's id or by one there is once."
)
EVERY_TENANT = (
    "A worker's look over all tenants, or its next piece of work by the id it was given. Each row says "
    "whose it is, and is worked on as that tenant's."
)
INSTALLATION = (
    "The installation's own work, for who operates it: the edition's checks, the key ring, the audit "
    "chains, the figures of the system administrator, the staff routes."
)
SAYS_WHOSE = (
    "The credential, the session, the one-time secret or the public address of a picture says whose it "
    "is: the tenant is the answer, and the caller is held to it from there on."
)
IN_REACH = (
    "The system administrator may name a row of any tenant, so the row is read by its id and its tenant "
    "is compared at once: another tenant's is answered as none (`may_act_on_tenant`, or the same by "
    "hand)."
)
ALL_FOR_THE_OPERATOR = (
    "The tenant is in the query for everybody but the system administrator, who may ask for all tenants "
    "(`tenant_scope`): this is that query."
)
CUSTOMER = (
    "The customers' register, the deletion and the addresses of the tenants provisioned from outside: by the customer's id or a "
    "job of the customer, for the operator's console and its workers. A customer is one tenant."
)
SHARED_TOO = (
    "The platform's own rows beside the tenant's: every tenant may read those."
)
OWN_FACTORS = (
    "The passkeys of one administrator, by the administrator's own id (a system administrator has no "
    "tenant)."
)
TENANT_IN_THE_KEY = (
    "The key is made of the tenant's id, or of the id of a row of the tenant's."
)
HELD_ROW = (
    "By the id of a row the function was given or has just read with its tenant."
)

Places = Mapping[str, Mapping[str, str]]

COMMUNITY: Places = {
    START: {
        "app/composition/seeding.py": "_require_tenant_admin_password:tenant_admins",
        "app/database/seed_agent_cards.py": "seed_sample_agent_cards:agent_cards",
        "app/database/seed_agent_skills.py": (
            "_bind_skill_to_group:resource_groups "
            "_seed_hello_world_skill:agent_skill_assets,agent_skill_scripts,agent_skills "
            "_seed_skill_creator_assets:agent_skill_assets "
            "_seed_skill_creator_resources:agent_skill_resources "
            "_seed_skill_creator_scripts:agent_skill_scripts "
            "_seed_skill_creator_skill:agent_skills"
        ),
        "app/database/seed_guardrails.py": "seed_guardrails:guardrail_configs,resource_groups",
        "app/database/seed_local_witness.py": "_exists:witnesses _insert:witnesses",
        "app/database/seed_mcp_catalog.py": "seed_mcp_catalog:mcp_catalog_entries",
        "app/database/seed_mcp_servers.py": (
            "_find_existing_oauth_client:idp_servers,oauth_app_clients "
            "_seed_github:idp_servers,mcp_servers,server_configs "
            "_seed_hubspot:idp_servers,mcp_servers,server_configs "
            "_seed_slack:idp_servers,mcp_servers,server_configs"
        ),
        "app/database/seed_shared_mcp_servers.py": "_seed_one:mcp_servers,server_configs",
        "app/database/seed_system_servers.py": (
            "_seed_agent_skill_server:mcp_servers,server_configs "
            "_seed_search_server:mcp_servers,server_configs"
        ),
    },
    EVERY_TENANT: {
        "app/services/a2a/card_keys.py": "_tenants_due:a2a_card_signing_keys",
        "app/services/agent_skill_clearance_sweep.py": "_candidates:agent_skill_distribution_clearances,agent_skills",
        "app/services/agent_skill_rescan_sweep.py": (
            "_free_places:agent_skill_scan_requests "
            "_tenants.page:agent_skill_scan_requests,agent_skills "
            "_unjudged:agent_skill_rescan_results,agent_skill_scan_evidence,agent_skills"
        ),
        "app/services/ai_system_change_preview.py": "purge_expired:ai_system_change_previews,ai_system_replay_runs",
        "app/services/ai_system_response/actuator.py": "pending_drift_events:ai_system_drift_events,resource_groups",
        "app/services/ai_system_response/assurance_scheduler.py": "run_once:resource_groups",
        "app/services/ai_system_response/scheduler.py": "run_once:ai_system_drift_events",
        "app/services/approval_reminders.py": "sweep:tool_approval_requests",
        "app/services/assurance_checks/agent.py": "run_agent_checks_all:agent_identities",
        "app/services/assurance_checks/composition.py": "run_composition_checks_all:resource_groups",
        "app/services/assurance_checks/judge.py": "JudgeExecutor.run_check:resource_groups",
        "app/services/assurance_checks/scheduler.py": (
            "_to_judge:assurance_checks "
            "evaluate_rate_windows:assurance_checks"
        ),
        "app/services/assurance_digest_scheduler.py": "_run:notification_channels,notification_subscriptions",
        "app/services/assurance_notifications.py": (
            "NotificationDispatcher._dispatch_new_events:assurance_inbox_events,assurance_inbox_items "
            "NotificationDispatcher._retry_failed:notification_deliveries"
        ),
        "app/services/audit_export/scheduler.py": "_due_destinations:audit_export_destinations",
        "app/services/audit_export/service.py": "AuditExportService.run_destination:audit_export_destinations",
        "app/services/certificate_denials.py": "sweep:agent_certificate_denials",
        "app/services/compliance/evidence_findings.py": (
            "scan_capture_gaps:evidence_logs "
            "scan_unwitnessed:evidence_logs,evidence_tree_heads"
        ),
        "app/services/compliance/incidents.py": "scan_deadlines:compliance_incidents",
        "app/services/compliance/judged.py": "run_judged_cycle:assurance_checks",
        "app/services/compliance/judged_seal.py": (
            "due:assurance_check_results,assurance_check_reviews,assurance_check_rubrics"
        ),
        "app/services/delegate_basis_findings.py": "run_once:ai_system_run_segments",
        "app/services/gate_exception_reminders.py": "sweep:ai_system_gate_exceptions,resource_groups",
        "app/services/identity_detection/rescan.py": "expand_stale_markers:sighting_gaps prune_markers:sighting_gaps",
        "app/services/integrations/expiry.py": (
            "clear_previous_secrets:integration_credentials "
            "run_once:integration_credentials"
        ),
        "app/services/integrations/oidc_auth.py": "prune_token_uses:integration_token_uses",
        "app/services/llm/retirement_warner.py": "run_once:llm_model,system_alerts",
        "app/services/production_presentability.py": "sweep:assurance_inbox_items,resource_groups",
        "app/services/run_history_inbox.py": (
            "_history_keeping:resource_groups,run_fact_extractors,run_policies "
            "sweep_history_levels:ai_system_runs,resource_groups"
        ),
        "app/services/run_policy_check_findings.py": "sweep:assurance_inbox_items,resource_groups,run_policies",
        "app/services/skill_source_sync/scheduler.py": (
            "_claim_source:skill_sources "
            "_fetch_due_sources:skill_sources "
            "_finish_or_error:skill_sources "
            "_ingest_and_finish:skill_sources "
            "_mark_credential_invalid:skill_sources"
        ),
        "app/services/tenant/plan_pause.py": "all_held:resource_groups",
    },
    INSTALLATION: {
        "app/services/agent_skill_distribution.py": "forget_other_scanner_pins:agent_skill_distribution_clearances",
        "app/services/brutor_token_keys.py": "ensure_active_keys:brutor_token_keys",
        "app/services/cache_invalidation.py": "_raise_publish_failure_alert:system_alerts",
        "app/services/compliance/resolvers/retention.py": "_neighbour_ts:proxy_logs",
        "app/services/edition/guard.py": "_run_check:*",
        "app/services/edition/reset.py": (
            "_clear_enterprise_values:guardrail_configs "
            "_count:* "
            "_delete_enterprise_tables:* "
            "_switch_feature_flags_off:resource_groups"
        ),
        "app/services/edition/upgrade.py": (
            "_heads:evidence_tree_heads "
            "audit_chains:proxy_logs "
            "digest_table:* "
            "evidence_logs:evidence_logs"
        ),
        "app/services/integrations/principal.py": "platform_service_key:api_keys",
        "app/services/keyring/citations.py": (
            "count:ai_system_record_access,ai_system_run_segments,proxy_logs,run_event_facts"
        ),
        "app/services/keyring/reencrypt.py": (
            "pages:* "
            "replace:a2a_card_signing_keys,brutor_token_keys,guardrail_configs,mcp_servers"
        ),
        "app/services/measurement_changes.py": "apply_pending:ai_system_baselines",
        "app/services/mfa/break_glass.py": "break_glass:admin_mfa_resets",
        "app/services/platform_service_key.py": (
            "_finish_revocations:api_keys "
            "_rows_of:api_keys "
            "revoke_key_value:api_keys"
        ),
        "app/services/proxy_log_service.py": (
            "UnifiedProxyLogService.cleanup_old_logs:proxy_logs "
            "UnifiedProxyLogService.get_system_health:proxy_logs"
        ),
        "app/services/system_ops/audit_list.py": "list_audit:system_operation_log",
        "app/services/system_ops/overview.py": "with_limits_store:system_alerts",
        "app/services/system_ops/schedulers.py": "list_schedulers:system_operation_log",
        "app/services/system_ops/usage_dead_letters.py": (
            "_in_ledger:usage_logs "
            "get_dead_letter:usage_log_dead_letters"
        ),
    },
    SAYS_WHOSE: {
        "app/api/v1/endpoints/admin/admin_rbac.py": "create_admin_users_router.get_admin_photo:tenant_admins",
        "app/api/v1/endpoints/admin/end_users.py": "create_end_user_router.get_end_user_photo:end_users",
        "app/api/v1/endpoints/admin/llm_providers.py": "create_llm_providers_router.get_provider_icon:llm_providers",
        "app/api/v1/endpoints/admin/mcp_servers.py": "create_mcp_server_router.get_server_icon:mcp_servers",
        "app/api/v1/endpoints/admin/system_logs_ws.py": (
            "consume_stream_ticket:admin_stream_tickets "
            "mint_stream_ticket:admin_stream_tickets"
        ),
        "app/api/v1/endpoints/public_assets.py": (
            "create_public_assets_router.get_admin_user_photo:tenant_admins "
            "create_public_assets_router.get_end_user_photo:end_users"
        ),
        "app/core/admin_user/cli_sessions.py": "tenant_of:tenant_admin_sessions verify:tenant_admin_sessions",
        "app/core/admin_user/service_account_principal.py": (
            "bearer_tenant:service_account_tokens "
            "verify_bearer:service_account_tokens"
        ),
        "app/core/admin_user/services/unified_auth_service.py": "UnifiedAuthService.login_tenant_admin:tenant_admins",
        "app/core/admin_user/tenant_principal.py": (
            "find_admin:tenant_admins "
            "find_session:tenant_admin_sessions "
            "verify:tenant_admin_sessions"
        ),
        "app/services/integrations/principal.py": "_by_secret:integration_credentials",
        "app/services/mfa/passkeys.py": "answered:admin_passkeys",
        "app/services/session_activity.py": "touch_session_activity:tenant_admin_sessions",
        "app/services/tenant/tenant_service.py": "TenantService._tenant_of_credential:api_keys",
    },
    IN_REACH: {
        "app/api/v1/endpoints/admin/admin_rbac.py": (
            "_tenant_admin_in_reach:tenant_admins "
            "create_admin_users_router._photo_target_or_refuse:tenant_admins "
            "create_admin_users_router.revoke_tenant_admin_session:tenant_admin_sessions"
        ),
        "app/api/v1/endpoints/admin/evidence.py": "create_evidence_router._load_witness_for_write:witnesses",
        "app/api/v1/endpoints/admin/mfa_resets.py": (
            "create_mfa_reset_router.expire_stale:admin_mfa_resets "
            "create_mfa_reset_router.pending:admin_mfa_resets "
            "create_mfa_reset_router.request_reset:admin_mfa_resets"
        ),
        "app/api/v1/endpoints/admin/system_alerts.py": "_find_alert_with_scope:system_alerts",
    },
    ALL_FOR_THE_OPERATOR: {
        "app/api/v1/endpoints/admin/admin_rbac.py": (
            "create_admin_users_router.get_audit_facets:tenant_admin_audit_logs "
            "create_admin_users_router.get_tenant_audit_logs:tenant_admin_audit_logs "
            "create_admin_users_router.list_tenant_admin_sessions:tenant_admin_sessions,tenant_admins "
            "create_admin_users_router.list_tenant_admins:tenant_admins "
            "create_admin_users_router.search_audit_logs:tenant_admin_audit_logs"
        ),
        "app/api/v1/endpoints/admin/evidence.py": "create_evidence_router.list_logs:evidence_logs",
        "app/api/v1/endpoints/admin/mfa_resets.py": "create_mfa_reset_router.list_resets:admin_mfa_resets",
    },
    SHARED_TOO: {
        "app/api/v1/endpoints/admin/evidence.py": "create_evidence_router.list_witnesses:witnesses",
    },
    OWN_FACTORS: {
        "app/api/v1/endpoints/admin/passkeys.py": "create_passkey_router.mine:admin_passkeys",
        "app/services/mfa/factors.py": (
            "of:admin_passkeys "
            "passkey_counts:admin_passkeys "
            "remove_passkeys:admin_passkeys"
        ),
        "app/services/mfa/passkeys.py": "keep:admin_passkeys",
    },
    TENANT_IN_THE_KEY: {
        "app/services/guardrails/metadata_review.py": "raise_alerts:system_alerts",
        "app/services/mcp/capability_diff.py": "raise_or_refresh_alert:system_alerts",
        "app/services/mfa/notify.py": "_alert:system_alerts",
    },
    HELD_ROW: {
        "app/core/end_user/services/authentication.py": "what_goes_with:*",
        "app/services/agent_skill_distribution.py": "lock_version:agent_skills",
    },
}


_ALLOWED: Dict[str, Set[str]] = {}
#: What `problems` of the list itself were found while it was read.
TWICE: List[str] = []


def join(places: Places, under: str = "") -> None:
    """Adds a list; `under` is the directory its files are in."""
    for files in places.values():
        for file, functions in files.items():
            for entry in functions.split():
                function, _, tables = entry.partition(":")
                place = f"{under}{file}::{function}"
                if place in _ALLOWED:
                    TWICE.append(place)
                _ALLOWED[place] = set(tables.split(","))


def allowed(place: str, tables: Iterable[str]) -> bool:
    listed = _ALLOWED.get(place, set())
    return "*" in listed or set(tables) <= listed


def places() -> Dict[str, Set[str]]:
    return dict(_ALLOWED)


join(COMMUNITY)

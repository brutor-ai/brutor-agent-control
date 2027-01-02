# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The functions of the Core Gateway whose SQL reaches a tenant's table without
naming a tenant in the text, each with its reason
(`tests/test_rust_sql_holds_a_tenant.py`).

Write the tenant into the statement if you can. A function belongs here only
when somebody has looked at who gives it its values.

`reason -> file -> "function:tables ..."` (or the name of the `const`): the
same function on another table is asked again. `{table}` and `{}` are a table
named by a part of the text, `?` a text that is only a beginning.
"""

from __future__ import annotations

from typing import Dict

EVERY_TENANT = (
    "A worker's look over all tenants, or its claim of whatever is due next. Each row it gets says whose "
    "it is, and is worked on as that tenant's."
)
SAYS_WHOSE = (
    "The credential, the session, the address or the id in a public URL says whose it is: the tenant is "
    "the answer, and the caller is held to it from there on."
)
INSTALLATION = (
    "The installation's own: its audit chains, keys, alerts and checks at the start, read at the start, "
    "by a worker or for a system caller."
)
ADDED_LATER = (
    "The text is only the beginning, or a part is filled in: the tenant's condition is in the part this "
    "test does not see. Looked at by hand."
)
OWN_ADDRESS = (
    "A public picture. At a tenant's own address the tenant is in the condition; at the installation's "
    "address a picture is anybody's."
)
TENANT_IN_THE_KEY = (
    "The key it writes or reads by is made of the tenant's id, or is a random id this program made."
)
HELD_ROW = (
    "By the id of a row the program holds: it read or claimed it with its tenant before, and gives the id "
    "on. Which id a caller may name is decided there."
)

Places = Dict[str, Dict[str, str]]

CORE_GATEWAY: Places = {
    EVERY_TENANT: {
        "bin/run_backfill.rs": "main:ai_system_runs,proxy_logs",
        "mtls/bundle_fetch.rs": "READ_SNAPSHOTS_SQL:idp_trust_bundle_snapshots",
        "mtls/bundles.rs": (
            "IDPS_SQL:idp_servers,idp_trust_bundle_sources SOURCES_SQL:idp_servers,idp_trust_bundle_sources "
            "read_configuration:idp_servers,idp_trust_bundle_sources"
        ),
        "mtls/denials.rs": "DENIALS_SQL:agent_certificate_denials",
        "routes/approvals.rs": "expire_pending_approvals:tool_approval_requests",
        "services/background_writer.rs": "already_landed:proxy_logs recover_intents:api_keys,proxy_logs",
        "services/degraded_run_ledger.rs": (
            "RUN_ENDS_SQL:ai_system_runs,proxy_logs RUN_STEPS_SQL:proxy_logs,tool_approval_requests"
        ),
        "services/drift/sweeper.rs": "CANDIDATES_SQL:ai_system_compliance_profiles,ai_system_runs,resource_groups",
        "services/evidence/key.rs": (
            "probe_tenant_keys:evidence_settings,evidence_signing_keys stored_keys:evidence_signing_keys "
            "warn_on_deployment_drift:evidence_logs well_known_document_with_tenants:evidence_logs"
        ),
        "services/evidence/witness.rs": "retry_pending_with:evidence_tree_heads",
        "services/forwarded_self_test.rs": "TENANTS_SQL:idp_servers,idp_trust_bundle_sources",
        "services/liveness.rs": (
            "CANDIDATES_SQL_TEMPLATE:ai_system_liveness_expectations,ai_system_runs,resource_groups"
        ),
        "services/media_storage/sweep.rs": "run_once:media_files soft_delete_expired:media_files",
        "services/oauth_token_manager.rs": "cleanup_expired_tokens:oauth_tokens",
        "services/plan_pause.rs": "held_groups_sql:resource_groups",
        "services/record_reach.rs": (
            "RULES_SQL:ai_system_reach_rules,resource_groups prune:{table} "
            "sweep:ai_system_reach_rules,resource_groups"
        ),
        "services/replay/runner.rs": "sweep_of:ai_system_replay_runs tenants_with_pending:ai_system_replay_runs",
        "services/run_intervention.rs": "reconcile:run_interventions reconcile_holds:run_interventions",
        "services/run_ledger.rs": (
            "SWEEP_CANDIDATES_SQL:ai_system_runs,proxy_logs backfill_runs:proxy_logs "
            "min_idle_window:resource_groups"
        ),
        "services/skill_orchestrator.rs": "reap_abandoned_skill_executions:agent_skill_executions",
        "services/skill_scan_worker.rs": (
            "claim_of:agent_skill_scan_requests tenants_with_due:agent_skill_scan_requests"
        ),
        "services/system_alerts_resolver.rs": (
            "resolve_recovered_health_alerts:llm_model,mcp_servers,system_alerts "
            "resolve_stale_downstream_alerts:system_alerts"
        ),
        "services/usage.rs": (
            "backfill_llm_shadow_counters:proxy_logs,usage_logs "
            "read_count_counters:agent_skills,resource_groups,usage_logs "
            "read_ledger:llm_model,proxy_logs,resource_groups,usage_logs resolve_expired_alerts:usage_alerts"
        ),
        "services/video_pipeline.rs": (
            "adopt:video_generation_jobs tenants:video_generation_jobs unclaimed:video_generation_jobs"
        ),
    },
    SAYS_WHOSE: {
        "middleware/tenant.rs": "key_owner:api_keys",
        "routes/oauth.rs": "extract_tenant_id:mcp_servers",
        "routes/request.rs": "extract_media_caller:api_keys",
        "services/auth.rs": (
            "authenticate:api_keys,end_users,resource_groups verify_admin_session_in:{admins},{sessions}"
        ),
        "services/cache/group_cache.rs": "get_api_key_tenant:api_keys",
        "services/identity_policy.rs": "policy_for_call:resource_groups",
        "services/llm_preflight.rs": "resolve_preferred_group:end_users",
        "services/public_route_tenant.rs": "lookup:mcp_servers,virtual_servers",
        "services/replay/runner.rs": "execute_run:ai_system_replay_runs",
    },
    INSTALLATION: {
        "builder.rs": "build:llm_model",
        "routes/evidence.rs": "verify_receipt:witnesses",
        "routes/evidence_aac.rs": "load_record:action_records",
        "services/audit_verify.rs": (
            "chain_extent:audit_chain_prunes declared_rows_exist:proxy_logs export_chain:proxy_logs "
            "list_chains:proxy_logs load_prunes:audit_chain_prunes verify_chain:proxy_logs"
        ),
        "services/edition_guard.rs": "direct_checks:{table} value_check_sql:{table}",
        "services/encryption/maintenance.rs": "new:{table}",
        "services/evidence/key.rs": "check_kid_free:evidence_signing_keys retire_created:evidence_signing_keys",
        "services/evidence/key_availability.rs": "resolve_stale:system_alerts",
        "services/network_sightings.rs": "renew_marker:sighting_gaps widen_marker:sighting_gaps",
        "services/sighting_gaps.rs": "remove_marker:sighting_gaps renew_marker:sighting_gaps",
    },
    ADDED_LATER: {
        "routes/approvals.rs": "list_approvals:tool_approval_requests",
        "routes/files.rs": (
            "delete_file:media_files get_content:media_files get_signed_url:media_files "
            "load_file_row:media_files"
        ),
        "routes/video.rs": "cancel_job:video_generation_jobs get_job:video_generation_jobs",
        "services/a2a_v1/push_store.rs": "list:a2a_push_notification_configs",
        "services/a2a_v1/task_store.rs": "list:a2a_tasks",
        "services/plan_pause.rs": "is_held:{}",
        "services/run_ledger.rs": ":tool_approval_requests AGGREGATE_SQL:{} HELD_MS_SQL:{}",
        "services/run_segments.rs": "FINISH_SQL:{}",
        "services/tenant_gate.rs": "is_held:{} is_held_of:{}",
    },
    OWN_ADDRESS: {
        "routes/icons.rs": "get_end_user_photo:end_users serve_entity_icon:{}",
    },
    TENANT_IN_THE_KEY: {
        "services/evidence/bundle.rs": "build:evidence_tree_heads",
        "services/evidence/chain_head.rs": "build:evidence_tree_heads",
        "services/evidence/heads.rs": "due:evidence_tree_heads",
        "services/evidence/store.rs": "write_tenant:evidence_logs",
        "services/sighting_gaps.rs": "upsert:sighting_gaps",
        "services/skill_activation.rs": "persist:agent_skill_activations",
        "services/system_alerts.rs": "raise:system_alerts resolve_recovered:system_alerts",
    },
    HELD_ROW: {
        "routes/mcp.rs": "proxy_request:mcp_servers",
        "routes/oauth.rs": "exchange_and_store:mcp_servers",
        "services/agent_approval.rs": (
            "claim_token:tool_approval_requests "
            "create_approval_request_with_metadata:resource_group_memberships"
        ),
        "services/api_key_usage.rs": "flush_once:api_keys",
        "services/assurance_checks.rs": "backtest:assurance_check_results",
        "services/cache/group_cache.rs": (
            "load_effective_group:resource_group_memberships,resource_groups,server_configs"
        ),
        "services/drift/sweeper.rs": "record:ai_system_drift_events",
        "services/evidence/heads.rs": "issue:evidence_tree_heads",
        "services/evidence/witness.rs": (
            "record_skipped:evidence_tree_heads,witnesses register_head_with:evidence_tree_heads,witnesses "
            "regrade:evidence_tree_heads,witnesses retry_tenant:witnesses"
        ),
        "services/guardrails/mod.rs": "load_configs_with_ancestors:resource_groups",
        "services/liveness.rs": "stamp_checked:ai_system_liveness_expectations sweep:ai_system_liveness_expectations",
        "services/model_metrics_aggregator.rs": "flush_once:?",
        "services/oauth_token_manager.rs": (
            "revoke_read_row:oauth_tokens store_token:oauth_tokens write_refreshed:oauth_tokens"
        ),
        "services/replay/runner.rs": "execute_into:ai_system_replay_runs finish_failed:ai_system_replay_runs",
        "services/skill_lifecycle.rs": "resolve_name:resource_groups",
        "services/skill_orchestrator.rs": (
            "check_skill_group_access:resource_groups collect_effective_skill_governance:resource_groups "
            "fetch_assignment_governance:resource_groups insert_running_execution:agent_skills"
        ),
        "services/skill_runner_client.rs": (
            "load_assets:agent_skill_assets load_resources:agent_skill_resources "
            "load_scripts:agent_skill_scripts"
        ),
        "services/skill_scan_worker.rs": "requeue:agent_skill_scan_requests settle:agent_skill_scan_requests",
        "services/system_server.rs": "allowed_skill_names_for_groups:resource_groups",
        "services/usage.rs": (
            "GROUP_CHAIN_CTE:? ancestor_budget_chain:resource_groups ancestor_chain_ids:resource_groups "
            "collect_effective_media_governance:resource_groups "
            "collect_effective_media_governance_for_model:llm_model "
            "collect_effective_media_limits:resource_groups fetch_tenant_limits:{table} "
            "limit_chain:resource_groups load:mcp_servers,resource_group_mcp_capabilities "
            "load_mcp_limit_sources:mcp_servers model_in_group_chain:resource_groups "
            "models_hidden_from_picker:resource_groups reachable_models:resource_groups "
            "read_llm_governance_layers:llm_model,resource_group_llm_governance,resource_groups "
            "server_in_group_chain:resource_groups,server_configs"
        ),
        "services/video_pipeline.rs": (
            "claim:video_generation_jobs drive_cancelling:video_generation_jobs "
            "drive_pending:video_generation_jobs drive_submitted:video_generation_jobs "
            "finalize_completed:video_generation_jobs mark_cancelled:video_generation_jobs "
            "mark_failed:video_generation_jobs release:video_generation_jobs"
        ),
    },
}

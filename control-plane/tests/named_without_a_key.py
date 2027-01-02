# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The columns of tenants' tables that have the name of an id and no foreign key.

The database cannot hold these to one tenant: it does not know what they name.
Each is here under the reason it has none (`tests/test_tenant_links.py`), so a
new one is looked at: if it names a row of ours and is no record, give it a
foreign key, and it is a link of `app/database/tenant_links.py`.
"""

from __future__ import annotations

from typing import Dict


#: A setting or a working row that names another row of the tenant. The code that
#: writes it asks for the row with the tenant, and so does the code that reads by
#: it. Each could have a key of its own.
SETTING: Dict[str, str] = {
    "admin_mfa_resets": "target_admin_id",
    "admin_passkeys": "admin_id",
    "admin_stream_tickets": "admin_id",
    "ai_assets": "ref_id",
    "ai_system_data_scopes": "ai_system_id",
    "ai_system_evidence": "ai_system_id",
    "ai_system_reach_rules": "ai_system_id",
    "api_keys": "allowed_skill_ids",
    "compliance_notice_configs": "ai_system_id",
    "config_ownership": "resource_id",
    "end_user_revoked_tokens": "end_user_id",
    "evidence_bundles": "log_id",
    "evidence_logs": "log_id last_tree_head_id",
    "evidence_tree_heads": "log_id",
    "kb_oauth_states": "admin_id",
    "mcp_servers": "idp_id",
    "notification_deliveries": "channel_id",
    "notification_subscriptions": "ai_system_id",
    "notifications": "user_id",
    "oauth_cimd_clients": "idp_id",
    "oauth_tokens": "gateway_user_id mcp_server_id idp_id",
    "resource_groups": "replay_suite_id",
    "saved_log_views": "owner_admin_id",
    "semantic_cache_tool_rules": "server_config_id",
    "semantic_policies": "judge_model_id",
    "tool_approval_requests": "server_config_id requester_user_id requester_api_key_id requester_group_id",
    "tool_metadata_reviews": "resource_id",
}

#: Somebody else's name for something, or a name that is no row of ours.
FOREIGN: Dict[str, str] = {
    "admin_invitations": "customer_id",
    "admin_passkeys": "rp_id credential_id",
    "agent_certificate_denials": "spiffe_id",
    "agent_skill_admission_exceptions": "scanner_id",
    "agent_skill_rescan_results": "scanner_id",
    "agent_skill_scan_requests": "scanner_id",
    "batch_jobs": "provider_batch_id provider_input_file_id provider_output_file_id provider_error_file_id",
    "batch_requests": "custom_id",
    "cloud_tenants": "customer_id",
    "collector_keys": "key_id collector_id",
    "compliance_documentation_exports": "framework_id",
    "compliance_reports": "framework_id",
    "discovered_assets": "device_id",
    "discovery_events": "event_id collector_id",
    "discovery_evidence": "collector_id",
    "docker_deployments": "container_id",
    "docker_images": "image_id",
    "ecs_deployments": "discovery_namespace_id",
    "end_user_groups": "source_external_id",
    "end_users": "source_external_id",
    "evidence_bundles": "framework_id",
    "evidence_signing_keys": "key_ref",
    "external_findings": "external_id",
    "idp_servers": "aws_server_id",
    "idp_trust_bundle_snapshots": "instance_id",
    "idp_trust_bundle_sources": "endpoint_spiffe_id",
    "integration_credentials": "mtls_spiffe_id",
    "network_bridge_enrolments": "spiffe_id",
    "network_bridges": "spiffe_id",
    "kb_chunks": "qdrant_point_id",
    "llm_model": "source_external_id",
    "oauth_app_clients": "client_id",
    "oauth_cimd_clients": "idp_client_id",
    "oauth_facade_clients": "client_id",
    "oauth_tokens": "idp_user_id client_id",
    "observed_agent_events": "event_id collector_id device_id session_id",
    "policy_bundle_versions": "source_ref",
    "resource_groups": "source_external_id",
    "search_provider_configs": "google_cx_id",
    "skill_sources": "git_ref credential_ref last_sync_credential_ref",
    "tenant_addresses": "customer_id",
    "tenants": "portal_google_drive_client_id",
    "video_generation_jobs": "provider_request_id",
}

#: A record of what happened. It stays when the thing it names is gone, so there
#: is no key; what follows it asks with the tenant.
RECORD: Dict[str, str] = {
    "a2a_tasks": "context_id api_key_id gateway_user_id idp_user_id subject_id actor_agent_id",
    "action_records": "record_id log_id ai_system_id root_task_id proxy_log_id chain_parent_record_id",
    "admin_invitations": "job_id role_id account_id",
    "admin_mfa_resets": "requested_by_id approved_by_id",
    "agent_skill_activations": "root_task_id principal_ref group_id",
    "agent_skill_executions": "request_id correlation_id principal_ref root_task_id",
    "ai_system_baseline_epochs": "caller_system_id measurement_change_id record_id",
    "ai_system_baselines": "actor_id caller_system_id",
    "ai_system_compliance_profiles": "declaration_record_id",
    "ai_system_contracts": "created_by_id approved_by_id",
    "ai_system_dependencies": "separability_record_id",
    "ai_system_drift_events": "actor_id caller_system_id system_alert_id",
    "ai_system_gate_exceptions": "granted_by_id",
    "ai_system_incident_window_findings": "record_id",
    "ai_system_incident_windows": "resource_id record_id",
    "ai_system_lifecycle_events": "subject_id recorded_by_id successor_system_id",
    "ai_system_record_access": "ai_system_id root_task_id correlation_id record_ref subject_id api_key_id agent_id",
    "ai_system_replay_cases": "source_root_task_id subject_gateway_user_id subject_idp_user_id subject_id",
    "ai_system_response_policies": "last_fired_drift_event_id",
    "ai_system_run_feedback": "root_task_id user_id",
    "ai_system_run_scopes": "root_task_id",
    "ai_system_run_segments": (
        "root_task_id caller_agent_id outcome_id held_approval_request_id delegate_agent_id contract_id"
    ),
    "ai_system_runs": (
        "root_task_id via_system_ids actor_id subject_id ai_asset_id contract_id rag_collection_ids "
        "outcome_id"
    ),
    "api_keys": "last_used_by_user_id",
    "assurance_check_results": "run_id",
    "assurance_check_reviews": "assessment_record_id reviewer_id adjudication_record_id",
    "assurance_check_rubrics": "record_id",
    "assurance_inbox_items": "ai_system_id",
    "audit_chain_prunes": "chain_id",
    "batch_jobs": "api_key_id agent_id root_task_id submit_task_id",
    "cloud_tenants": "deletion_job_id",
    "compliance_documentation_exports": "ai_system_id record_id",
    "compliance_incident_events": "actor_id record_id",
    "compliance_incidents": "ai_system_id linked_run_ids linked_inbox_item_ids last_record_id",
    "compliance_notice_configs": "record_id",
    "compliance_reports": "ai_system_id record_id bundle_id",
    "cost_rollup_daily": "target_id group_id user_id",
    "cost_rollup_days": "source_max_id",
    "cost_rollup_pruned_daily": "target_id group_id user_id",
    "credential_client_sightings": "credential_ref",
    "credential_network_sightings": "credential_ref",
    "disclosure_records": "log_id disclosed_record_ids",
    "discovered_assets": "governed_ref",
    "end_user_mfa_resets": "requested_by_id approved_by_id",
    "evidence_bundles": "root_record_id record_id disclosure_record_id",
    "evidence_signing_keys": "rotation_record_id",
    "external_findings": "credential_ref api_key_id",
    "hook_decisions": "principal_ref session_id root_task_id proxy_log_id",
    "hook_run_coverage": "ai_system_id root_task_id",
    "kb_change_events": "collection_id document_id",
    "media_files": "chat_id actor_id",
    "notification_deliveries": "inbox_event_id inbox_item_id",
    "oauth_tokens": "last_actor_agent_id",
    "proxy_logs": (
        "skill_id skill_execution_id correlation_id parent_request_id request_id record_id outcome_id "
        "gateway_user_id idp_user_id end_user_session_id resource_group_id api_key_id server_id "
        "idp_server_id credential_ref mcp_request_id rag_collection_ids root_task_id current_task_id "
        "parent_task_id actor_agent_id subject_id agent_grant_id semantic_policy_id step_id turn_id "
        "argument_policy_id guardrail_config_id consumed_approval_request_id chain_id "
        "upstream_request_id trace_id span_id"
    ),
    "proxy_metrics": "request_id correlation_id gateway_user_id server_id virtual_server_id",
    "run_event_facts": "root_task_id proxy_log_id ai_system_id activation_ids",
    "run_interventions": "root_task_id held_principal_ref",
    "run_policy_decisions": "root_task_id proxy_log_id ai_system_id policy_id correlation_ref",
    "session_budget_resets": "session_id",
    "system_alerts": "resource_id",
    "system_operation_log": "actor_admin_id scope_id",
    "tenant_admin_audit_logs": "resource_id",
    "tool_approval_requests": "originating_trace_root_id originating_parent_task_id",
    "usage_alerts": "group_id triggered_by_request_id",
    "usage_import_supersessions": "run_id superseded_run_id request_id",
    "usage_log_dead_letters": "request_id",
    "usage_logs": "resource_id inherited_from_group_id skill_id skill_execution_id request_id import_run_id",
    "video_generation_jobs": "actor_id chat_id",
}

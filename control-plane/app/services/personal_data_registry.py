# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Where request content is kept, and what removes it

Every table that keeps the content of a governed request (what a subject
sent through the gateway or was sent back: prompts, completions, tool
arguments, bodies, headers, task messages), or a copy of it, is listed here
with the three paths that must reach it:

* **erasure**: the key under which `app/services/data_erasure.py` reports
  what it removed of the table (`DataErasureEvent.counts`);
* **retention**: the field of `SweepResult` under which the retention
  sweeper (`app/services/data_retention/sweeper.py`) reports what it removed;
* **tenant deletion**: the table carries `tenant_id`, so the generic purge
  (`app/services/tenant/tenant_purge.py`) deletes it.

`tests/test_personal_data_registry.py` holds the schema to this list: a
table with a column that reads as request content is registered here, or
named in [`NOT_REQUEST_CONTENT`] with the reason it is not; every registered
table has `tenant_id`, an erasure key that `erase()` reports and a retention
field that `SweepResult` has. So a new store of request content cannot ship
without a decision about all three, which is how the replay suites (copies of
recorded requests) were once missed by both erasure and retention.

A store the gateway writes without a key to the subject cannot be reached
by an erasure until the writer records one. Such a store is listed in
[`ERASURE_GAPS`] with what is missing; the list only shrinks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class ContentStore:
    """One table that keeps request content, and what removes it."""

    table: str
    #: The columns that hold the content (and, with it, direct identifiers).
    columns: Tuple[str, ...]
    #: The key `erase()` reports for this table; `None` only for an
    #: [`ERASURE_GAPS`] entry.
    erasure: Optional[str]
    #: The `SweepResult` fields that report its retention passes.
    retention: Tuple[str, ...]
    #: How each path reaches it, for a reader of this list.
    how: str


REGISTRY: Tuple[ContentStore, ...] = (
    ContentStore(
        "proxy_logs",
        ("request_body_preview", "response_body_preview", "request_headers", "response_headers",
         "idp_user_email", "idp_user_username", "gateway_user_username", "client_ip", "user_agent"),
        erasure="proxy_logs",
        retention=("bodies_scrubbed", "logs_deleted"),
        how="erasure nulls content and direct identifiers; body_days scrubs bodies; log_days "
            "deletes rows, declared to the audit-chain verifier",
    ),
    ContentStore(
        "batch_requests",
        ("request_body", "response_body"),
        erasure="batch_requests",
        retention=("batch_bodies_scrubbed",),
        how="erasure nulls the bodies of the subject's batch jobs; body_days scrubs them",
    ),
    ContentStore(
        "tool_approval_requests",
        ("call_arguments", "request_metadata", "requester_display"),
        erasure="tool_approval_requests",
        retention=("approval_arguments_scrubbed",),
        how="erasure nulls the arguments and the requester snapshot; body_days scrubs them",
    ),
    ContentStore(
        "ai_system_replay_cases",
        ("recorded_request", "recorded_trajectory", "subject_gateway_user_id", "subject_idp_user_id",
         "subject_id", "subject_email_sha256"),
        erasure="replay_cases",
        retention=("replay_case_bodies_scrubbed", "replay_cases_removed"),
        how="a copy of a recorded request and run (app/services/replay_data.py): erasure deletes "
            "the subject's cases; body_days removes the copied body; run_days and log_days delete "
            "the cases of the runs and steps they delete",
    ),
    ContentStore(
        "ai_system_replay_runs",
        ("case_results",),
        erasure="replay_run_results",
        retention=("replay_cases_removed",),
        how="each case's step detail describes its source run: removed from every stored run "
            "whenever the case is removed, by erasure or retention",
    ),
    ContentStore(
        "video_generation_jobs",
        ("prompt",),
        erasure="video_generation_prompts",
        retention=("video_prompts_scrubbed",),
        how="erasure removes the prompts of the jobs the subject submitted; body_days removes "
            "every prompt older than the window",
    ),
    ContentStore(
        "a2a_tasks",
        ("task_json",),
        erasure="a2a_tasks",
        retention=("a2a_tasks_deleted",),
        how="the Core Gateway records each task's caller (api_key_id, gateway_user_id, idp_user_id, "
            "subject_id, actor_agent_id): erasure deletes every task of the subject, with its push "
            "settings; log_days deletes tasks whose last status is older than the window",
    ),
)

#: Stores an erasure cannot reach yet, with what the writer must record first.
#: Only shrinks.
ERASURE_GAPS: Dict[str, str] = {}

#: Columns that read as request content and are not: each with its reason.
NOT_REQUEST_CONTENT: Dict[str, str] = {
    "agent_card_capabilities.input_schema": "an agent card's published schema, configuration",
    "agent_card_capabilities.output_schema": "an agent card's published schema, configuration",
    "agent_skill_assets.content": "a skill's packaged file, configuration",
    "agent_skill_resources.content": "a skill's packaged file, configuration",
    "agent_skill_scripts.script_content": "a skill's script, configuration",
    "agent_skills.content_authors": "the names of the principals who wrote a skill version (separation of duties), configuration",
    "agent_skills.content_manifest": "the canonical manifest of a locked skill version (its files and their hashes), configuration",
    "agent_skills.skill_md_content": "a skill's definition, configuration",
    "ai_system_drift_events.response_taken": "what the platform did about a finding",
    "ai_system_replay_runs.preview_side": "which closure a run evaluates",
    "assurance_checks.output": "the kind of value a check produces (a vocabulary)",
    "assurance_digests.content": "an aggregate digest of findings, no request content",
    "compliance_documentation_exports.content": "a generated compliance document about configuration",
    "discovery_events.payload": "a collector's signed report of an AI asset found outside the gateway, stored redacted (no command arguments, URL credentials or query strings, env values or tokens)",
    "docker_images.dockerfile_content": "a deployment's build file, configuration",
    "health_check_configs.ai_test_prompt": "an administrator's health-check prompt, configuration",
    "idp_servers.response_types_supported": "an identity provider's metadata",
    "kb_chunks.content": "a knowledge base document's text, uploaded by an administrator",
    "kb_collections.system_prompt_template": "a knowledge base's prompt template, configuration",
    "kb_connector_credentials.encrypted_payload": "a connector's sealed credential, configuration",
    "kb_documents.original_content": "a knowledge base document, uploaded or synced by an administrator",
    "kubernetes_deployments.cpu_request": "a resource request of a deployment",
    "kubernetes_deployments.memory_request": "a resource request of a deployment",
    "llm_model.system_prompt": "a model's configured system prompt, configuration",
    "llm_routing_group.content_policy_fallbacks": "routing configuration",
    "mcp_catalog_entries.tool_preview": "a catalog entry's published tool list",
    "notifications.body": "a notification the platform wrote to an administrator",
    "policy_bundles.yaml_content": "a policy bundle, configuration",
    "policy_templates.yaml_content": "a policy template, configuration",
    "proxy_metrics.server_response_headers": "the upstream server's response headers of a probe, no subject content",
    "system_alerts.message": "an alert the platform wrote to an administrator",
    "system_operation_log.payload": "an operation's parameters, written by the platform",
    "usage_alerts.message": "a usage alert the platform wrote to an administrator",
}


def registered(table: str) -> Optional[ContentStore]:
    return next((s for s in REGISTRY if s.table == table), None)


__all__ = ["ContentStore", "ERASURE_GAPS", "NOT_REQUEST_CONTENT", "REGISTRY", "registered"]

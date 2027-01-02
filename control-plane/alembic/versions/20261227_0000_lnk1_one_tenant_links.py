# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Both sides of a link are one tenant's.

Every key on another row's id becomes a key on the tenant and the id, under
the name it had; the tables that join two rows and have no tenant column get a
trigger. What and why: `app/database/tenant_links.py`. What is written here is
that module as it was on this revision's day.

**A row that breaks the rule stops the revision**, before anything is changed:
the text names each table, the column and how many rows, and nothing is
deleted or repaired. Such a row is a link from one tenant to another; somebody
has to look at it.

The release before runs on the changed schema: it writes no such row.

The data is looked at first, beside everything that reads and writes. Then the
revision takes all its tables at once (`take_the_tables`) and holds them until
it is committed: **nobody reads or writes them meanwhile**. A key reads its
table once; with five million usage rows that is some seconds. It takes the
tables together because the release before still serves: one after another, a
request that holds one table and wants the next, and this revision that holds
the next and wants the first, would wait for each other, and Postgres would
end the request or the upgrade.

Revision ID: lnk1_one_tenant_links
Revises: exp1_whole_exports
Create Date: 2026-12-27
"""
import time
from typing import Dict, List, Optional, Sequence, Tuple, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.exc import OperationalError

revision: str = "lnk1_one_tenant_links"
down_revision: Union[str, None] = "exp1_whole_exports"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: parent -> (table, column, what a deletion of the parent does)
LINKS: Dict[str, Tuple[Tuple[str, str, Optional[str]], ...]] = {
    "a2a_tasks": (
        ("a2a_push_notification_configs", "task_id", "CASCADE"),
    ),
    "agent_cards": (
        ("ai_system_dependencies", "agent_card_id", "CASCADE"),
    ),
    "agent_identities": (
        ("agent_cards", "serving_agent_id", "SET NULL"),
        ("agent_grants", "agent_id", "CASCADE"),
        ("agent_identity_approval_history", "agent_id", "CASCADE"),
        ("agent_implementation_releases", "agent_id", "CASCADE"),
        ("ai_system_runs", "agent_id", "SET NULL"),
        ("api_keys", "agent_id", "CASCADE"),
        ("resource_group_agent_members", "agent_id", "CASCADE"),
    ),
    "agent_skill_activations": (
        ("agent_skill_activations", "parent_id", "SET NULL"),
    ),
    "agent_skill_dependency_inventories": (
        ("agent_skill_inventory_dependencies", "inventory_id", "CASCADE"),
    ),
    "agent_skill_executions": (
        ("agent_skill_executions", "parent_execution_id", "SET NULL"),
    ),
    "agent_skills": (
        ("agent_skill_activations", "skill_id", "SET NULL"),
        ("agent_skill_active_versions", "agent_skill_id", "CASCADE"),
        ("agent_skill_admission_exceptions", "skill_id", "CASCADE"),
        ("agent_skill_assets", "skill_id", "CASCADE"),
        ("agent_skill_dependencies", "dependency_skill_id", "CASCADE"),
        ("agent_skill_dependencies", "parent_skill_id", "CASCADE"),
        ("agent_skill_dependency_inventories", "skill_id", "CASCADE"),
        ("agent_skill_distribution_clearances", "skill_id", "CASCADE"),
        ("agent_skill_executions", "skill_id", "SET NULL"),
        ("agent_skill_resources", "skill_id", "CASCADE"),
        ("agent_skill_scan_evidence", "skill_id", "CASCADE"),
        ("agent_skill_scan_requests", "skill_id", "CASCADE"),
        ("agent_skill_scripts", "skill_id", "CASCADE"),
        ("agent_skills", "parent_version_id", "SET NULL"),
    ),
    "ai_assets": (
        ("ai_asset_factsheets", "asset_id", "CASCADE"),
    ),
    "ai_system_change_previews": (
        ("ai_system_replay_runs", "preview_id", "CASCADE"),
    ),
    "ai_system_contracts": (
        ("ai_system_replay_runs", "contract_id", "CASCADE"),
    ),
    "ai_system_dependencies": (
        ("ai_system_evidence", "dependency_id", "SET NULL"),
    ),
    "ai_system_drift_events": (
        ("ai_system_baseline_epochs", "drift_event_id", "SET NULL"),
        ("ai_system_incident_window_findings", "drift_event_id", "CASCADE"),
        ("ai_system_incident_windows", "drift_event_id", "SET NULL"),
    ),
    "ai_system_incident_windows": (
        ("ai_system_incident_window_findings", "incident_window_id", "CASCADE"),
    ),
    "ai_system_replay_suites": (
        ("ai_system_replay_cases", "suite_id", "CASCADE"),
        ("ai_system_replay_runs", "suite_id", "CASCADE"),
    ),
    "ai_system_runs": (
        ("ai_system_replay_cases", "source_run_id", "SET NULL"),
        ("ai_system_run_segments", "run_id", "CASCADE"),
    ),
    "api_keys": (
        ("api_keys", "rotated_from_id", "SET NULL"),
    ),
    "assurance_checks": (
        ("assurance_check_results", "check_id", "CASCADE"),
        ("assurance_check_reviews", "check_id", "CASCADE"),
        ("assurance_check_rubrics", "check_id", "CASCADE"),
        ("assurance_check_versions", "check_id", "CASCADE"),
    ),
    "assurance_inbox_items": (
        ("assurance_inbox_events", "item_id", "CASCADE"),
        ("external_findings", "inbox_item_id", "SET NULL"),
    ),
    "batch_jobs": (
        ("batch_requests", "batch_job_id", "CASCADE"),
    ),
    "compliance_incidents": (
        ("compliance_incident_events", "incident_id", "CASCADE"),
    ),
    "discovered_assets": (
        ("discovery_evidence", "discovered_asset_id", "CASCADE"),
    ),
    "docker_images": (
        ("docker_deployments", "image_id", "SET NULL"),
        ("kubernetes_deployments", "image_id", None),
    ),
    "end_users": (
        ("agent_identities", "owner_user_id", "SET NULL"),
        ("agent_skill_executions", "user_id", "SET NULL"),
        ("api_keys", "user_id", "CASCADE"),
        ("batch_jobs", "user_id", "SET NULL"),
        ("end_user_mfa_resets", "end_user_id", "SET NULL"),
        ("end_user_recovery_codes", "end_user_id", "CASCADE"),
        ("kb_connector_identity_mappings", "end_user_id", "CASCADE"),
        ("kb_oauth_states", "end_user_id", "CASCADE"),
        ("portal_signup_tokens", "end_user_id", "SET NULL"),
        ("resource_group_memberships", "user_id", "CASCADE"),
        ("usage_logs", "user_id", "SET NULL"),
    ),
    "idp_servers": (
        ("agent_identities", "idp_server_id", "SET NULL"),
        ("dcr_initial_access_tokens", "idp_id", "CASCADE"),
        ("end_user_groups", "idp_server_id", "SET NULL"),
        ("integration_credentials", "mtls_idp_server_id", "RESTRICT"),
        ("integration_credentials", "oidc_idp_server_id", "RESTRICT"),
        ("oauth_app_clients", "idp_id", "CASCADE"),
        ("oauth_facade_clients", "idp_id", "CASCADE"),
        ("tenant_admins", "idp_server_id", "SET NULL"),
    ),
    "integration_credentials": (
        ("external_findings", "credential_id", "SET NULL"),
        ("integration_token_uses", "credential_id", "CASCADE"),
    ),
    "kb_collections": (
        ("kb_connectors", "collection_id", "SET NULL"),
        ("kb_documents", "collection_id", "CASCADE"),
    ),
    "kb_connectors": (
        ("kb_acl_resync_requests", "connector_id", "CASCADE"),
        ("kb_oauth_states", "connector_id", "CASCADE"),
        ("kb_source_memberships", "connector_id", "CASCADE"),
    ),
    "kb_documents": (
        ("kb_chunks", "document_id", "CASCADE"),
        ("kb_reembed_items", "document_id", "CASCADE"),
    ),
    "kb_embedding_spaces": (
        ("kb_reembed_items", "space_id", "CASCADE"),
    ),
    "llm_model": (
        ("batch_jobs", "llm_model_id", "SET NULL"),
        ("kb_embedding_spaces", "embedding_model_id", "SET NULL"),
        ("llm_routing_group_tier", "llm_model_id", "CASCADE"),
        ("media_files", "model_id", "SET NULL"),
        ("resource_group_llm_governance", "llm_model_id", "CASCADE"),
        ("tenants", "default_embedding_model_id", "SET NULL"),
        ("tenants", "default_judge_model_id", "SET NULL"),
        ("video_generation_jobs", "model_id", "SET NULL"),
    ),
    "llm_providers": (
        ("llm_model", "provider_id", "RESTRICT"),
        ("usage_import_connectors", "provider_id", "CASCADE"),
        ("usage_import_run_logs", "provider_id", "CASCADE"),
    ),
    "llm_routing_group": (
        ("llm_model", "routing_group_id", "SET NULL"),
        ("llm_routing_group_tier", "routing_group_id", "CASCADE"),
    ),
    "mcp_servers": (
        ("docker_deployments", "mcp_server_id", "SET NULL"),
        ("ecs_deployments", "mcp_server_id", "SET NULL"),
        ("guardrail_configs", "scope_mcp_server_id", "SET NULL"),
        ("kubernetes_deployments", "mcp_server_id", None),
        ("mcp_capability_snapshots", "mcp_server_id", "CASCADE"),
        ("mcp_server_tool_fact_trust", "mcp_server_id", "CASCADE"),
        ("mcp_service_tokens", "mcp_server_id", "CASCADE"),
        ("server_configs", "mcp_server_id", "CASCADE"),
    ),
    "media_files": (
        ("video_generation_jobs", "output_file_id", "SET NULL"),
    ),
    "notification_channels": (
        ("notification_subscriptions", "channel_id", "CASCADE"),
    ),
    "notification_subscriptions": (
        ("notification_deliveries", "subscription_id", "CASCADE"),
    ),
    "oauth_app_clients": (
        ("mcp_servers", "service_oauth_client_id", "RESTRICT"),
        ("mcp_service_tokens", "oauth_client_id", "CASCADE"),
        ("server_configs", "oauth_client_id", "CASCADE"),
    ),
    "policy_bundles": (
        ("policy_bundle_versions", "bundle_id", "CASCADE"),
    ),
    "resource_groups": (
        ("a2a_tasks", "resource_group_id", "SET NULL"),
        ("acs_policy_attachments", "group_id", "CASCADE"),
        ("agent_skill_executions", "group_id", "SET NULL"),
        ("ai_system_assurance_reports", "ai_system_id", "CASCADE"),
        ("ai_system_baseline_epochs", "ai_system_id", "CASCADE"),
        ("ai_system_baselines", "ai_system_id", "CASCADE"),
        ("ai_system_change_previews", "ai_system_id", "CASCADE"),
        ("ai_system_compliance_profiles", "ai_system_id", "CASCADE"),
        ("ai_system_contracts", "ai_system_id", "CASCADE"),
        ("ai_system_dependencies", "ai_system_id", "CASCADE"),
        ("ai_system_dependencies", "depends_on_system_id", "CASCADE"),
        ("ai_system_drift_events", "ai_system_id", "CASCADE"),
        ("ai_system_gate_exceptions", "ai_system_id", "CASCADE"),
        ("ai_system_health", "ai_system_id", "CASCADE"),
        ("ai_system_incident_windows", "ai_system_id", "CASCADE"),
        ("ai_system_lifecycle_events", "ai_system_id", "CASCADE"),
        ("ai_system_liveness_expectations", "ai_system_id", "CASCADE"),
        ("ai_system_replay_runs", "ai_system_id", "CASCADE"),
        ("ai_system_replay_suites", "ai_system_id", "CASCADE"),
        ("ai_system_response_policies", "ai_system_id", "CASCADE"),
        ("ai_system_run_segments", "caller_system_id", "SET NULL"),
        ("ai_system_run_segments", "root_system_id", "SET NULL"),
        ("ai_system_run_segments", "segment_system_id", "CASCADE"),
        ("ai_system_runs", "ai_system_id", "SET NULL"),
        ("ai_system_runs", "resource_group_id", "SET NULL"),
        ("ai_system_runtime_hooks", "group_id", "CASCADE"),
        ("api_keys", "group_id", "CASCADE"),
        ("batch_jobs", "resource_group_id", "SET NULL"),
        ("end_users", "primary_group_id", "SET NULL"),
        ("external_findings", "ai_system_id", "SET NULL"),
        ("policy_bundles", "scope_group_id", "CASCADE"),
        ("resource_group_agent_members", "group_id", "CASCADE"),
        ("resource_group_llm_governance", "resource_group_id", "CASCADE"),
        ("resource_group_mcp_capabilities", "resource_group_id", "CASCADE"),
        ("resource_group_memberships", "group_id", "CASCADE"),
        ("resource_groups", "parent_group_id", "CASCADE"),
        ("resource_groups", "successor_system_id", "SET NULL"),
        ("run_fact_extractors", "group_id", "CASCADE"),
        ("run_policies", "group_id", "CASCADE"),
        ("run_policy_named_actions", "group_id", "CASCADE"),
        ("usage_logs", "group_id", "SET NULL"),
        ("video_generation_jobs", "resource_group_id", "SET NULL"),
    ),
    "semantic_cache_configs": (
        ("semantic_cache_tool_rules", "cache_config_id", "CASCADE"),
    ),
    "server_configs": (
        ("resource_group_mcp_capabilities", "server_config_id", "CASCADE"),
    ),
    "service_accounts": (
        ("service_account_tokens", "service_account_id", "CASCADE"),
    ),
    "skill_sources": (
        ("agent_skills", "source_repo_id", "SET NULL"),
    ),
    "tenant_admins": (
        ("tenant_admin_audit_logs", "admin_id", "SET NULL"),
        ("tenant_admin_sessions", "admin_id", "CASCADE"),
    ),
    "tenant_roles": (
        ("end_users", "role_id", "SET NULL"),
        ("tenant_admins", "role_id", "SET NULL"),
    ),
    "usage_import_connectors": (
        ("usage_import_checkpoints", "connector_id", "CASCADE"),
        ("usage_import_run_logs", "connector_id", "SET NULL"),
        ("usage_import_supersessions", "connector_id", "SET NULL"),
    ),
    "virtual_servers": (
        ("server_configs", "virtual_server_id", "CASCADE"),
    ),
}

#: These have the unique constraint already.
HAD_IT = ('agent_identities', 'end_users', 'idp_servers')

#: table -> (column, parent), ...
MEMBERSHIPS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "end_user_group_members": (
        ("end_user_group_id", "end_user_groups"),
        ("end_user_id", "end_users"),
    ),
    "resource_group_agent_cards": (
        ("agent_card_id", "agent_cards"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_agent_skills": (
        ("agent_skill_id", "agent_skills"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_argument_policies": (
        ("argument_policy_id", "argument_policies"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_cache_configs": (
        ("cache_config_id", "semantic_cache_configs"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_deployment_machines": (
        ("machine_id", "llm_runner_machines"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_end_user_groups": (
        ("end_user_group_id", "end_user_groups"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_guardrails": (
        ("guardrail_config_id", "guardrail_configs"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_kb_collections": (
        ("kb_collection_id", "kb_collections"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_kb_connectors": (
        ("kb_connector_id", "kb_connectors"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_llm_models": (
        ("bound_via_routing_group_id", "llm_routing_group"),
        ("llm_model_id", "llm_model"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_prompt_cache_policies": (
        ("model_id", "llm_model"),
        ("prompt_cache_policy_id", "prompt_cache_policies"),
        ("resource_group_id", "resource_groups"),
    ),
    "resource_group_semantic_policies": (
        ("resource_group_id", "resource_groups"),
        ("semantic_policy_id", "semantic_policies"),
    ),
    "resource_group_server_configs": (
        ("resource_group_id", "resource_groups"),
        ("server_config_id", "server_configs"),
    ),
}

FUNCTIONS = (
    """
CREATE OR REPLACE FUNCTION brutor_one_tenant_membership() RETURNS trigger LANGUAGE plpgsql AS $$
-- Arguments: column, parent table, column, parent table, ...
DECLARE
    first text;
    found text;
    i integer;
BEGIN
    FOR i IN 0 .. TG_NARGS / 2 - 1 LOOP
        EXECUTE format('SELECT tenant_id FROM %I.%I WHERE id = %L', TG_TABLE_SCHEMA, TG_ARGV[2 * i + 1],
                       to_jsonb(NEW) ->> TG_ARGV[2 * i]) INTO found;
        -- An empty column names nothing; a row that is not there is the foreign key's to refuse.
        CONTINUE WHEN found IS NULL;
        IF first IS NULL THEN
            first := found;
        ELSIF first <> found THEN
            RAISE EXCEPTION 'a row of % would join rows of two tenants', TG_TABLE_NAME
                USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
        END IF;
    END LOOP;
    RETURN NEW;
END
$$""",
    """
CREATE OR REPLACE FUNCTION brutor_tenant_never_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a row of % cannot become another tenant''s', TG_TABLE_NAME
        USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
END
$$""",
)


def _tenant(table: str) -> str:
    return "id" if table == "tenants" else "tenant_id"


#: The longest that a request waits for one try to take the tables. Under the
#: second (`deadlock_timeout`) after which Postgres looks for two that wait for
#: each other and ends one.
TRY_FOR_MS = 500
#: After this long the start fails and says who is in the way. Shorter than a
#: start may take in our Helm chart (240 seconds).
GIVE_UP_AFTER = 120.0

#: canceled by the timeout, lock not available, deadlock
_IN_THE_WAY = ("57014", "55P03", "40P01")


def take_the_tables(connection, give_up_after: float = GIVE_UP_AFTER) -> None:
    """Every table that this revision changes, all or none: a try that does
    not get them in half a second gives back what it has, lets the others go
    on and begins again."""
    tables = sorted({table for links in LINKS.values() for table, _, _ in links} | set(LINKS) | set(MEMBERSHIPS)
                    | set(_joined()))
    before = connection.execute(sa.text("SHOW statement_timeout")).scalar()
    until = time.monotonic() + give_up_after
    while True:
        attempt = connection.begin_nested()
        try:
            connection.execute(sa.text(f"SET LOCAL statement_timeout = {TRY_FOR_MS}"))
            connection.execute(sa.text(f"LOCK TABLE {', '.join(tables)} IN ACCESS EXCLUSIVE MODE"))
            connection.execute(sa.text(f"SET LOCAL statement_timeout = '{before}'"))
            attempt.commit()
            return
        except OperationalError as error:
            attempt.rollback()
            if getattr(error.orig, "pgcode", None) not in _IN_THE_WAY:
                raise
        if time.monotonic() > until:
            raise RuntimeError(
                f"The upgrade needs a moment in which nobody uses the tables, and there was none in {give_up_after:.0f} "
                "seconds. Nothing was changed. These sessions hold them for longest; end them (a backup, a report, "
                "an open transaction) and start again: " + "; ".join(_who_holds(connection, tables)))
        time.sleep(1.0)


def _who_holds(connection, tables: List[str]) -> List[str]:
    found = connection.execute(sa.text(
        "SELECT a.pid, a.application_name, a.state, extract(epoch FROM now() - a.xact_start) FROM pg_stat_activity a "
        "WHERE a.pid <> pg_backend_pid() AND a.xact_start IS NOT NULL AND EXISTS (SELECT 1 FROM pg_locks l "
        "WHERE l.pid = a.pid AND l.granted AND l.relation = ANY (SELECT to_regclass(x)::oid FROM unnest(CAST(:tables AS text[])) x)) "
        "ORDER BY a.xact_start LIMIT 5"), {"tables": tables})
    return [f"{name or 'without a name'} (process {pid}, {state}, for {int(seconds)} s)" for pid, name, state, seconds in found]


def rows_that_join_two_tenants(connection, links_too: bool = True) -> List[Tuple[str, str, int]]:
    """(table, column or columns, how many rows) of every link that is broken."""
    out = []
    for parent, links in LINKS.items() if links_too else ():
        for table, column, _ in links:
            count = connection.execute(sa.text(
                f"SELECT count(*) FROM {table} c JOIN {parent} p ON p.id = c.{column} "
                f"WHERE p.tenant_id IS DISTINCT FROM c.{_tenant(table)}")).scalar()
            if count:
                out.append((table, column, count))
    for table, sides in MEMBERSHIPS.items():
        joins = " ".join(f"LEFT JOIN {parent} p{i} ON p{i}.id = c.{column}" for i, (column, parent) in enumerate(sides))
        differ = " OR ".join(f"p{i}.tenant_id <> p{j}.tenant_id" for i in range(len(sides)) for j in range(i))
        count = connection.execute(sa.text(f"SELECT count(*) FROM {table} c {joins} WHERE {differ}")).scalar()
        if count:
            out.append((table, " and ".join(column for column, _ in sides), count))
    return sorted(out)


def _name_of_key(connection, table: str, column: str) -> str:
    """The key on `column` alone, or on it and the tenant."""
    return connection.execute(sa.text(
        "SELECT k.conname FROM pg_constraint k WHERE k.contype = 'f' AND k.conrelid = to_regclass(:table) "
        "AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text COLLATE \"C\") FROM pg_attribute a "
        "     WHERE a.attrelid = k.conrelid AND a.attnum = ANY (k.conkey)) IN "
        "    (ARRAY[:column], (SELECT array_agg(x ORDER BY x COLLATE \"C\") FROM unnest(ARRAY[:column, :tenant]) x)) "
        "AND k.confrelid <> to_regclass('tenants')"
    ), {"table": table, "column": column, "tenant": _tenant(table)}).scalar_one()


def _refuse(broken: List[Tuple[str, str, int]]) -> None:
    if broken:
        raise RuntimeError(
            "The database holds rows of one tenant that point to a row of another. Nothing was changed. "
            "Look at each before you delete or repair it, then start again: "
            + "; ".join(f"{table}.{column}: {count} row{'s' if count != 1 else ''}" for table, column, count in broken))


def upgrade() -> None:
    connection = op.get_bind()
    _refuse(rows_that_join_two_tenants(connection))
    take_the_tables(connection)
    # What came meanwhile: a new key looks at every row again, a trigger does not.
    _refuse(rows_that_join_two_tenants(connection, links_too=False))
    for parent, links in LINKS.items():
        if parent not in HAD_IT:
            op.execute(f"ALTER TABLE {parent} ADD CONSTRAINT uq_{parent}_tenant_row UNIQUE (tenant_id, id)")
        for table, column, deleted in links:
            name = _name_of_key(connection, table, column)
            action = f"SET NULL ({column})" if deleted == "SET NULL" else deleted
            op.execute(
                f"ALTER TABLE {table} DROP CONSTRAINT {name}, ADD CONSTRAINT {name} "
                f"FOREIGN KEY ({_tenant(table)}, {column}) REFERENCES {parent} (tenant_id, id)"
                + (f" ON DELETE {action}" if action else ""))
    for function in FUNCTIONS:
        op.execute(function)
    for table, sides in MEMBERSHIPS.items():
        columns = ", ".join(column for column, _ in sides)
        arguments = ", ".join(f"'{column}', '{parent}'" for column, parent in sides)
        op.execute(f"CREATE TRIGGER {table}_one_tenant BEFORE INSERT OR UPDATE OF {columns} ON {table} "
                   f"FOR EACH ROW EXECUTE FUNCTION brutor_one_tenant_membership({arguments})")
    for parent in _joined():
        op.execute(f"CREATE TRIGGER {parent}_keeps_its_tenant BEFORE UPDATE OF tenant_id ON {parent} FOR EACH ROW "
                   "WHEN (OLD.tenant_id IS DISTINCT FROM NEW.tenant_id) "
                   "EXECUTE FUNCTION brutor_tenant_never_changes()")


def _joined() -> List[str]:
    return sorted({parent for sides in MEMBERSHIPS.values() for _, parent in sides})


def downgrade() -> None:
    connection = op.get_bind()
    take_the_tables(connection)
    for parent in _joined():
        op.execute(f"DROP TRIGGER {parent}_keeps_its_tenant ON {parent}")
    for table in MEMBERSHIPS:
        op.execute(f"DROP TRIGGER {table}_one_tenant ON {table}")
    op.execute("DROP FUNCTION brutor_one_tenant_membership()")
    op.execute("DROP FUNCTION brutor_tenant_never_changes()")
    for parent, links in LINKS.items():
        for table, column, deleted in links:
            name = _name_of_key(connection, table, column)
            op.execute(f"ALTER TABLE {table} DROP CONSTRAINT {name}, ADD CONSTRAINT {name} "
                       f"FOREIGN KEY ({column}) REFERENCES {parent} (id)"
                       + (f" ON DELETE {deleted}" if deleted else ""))
        if parent not in HAD_IT:
            op.execute(f"ALTER TABLE {parent} DROP CONSTRAINT uq_{parent}_tenant_row")

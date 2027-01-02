# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Both sides of a link are one tenant's, held by the database.

A foreign key on an id alone lets a row of one tenant point to a row of
another: the id exists, and that is all it asks. Every link between two rows
that belong to tenants has one of these decisions
(`tests/test_tenant_links.py` compares the list with the models, so a new link
has none until somebody writes it here):

* `KEYS`: the database has the key `(tenant_id, column)` to the parent's
  `(tenant_id, id)`, in the place of the key on the column. The parent has the
  unique constraint that needs (`uq_<table>_tenant_row`).
* `SPELLED_OUT`: the model itself declares a key that has the tenant in it.
* `MEMBERSHIPS`: a table that joins two or three rows and has no tenant column.
  A trigger refuses a row whose sides are not one tenant's. The tenant of a
  joined row never changes: a second trigger refuses that. (A tenant column in
  each of them would have to be written by every writer of both services and
  would say what the two sides say already.)
* `ONE_SIDE`: no tenant column and one parent: whatever the parent's tenant is,
  is the row's. There is no second side to differ.

**The models keep the key on the column.** SQLAlchemy joins two mapped classes
along the keys it finds; a key with the tenant in it would make it copy, and on
a removal clear, `tenant_id` with every relationship. So the models say
`ForeignKey("resource_groups.id")`, and `hold` makes Postgres get the key with
the tenant in its place, under the same name. SQLite, which only tests use, has
the key on the column: a test of a refusal needs Postgres.

`ON DELETE SET NULL` clears the column alone, `SET NULL (column)`, which needs
Postgres 15 (Brutor needs 16).

The revision `lnk1_one_tenant_links` made the same in the databases that were
there, and `lnk2_routing_group_key` the key of the routing groups. A link added
here needs a revision of its own that makes it.

**A parent whose id is one within its tenant** (`llm_routing_group`: a customer
types the id) has the tenant in its primary key. A link to it by the id alone
names a row of every tenant that has the id, so the key has the tenant on
SQLite too, and the relationships of the models state the tenant. The derived
binding of a model (`resource_group_llm_models.bound_via_routing_group_id`)
names one from a table without a tenant column: `BOUND_VIA` are its triggers.

A column that names another row without a foreign key (`usage_logs.resource_id`)
is no link here: the database does not know what it names. A query that follows
one names the tenant itself (`tests/tenant_query_guard.py`).
"""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Mapping, Optional, Tuple

import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.schema import ForeignKeyConstraint

TENANT = "tenant_id"


def _links(table: Mapping[str, str]) -> FrozenSet[Tuple[str, str]]:
    return frozenset((name, column) for name, columns in table.items() for column in columns.split())


#: table -> its columns that the database holds with the tenant beside them.
_KEYS: Dict[str, str] = {
    "a2a_push_notification_configs": "task_id",
    "a2a_tasks": "resource_group_id",
    "acs_policy_attachments": "group_id",
    "agent_cards": "serving_agent_id",
    "agent_grants": "agent_id",
    "agent_identities": "idp_server_id owner_user_id",
    "agent_identity_approval_history": "agent_id",
    "agent_implementation_releases": "agent_id",
    "agent_skill_activations": "parent_id skill_id",
    "agent_skill_active_versions": "agent_skill_id",
    "agent_skill_admission_exceptions": "skill_id",
    "agent_skill_assets": "skill_id",
    "agent_skill_dependencies": "dependency_skill_id parent_skill_id",
    "agent_skill_dependency_inventories": "skill_id",
    "agent_skill_distribution_clearances": "skill_id",
    "agent_skill_executions": "group_id parent_execution_id skill_id user_id",
    "agent_skill_inventory_dependencies": "inventory_id",
    "agent_skill_rescan_results": "evidence_id skill_id",
    "agent_skill_resources": "skill_id",
    "agent_skill_scan_evidence": "skill_id",
    "agent_skill_scan_requests": "skill_id",
    "agent_skill_scripts": "skill_id",
    "agent_skills": "parent_version_id source_repo_id",
    "ai_asset_factsheets": "asset_id",
    "ai_system_assurance_reports": "ai_system_id",
    "ai_system_baseline_epochs": "ai_system_id drift_event_id",
    "ai_system_baselines": "ai_system_id",
    "ai_system_change_previews": "ai_system_id",
    "ai_system_compliance_profiles": "ai_system_id",
    "ai_system_contracts": "ai_system_id",
    "ai_system_dependencies": "agent_card_id ai_system_id depends_on_system_id",
    "ai_system_drift_events": "ai_system_id",
    "ai_system_evidence": "dependency_id",
    "ai_system_gate_exceptions": "ai_system_id",
    "ai_system_health": "ai_system_id",
    "ai_system_incident_window_findings": "drift_event_id incident_window_id",
    "ai_system_incident_windows": "ai_system_id drift_event_id",
    "ai_system_lifecycle_events": "ai_system_id",
    "ai_system_liveness_expectations": "ai_system_id",
    "ai_system_replay_cases": "source_run_id suite_id",
    "ai_system_replay_runs": "ai_system_id contract_id preview_id suite_id",
    "ai_system_replay_suites": "ai_system_id",
    "ai_system_response_policies": "ai_system_id",
    "ai_system_run_segments": "caller_system_id root_system_id run_id segment_system_id",
    "ai_system_runs": "agent_id ai_system_id resource_group_id",
    "ai_system_runtime_hooks": "group_id",
    "api_keys": "agent_id group_id rotated_from_id user_id",
    "assurance_check_results": "check_id",
    "assurance_check_reviews": "check_id",
    "assurance_check_rubrics": "check_id",
    "assurance_check_versions": "check_id",
    "assurance_inbox_events": "item_id",
    "batch_jobs": "llm_model_id resource_group_id user_id",
    "batch_requests": "batch_job_id",
    "compliance_incident_events": "incident_id",
    "dcr_initial_access_tokens": "idp_id",
    "discovery_evidence": "discovered_asset_id",
    "docker_deployments": "image_id mcp_server_id",
    "ecs_deployments": "mcp_server_id",
    "end_user_groups": "idp_server_id",
    "end_user_mfa_resets": "end_user_id",
    "end_user_recovery_codes": "end_user_id",
    "end_users": "primary_group_id role_id",
    "external_findings": "ai_system_id credential_id inbox_item_id",
    "guardrail_configs": "scope_mcp_server_id",
    "integration_credentials": "mtls_idp_server_id oidc_idp_server_id",
    "integration_token_uses": "credential_id",
    "kb_acl_resync_requests": "connector_id",
    "kb_chunks": "document_id",
    "kb_connector_identity_mappings": "end_user_id",
    "kb_connectors": "collection_id",
    "kb_documents": "collection_id",
    "kb_embedding_spaces": "embedding_model_id",
    "kb_oauth_states": "connector_id end_user_id",
    "kb_reembed_items": "document_id space_id",
    "kb_source_memberships": "connector_id",
    "kubernetes_deployments": "image_id mcp_server_id",
    "llm_model": "provider_id routing_group_id",
    "llm_routing_group_tier": "llm_model_id routing_group_id",
    "mcp_capability_snapshots": "mcp_server_id",
    "mcp_server_tool_fact_trust": "mcp_server_id",
    "mcp_servers": "service_oauth_client_id",
    "mcp_service_tokens": "mcp_server_id oauth_client_id",
    "media_files": "model_id",
    "notification_deliveries": "subscription_id",
    "notification_subscriptions": "channel_id",
    "oauth_app_clients": "idp_id",
    "oauth_facade_clients": "idp_id",
    "policy_bundle_versions": "bundle_id",
    "policy_bundles": "scope_group_id",
    "portal_signup_tokens": "end_user_id",
    "resource_group_agent_members": "agent_id group_id",
    "resource_group_llm_governance": "llm_model_id resource_group_id",
    "resource_group_mcp_capabilities": "resource_group_id server_config_id",
    "resource_group_memberships": "group_id user_id",
    "resource_groups": "parent_group_id successor_system_id",
    "run_fact_extractors": "group_id",
    "run_policies": "group_id",
    "run_policy_named_actions": "group_id",
    "semantic_cache_tool_rules": "cache_config_id",
    "server_configs": "mcp_server_id oauth_client_id virtual_server_id",
    "service_account_tokens": "service_account_id",
    "tenant_admin_audit_logs": "admin_id",
    "tenant_admin_sessions": "admin_id",
    "tenant_admins": "idp_server_id role_id",
    "tenants": "default_embedding_model_id default_judge_model_id",
    "usage_import_checkpoints": "connector_id",
    "usage_import_connectors": "provider_id",
    "usage_import_run_logs": "connector_id provider_id",
    "usage_import_supersessions": "connector_id",
    "usage_logs": "group_id user_id",
    "video_generation_jobs": "model_id output_file_id resource_group_id",
}
KEYS = _links(_KEYS)

#: table -> its columns; a trigger holds them to one tenant.
MEMBERSHIPS: Dict[str, str] = {
    "end_user_group_members": "end_user_group_id end_user_id",
    "resource_group_agent_cards": "agent_card_id resource_group_id",
    "resource_group_agent_skills": "agent_skill_id resource_group_id",
    "resource_group_argument_policies": "argument_policy_id resource_group_id",
    "resource_group_cache_configs": "cache_config_id resource_group_id",
    "resource_group_deployment_machines": "machine_id resource_group_id",
    "resource_group_end_user_groups": "end_user_group_id resource_group_id",
    "resource_group_guardrails": "guardrail_config_id resource_group_id",
    "resource_group_kb_collections": "kb_collection_id resource_group_id",
    "resource_group_kb_connectors": "kb_connector_id resource_group_id",
    "resource_group_llm_models": "llm_model_id resource_group_id",
    "resource_group_prompt_cache_policies": "model_id prompt_cache_policy_id resource_group_id",
    "resource_group_semantic_policies": "resource_group_id semantic_policy_id",
    "resource_group_server_configs": "resource_group_id server_config_id",
}

#: table -> the column of its one parent.
ONE_SIDE: Dict[str, str] = {
    "agent_card_capabilities": "agent_card_id",
    "evidence_receipts": "tree_head_id",
    "kb_connector_checkpoints": "connector_id",
    "kb_connector_credentials": "connector_id",
    "kb_connector_run_logs": "connector_id",
    "tenant_role_permissions": "role_id",
}

#: (table, the column that names the parent's row): the model's own key has the tenant in it.
SPELLED_OUT: FrozenSet[Tuple[str, str]] = frozenset({
    ("agent_certificate_denials", "agent_id"),
    ("agent_skill_scan_evidence", "scan_request_id"),
    ("end_user_idp_links", "end_user_id"),
    ("end_user_idp_links", "idp_server_id"),
    ("idp_trust_bundle_snapshots", "source_id"),
    ("idp_trust_bundle_sources", "idp_server_id"),
    ("integration_credentials", "source_name"),
    ("network_bridge_enrolments", "network_id"),
    ("network_bridges", "network_id"),
    ("private_network_addresses", "network_id"),
})


def tenant_column(table: sa.Table) -> str:
    """The column that says whose row it is: a tenant's own row is its own."""
    return "id" if table.name == "tenants" else TENANT


def keyed_by_tenant(table: sa.Table) -> bool:
    """Whether the table's ids are one within a tenant and not across them."""
    return set(table.primary_key.columns.keys()) == {TENANT, "id"}


def links_of(metadata: sa.MetaData) -> Dict[Tuple[str, str], ForeignKeyConstraint]:
    """Every link of the models whose parent is a tenant's row, by its table
    and the column that names the parent's row."""
    out: Dict[Tuple[str, str], ForeignKeyConstraint] = {}
    for table in metadata.tables.values():
        for key in table.foreign_key_constraints:
            parent = key.referred_table
            if parent.name == "tenants" or TENANT not in parent.c:
                continue
            column = next(c for c in key.column_keys if c != TENANT)
            out[(table.name, column)] = key
    return out


def one_tenant_links(metadata: sa.MetaData) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """The links whose two sides are one tenant's in every row there is:
    `(table, column) -> (parent, its column)`."""
    out = {}
    for (table, column), key in links_of(metadata).items():
        if keyed_by_tenant(key.referred_table):
            continue  # the id alone is not one row: the query has to name the tenant
        parent_column = next(e.column.name for e in key.elements if e.parent.name == column)
        out[(table, column)] = (key.referred_table.name, parent_column)
    return out


# ---------------------------------------------------------------------------
# The keys
# ---------------------------------------------------------------------------


def unique_name(parent: str) -> str:
    return f"uq_{parent}_tenant_row"


def key_name(table: str, column: str) -> str:
    """The name Postgres gives the key of a column when nobody names it:
    `table_column_fkey`, the longer part cut until it fits in 63."""
    first, second = len(table), len(column)
    while first + second > 63 - len("__fkey"):
        if first > second:
            first -= 1
        else:
            second -= 1
    return f"{table[:first]}_{column[:second]}_fkey"


@compiles(ForeignKeyConstraint, "postgresql")
def _key_with_the_tenant(key: ForeignKeyConstraint, compiler, **kw) -> str:
    """The key Postgres gets. Only for the models' own metadata: a revision
    describes a table as it was then."""
    table = key.parent
    if not table.metadata.info.get("one_tenant_links") or len(key.elements) != 1:
        return compiler.visit_foreign_key_constraint(key, **kw)
    column = key.elements[0].parent.name
    if (table.name, column) not in KEYS:
        return compiler.visit_foreign_key_constraint(key, **kw)
    name = str(key.name) if key.name else key_name(table.name, column)
    return key_sql(name, tenant_column(table), column, key.referred_table.name, key.ondelete)


@compiles(ForeignKeyConstraint, "sqlite")
def _key_of_a_composite_parent(key: ForeignKeyConstraint, compiler, **kw) -> str:
    """SQLite takes a key only to columns that are unique together. It cannot
    clear one column of two, so there a parent with children is not deleted."""
    table = key.parent
    column = key.elements[0].parent.name
    if not table.metadata.info.get("one_tenant_links") or (table.name, column) not in KEYS or (
            not keyed_by_tenant(key.referred_table)):
        return compiler.visit_foreign_key_constraint(key, **kw)
    deleted = f" ON DELETE {key.ondelete}" if key.ondelete == "CASCADE" else ""
    return (f"FOREIGN KEY({tenant_column(table)}, {column}) REFERENCES {key.referred_table.name} ({TENANT}, id)"
            f"{deleted}")


def key_sql(name: str, tenant: str, column: str, parent: str, ondelete: Optional[str]) -> str:
    deleted = {"SET NULL": f" ON DELETE SET NULL ({column})", None: ""}.get(ondelete, f" ON DELETE {ondelete}")
    return f"CONSTRAINT {name} FOREIGN KEY({tenant}, {column}) REFERENCES {parent} ({TENANT}, id){deleted}"


# ---------------------------------------------------------------------------
# The triggers
# ---------------------------------------------------------------------------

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


#: The routing group a model's binding is derived from: of the resource group's
#: tenant when it is written, and the binding goes when it goes. The row is
#: locked as a foreign key locks it, so a deletion at the same moment waits.
BOUND_VIA = (
    """
CREATE OR REPLACE FUNCTION brutor_bound_via_of_the_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM llm_routing_group r JOIN resource_groups g ON g.tenant_id = r.tenant_id
      WHERE g.id = NEW.resource_group_id AND r.id = NEW.bound_via_routing_group_id FOR KEY SHARE OF r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'a binding is derived from a routing group its tenant does not have'
            USING ERRCODE = 'foreign_key_violation', TABLE = TG_TABLE_NAME, CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END
$$""",
    """
CREATE OR REPLACE FUNCTION brutor_bound_via_goes_with_its_group() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM resource_group_llm_models b USING resource_groups g
     WHERE g.id = b.resource_group_id AND g.tenant_id = OLD.tenant_id AND b.bound_via_routing_group_id = OLD.id;
    RETURN NULL;
END
$$""",
    "CREATE OR REPLACE TRIGGER resource_group_llm_models_bound_via BEFORE INSERT OR UPDATE OF "
    "bound_via_routing_group_id, resource_group_id ON resource_group_llm_models FOR EACH ROW "
    "WHEN (NEW.bound_via_routing_group_id IS NOT NULL) EXECUTE FUNCTION brutor_bound_via_of_the_tenant()",
    "CREATE OR REPLACE TRIGGER llm_routing_group_takes_its_bindings AFTER DELETE ON llm_routing_group FOR EACH ROW "
    "EXECUTE FUNCTION brutor_bound_via_goes_with_its_group()",
    # What the triggers of the memberships do for the other tables they name.
    "CREATE OR REPLACE TRIGGER llm_routing_group_keeps_its_tenant BEFORE UPDATE OF tenant_id ON llm_routing_group "
    "FOR EACH ROW WHEN (OLD.tenant_id IS DISTINCT FROM NEW.tenant_id) EXECUTE FUNCTION brutor_tenant_never_changes()",
)


def membership_parents(metadata: sa.MetaData) -> Dict[str, List[Tuple[str, str]]]:
    """table -> its (column, parent table), in the order of `MEMBERSHIPS`."""
    links = links_of(metadata)
    return {table: [(c, links[(table, c)].referred_table.name) for c in columns.split()]
            for table, columns in MEMBERSHIPS.items()}


def trigger_sql(memberships: Mapping[str, List[Tuple[str, str]]]) -> List[str]:
    """The triggers of the membership tables, and of the tables they join."""
    out = []
    for table, sides in memberships.items():
        columns = ", ".join(column for column, _ in sides)
        arguments = ", ".join(f"'{column}', '{parent}'" for column, parent in sides)
        out.append(f"CREATE TRIGGER {table}_one_tenant BEFORE INSERT OR UPDATE OF {columns} ON {table} "
                   f"FOR EACH ROW EXECUTE FUNCTION brutor_one_tenant_membership({arguments})")
    for parent in sorted({parent for sides in memberships.values() for _, parent in sides}):
        out.append(f"CREATE TRIGGER {parent}_keeps_its_tenant BEFORE UPDATE OF tenant_id ON {parent} FOR EACH ROW "
                   "WHEN (OLD.tenant_id IS DISTINCT FROM NEW.tenant_id) "
                   "EXECUTE FUNCTION brutor_tenant_never_changes()")
    return out


# ---------------------------------------------------------------------------


def hold(metadata: sa.MetaData) -> None:
    """Called once, when every model is there (`app/database/models/__init__.py`)."""
    links = links_of(metadata)
    metadata.info["one_tenant_links"] = True
    for parent in sorted({links[link].referred_table.name for link in KEYS if link in links}):
        table = metadata.tables[parent]
        if not keyed_by_tenant(table) and not any(
                isinstance(c, sa.UniqueConstraint) and set(c.columns.keys()) == {TENANT, "id"}
                for c in table.constraints):
            table.append_constraint(sa.UniqueConstraint(TENANT, "id", name=unique_name(parent)))
    event.listen(metadata, "after_create", _triggers_after_create)


def _triggers_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    made = {table.name for table in tables or ()}
    wanted = membership_parents(target)
    if not made & set(wanted):
        return
    for statement in FUNCTIONS:
        connection.execute(sa.text(statement))
    for statement in trigger_sql({t: sides for t, sides in wanted.items() if t in made}):
        connection.execute(sa.text(statement.replace("CREATE TRIGGER", "CREATE OR REPLACE TRIGGER")))
    if {"resource_group_llm_models", "llm_routing_group"} <= made:
        for statement in BOUND_VIA:
            connection.execute(sa.text(statement))

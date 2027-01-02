# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The names of the Enterprise Edition features.

Every registry of the composition layer (routers, startup steps, seed and
provisioning steps, permissions) tags what it holds with one of these names,
or with nothing for the Community Edition. The names are the keys of
`enterprise_features` in the edition boundary file (`editions.yaml`).

This module imports nothing, so that anything may import it.
"""

DEPLOYMENT = "deployment"
TRAFFIC_IMPORT = "traffic_import"
RESPONSE_CACHE = "response_cache"
PROMPT_CACHE = "prompt_cache"
MCP_REGISTRY = "mcp_registry"
KNOWLEDGE_BASE = "knowledge_base"
POLICY_AS_CODE = "policy_as_code"
BATCH_JOBS = "batch_jobs"
MULTI_TENANT = "multi_tenant"
PORTAL = "portal"
DISCOVERY = "discovery"
# Agent runtime hooks: decisions on the actions an agent takes in process.
# Named before its modules exist: its tables and the values only it writes
# are in the one schema, and the edition guard refuses them by this name.
RUNTIME_HOOKS = "runtime_hooks"
PRIVATE_NETWORKS = "private_networks"
# Scaling and clustering: the control plane has no part of it yet (no router,
# step or entry is tagged with it), so it is not in `ENTERPRISE_FEATURES`;
# `/version` reports it as every other feature of the boundary file.
CLUSTERING = "clustering"

ENTERPRISE_FEATURES = frozenset(
    {
        DEPLOYMENT,
        TRAFFIC_IMPORT,
        RESPONSE_CACHE,
        PROMPT_CACHE,
        MCP_REGISTRY,
        KNOWLEDGE_BASE,
        POLICY_AS_CODE,
        BATCH_JOBS,
        MULTI_TENANT,
        PORTAL,
        DISCOVERY,
        RUNTIME_HOOKS,
        PRIVATE_NETWORKS,
    }
)

# Every Enterprise feature of the boundary file (`enterprise_features` of
# `editions.yaml`): the ones the control plane has a part of, and the ones it
# has none of. These are the ids `/version` reports a capability for, whether
# or not this process is composed of them; `check_editions.py` holds the
# constants of this module equal to the boundary file.
BOUNDARY_FEATURES = ENTERPRISE_FEATURES | frozenset({CLUSTERING})

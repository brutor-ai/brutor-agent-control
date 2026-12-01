/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Enterprise Edition features a screen, a navigation entry or a slot item
 * can belong to: the keys of `EnterpriseFeatures`.
 *
 * Something without a feature belongs to the Community Edition.
 *
 * The keys listed here are the features whose names the Community source may
 * carry. A feature whose name the Community build must not carry at all
 * (`scripts/community-bundle-denylist.json`, `enterpriseValues`) is added by
 * the Enterprise extension, which merges a key into this interface from its
 * own tree, as it adds its methods to the API client's interface.
 */
export interface EnterpriseFeatures {
    deployment: true;
    traffic_import: true;
    response_cache: true;
    prompt_cache: true;
    mcp_registry: true;
    knowledge_base: true;
    policy_as_code: true;
    batch_jobs: true;
    multi_tenant: true;
    portal: true;
    discovery: true;
}

export type EnterpriseFeature = keyof EnterpriseFeatures;

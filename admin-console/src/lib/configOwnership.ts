/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Resources managed as code: which configuration stack owns a resource.
 *
 * A resource that `brutor apply` wrote belongs to the stack that applied it
 * (`GET /v1/admin/config/ownership`). The console still lets an operator
 * change it, but says so first: the next apply of that stack reports the
 * resource as changed outside and makes it what the stack's files state
 * again. The answer is read through `lib/narrow.ts`: a row without a kind,
 * a resource id or a stack is left out, never guessed.
 */

import { getString, getArray, isRecord } from './narrow';

/** The configuration kinds the console shows resources of, as the Control Plane names them. */
export type ConfigKind =
    | 'Provider'
    | 'RoutingGroup'
    | 'Model'
    | 'MCPServer'
    | 'Guardrail'
    | 'ArgumentPolicy'
    | 'SemanticPolicy'
    | 'Skill'
    | 'AgentCard'
    | 'ResourceGroup'
    | 'AISystem'
    | 'AgentIdentity'
    | 'FactExtractor'
    | 'RunPolicy'
    | 'AIAsset'
    // The Enterprise Edition's kinds (its pages ask about them; a Community
    // Control Plane answers 404, which marks nothing).
    | 'TenantQuota'
    | 'CacheConfig'
    | 'RoutingGroupCache'
    | 'PromptCachePolicy';

/** One owned resource. `resourceId` is the id the kind's own API uses (a skill's is its name). */
export interface OwnedResource {
    kind: string;
    name: string;
    resourceId: string;
    stack: string;
    appliedAt: string | null;
    appliedBy: string | null;
    generatedBy: string | null;
}

/** The owned resources of the kinds asked for. */
export interface ConfigOwnershipList {
    resources: OwnedResource[];
}

function nullableString(value: unknown, key: string): string | null {
    return getString(value, key) ?? null;
}

/** The answer of `GET /v1/admin/config/ownership`, narrowed: malformed rows are dropped. */
export function parseConfigOwnership(value: unknown): ConfigOwnershipList {
    const rows = getArray(value, 'resources') ?? [];
    const resources: OwnedResource[] = [];
    for (const row of rows) {
        if (!isRecord(row)) continue;
        const kind = getString(row, 'kind');
        const resourceId = getString(row, 'resource_id');
        const stack = getString(row, 'stack');
        if (!kind || !resourceId || !stack) continue;
        resources.push({
            kind,
            name: getString(row, 'name') ?? resourceId,
            resourceId,
            stack,
            appliedAt: nullableString(row, 'applied_at'),
            appliedBy: nullableString(row, 'applied_by'),
            generatedBy: nullableString(row, 'generated_by'),
        });
    }
    return { resources };
}

/** The owned resources of `kind`, by resource id. */
export function ownershipIndex(list: ConfigOwnershipList, kind: ConfigKind): Map<string, OwnedResource> {
    const out = new Map<string, OwnedResource>();
    for (const r of list.resources) {
        if (r.kind === kind) out.set(r.resourceId, r);
    }
    return out;
}

/** What the edit warning says of a resource a stack owns. */
export function managedEditMessage(owner: OwnedResource, action: 'edit' | 'delete'): string {
    const what = action === 'delete' ? 'Deleting it here' : 'A change made here';
    return (
        `${owner.name} is managed as code: the configuration stack "${owner.stack}" owns it. ` +
        `${what} is not in the stack's files, so the next apply of "${owner.stack}" reports it as changed outside ` +
        (action === 'delete' ? 'and creates it again.' : 'and may revert it to what the files state.')
    );
}

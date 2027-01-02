/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Whether the plan lets the console change something of a feature, and the
 * sentence that says why not. Everything is writable where tenants have no
 * plan. What is held by it is drawn through `HeldControl` and `HeldFields`.
 */

import { accessTo, type TenantPlan } from '../lib/tenantPlan';

export interface FeatureWritable {
    readonly writable: boolean;
    /** Why not, in a sentence for the reader; null where it is writable. */
    readonly reason: string | null;
}

const WRITABLE: FeatureWritable = { writable: true, reason: null };

/** `name` is what the reader knows the feature as. */
export function featureWritable(plan: TenantPlan | null, feature: string, name: string): FeatureWritable {
    const access = accessTo(plan, feature);
    if (access === 'on') return WRITABLE;
    const why = access === 'read_only' ? 'is read-only under your plan' : 'is not in your plan';
    return { writable: false, reason: `${name} ${why}, so this is not available.` };
}

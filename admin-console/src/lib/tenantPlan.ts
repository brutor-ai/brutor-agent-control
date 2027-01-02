/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a tenant's plan lets it use of the features an extension adds.
 *
 * An installation whose tenants have plans answers the tenant's own beside
 * the tenant (`plan` of `GET /v1/admin/tenants/current`): each feature the
 * tenant can have, with `on`, `read_only` or `off`, and where plans are
 * changed. The control plane holds every request to it; the console reads it
 * so that it asks nothing that would be refused. Any other installation
 * answers no `plan`, and nothing here applies.
 */

import { getNumber, getRecord, getString, isRecord } from './narrow';

export type FeatureAccess = 'on' | 'read_only' | 'off';

export interface TenantPlan {
    /** The features the tenant can have. One that is not listed it cannot. */
    readonly features: Readonly<Partial<Record<string, FeatureAccess>>>;
    /** Where plans are shown and changed. */
    readonly plansUrl: string | null;
    /** What was announced for a day: its reason, in the control plane's word, and the moment (RFC 3339). */
    readonly change?: { readonly reason: string; readonly at: string } | null;
    /** Until when what is above the plan is kept, where something is, and how many AI Systems are paused for it. */
    readonly overPlan?: { readonly deletedAfter: string; readonly paused: number } | null;
}

/**
 * The plan in the answer to the tenant itself, or null where tenants have
 * none. A plan that is there and cannot be read opens nothing.
 */
export function tenantPlanOf(answer: unknown): TenantPlan | null {
    if (!isRecord(answer) || !('plan' in answer)) return null;
    const features: Record<string, FeatureAccess> = {};
    for (const [feature, value] of Object.entries(getRecord(answer.plan, 'features') ?? {})) {
        features[feature] = value === 'on' || value === 'read_only' ? value : 'off';
    }
    const url = getString(answer.plan, 'plans_url');
    const change = getRecord(answer.plan, 'upcoming_change');
    const over = getRecord(answer.plan, 'over_plan');
    const at = getString(change, 'at');
    const deletedAfter = getString(over, 'deleted_after');
    return {
        features,
        plansUrl: url !== undefined && /^https?:\/\//.test(url) ? url : null,
        change: at === undefined ? null : { reason: getString(change, 'reason') ?? '', at },
        overPlan: deletedAfter === undefined ? null : { deletedAfter, paused: getNumber(over, 'ai_systems_paused') ?? 0 },
    };
}

/**
 * The most days the plan in the answer to the tenant keeps logs, bodies and
 * runs; null where tenants have no plan or it does not say.
 */
export function planLogDaysOf(answer: unknown): number | null {
    return isRecord(answer) ? (getNumber(answer.plan, 'log_days') ?? null) : null;
}

/** What the plan gives of a feature: `none` for one the tenant cannot have. No plan gives everything. */
export function accessTo(plan: TenantPlan | null, feature: string): FeatureAccess | 'none' {
    return plan === null ? 'on' : (plan.features[feature] ?? 'none');
}

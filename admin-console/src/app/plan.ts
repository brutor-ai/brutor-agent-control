/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The plan of the signed-in administrator's tenant, for everything below:
 * the slots (`slots.ts`), the screens and the sidebar (`planView.ts`).
 * `TenantFeaturesProvider` provides it. Outside a provider, and wherever
 * tenants have no plan, there is none and nothing is held back.
 */

import { createContext, useContext } from 'react';

import { accessTo, type TenantPlan } from '../lib/tenantPlan';

export interface PlanState {
    /** The plan, or null for none. */
    readonly plan: TenantPlan | null;
    /** Whether there is one is not known yet: the tenant has not been answered. */
    readonly pending: boolean;
    /** Reads the plan again now: something says that it was changed. */
    readonly refresh?: () => void;
}

const NO_PLAN: PlanState = { plan: null, pending: false };

/** Read here and by `useSlot`; provided by `PlanProvider` (`PlanProvider.tsx`). */
export const PlanContext = createContext<PlanState>(NO_PLAN);

/** Whether a page may ask for a feature's data: it is known to be on, or read-only. */
export function useMayRead(feature: string): boolean {
    const { plan, pending } = useContext(PlanContext);
    const access = accessTo(plan, feature);
    return !pending && (access === 'on' || access === 'read_only');
}

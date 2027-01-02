/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useMemo } from 'react';

import { PlanContext, type PlanState } from './plan';

/** Provides the plan of the tenant to every page below it. See `plan.ts`. */
export const PlanProvider: React.FC<PlanState & { children: React.ReactNode }> = ({ plan, pending, refresh, children }) => {
    const value = useMemo(() => ({ plan, pending, refresh }), [plan, pending, refresh]);
    return <PlanContext.Provider value={value}>{children}</PlanContext.Provider>;
};

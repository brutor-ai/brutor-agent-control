/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { createContext, useCallback, useContext, useEffect, useRef, useState, ReactNode } from 'react';
import { PlanProvider } from '../app/PlanProvider';
import { useAuth } from '../hooks/useAuth';
import { runBackground } from '../lib/asyncSafe';
import { useReadFailures, type ReadFailure } from '../hooks/useRead';
import { ownTenantOf } from '../lib/gatewayApi/tenant';
import { tenantPlanOf, type TenantPlan } from '../lib/tenantPlan';
import { currentTenantState, forgetTenantState, holdRequestsTo, tenantStateOf } from '../lib/tenantState';

interface TenantFeaturesContextType {
    features: Record<string, boolean>;
    isFeatureEnabled: (key: string) => boolean;
    displayName: string | null;
    loaded: boolean;
    /** The tenant could not be read: no feature is known to be off, so every feature is shown. */
    failure: ReadFailure | null;
    /** Reads the tenant again. */
    reload: () => void;
}

/** A plan is changed elsewhere, in the operator's own console: an open page looks this often, and when somebody comes back to it. */
const LOOK_EVERY_MS = 60_000;
/** Coming back again within this time asks nothing. */
const LOOKED_JUST_NOW_MS = 10_000;

/** `next`, or `last` where they say the same: what is below is drawn again only for a change. */
const changed = <T,>(last: T, next: T): T => (JSON.stringify(last) === JSON.stringify(next) ? last : next);

const TenantFeaturesContext = createContext<TenantFeaturesContextType | undefined>(undefined);

export const TenantFeaturesProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
    // A contributed principal (slot `app.principals`) is of no tenant: there
    // are no tenant features to read for it, and none is off.
    const { isAuthenticated, principal, gatewayClient, user } = useAuth();
    const [features, setFeatures] = useState<Record<string, boolean>>({});
    const [displayName, setDisplayName] = useState<string | null>(null);
    const [loaded, setLoaded] = useState(false);
    const [readFailure, reads] = useReadFailures<'tenant'>();
    const [asked, setAsked] = useState(0);
    // The plan as last answered, and for whom: until the signed-in
    // administrator's tenant is answered, whether it has one is not known.
    // Read while rendering, so that nothing below is mounted in between.
    const [planned, setPlanned] = useState<{ plan: TenantPlan | null; of: string } | null>(null);
    const signedIn = isAuthenticated && !principal ? (user?.id ?? '') : null;
    const known = planned !== null && planned.of === signedIn;

    useEffect(() => {
        if (!isAuthenticated || !gatewayClient || principal) {
            // Of nobody, or of an administrator of no tenant: no state holds.
            forgetTenantState();
            setLoaded(true);
            return;
        }
        const of = user?.id ?? '';
        gatewayClient.getCurrentTenant()
            .then((answer) => {
                holdRequestsTo(tenantStateOf(answer));
                setPlanned({ plan: tenantPlanOf(answer), of });
                const tenant = ownTenantOf(answer);
                setFeatures(tenant?.features ?? {});
                setDisplayName(tenant?.display_name || null);
                reads.loaded('tenant');
            })
            .catch((err: unknown) => {
                // As for the features: what cannot be read holds nothing back
                // (the control plane still refuses what the plan does not have).
                setPlanned((last) => (last?.of === of ? last : { plan: null, of }));
                reads.failed('tenant', 'Failed to load the features of this tenant; every feature is shown', err);
            })
            .finally(() => setLoaded(true));
    }, [isAuthenticated, gatewayClient, principal, asked, reads, user?.id]);

    const hasPlan = known && planned.plan !== null;
    const lookedAt = useRef(0);
    // In the background: what cannot be read now stays as it was, and says nothing.
    const look = useCallback((): void => {
        if (!gatewayClient || signedIn === null) return;
        lookedAt.current = Date.now();
        runBackground(gatewayClient.getCurrentTenant()
            .then((answer) => {
                holdRequestsTo(changed(currentTenantState(), tenantStateOf(answer)));
                setPlanned((last) => (last?.of === signedIn ? changed(last, { plan: tenantPlanOf(answer), of: signedIn }) : last));
                const tenant = ownTenantOf(answer);
                setFeatures((last) => changed(last, tenant?.features ?? {}));
                setDisplayName(tenant?.display_name || null);
            }), 'look whether the plan was changed');
    }, [gatewayClient, signedIn]);

    useEffect(() => {
        if (!hasPlan) return undefined;
        lookedAt.current = Date.now();
        const visible = (): boolean => document.visibilityState === 'visible';
        const timer = setInterval(() => { if (visible()) look(); }, LOOK_EVERY_MS);
        const cameBack = (): void => {
            if (visible() && Date.now() - lookedAt.current >= LOOKED_JUST_NOW_MS) look();
        };
        window.addEventListener('focus', cameBack);
        document.addEventListener('visibilitychange', cameBack);
        return () => {
            clearInterval(timer);
            window.removeEventListener('focus', cameBack);
            document.removeEventListener('visibilitychange', cameBack);
        };
    }, [hasPlan, look]);

    const isFeatureEnabled = (key: string): boolean => {
        if (principal) return true;
        if (Object.keys(features).length === 0) return true;
        return features[key] !== false;
    };

    return (
        <TenantFeaturesContext.Provider
            value={{
                features,
                isFeatureEnabled,
                displayName,
                loaded,
                failure: principal ? null : readFailure('tenant'),
                reload: () => {
                    // Also out of a suspension, which lets nothing be asked.
                    forgetTenantState();
                    setAsked((n) => n + 1);
                },
            }}
        >
            <PlanProvider plan={known ? planned.plan : null} pending={signedIn !== null && !known} refresh={look}>
                {children}
            </PlanProvider>
        </TenantFeaturesContext.Provider>
    );
};

export const useTenantFeatures = (): TenantFeaturesContextType => {
    const ctx = useContext(TenantFeaturesContext);
    if (!ctx) {
        throw new Error('useTenantFeatures must be used within a TenantFeaturesProvider');
    }
    return ctx;
};

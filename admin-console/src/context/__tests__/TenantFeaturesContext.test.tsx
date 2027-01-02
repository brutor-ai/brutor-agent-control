/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useContext } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';

const getCurrentTenant = vi.fn();
const request = vi.fn();
vi.mock('../../hooks/useAuth', () => ({
    useAuth: () => ({ isAuthenticated: true, principal: null, gatewayClient: client }),
}));
const client = { getCurrentTenant, request };

import { PlanContext } from '../../app/plan';
import { TenantFeaturesProvider, useTenantFeatures } from '../TenantFeaturesContext';

function Probe() {
    const { displayName, isFeatureEnabled, loaded, failure, reload } = useTenantFeatures();
    return (
        <div>
            <span data-testid="loaded">{String(loaded)}</span>
            <span data-testid="name">{displayName ?? ''}</span>
            <span data-testid="kb">{String(isFeatureEnabled('knowledge_base'))}</span>
            <span data-testid="failure">{failure?.sentence ?? ''}</span>
            <button type="button" onClick={reload}>again</button>
        </div>
    );
}

beforeEach(() => {
    vi.clearAllMocks();
});

describe('TenantFeaturesProvider', () => {
    it('reads the tenant through the typed client method', async () => {
        getCurrentTenant.mockResolvedValue({ display_name: 'Acme', features: { knowledge_base: false } });
        render(<TenantFeaturesProvider><Probe /></TenantFeaturesProvider>);
        await waitFor(() => expect(screen.getByTestId('name')).toHaveTextContent('Acme'));
        expect(screen.getByTestId('kb')).toHaveTextContent('false');
        expect(screen.getByTestId('failure')).toHaveTextContent('');
        expect(request).not.toHaveBeenCalled();
    });

    it('a tenant that could not be read is held as a failure, and reload asks again', async () => {
        getCurrentTenant.mockRejectedValue(new Error('The gateway is not reachable'));
        render(<TenantFeaturesProvider><Probe /></TenantFeaturesProvider>);
        await waitFor(() =>
            expect(screen.getByTestId('failure')).toHaveTextContent(
                'Failed to load the features of this tenant; every feature is shown: The gateway is not reachable',
            ),
        );
        expect(screen.getByTestId('loaded')).toHaveTextContent('true');

        getCurrentTenant.mockResolvedValue({ display_name: 'Acme', features: {} });
        act(() => screen.getByRole('button', { name: 'again' }).click());
        await waitFor(() => expect(screen.getByTestId('name')).toHaveTextContent('Acme'));
        expect(screen.getByTestId('failure')).toHaveTextContent('');
    });
});

describe('the plan of the tenant', () => {
    function PlanProbe() {
        const { plan, pending } = useContext(PlanContext);
        return <span data-testid="plan">{pending ? 'pending' : JSON.stringify(plan)}</span>;
    }

    const shown = (answer: unknown) => {
        getCurrentTenant.mockResolvedValue(answer);
        render(<TenantFeaturesProvider><PlanProbe /></TenantFeaturesProvider>);
        // Before the tenant is answered nobody below may take it that there is none.
        expect(screen.getByTestId('plan')).toHaveTextContent('pending');
    };

    it('is none where the control plane answers none', async () => {
        shown({ display_name: 'Acme', features: {} });
        await waitFor(() => expect(screen.getByTestId('plan')).toHaveTextContent('null'));
    });

    it('is what the control plane answers, and only the two words open a feature', async () => {
        shown({
            features: {},
            plan: { features: { a: 'on', b: 'read_only', c: 'off', d: 'ON', e: true, f: null }, plans_url: 'https://cloud.example' },
        });
        await waitFor(() =>
            expect(JSON.parse(screen.getByTestId('plan').textContent ?? '')).toEqual({
                features: { a: 'on', b: 'read_only', c: 'off', d: 'off', e: 'off', f: 'off' },
                plansUrl: 'https://cloud.example',
                change: null,
                overPlan: null,
            }),
        );
    });

    it.each([[null], ['on'], [{}], [{ features: 'on', plans_url: 'javascript:alert(1)' }]])('opens nothing when it cannot be read: %j', async (plan) => {
        shown({ features: {}, plan });
        await waitFor(() => expect(JSON.parse(screen.getByTestId('plan').textContent ?? '')).toEqual({ features: {}, plansUrl: null, change: null, overPlan: null }));
    });

    it('says what was announced, and until when what is above the plan is kept', async () => {
        shown({ features: {}, plan: {
            features: {}, upcoming_change: { reason: 'plan_cancelled', at: '2031-03-14T00:00:00Z' },
            over_plan: { deleted_after: '2031-05-01T00:00:00Z', ai_systems_paused: 2 },
        } });
        await waitFor(() => expect(JSON.parse(screen.getByTestId('plan').textContent ?? '')).toMatchObject({
            change: { reason: 'plan_cancelled', at: '2031-03-14T00:00:00Z' }, overPlan: { deletedAfter: '2031-05-01T00:00:00Z', paused: 2 },
        }));
    });

    describe('while the console stays open', () => {
        const FREE = { display_name: 'Acme', features: { knowledge_base: false }, plan: { features: { a: 'off' }, plans_url: null } };
        const BUSINESS = { display_name: 'Acme', features: {}, plan: { features: { a: 'on' }, plans_url: null } };
        const plan = () => screen.getByTestId('plan').textContent;
        const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
        const seen = vi.fn();
        function Seen() {
            seen(useContext(PlanContext));
            return <PlanProbe />;
        }
        const open = async (answer: unknown) => {
            vi.useFakeTimers();
            getCurrentTenant.mockResolvedValue(answer);
            render(<TenantFeaturesProvider><Seen /><Probe /></TenantFeaturesProvider>);
            await pass(0);
        };
        const visible = (state: 'visible' | 'hidden') => vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(state);
        afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

        it('follows a plan that was changed elsewhere within a minute', async () => {
            await open(FREE);
            expect(plan()).toContain('"a":"off"');
            getCurrentTenant.mockResolvedValue(BUSINESS);
            await pass(60_000);
            expect(plan()).toContain('"a":"on"');
            expect(screen.getByTestId('kb')).toHaveTextContent('true');
        });

        it('looks at once when somebody comes back to the window, and not again and again', async () => {
            await open(FREE);
            await pass(20_000);
            getCurrentTenant.mockClear();
            getCurrentTenant.mockResolvedValue(BUSINESS);
            act(() => { window.dispatchEvent(new Event('focus')); });
            await pass(0);
            expect(plan()).toContain('"a":"on"');
            for (let i = 0; i < 5; i += 1) act(() => { window.dispatchEvent(new Event('focus')); });
            await pass(0);
            expect(getCurrentTenant).toHaveBeenCalledTimes(1);
        });

        it('asks nothing while nobody sees it', async () => {
            await open(FREE);
            visible('hidden');
            getCurrentTenant.mockClear();
            await pass(600_000);
            expect(getCurrentTenant).not.toHaveBeenCalled();
        });

        it('draws nothing again for the same answer, and keeps what it knew when it is not answered', async () => {
            await open(FREE);
            seen.mockClear();
            getCurrentTenant.mockResolvedValue(structuredClone(FREE));
            await pass(60_000);
            getCurrentTenant.mockRejectedValue(new Error('not reachable'));
            await pass(60_000);
            expect(seen).not.toHaveBeenCalled();
            expect(screen.getByTestId('failure')).toHaveTextContent('');
        });

        it('asks once, as ever, where tenants have no plan', async () => {
            await open({ display_name: 'Acme', features: {} });
            await pass(600_000);
            act(() => { window.dispatchEvent(new Event('focus')); });
            await pass(0);
            expect(getCurrentTenant).toHaveBeenCalledTimes(1);
        });
    });

    it('holds nothing back when the tenant could not be read', async () => {
        getCurrentTenant.mockRejectedValue(new Error('not reachable'));
        render(<TenantFeaturesProvider><PlanProbe /></TenantFeaturesProvider>);
        await waitFor(() => expect(screen.getByTestId('plan')).toHaveTextContent('null'));
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Mission Control → Cost: model and declared tool spend from the cost
 * breakdown, the composition series by the dimension chosen (model / tool
 * and price kind among them), and the FOCUS export that carries the
 * declared-price rows.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { readCostBreakdown } from '../../../lib/costBreakdown';

const fetchCostBreakdown = vi.fn();
const fetchCostSeries = vi.fn();
const fetchCostBudgets = vi.fn();

const autoStub = (overrides: Record<string, unknown>): Record<string, unknown> =>
    new Proxy(overrides, {
        get(target, prop: string) {
            if (prop in target) return target[prop];
            return vi.fn().mockResolvedValue(null);
        },
        has: () => true,
    });

const stubClient = autoStub({ fetchCostBreakdown, fetchCostSeries, fetchCostBudgets });

vi.mock('../../../hooks/useAuth', async () => (await import('../../../test/auth/everyPermission')).everyPermissionModule());
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () =>
        autoStub({
            fetchServers: vi.fn().mockResolvedValue([]),
            fetchRealTimeMetrics: vi.fn().mockResolvedValue({ real_time_metrics: {} }),
            fetchPerformanceMetrics: vi.fn().mockResolvedValue({ performance_metrics: {} }),
            fetchDashboardMetrics: vi.fn().mockResolvedValue({ dashboard: {} }),
            fetchAllUsageAlerts: vi.fn().mockResolvedValue({ alerts: [] }),
            isAuthenticated: true,
            gatewayClient: stubClient,
        }),
}));
vi.mock('../../common/Toast', () => ({
    useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }),
}));
vi.mock('react-hot-toast', () => ({ default: { error: vi.fn(), success: vi.fn() } }));
vi.mock('../../common/ConfirmationDialog', () => ({
    useConfirm: () => vi.fn().mockResolvedValue(true),
}));

import MissionControl from '../MissionControl';

vi.setConfig({ testTimeout: 30_000 });

const series = (dimension: string) => ({
    dimension,
    grain: 'day',
    plane: 'all',
    keys: [{ key: 'model', name: 'model' }],
    window: { start: null, end: null },
    data: [{ date: '2026-11-20', values: { model: { cost: 1, requests: 1 } } }],
    currency: 'USD',
});

describe('Mission Control → Cost', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        localStorage.clear();
        fetchCostBudgets.mockResolvedValue({ budgets: [] });
        fetchCostBreakdown.mockResolvedValue(
            readCostBreakdown({
                totals: { cost: 15.61, tokens: 1000, requests: 340 },
                by_source: { governed: { cost: 15.61, tokens: 1000, requests: 340 }, observed: { cost: 0, tokens: 0, requests: 0 } },
                by_resource_type: {
                    model: { cost: 12.41, requests: 300, failed: 0 },
                    tool: { cost: 3.2, requests: 40, failed: 1, unpriced: 2, by_kind: { tool: { cost: 3.2, requests: 40, unpriced: 2 } } },
                },
            }),
        );
        fetchCostSeries.mockImplementation((params: { dimension?: string }) => Promise.resolve(series(params.dimension ?? 'provider')));
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    const openCost = async () => {
        render(<MissionControl />);
        fireEvent.click(await screen.findByRole('tab', { name: /Cost/ }));
        return screen.findByTestId('mc-cost-tool');
    };

    it('shows model and declared tool spend beside the governed and observed planes', async () => {
        const tool = await openCost();
        expect(tool).toHaveTextContent('$3.20');
        expect(tool).toHaveTextContent('2 unpriced');
        expect(screen.getByTestId('mc-cost-model')).toHaveTextContent('$12.41');
        expect(screen.getByText('Governed (inline)')).toBeInTheDocument();
    });

    it('asks for the composition by the dimension chosen, model / tool and price kind included', async () => {
        await openCost();
        await waitFor(() => expect(fetchCostSeries).toHaveBeenCalledWith(expect.objectContaining({ dimension: 'provider' })));
        fireEvent.change(screen.getByLabelText('Cost composition by'), { target: { value: 'price_kind' } });
        await waitFor(() => expect(fetchCostSeries).toHaveBeenLastCalledWith(expect.objectContaining({ dimension: 'price_kind' })));
        fireEvent.change(screen.getByLabelText('Cost composition by'), { target: { value: 'resource_type' } });
        await waitFor(() => expect(fetchCostSeries).toHaveBeenLastCalledWith(expect.objectContaining({ dimension: 'resource_type' })));
        expect(await screen.findByText(/by resource type/)).toBeInTheDocument();
    });

    it('says the FOCUS export carries the declared-price rows per item', async () => {
        await openCost();
        fireEvent.click(screen.getByTestId('mc-export-menu'));
        const item = screen.getByRole('button', { name: /FOCUS CSV \(FinOps\)/ });
        expect(item).toHaveTextContent('one row per day, target and item for declared prices');
        expect(item.getAttribute('title')).toMatch(/x_ToolName, x_PriceKind, x_FailedCalls and x_UnpricedCalls/);
    });
});

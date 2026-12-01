/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Assurance Report's tool spend: model and declared tool spend, the
 * calls without a declared price, the requirements in force and the claim
 * about the per-run cost ceiling; and the cost term graded partial or
 * withheld because calls ran unpriced.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';

const mockHealth = vi.fn();
const mockReport = vi.fn();
const mockCapture = vi.fn();
const mockHistory = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchSystemHealth: mockHealth,
        fetchAssuranceReport: mockReport,
        captureAssuranceReport: mockCapture,
        fetchAssuranceHistory: mockHistory,
    }),
}));

import AssurancePanel from '../AssurancePanel';

const TOOL_SPEND = {
    period_hours: 720,
    model_cost_usd: 12.41,
    tool_cost_usd: 3.2,
    priced_tool_calls: 8,
    priced_by_kind: { tool: 6, skill: 2 },
    unpriced_tool_calls: 3,
    unpriced_by_kind: { tool: 1, resource: 2 },
    unpriced_by_item: [
        { kind: 'resource', target_id: 'srv-1', target_name: 'Bureau', item: 'bureau://reports/7', calls: 2 },
        { kind: 'tool', target_id: 'srv-1', target_name: null, item: 'health_probe', calls: 1 },
    ],
    require_tool_prices: true,
    require_resource_prices: false,
    ceiling_claim: {
        max_cost_per_run_usd: 0.5,
        runs: 40,
        runs_within: 40,
        rests_on_unpriced_calls: 3,
        status: 'within_partial',
        statement: '3 of the calls in these runs had no declared price: the $0.50 ceiling is met by the measured spend only',
    },
};

function report(extra: Record<string, unknown> = {}) {
    return { not_covered: [], ...extra };
}

beforeEach(() => {
    vi.clearAllMocks();
    mockHealth.mockResolvedValue({ ai_system_id: 'sys-1', health_state: 'healthy', health_score: 1, reasons: [] });
    mockHistory.mockResolvedValue({ reports: [], total: 0 });
});

describe('AssurancePanel tool spend', () => {
    it('shows model and tool spend, the calls by kind, the requirements and the claim', async () => {
        mockReport.mockResolvedValue(report({ tool_spend: TOOL_SPEND }));
        render(<AssurancePanel aiSystemId="sys-1" />);
        const section = await screen.findByTestId('report-tool-spend');
        expect(section).toHaveTextContent('Model spend$12.41');
        expect(section).toHaveTextContent('Declared tool spend$3.20');
        expect(screen.getByTestId('tool-spend-priced')).toHaveTextContent('6 tool calls, 2 skill invocations');
        expect(screen.getByTestId('tool-spend-unpriced')).toHaveTextContent('1 tool call, 2 resource reads');
        expect(screen.getByTestId('tool-spend-requirement-require_tool_prices')).toHaveTextContent('required');
        expect(screen.getByTestId('tool-spend-requirement-require_resource_prices')).toHaveTextContent('not required');
        const claim = screen.getByTestId('tool-spend-claim');
        expect(claim).toHaveTextContent('Within, partial');
        expect(claim).toHaveTextContent('met by the measured spend only');
        expect(claim).toHaveTextContent('40 of 40 runs');
        const items = screen.getByTestId('tool-spend-unpriced-items');
        expect(items).toHaveTextContent('bureau://reports/7');
        expect(items).toHaveTextContent('Bureau');
        // A target with no name falls back to its id.
        expect(items).toHaveTextContent('srv-1');
    });

    it('a withheld claim says it is withheld', async () => {
        mockReport.mockResolvedValue(report({
            tool_spend: {
                ...TOOL_SPEND,
                ceiling_claim: {
                    ...TOOL_SPEND.ceiling_claim,
                    status: 'withheld',
                    statement: 'Withheld: 3 calls ran without a declared price while require_tool_prices was in force',
                    requirements: ['require_tool_prices'],
                    unpriced_row_ids: ['row-1'],
                },
            },
        }));
        render(<AssurancePanel aiSystemId="sys-1" />);
        const claim = await screen.findByTestId('tool-spend-claim');
        expect(claim).toHaveTextContent('Withheld');
        expect(claim).toHaveTextContent('while require_tool_prices was in force');
    });

    it('a report from before declared prices shows no tool spend section', async () => {
        mockReport.mockResolvedValue(report());
        render(<AssurancePanel aiSystemId="sys-1" />);
        await screen.findByTestId('assurance-panel');
        expect(screen.queryByTestId('report-tool-spend')).toBeNull();
    });

    it('zero tool spend and no unpriced call make no noise: no unpriced list, no claim without a ceiling', async () => {
        const { ceiling_claim: _drop, ...noClaim } = TOOL_SPEND;
        void _drop;
        mockReport.mockResolvedValue(report({
            tool_spend: { ...noClaim, tool_cost_usd: 0, priced_tool_calls: 0, priced_by_kind: {}, unpriced_tool_calls: 0, unpriced_by_kind: {}, unpriced_by_item: [] },
        }));
        render(<AssurancePanel aiSystemId="sys-1" />);
        const section = await screen.findByTestId('report-tool-spend');
        expect(screen.queryByTestId('tool-spend-unpriced-items')).toBeNull();
        expect(screen.queryByTestId('tool-spend-claim')).toBeNull();
        expect(screen.getByTestId('tool-spend-unpriced')).toHaveTextContent('none');
        expect(section).not.toHaveTextContent('undefined');
    });

    it('a cost term met on partial evidence shows its own label, not plain met', async () => {
        mockReport.mockResolvedValue(report({
            contract_compliance: {
                under_signature: true,
                envelope: {
                    terms: [
                        {
                            term: 'max_cost_per_run_usd', label: 'Cost ceiling for one run', status: 'met_partial',
                            status_label: 'Within envelope (partial: 3 unpriced)', claim_status: 'within_partial', unpriced_calls: 3,
                        },
                        {
                            term: 'max_monthly_cost_usd', label: 'Spend over trailing 30 days', status: 'insufficient_evidence',
                            reason: 'unpriced_under_requirement', claim_status: 'withheld',
                            detail: 'Withheld: 2 calls ran without a declared price while require_tool_prices was in force',
                        },
                    ],
                },
            },
        }));
        render(<AssurancePanel aiSystemId="sys-1" />);
        const partial = await screen.findByTestId('term-max_cost_per_run_usd');
        expect(partial).toHaveTextContent('Within envelope (partial: 3 unpriced)');
        const withheld = screen.getByTestId('term-max_monthly_cost_usd');
        expect(withheld).toHaveTextContent('withheld');
        expect(withheld).toHaveTextContent('while require_tool_prices was in force');
    });
});

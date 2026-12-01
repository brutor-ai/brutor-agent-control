/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run details, "Cost and tokens": what the run cost is model spend plus
 * declared tool spend, and the calls with no declared price are counted per
 * kind. A run read from before declared prices says nothing about a split.
 */

import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';

// The run's event timeline reads the session; this file is about something else.
vi.mock('../RunEventTimeline', () => ({ default: () => null }));
vi.mock('../RunEvidenceSection', () => ({
    default: () => <div data-testid="run-evidence-stub" />,
}));
vi.mock('../../compliance/RecordDialog', () => ({
    default: () => <div data-testid="record-dialog-stub" />,
}));

import RunDetailsDialog from '../RunDetailsDialog';
import type { RunSummary } from '../../../lib/aiSystemTypes';

const RUN = {
    id: 'run-1',
    root_task_id: 'run-1',
    via_system_ids: [],
    terminal_state: 'completed',
    finalized_by: 'client',
    total_cost_usd: 1.5,
    tool_cost_usd: 0.4,
    model_cost_usd: 1.1,
    unpriced_tool_call_count: 3,
    unpriced_by_kind: { tool: 1, resource: 2 },
    total_tokens: 1000,
} as unknown as RunSummary;

describe('RunDetailsDialog cost split', () => {
    it('shows model cost, tool cost and the unpriced calls per kind', async () => {
        const fetchRun = vi.fn().mockResolvedValue({
            ...RUN,
            actions: [
                { proxy_type: 'mcp', priced_kind: 'tool', tool_cost_usd: 0.4, tool_charge_waived: true },
                { proxy_type: 'mcp', priced_kind: 'tool', tool_cost_usd: 0.4 },
            ],
        });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const split = await screen.findByTestId('run-details-cost-split');
        expect(split).toHaveTextContent('Model $1.10');
        expect(split).toHaveTextContent('declared tool prices $0.40');
        expect(split).toHaveTextContent('3 calls without a declared price (1 tool call, 2 resource reads)');
        expect(await screen.findByTestId('run-details-waived')).toHaveTextContent('1 priced call not charged');
        expect(screen.getByTestId('run-field-tool_cost_usd')).toHaveTextContent('$0.400000');
        expect(screen.getByTestId('run-field-model_cost_usd')).toHaveTextContent('$1.100000');
        expect(screen.getByTestId('run-field-unpriced_by_kind')).toHaveTextContent('1 tool call, 2 resource reads');
    });

    it('a run without unpriced or waived calls shows no counts for them', () => {
        render(
            <RunDetailsDialog
                run={{ ...RUN, unpriced_tool_call_count: 0, unpriced_by_kind: {} }}
                onClose={vi.fn()}
            />,
        );
        expect(screen.getByTestId('run-details-cost-split')).not.toHaveTextContent('without a declared price');
        expect(screen.queryByTestId('run-details-waived')).toBeNull();
        expect(screen.getByTestId('run-field-unpriced_by_kind')).toHaveTextContent('—');
    });

    it('a run read from before declared prices shows no split', () => {
        const old = { id: 'run-1', root_task_id: 'run-1', via_system_ids: [], terminal_state: 'completed', finalized_by: 'client', total_cost_usd: 0.3 } as unknown as RunSummary;
        render(<RunDetailsDialog run={old} onClose={vi.fn()} />);
        expect(screen.queryByTestId('run-details-cost-split')).toBeNull();
        expect(screen.getByTestId('run-field-total_cost_usd')).toHaveTextContent('$0.300000');
    });
});

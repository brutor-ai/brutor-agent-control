/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Cost tab's Model / Tool tiles: model spend and declared tool spend
 * side by side, the tool side by price kind with its failed and unpriced
 * calls, and where the governed figures come from.
 */

import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import { CostResourceTypeTiles } from '../MissionControlCharts';
import { readCostBreakdown } from '../../../lib/costBreakdown';

const breakdown = (withPrevious = true) =>
    readCostBreakdown({
        totals: { cost: 15.61, tokens: 1, requests: 340 },
        by_resource_type: {
            model: { cost: 12.41, requests: 300, failed: 2 },
            tool: {
                cost: 3.2,
                requests: 40,
                failed: 3,
                unpriced: 5,
                by_kind: {
                    tool: { cost: 3.0, requests: 30, unpriced: 4 },
                    resource: { cost: 0.000125, requests: 8, unpriced: 1 },
                    prompt: { cost: 0, requests: 0, unpriced: 0 },
                    skill: { cost: 0.2, requests: 2, unpriced: 0 },
                    a2a_task: { cost: 0, requests: 0, unpriced: 0 },
                },
            },
        },
        previous: withPrevious
            ? {
                  totals: { cost: 10, tokens: 0, requests: 0 },
                  by_resource_type: {
                      model: { cost: 9, requests: 240, failed: 0 },
                      tool: { cost: 1.6, requests: 10, failed: 0, unpriced: 0, by_kind: {} },
                  },
              }
            : null,
    });

describe('CostResourceTypeTiles', () => {
    it('shows model cost and tool cost with their call counts', () => {
        render(<CostResourceTypeTiles breakdown={breakdown()} />);
        const model = screen.getByTestId('mc-cost-model');
        expect(within(model).getByText('Model')).toBeInTheDocument();
        expect(model).toHaveTextContent('$12.41');
        expect(model).toHaveTextContent('300 requests');
        expect(model).toHaveTextContent('2 failed');
        const tool = screen.getByTestId('mc-cost-tool');
        expect(within(tool).getByText('Tool')).toBeInTheDocument();
        expect(tool).toHaveTextContent('$3.20');
        expect(tool).toHaveTextContent('40 calls');
        expect(tool).toHaveTextContent('3 failed');
        expect(tool).toHaveTextContent('5 unpriced');
    });

    it('breaks the tool side down by price kind, sub-cent amounts unrounded, idle kinds left out', () => {
        render(<CostResourceTypeTiles breakdown={breakdown()} />);
        const kinds = screen.getByTestId('mc-cost-tool-kinds');
        const rows = within(kinds).getAllByRole('listitem').map((li) => li.textContent);
        expect(rows).toEqual([
            expect.stringMatching(/Tool calls.*\$3\.00.*30.*4 unpriced/),
            expect.stringMatching(/Resource reads.*\$0\.000125.*8.*1 unpriced/),
            expect.stringMatching(/Skill invocations.*\$0\.20.*2/),
        ]);
        expect(kinds).not.toHaveTextContent('Prompt gets');
        expect(kinds).not.toHaveTextContent('A2A tasks');
    });

    it('shows the change against the preceding window when there is one', () => {
        const { rerender } = render(<CostResourceTypeTiles breakdown={breakdown()} />);
        expect(screen.getByTestId('mc-cost-tool')).toHaveTextContent('▲100%');
        rerender(<CostResourceTypeTiles breakdown={breakdown(false)} />);
        expect(screen.getByTestId('mc-cost-tool')).not.toHaveTextContent('%');
    });

    it('says where governed cost is read from', () => {
        render(<CostResourceTypeTiles breakdown={breakdown()} />);
        expect(
            screen.getByText('Governed cost is read from the audit log: it matches the run ledger and includes failed priced calls'),
        ).toBeInTheDocument();
    });

    it('reads an answer without the split as no tool spend, not as an error', () => {
        render(<CostResourceTypeTiles breakdown={readCostBreakdown({})} />);
        expect(screen.getByTestId('mc-cost-tool')).toHaveTextContent('$0.00');
        expect(screen.getByTestId('mc-cost-tool-kinds')).toHaveTextContent('No declared-price calls in this period');
    });
});

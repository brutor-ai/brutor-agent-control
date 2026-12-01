/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The two price requirements of an operating envelope: flag terms.
 *
 * A flag is declared as `true` or not declared at all (the Control Plane
 * refuses `false`), so the panel renders a checkbox, saves `true` when it is
 * ticked and leaves the term out when it is not.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mockFetch = vi.fn();
const mockPut = vi.fn();
const mockOutcomes = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchAISystemEnvelope: mockFetch,
        putAISystemEnvelope: mockPut,
        fetchAISystemOutcomes: mockOutcomes,
    }),
}));

import EnvelopePanel from '../EnvelopePanel';

const KNOWN_TERMS = {
    max_cost_per_run_usd: {
        direction: 'max', unit: 'usd', label: 'Cost ceiling for one run',
        signal: 'cost', enforced: true, graded: true, help: 'No single run may spend more than this.', covers: null,
    },
    require_tool_prices: {
        direction: 'max', unit: 'flag', label: 'Require a declared price for every tool call',
        signal: 'cost', enforced: true, graded: false, help: 'A call without a declared price is refused.',
        covers: ['a2a_task', 'skill', 'tool'],
    },
    require_resource_prices: {
        direction: 'max', unit: 'flag', label: 'Require a declared price for every resource read and prompt',
        signal: 'cost', enforced: true, graded: false, help: 'Reads and gets without a price are refused.',
        covers: ['prompt', 'resource'],
    },
};

function resp(envelope: Record<string, number | true> | null) {
    return { ai_system_id: 'sys-1', operating_envelope: envelope, known_terms: KNOWN_TERMS, config_drifted: false };
}

beforeEach(() => {
    vi.clearAllMocks();
    mockOutcomes.mockResolvedValue({ outcomes: [] });
});

describe('EnvelopePanel price requirements', () => {
    it('renders a flag term as a checkbox with what it covers, not as a number field', async () => {
        mockFetch.mockResolvedValue(resp({ max_cost_per_run_usd: 0.5 }));
        render(<EnvelopePanel aiSystemId="sys-1" />);
        const box = await screen.findByTestId('envelope-require_tool_prices');
        expect(box).toHaveAttribute('type', 'checkbox');
        expect(box).not.toBeChecked();
        expect(screen.getByTestId('envelope-covers-require_tool_prices')).toHaveTextContent('Tool calls, Skill invocations, A2A tasks');
        expect(screen.getByTestId('envelope-covers-require_resource_prices')).toHaveTextContent('Resource reads, Prompt gets');
        expect(screen.getByTestId('envelope-max_cost_per_run_usd')).toHaveAttribute('type', 'number');
    });

    it('a declared flag loads ticked', async () => {
        mockFetch.mockResolvedValue(resp({ require_resource_prices: true }));
        render(<EnvelopePanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('envelope-require_resource_prices')).toBeChecked();
        expect(screen.getByTestId('envelope-require_tool_prices')).not.toBeChecked();
    });

    it('saves a ticked flag as true beside the numbers', async () => {
        mockFetch.mockResolvedValue(resp({ max_cost_per_run_usd: 0.5 }));
        mockPut.mockResolvedValue(resp({ max_cost_per_run_usd: 0.5, require_tool_prices: true }));
        render(<EnvelopePanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('envelope-require_tool_prices'));
        fireEvent.click(screen.getByTestId('envelope-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        expect(mockPut).toHaveBeenCalledWith('sys-1', { max_cost_per_run_usd: 0.5, require_tool_prices: true });
    });

    it('an unticked flag is left out, never sent as false', async () => {
        mockFetch.mockResolvedValue(resp({ max_cost_per_run_usd: 0.5, require_tool_prices: true }));
        mockPut.mockResolvedValue(resp({ max_cost_per_run_usd: 0.5 }));
        render(<EnvelopePanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('envelope-require_tool_prices'));
        fireEvent.click(screen.getByTestId('envelope-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        const sent = mockPut.mock.calls[0][1] as Record<string, unknown>;
        expect(sent).toEqual({ max_cost_per_run_usd: 0.5 });
        expect(Object.values(sent)).not.toContain(false);
    });

    it('unticking the only declared term clears the declaration (null)', async () => {
        mockFetch.mockResolvedValue(resp({ require_tool_prices: true }));
        mockPut.mockResolvedValue(resp(null));
        render(<EnvelopePanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('envelope-require_tool_prices'));
        fireEvent.click(screen.getByTestId('envelope-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalledWith('sys-1', null));
    });
});

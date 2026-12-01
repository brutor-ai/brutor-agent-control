/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mockFetch = vi.fn();
const mockPut = vi.fn();
const mockGroup = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchAISystemEnvelope: mockFetch,
        putAISystemEnvelope: mockPut,
        fetchAISystemOutcomes: vi.fn().mockResolvedValue({ outcomes: [] }),
        fetchResourceGroup: mockGroup,
    }),
}));

import EnvelopePanel from '../EnvelopePanel';
import { mapOfRows, mapRowsOf } from '../../../lib/envelopeMaps';

const ACTION = 'max_calls_per_action_per_run';
const SURFACE = 'max_calls_per_surface_per_run';
const KNOWN = {
    max_tokens_per_run: { direction: 'max', unit: 'count', label: 'Tokens per run', signal: 'cost', enforced: true, help: 'h' },
    [ACTION]: { direction: 'max', unit: 'map', label: 'Calls per action in one run', signal: 'reliability', enforced: true, graded: false, help: 'h', map_keys: 'action', max_entries: 50, minimum: 1, maximum: 100000 },
    [SURFACE]: { direction: 'max', unit: 'map', label: 'Calls per surface in one run', signal: 'reliability', enforced: true, graded: false, help: 'h', map_keys: 'surface', max_entries: 4, minimum: 1, maximum: 100000 },
};
const resp = (envelope: Record<string, unknown> | null) => ({ ai_system_id: 'sys-1', operating_envelope: envelope, known_terms: KNOWN, config_drifted: false });

beforeEach(() => {
    vi.clearAllMocks();
    mockFetch.mockResolvedValue(resp(null));
    mockPut.mockResolvedValue(resp(null));
    mockGroup.mockResolvedValue({ server_configs: [{ mcp_server: { name: 'bureau', capabilities: { tools: [{ name: 'get_report' }] } } }] });
});

const load = async () => {
    render(<EnvelopePanel aiSystemId="sys-1" />);
    await screen.findByTestId(`envelope-map-${ACTION}`);
};

describe('the map terms of the envelope', () => {
    it('shows a declared map as rows and a missing one as not declared', async () => {
        mockFetch.mockResolvedValue(resp({ [ACTION]: { 'mcp:bureau/get_report': 3 }, max_tokens_per_run: 1000 }));
        await load();
        expect(screen.getByTestId(`envelope-map-key-${ACTION}-0`)).toHaveValue('mcp:bureau/get_report');
        expect(screen.getByTestId(`envelope-map-value-${ACTION}-0`)).toHaveValue(3);
        expect(screen.getByTestId(`envelope-map-empty-${SURFACE}`)).toBeInTheDocument();
        expect(screen.getByTestId('envelope-max_tokens_per_run')).toHaveValue(1000);
    });

    it('offers the actions of the system\'s grants and saves the map beside the numbers', async () => {
        await load();
        await waitFor(() => expect(mockGroup).toHaveBeenCalledWith('sys-1'));
        fireEvent.click(screen.getByTestId(`envelope-map-add-${ACTION}`));
        fireEvent.change(screen.getByTestId(`envelope-map-key-${ACTION}-0`), { target: { value: 'mcp:bureau/get_report' } });
        fireEvent.change(screen.getByTestId(`envelope-map-value-${ACTION}-0`), { target: { value: '3' } });
        fireEvent.change(screen.getByTestId('envelope-max_tokens_per_run'), { target: { value: '500' } });
        expect(document.querySelector(`#envelope-${ACTION}-keys option[value="mcp:bureau/get_report"]`)).not.toBeNull();
        fireEvent.click(screen.getByTestId('envelope-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        expect(mockPut).toHaveBeenCalledWith('sys-1', { max_tokens_per_run: 500, [ACTION]: { 'mcp:bureau/get_report': 3 } });
    });

    it('offers each surface once and stops when all four are used', async () => {
        await load();
        for (let i = 0; i < 4; i++) fireEvent.click(screen.getByTestId(`envelope-map-add-${SURFACE}`));
        expect(screen.getByTestId(`envelope-map-add-${SURFACE}`)).toBeDisabled();
        const first = Array.from(screen.getByTestId<HTMLSelectElement>(`envelope-map-key-${SURFACE}-0`).options).map((o) => o.value);
        expect(first).toEqual(['mcp']);
    });

    it('refuses a row it can name and does not save', async () => {
        await load();
        fireEvent.click(screen.getByTestId(`envelope-map-add-${ACTION}`));
        fireEvent.change(screen.getByTestId(`envelope-map-key-${ACTION}-0`), { target: { value: 'mcp:a/b' } });
        fireEvent.change(screen.getByTestId(`envelope-map-value-${ACTION}-0`), { target: { value: '0' } });
        fireEvent.click(screen.getByTestId('envelope-save'));
        expect(await screen.findByText(/Calls per action in one run: mcp:a\/b: enter a whole number/)).toBeInTheDocument();
        expect(mockPut).not.toHaveBeenCalled();
    });

    it('declares nothing when the rows are removed', async () => {
        mockFetch.mockResolvedValue(resp({ [ACTION]: { 'mcp:a/b': 2 } }));
        await load();
        fireEvent.click(screen.getByTestId(`envelope-map-remove-${ACTION}-0`));
        fireEvent.click(screen.getByTestId('envelope-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalledWith('sys-1', null));
    });
});

describe('mapOfRows', () => {
    const rows = (...r: [string, string][]) => r.map(([key, value]) => ({ key, value }));
    it('drops blank rows and sorts what it reads', () => {
        expect(mapOfRows(rows(['', ''], ['mcp:a/b', '2']), 'action')).toEqual({ map: { 'mcp:a/b': 2 } });
        expect(mapRowsOf({ b: 1, a: 2, c: 'x' })).toEqual([{ key: 'a', value: '2' }, { key: 'b', value: '1' }]);
    });
    it('refuses what the server refuses', () => {
        const problem = (r: ReturnType<typeof rows>, k: 'action' | 'surface' = 'action', max?: number) => ('problem' in mapOfRows(r, k, max) ? (mapOfRows(r, k, max) as { problem: string }).problem : '');
        expect(problem(rows(['mcp:a/b', '1'], ['mcp:a/b', '2']))).toMatch(/twice/);
        expect(problem(rows(['llm:x', '1']))).toMatch(/model call/);
        expect(problem(rows(['model:x', '1']))).toMatch(/model call/);
        expect(problem(rows([`mcp:${'a'.repeat(200)}`, '1']))).toMatch(/200 bytes/);
        expect(problem(rows(['mcp:a/b', '100001']))).toMatch(/whole number/);
        expect(problem(rows(['mcp:a/b', '1.5']))).toMatch(/whole number/);
        expect(problem(rows(['', '3']))).toMatch(/name the action/);
        expect(problem(rows(['http', '3']), 'surface')).toMatch(/not a surface/);
        expect(problem(rows(['mcp:a', '1'], ['mcp:b', '1']), 'action', 1)).toMatch(/at most 1/);
        expect(mapOfRows(rows(['mcp:a/b', '100000']), 'action')).toEqual({ map: { 'mcp:a/b': 100000 } });
    });
});

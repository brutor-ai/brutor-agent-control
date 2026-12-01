/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Run details: the run's delegate basis deviations, and an outbound A2A action's basis. */

import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';

// The run's event timeline reads the session; this file is about something else.
vi.mock('../RunEventTimeline', () => ({ default: () => null }));
vi.mock('../RunEvidenceSection', () => ({ default: () => <div /> }));
vi.mock('../../compliance/RecordDialog', () => ({ default: () => <div /> }));

import RunDetailsDialog from '../RunDetailsDialog';
import type { RunSummary } from '../../../lib/aiSystemTypes';

const RUN = { id: 'run-1', root_task_id: 'run-1', via_system_ids: [], terminal_state: 'completed', finalized_by: 'client' } as unknown as RunSummary;

const A2A = {
    proxy_type: 'a2a',
    id: 'row-1',
    number: '3',
    delegate_system_name: 'Fraud Screener',
    outcome_id: 'screening_completed.clear',
    outcome_basis_conformance: 'capped',
    outcome_basis: {
        carrier: 'header',
        received_at: '2026-11-23T10:00:05Z',
        records: [{ kind: 'application', id_hmac: 'rid1:k1:0123456789abcdef0123', version: '7' }],
        as_of: '2026-11-23T10:00:00Z',
        ruleset: 'sanctions@2026.11',
        expires: '2026-11-23T10:30:00Z',
        expires_effective: '2026-11-23T10:15:00Z',
    },
    outcome_basis_clear: { records: [{ kind: 'application', id: 'A-1001', version: '7' }] },
    outcome_basis_erased: false,
};

async function open(detail: Record<string, unknown>) {
    const fetchRun = vi.fn().mockResolvedValue({ ...RUN, ...detail });
    render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
    await screen.findByTestId('run-details-group-when').catch(() => undefined);
}

describe('RunDetailsDialog delegate basis', () => {
    it('states the run’s deviations only when there are some', async () => {
        await open({ delegate_basis_deviation_count: 2 });
        expect(await screen.findByTestId('run-details-basis-deviations')).toHaveTextContent('Delegate basis deviations: 2');
    });

    it('says nothing at zero', async () => {
        await open({ delegate_basis_deviation_count: 0, actions: [] });
        await new Promise((r) => setTimeout(r, 20));
        expect(screen.queryByTestId('run-details-basis-deviations')).toBeNull();
        expect(screen.queryByTestId('run-details-delegate-outcomes')).toBeNull();
    });

    it('lists an outbound A2A action with the delegate’s outcome, the badge and the clear basis', async () => {
        await open({ actions: [A2A, { proxy_type: 'llm', id: 'row-2' }] });
        const section = await screen.findByTestId('run-details-delegate-outcomes');
        const row = within(section).getByTestId('delegate-outcome-row-1');
        expect(row).toHaveTextContent('Fraud Screener');
        expect(row).toHaveTextContent('screening_completed.clear');
        expect(within(row).getByTestId('delegate-outcome-badge-row-1')).toHaveTextContent('Basis ok · expiry capped');
        expect(row).toHaveTextContent('application · A-1001 · version 7');
        expect(within(section).queryByTestId('delegate-outcome-row-2')).toBeNull();
    });

    it('shows "record id erased" with kind and version after an erasure', async () => {
        await open({ actions: [{ ...A2A, outcome_basis_clear: null, outcome_basis_erased: true }] });
        const row = await screen.findByTestId('delegate-outcome-row-1');
        expect(row).toHaveTextContent('record id erased · application · version 7');
        expect(row.textContent).not.toContain('A-1001');
    });
});

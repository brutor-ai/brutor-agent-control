/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Served calls: the basis column and the sealed expandable basis. */

import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import ServedCallsTable from '../ServedCallsTable';
import type { ServedCall, ServedCallListResponse } from '../../../lib/aiSystemTypes';

function call(id: string, extra: Record<string, unknown> = {}): ServedCall {
    return {
        segment_id: id,
        run_id: `run-${id}-aaaaaaaaaaaaaaaa`,
        root_task_id: `run-${id}`,
        root_system_id: 'root',
        root_system_name: 'Root',
        caller_system_id: 'root',
        caller_system_name: 'Root',
        first_action_at: '2026-11-23T10:00:00Z',
        last_action_at: null,
        duration_ms: 10,
        action_count: 1,
        llm_call_count: 0,
        tool_call_count: 0,
        total_tokens: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: 0,
        models: [],
        outcome: 'answered',
        outcome_id: 'screening_completed.clear',
        outcome_conformance: 'declared',
        error_cause: null,
        a2a_task_state: null,
        agent_impl_name: null,
        agent_impl_version: null,
        guardrail_block_count: 0,
        policy_denial_count: 0,
        ...extra,
    };
}

function render1(calls: ServedCall[]) {
    const data: ServedCallListResponse = { calls, total: calls.length, limit: 25, offset: 0 };
    render(<ServedCallsTable data={data} offset={0} pageSize={25} onPage={() => undefined} />);
}

describe('ServedCallsTable basis', () => {
    it('has a Basis column, with the badge on a judged call and a dash on one without', () => {
        render1([
            call('a', {
                outcome_basis_conformance: 'missing',
                outcome_basis: { carrier: 'header', received_at: 't', missing: ['as_of'] },
            }),
            call('b'),
        ]);
        expect(screen.getByRole('columnheader', { name: 'Basis' })).toBeInTheDocument();
        expect(within(screen.getByTestId('served-call-a')).getByTestId('served-basis-badge-a')).toHaveTextContent('Basis missing');
        expect(within(screen.getByTestId('served-call-b')).queryByTestId('served-basis-badge-b')).toBeNull();
    });

    it('expands the basis in sealed form: kind, version and 12 hex digits, never a clear id', () => {
        render1([
            call('a', {
                outcome_basis_conformance: 'ok',
                outcome_basis: {
                    carrier: 'header',
                    received_at: 't',
                    records: [{ kind: 'application', id_hmac: 'rid1:k1:0123456789abcdef0123', version: '7' }],
                },
                outcome_basis_clear: { records: [{ kind: 'application', id: 'CLEAR-ID', version: '7' }] },
            }),
        ]);
        const row = screen.getByTestId('served-call-a');
        expect(row).toHaveTextContent('application · version 7 · 0123456789ab sealed id');
        expect(row.textContent).not.toContain('CLEAR-ID');
        expect(row.textContent).not.toContain('0123456789abcdef');
    });
});

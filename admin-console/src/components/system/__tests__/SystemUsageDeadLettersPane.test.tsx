/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Tests for SystemUsageDeadLettersPane.
 *
 *   - Lists the open dead letters with their refusal and the open count; the
 *     status filter reloads the list; an empty list says so.
 *   - Opening one shows the record as spooled and whether the ledger has it.
 *   - Re-inserting sends the reason and the parsed corrections, shows the
 *     outcome, and reloads the list. A refusal is shown as an outcome and the
 *     form stays.
 *   - Corrections that are not a JSON object, or a missing reason, are
 *     refused before anything is sent.
 *   - Without `system:operate` the re-insert button is disabled and says why.
 *   - The "no known tenant" filter is offered to the installation operator only.
 *   - More than one page: a pager reaches the rows past the first page, and a
 *     filter change goes back to the first page.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockHasPermission = vi.fn();
let mockUser: { is_installation_operator?: boolean } | null = null;
vi.mock('../../../hooks/useAuth', () => ({
    useAuth: () => ({ hasPermission: mockHasPermission, user: mockUser }),
}));

const mockList = vi.fn();
const mockGet = vi.fn();
const mockReinsert = vi.fn();
// One client for every render, as the session's memoised client is.
const mockClient = {
    listUsageDeadLetters: mockList,
    getUsageDeadLetter: mockGet,
    reinsertUsageDeadLetter: mockReinsert,
};
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({ gatewayClient: mockClient }),
}));

import SystemUsageDeadLettersPane from '../SystemUsageDeadLettersPane';
import type { UsageDeadLetterDetail, UsageDeadLetterSummary } from '../../../lib/systemOpsTypes';

const SUMMARY: UsageDeadLetterSummary = {
    id: 'udl-abc',
    tenant_id: 'default',
    request_id: 'req-1',
    resource_type: 'llm',
    resource_id: null,
    model_name: 'gpt-test',
    decodes: true,
    error: 'null value in column "resource_id"',
    attempts: 8,
    first_failed_at: '2026-11-20T10:00:00Z',
    recorded_at: '2026-11-21T10:00:00Z',
    resolution: null,
    resolved_at: null,
    resolved_by: null,
    last_reinsert_error: null,
    last_reinsert_at: null,
};

const DETAIL: UsageDeadLetterDetail = {
    ...SUMMARY,
    usage_row: { request_id: 'req-1', resource_id: null, prompt_tokens: 10 },
    resolved_row: null,
    in_ledger: false,
};

beforeEach(() => {
    vi.clearAllMocks();
    mockUser = { is_installation_operator: false };
    mockHasPermission.mockReturnValue(true);
    mockList.mockResolvedValue({ items: [SUMMARY], total: 1, open: 1 });
    mockGet.mockResolvedValue(DETAIL);
});

async function openRow() {
    render(<SystemUsageDeadLettersPane />);
    fireEvent.click(await screen.findByTestId('udl-row-udl-abc'));
    return screen.findByTestId('udl-detail');
}

describe('SystemUsageDeadLettersPane', () => {
    it('lists the open dead letters with their refusal and count', async () => {
        render(<SystemUsageDeadLettersPane />);
        expect(await screen.findByTestId('udl-row-udl-abc')).toHaveTextContent('resource_id');
        expect(screen.getByTestId('udl-open-count')).toHaveTextContent('1 open');
        expect(mockList).toHaveBeenCalledWith({ status: 'open', unattributed: false, limit: 50, offset: 0 });
    });

    it('reloads on the status filter and says when nothing is waiting', async () => {
        mockList.mockResolvedValue({ items: [], total: 0, open: 0 });
        render(<SystemUsageDeadLettersPane />);
        expect(await screen.findByTestId('udl-empty')).toHaveTextContent('every one the gateway took');
        fireEvent.change(screen.getByTestId('udl-status'), { target: { value: 'resolved' } });
        await waitFor(() => expect(mockList).toHaveBeenLastCalledWith({ status: 'resolved', unattributed: false, limit: 50, offset: 0 }));
    });

    it('shows the record as spooled and whether the ledger holds it', async () => {
        const detail = await openRow();
        expect(mockGet).toHaveBeenCalledWith('udl-abc');
        expect(screen.getByTestId('udl-row-json')).toHaveTextContent('"prompt_tokens": 10');
        expect(screen.getByTestId('udl-in-ledger')).toHaveTextContent('does not hold');
        expect(detail).toHaveTextContent('8 tries');
    });

    it('re-inserts with the reason and corrections and shows the outcome', async () => {
        mockReinsert.mockResolvedValue({
            outcome: 'reinserted',
            dead_letter: { ...DETAIL, resolution: 'reinserted', in_ledger: true, resolved_by: 'admin' },
        });
        await openRow();
        fireEvent.change(screen.getByTestId('udl-corrections'), { target: { value: '{"resource_id": "gpt-4o"}' } });
        fireEvent.change(screen.getByTestId('udl-reason'), { target: { value: 'restored from the proxy log' } });
        fireEvent.click(screen.getByTestId('udl-reinsert'));
        expect(await screen.findByTestId('udl-result')).toHaveTextContent('Re-inserted');
        expect(mockReinsert).toHaveBeenCalledWith('udl-abc', {
            reason: 'restored from the proxy log',
            corrections: { resource_id: 'gpt-4o' },
        });
        expect(screen.queryByTestId('udl-reinsert-form')).toBeNull();
        expect(mockList).toHaveBeenCalledTimes(2);
    });

    it('shows a refusal as an outcome and keeps the form', async () => {
        mockReinsert.mockResolvedValue({
            outcome: 'refused',
            error: 'null value in column "resource_id"',
            dead_letter: { ...DETAIL, last_reinsert_error: 'null value in column "resource_id"' },
        });
        await openRow();
        fireEvent.change(screen.getByTestId('udl-reason'), { target: { value: 'try again' } });
        fireEvent.click(screen.getByTestId('udl-reinsert'));
        expect(await screen.findByTestId('udl-result')).toHaveTextContent('refused the record again');
        expect(screen.getByTestId('udl-reinsert-form')).toBeInTheDocument();
    });

    it('refuses corrections that are not a JSON object, and a missing reason, before sending', async () => {
        await openRow();
        fireEvent.change(screen.getByTestId('udl-corrections'), { target: { value: '[1]' } });
        fireEvent.change(screen.getByTestId('udl-reason'), { target: { value: 'because' } });
        fireEvent.click(screen.getByTestId('udl-reinsert'));
        expect(await screen.findByTestId('udl-form-error')).toHaveTextContent('JSON object');
        fireEvent.change(screen.getByTestId('udl-corrections'), { target: { value: '{"x":' } });
        fireEvent.click(screen.getByTestId('udl-reinsert'));
        expect(await screen.findByTestId('udl-form-error')).toHaveTextContent('not valid JSON');
        fireEvent.change(screen.getByTestId('udl-corrections'), { target: { value: '' } });
        fireEvent.change(screen.getByTestId('udl-reason'), { target: { value: ' ' } });
        fireEvent.click(screen.getByTestId('udl-reinsert'));
        expect(await screen.findByTestId('udl-form-error')).toHaveTextContent('Say why');
        expect(mockReinsert).not.toHaveBeenCalled();
    });

    it('disables re-insert without system:operate and says why', async () => {
        mockHasPermission.mockImplementation((p: string) => p !== 'system:operate');
        await openRow();
        const button = screen.getByTestId('udl-reinsert');
        expect(button).toBeDisabled();
        expect(button).toHaveAttribute('title', 'Requires the system:operate permission');
    });

    it('offers the no-known-tenant filter to the installation operator only', async () => {
        render(<SystemUsageDeadLettersPane />);
        await screen.findByTestId('udl-row-udl-abc');
        expect(screen.queryByTestId('udl-unattributed')).toBeNull();
    });

    it('lists the records of no known tenant for the installation operator', async () => {
        mockUser = { is_installation_operator: true };
        render(<SystemUsageDeadLettersPane />);
        fireEvent.click(await screen.findByTestId('udl-unattributed'));
        await waitFor(() => expect(mockList).toHaveBeenLastCalledWith({ status: 'open', unattributed: true, limit: 50, offset: 0 }));
    });

    it('pages through more dead letters than one page holds', async () => {
        const row = (n: number): UsageDeadLetterSummary => ({ ...SUMMARY, id: `udl-${n}` });
        mockList.mockImplementation(({ offset = 0 }: { offset?: number }) =>
            Promise.resolve({
                items: Array.from({ length: Math.min(50, 120 - offset) }, (_, i) => row(offset + i)),
                total: 120,
                open: 120,
            }),
        );
        render(<SystemUsageDeadLettersPane />);
        await screen.findByTestId('udl-row-udl-0');
        expect(screen.queryByTestId('udl-row-udl-50')).toBeNull();
        expect(screen.getByTestId('udl-pager-page')).toHaveTextContent('Page 1 of 3');
        fireEvent.click(screen.getByTestId('udl-pager-next'));
        expect(await screen.findByTestId('udl-row-udl-50')).toBeInTheDocument();
        fireEvent.click(screen.getByTestId('udl-pager-next'));
        expect(await screen.findByTestId('udl-row-udl-119')).toBeInTheDocument();
        expect(mockList).toHaveBeenLastCalledWith({ status: 'open', unattributed: false, limit: 50, offset: 100 });
        fireEvent.change(screen.getByTestId('udl-status'), { target: { value: 'all' } });
        await waitFor(() => expect(mockList).toHaveBeenLastCalledWith({ status: 'all', unattributed: false, limit: 50, offset: 0 }));
    });
});

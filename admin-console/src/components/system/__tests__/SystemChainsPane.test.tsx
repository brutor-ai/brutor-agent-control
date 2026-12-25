/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Tests for SystemChainsPane — audit-chain verification.
 *
 * The pane's whole job is to report an integrity verdict honestly, so the
 * cases that matter are the ones where it must NOT say "fine":
 *
 *   - an unsigned chain reads as `unattested`, never as verified
 *   - a failed check reports that no check ran, and clears any prior verdict
 *   - `forged` (valid signature, untrusted key) is surfaced distinctly from
 *     `broken`, because it is deliberate rather than possibly corruption
 *   - a truncated scan says so, so a partial pass is not read as a whole-chain pass
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockListAuditChains = vi.fn();
const mockVerifyAuditChain = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        gatewayClient: {
            listAuditChains: mockListAuditChains,
            verifyAuditChain: mockVerifyAuditChain,
        },
    }),
}));

let mockUser: { is_installation_operator?: boolean } | null = null;
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ user: mockUser }) }));

import SystemChainsPane from '../SystemChainsPane';

const report = (over: Record<string, unknown> = {}) => ({
    chain_id: 'chain-a',
    verdict: 'unattested',
    rows_checked: 12,
    seq_start: 0,
    seq_end: 11,
    first_bad_seq: null,
    gaps: [],
    pruned_rows: 0,
    undeclared_gaps: [],
    checkpoints_checked: 0,
    checkpoints_valid: 0,
    checkpoints_untrusted: 0,
    truncated: false,
    ...over,
});

beforeEach(() => {
    vi.clearAllMocks();
    mockUser = { is_installation_operator: true };
    mockListAuditChains.mockResolvedValue({ chains: ['chain-a'], total: 1, limit: 50, offset: 0 });
});

describe('SystemChainsPane', () => {
    it('tells an administrator who does not operate the installation whose the chains are', () => {
        mockUser = { is_installation_operator: false };
        render(<SystemChainsPane />);
        expect(screen.getByTestId('system-chains-operator-only')).toHaveTextContent(/system administrator/);
        expect(mockListAuditChains).not.toHaveBeenCalled();
    });

    it('lists chains on mount', async () => {
        render(<SystemChainsPane />);
        expect(await screen.findByTestId('chain-chain-a')).toBeInTheDocument();
        expect(mockListAuditChains).toHaveBeenCalledTimes(1);
        expect(mockListAuditChains).toHaveBeenCalledWith(0, 50);
    });

    it('reaches the chains past the first page', async () => {
        // The server pages the list; a chain on page 2 must be one click away,
        // not out of sight behind the first page.
        const all = Array.from({ length: 60 }, (_, i) => `chain-${String(59 - i).padStart(2, '0')}`);
        mockListAuditChains.mockImplementation((offset: number, limit: number) =>
            Promise.resolve({ chains: all.slice(offset, offset + limit), total: all.length, limit, offset }),
        );
        render(<SystemChainsPane />);
        expect(await screen.findByTestId('chain-chain-59')).toBeInTheDocument();
        expect(screen.queryByTestId('chain-chain-00')).not.toBeInTheDocument();
        expect(screen.getByTestId('chains-page')).toHaveTextContent('Page 1 of 2');

        fireEvent.click(screen.getByTestId('chains-next'));

        expect(await screen.findByTestId('chain-chain-00')).toBeInTheDocument();
        expect(mockListAuditChains).toHaveBeenLastCalledWith(50, 50);
        expect(screen.getByTestId('chains-range')).toHaveTextContent('Showing 51–60 of 60 chains.');
    });

    it('reports an unsigned chain as unattested, not verified', async () => {
        // The honest verdict for a deployment with no signing key. Calling
        // this "verified" would assert integrity the evidence cannot support.
        mockVerifyAuditChain.mockResolvedValue(report());
        render(<SystemChainsPane />);

        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        expect(await screen.findByText('Unattested')).toBeInTheDocument();
        expect(screen.queryByText('Verified')).not.toBeInTheDocument();
    });

    it('reports a chain whose missing rows were all declared pruned, with the figures', async () => {
        // Retention removed the older rows and declared each removal: not a
        // failure, and not "verified" either. The pane says which.
        mockVerifyAuditChain.mockResolvedValue(
            report({ verdict: 'pruned', seq_start: 40, seq_end: 51, gaps: [[0, 40]], pruned_rows: 39, undeclared_gaps: [] }),
        );
        render(<SystemChainsPane />);
        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        const chain = await screen.findByTestId('chain-chain-a');
        expect(await screen.findByText('Pruned by retention')).toBeInTheDocument();
        expect(chain).toHaveTextContent('every missing row was removed by the retention sweep or an erasure');
        expect(chain).toHaveTextContent('pruned rows39');
        expect(screen.queryByText('Verified')).not.toBeInTheDocument();
    });

    it('names the gaps nothing declared beside the declared ones', async () => {
        mockVerifyAuditChain.mockResolvedValue(
            report({ verdict: 'gap', gaps: [[0, 40], [44, 47]], pruned_rows: 39, undeclared_gaps: [[44, 47]] }),
        );
        render(<SystemChainsPane />);
        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));
        const chain = await screen.findByTestId('chain-chain-a');
        expect(await screen.findByText('Rows deleted')).toBeInTheDocument();
        expect(chain).toHaveTextContent('deleted44→47');
    });

    it('shows a verdict it has no words for, rather than nothing', async () => {
        mockVerifyAuditChain.mockResolvedValue(report({ verdict: 'something_new' }));
        render(<SystemChainsPane />);
        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));
        expect(await screen.findByText('Verdict: something_new')).toBeInTheDocument();
    });

    it('distinguishes a forged attestation from a tampered row', async () => {
        // A valid signature from a key we never trusted is deliberate, and
        // must not be reported with the same words as a hash mismatch.
        mockVerifyAuditChain.mockResolvedValue(
            report({ verdict: 'forged', checkpoints_checked: 1, checkpoints_untrusted: 1 }),
        );
        render(<SystemChainsPane />);

        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        expect(await screen.findByText('Forged attestation')).toBeInTheDocument();
        expect(screen.getByText('untrusted keys')).toBeInTheDocument();
        expect(screen.queryByText('Tampered')).not.toBeInTheDocument();
    });

    it('names the first bad row when a chain is broken', async () => {
        mockVerifyAuditChain.mockResolvedValue(
            report({ verdict: 'broken', first_bad_seq: 7 }),
        );
        render(<SystemChainsPane />);

        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        expect(await screen.findByText('Tampered')).toBeInTheDocument();
        expect(screen.getByText('#7')).toBeInTheDocument();
    });

    it('a failed check reports that no check ran, rather than staying silent', async () => {
        mockVerifyAuditChain.mockRejectedValue(new Error('proxy unreachable'));
        render(<SystemChainsPane />);

        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        expect(
            await screen.findByText(/Verification could not run: proxy unreachable/),
        ).toBeInTheDocument();
    });

    it('clears a previous verdict when a later check fails', async () => {
        // Leaving the old verdict on screen would let a stale "verified"
        // stand in for a check that did not happen.
        mockVerifyAuditChain.mockResolvedValueOnce(report({ verdict: 'verified' }));
        render(<SystemChainsPane />);

        const btn = await screen.findByRole('button', { name: /verify/i });
        fireEvent.click(btn);
        expect(await screen.findByText('Verified')).toBeInTheDocument();

        mockVerifyAuditChain.mockRejectedValueOnce(new Error('gone'));
        fireEvent.click(btn);

        await waitFor(() =>
            expect(screen.queryByText('Verified')).not.toBeInTheDocument(),
        );
        expect(screen.getByText(/Verification could not run/)).toBeInTheDocument();
    });

    it('says when a scan was truncated', async () => {
        mockVerifyAuditChain.mockResolvedValue(report({ truncated: true }));
        render(<SystemChainsPane />);

        fireEvent.click(await screen.findByRole('button', { name: /verify/i }));

        expect(
            await screen.findByText(/describes the range examined, not the whole chain/),
        ).toBeInTheDocument();
    });

    it('surfaces a listing failure without implying anything about integrity', async () => {
        mockListAuditChains.mockRejectedValue(new Error('boom'));
        render(<SystemChainsPane />);

        expect(await screen.findByText(/Could not list chains: boom/)).toBeInTheDocument();
        expect(
            screen.getByText(/says nothing about the integrity of the records/),
        ).toBeInTheDocument();
    });

    // The four ways a chain can be missing evidence read differently: a
    // deletion nobody declared, a row the writer declared it could not write,
    // a call the gateway recorded as interrupted, and a retention prune.
    it.each([
        [
            'rows deleted (undeclared)',
            { verdict: 'gap', gaps: [[3, 5]], undeclared_gaps: [[3, 5]], unwritten_gaps: [] },
            'Rows deleted',
        ],
        [
            'declared unwritten',
            {
                verdict: 'gap',
                gaps: [[3, 5]],
                undeclared_gaps: [],
                unwritten_gaps: [[3, 5]],
                unwritten_rows: 1,
            },
            'Declared unwritten',
        ],
        [
            'interrupted calls',
            { verdict: 'unattested', interrupted_rows: 2 },
            'Interrupted calls',
        ],
        ['pruned by retention', { verdict: 'pruned', gaps: [[3, 5]], pruned_rows: 1 }, 'Pruned by retention'],
    ])('labels %s distinctly', async (_name, over, label) => {
        mockVerifyAuditChain.mockResolvedValue(report(over));
        render(<SystemChainsPane />);
        fireEvent.click(await screen.findByText('Verify'));
        expect(await screen.findByText(label)).toBeInTheDocument();
        const others = ['Rows deleted', 'Declared unwritten', 'Interrupted calls', 'Pruned by retention'].filter(
            other => other !== label,
        );
        for (const other of others) {
            expect(screen.queryByText(other)).not.toBeInTheDocument();
        }
    });

    it('a deletion outranks a declared unwritten row when a chain has both', async () => {
        mockVerifyAuditChain.mockResolvedValue(
            report({
                verdict: 'gap',
                gaps: [[1, 3], [5, 7]],
                undeclared_gaps: [[1, 3]],
                unwritten_gaps: [[5, 7]],
                unwritten_rows: 1,
            }),
        );
        render(<SystemChainsPane />);
        fireEvent.click(await screen.findByText('Verify'));
        expect(await screen.findByText('Rows deleted')).toBeInTheDocument();
        expect(screen.getByText(/declared unwritten/i, { selector: 'span' })).toBeInTheDocument();
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Inspect a run handle: what support sees of a pasted handle. A valid one
 * shows the run and the principal; one that does not decrypt shows only the
 * check it failed; an expired one still reads, and says the gateway no
 * longer takes it.
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

import RunHandleInspector from '../RunHandleInspector';
import type { HandleInspection } from '../../../lib/runContinuity';

const VALID: HandleInspection = {
    valid: true,
    result: 'valid',
    kid: 'k3',
    keyState: 'decrypt_only',
    rootTaskId: '01JDROOT',
    delegationDepth: 1,
    principalRef: 'agent:a1',
    aiSystemId: 'sys-1',
    openedBy: 'api',
    issuedAt: '2026-11-20T12:00:00Z',
    expiresAt: '2026-11-21T12:00:00Z',
    expired: false,
};

function open(inspect: (handle: string) => Promise<HandleInspection>, onOpenRun?: (root: string) => void) {
    render(<RunHandleInspector inspect={inspect} onOpenRun={onOpenRun} />);
    fireEvent.click(screen.getByTestId('run-handle-inspector-toggle'));
}

describe('RunHandleInspector', () => {
    it('is folded until asked for, and says an inspection is audited', () => {
        render(<RunHandleInspector inspect={vi.fn()} />);
        expect(screen.queryByTestId('run-handle-input')).toBeNull();
        fireEvent.click(screen.getByTestId('run-handle-inspector-toggle'));
        expect(screen.getByTestId('run-handle-inspector')).toHaveTextContent('recorded in the admin audit');
        expect(screen.getByTestId('run-handle-inspect')).toBeDisabled();
    });

    it('inspects the trimmed handle and shows the run and the principal it holds', async () => {
        const inspect = vi.fn().mockResolvedValue(VALID);
        const onOpenRun = vi.fn();
        open(inspect, onOpenRun);
        fireEvent.change(screen.getByTestId('run-handle-input'), { target: { value: '  brr_v1.k3.abc \n' } });
        fireEvent.click(screen.getByTestId('run-handle-inspect'));
        await waitFor(() => expect(inspect).toHaveBeenCalledWith('brr_v1.k3.abc'));
        expect(await screen.findByTestId('run-handle-root')).toHaveTextContent('01JDROOT');
        expect(screen.getByTestId('run-handle-principal')).toHaveTextContent('agent:a1');
        expect(screen.getByTestId('run-handle-opened-by')).toHaveTextContent('the run API');
        expect(screen.getByTestId('run-handle-valid')).toHaveTextContent('reads handles only');
        expect(screen.queryByTestId('run-handle-expired')).toBeNull();
        fireEvent.click(screen.getByTestId('run-handle-open-run'));
        expect(onOpenRun).toHaveBeenCalledWith('01JDROOT');
    });

    it('reads an expired handle, and says the gateway no longer takes it', async () => {
        open(vi.fn().mockResolvedValue({ ...VALID, result: 'expired', expired: true }));
        fireEvent.change(screen.getByTestId('run-handle-input'), { target: { value: 'brr_v1.k3.abc' } });
        fireEvent.click(screen.getByTestId('run-handle-inspect'));
        expect(await screen.findByTestId('run-handle-expired')).toHaveTextContent('starts a new run');
        expect(screen.getByTestId('run-handle-root')).toHaveTextContent('01JDROOT');
    });

    it('shows only the failed check of a handle that does not decrypt', async () => {
        open(vi.fn().mockResolvedValue({ valid: false, result: 'sig_failed', failedStep: 3, kid: 'k9' }));
        fireEvent.change(screen.getByTestId('run-handle-input'), { target: { value: 'brr_v1.k9.tampered' } });
        fireEvent.click(screen.getByTestId('run-handle-inspect'));
        const invalid = await screen.findByTestId('run-handle-invalid');
        expect(invalid).toHaveTextContent('another tenant');
        expect(invalid).toHaveTextContent('k9');
        expect(screen.queryByTestId('run-handle-root')).toBeNull();
        expect(screen.queryByTestId('run-handle-principal')).toBeNull();
    });

    it('refuses text longer than any handle, without asking the Control Plane', () => {
        const inspect = vi.fn();
        open(inspect);
        fireEvent.change(screen.getByTestId('run-handle-input'), { target: { value: `brr_v1.k.${'a'.repeat(2048)}` } });
        expect(screen.getByTestId('run-handle-too-long')).toHaveTextContent('at most 2048 bytes');
        expect(screen.getByTestId('run-handle-inspect')).toBeDisabled();
    });

    it('says why an inspection failed', async () => {
        open(vi.fn().mockRejectedValue(Object.assign(new Error('403'), { details: { detail: 'Not allowed to inspect run handles' } })));
        fireEvent.change(screen.getByTestId('run-handle-input'), { target: { value: 'brr_v1.k3.abc' } });
        fireEvent.click(screen.getByTestId('run-handle-inspect'));
        expect(await screen.findByTestId('run-handle-error')).toHaveTextContent('Not allowed to inspect run handles');
    });
});

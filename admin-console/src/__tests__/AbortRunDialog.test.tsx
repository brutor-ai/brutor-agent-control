/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The abort confirm dialog.
 *
 * Two properties it must hold, both of which are about honesty rather than
 * mechanics: an operator cannot stop a run without saying why, and the
 * dialog states what abort actually does rather than implying a hard kill.
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';

import AbortRunDialog from '../components/ai-systems/AbortRunDialog';

const base = {
    rootTaskId: '01JRUN000000000000000001',
    aiSystemName: 'Claims Triage Agent',
    onConfirm: vi.fn(),
    onCancel: vi.fn(),
};

describe('AbortRunDialog', () => {
    it('cannot be confirmed without a reason', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        expect(screen.getByTestId('abort-confirm')).toBeDisabled();
    });

    it('treats whitespace as no reason at all', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        fireEvent.change(screen.getByTestId('abort-reason'), { target: { value: '   ' } });
        expect(screen.getByTestId('abort-confirm')).toBeDisabled();
    });

    it('submits the trimmed reason', async () => {
        const onConfirm = vi.fn().mockResolvedValue(undefined);
        render(<AbortRunDialog {...base} onConfirm={onConfirm} />);
        fireEvent.change(screen.getByTestId('abort-reason'), {
            target: { value: '  looping since 14:02  ' },
        });
        fireEvent.click(screen.getByTestId('abort-confirm'));
        await waitFor(() => expect(onConfirm).toHaveBeenCalledWith('looping since 14:02', { holdPrincipal: false }));
    });

    it('does not hold the run\'s principal unless the operator asks', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        expect(screen.getByTestId('abort-hold-principal')).not.toBeChecked();
        expect(screen.getByTestId('abort-confirm')).toHaveTextContent(/^Stop run$/);
    });

    it('explains what holding the principal does before it is chosen', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        const note = screen.getByTestId('abort-hold-principal-note');
        expect(note).toHaveTextContent('side-effecting action');
        expect(note).toHaveTextContent('all its runs');
        expect(note).toHaveTextContent('until a person restores it');
        expect(note).toHaveTextContent('model calls included, still work');
    });

    it('holds the principal when asked, and says the stop reaches beyond this run', async () => {
        const onConfirm = vi.fn().mockResolvedValue(undefined);
        render(<AbortRunDialog {...base} onConfirm={onConfirm} />);
        fireEvent.click(screen.getByTestId('abort-hold-principal'));
        expect(screen.getByTestId('abort-scope-note')).toHaveTextContent('every run');
        expect(screen.getByTestId('abort-scope-note')).not.toHaveTextContent('only this run');
        expect(screen.getByTestId('abort-confirm')).toHaveTextContent('Stop run and hold principal');
        fireEvent.change(screen.getByTestId('abort-reason'), { target: { value: 'exfiltrating records' } });
        fireEvent.click(screen.getByTestId('abort-confirm'));
        await waitFor(() => expect(onConfirm).toHaveBeenCalledWith('exfiltrating records', { holdPrincipal: true }));
    });

    it('says in words when the run has no principal to hold', async () => {
        const refusal = Object.assign(new Error('422'), {
            details: { detail: { code: 'hold_principal_unavailable', message: "This run's caller has no principal that can be held" } },
        });
        render(<AbortRunDialog {...base} onConfirm={vi.fn().mockRejectedValue(refusal)} />);
        fireEvent.click(screen.getByTestId('abort-hold-principal'));
        fireEvent.change(screen.getByTestId('abort-reason'), { target: { value: 'x' } });
        fireEvent.click(screen.getByTestId('abort-confirm'));
        expect(await screen.findByTestId('abort-error')).toHaveTextContent('no principal that can be held');
        expect(screen.getByTestId('abort-run-dialog')).toBeInTheDocument();
    });

    it('states that abort stops the NEXT action, not the current one', () => {
        // Overclaiming a hard kill is exactly what external validation
        // catches, and the honest version is still the control operators want.
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        const note = screen.getByTestId('abort-limit-note');
        expect(note).toHaveTextContent('next');
        expect(note).toHaveTextContent('already in flight completes');
        expect(note).toHaveTextContent('does not undo');
    });

    it('says the blast radius is one run', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        expect(screen.getByTestId('abort-scope-note')).toHaveTextContent(
            'only this run',
        );
    });

    it('names the run being stopped', () => {
        render(<AbortRunDialog {...base} onConfirm={vi.fn()} />);
        expect(screen.getByText(base.rootTaskId)).toBeInTheDocument();
        expect(screen.getByText(/Claims Triage Agent/)).toBeInTheDocument();
    });

    it('surfaces a failure instead of pretending the run stopped', async () => {
        const onConfirm = vi.fn().mockRejectedValue(new Error('run already finished'));
        render(<AbortRunDialog {...base} onConfirm={onConfirm} />);
        fireEvent.change(screen.getByTestId('abort-reason'), { target: { value: 'x' } });
        fireEvent.click(screen.getByTestId('abort-confirm'));
        expect(await screen.findByTestId('abort-error')).toHaveTextContent(
            'run already finished',
        );
        // And stays open so the operator can retry or cancel.
        expect(screen.getByTestId('abort-run-dialog')).toBeInTheDocument();
    });

    it('cancels without calling confirm', () => {
        const onCancel = vi.fn();
        const onConfirm = vi.fn();
        render(<AbortRunDialog {...base} onConfirm={onConfirm} onCancel={onCancel} />);
        fireEvent.click(screen.getByLabelText('Cancel'));
        expect(onCancel).toHaveBeenCalled();
        expect(onConfirm).not.toHaveBeenCalled();
    });
});

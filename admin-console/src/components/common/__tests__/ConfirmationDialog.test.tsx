/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Tests for `components/common/ConfirmationDialog.tsx`.
 *
 * This is the last gate in front of every destructive action in the
 * console (delete a server, revoke a credential, retire a key), so
 * the contract that matters is: the promise returned by `confirm()`
 * resolves EXACTLY ONCE, with `true` only when the user pressed the
 * confirm button. Anything else — Escape, the X, the cancel button,
 * clicking away — must resolve `false`, because a promise that never
 * settles leaves the caller's `await` hanging forever and the action
 * silently un-run.
 *
 * The keyboard shortcuts are pinned too: Escape cancels; Enter confirms a
 * warning or info dialog but never a danger one (a danger dialog opens
 * with Cancel focused); and both are inert while the dialog is in its
 * loading state so a double-tap can't fire the action twice.
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

import ConfirmationDialog, {
    ConfirmationProvider,
    useConfirm,
    type ConfirmationOptions,
} from '../ConfirmationDialog';

/** Test harness: a button that opens a confirm and records the answer. */
function Harness({
    opts,
    onAnswer,
}: {
    opts: ConfirmationOptions;
    onAnswer: (v: boolean) => void;
}) {
    const confirm = useConfirm();
    return (
        <button
            onClick={() => {
                void confirm(opts).then(onAnswer);
            }}
        >
            open
        </button>
    );
}

const renderHarness = (
    opts: ConfirmationOptions = { title: 'Delete key?', message: 'This cannot be undone.' }
) => {
    const onAnswer = vi.fn();
    render(
        <ConfirmationProvider>
            <Harness opts={opts} onAnswer={onAnswer} />
        </ConfirmationProvider>
    );
    fireEvent.click(screen.getByText('open'));
    return onAnswer;
};

describe('useConfirm', () => {
    it('throws a useful error outside the provider', () => {
        const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
        expect(() =>
            render(<Harness opts={{ title: 't', message: 'm' }} onAnswer={() => {}} />)
        ).toThrow(/must be used within <ConfirmationProvider>/);
        spy.mockRestore();
    });

    it('renders nothing until a confirm is requested', () => {
        render(
            <ConfirmationProvider>
                <Harness opts={{ title: 'X', message: 'Y' }} onAnswer={() => {}} />
            </ConfirmationProvider>
        );
        expect(screen.queryByText('X')).toBeNull();
    });

    it('resolves true when the user confirms, and closes the dialog', async () => {
        const onAnswer = renderHarness();
        expect(await screen.findByText('Delete key?')).toBeInTheDocument();

        fireEvent.click(screen.getByText('Delete'));

        await waitFor(() => {
            expect(onAnswer).toHaveBeenCalledWith(true);
        });
        expect(screen.queryByText('Delete key?')).toBeNull();
    });

    it('resolves false when the user cancels', async () => {
        const onAnswer = renderHarness();
        fireEvent.click(await screen.findByText('Cancel'));

        await waitFor(() => {
            expect(onAnswer).toHaveBeenCalledWith(false);
        });
        expect(screen.queryByText('Delete key?')).toBeNull();
    });

    it('resolves false when the user dismisses with the X', async () => {
        const onAnswer = renderHarness();
        fireEvent.click(await screen.findByLabelText('Close'));

        await waitFor(() => {
            expect(onAnswer).toHaveBeenCalledWith(false);
        });
    });

    it('confirms a warning on Enter and cancels on Escape', async () => {
        const onAnswer = renderHarness({ title: 'Delete key?', message: 'm', variant: 'warning' });
        await screen.findByText('Delete key?');
        fireEvent.keyDown(window, { key: 'Enter' });
        await waitFor(() => {
            expect(onAnswer).toHaveBeenCalledWith(true);
        });

        fireEvent.click(screen.getByText('open'));
        await screen.findByText('Delete key?');
        fireEvent.keyDown(window, { key: 'Escape' });
        await waitFor(() => {
            expect(onAnswer).toHaveBeenLastCalledWith(false);
        });
    });

    it('ignores unrelated keys', async () => {
        const onAnswer = renderHarness();
        await screen.findByText('Delete key?');
        fireEvent.keyDown(window, { key: 'a' });
        expect(onAnswer).not.toHaveBeenCalled();
        expect(screen.getByText('Delete key?')).toBeInTheDocument();
    });

    it('resolves each confirm exactly once', async () => {
        const onAnswer = renderHarness();
        fireEvent.click(await screen.findByText('Delete'));
        await waitFor(() => {
            expect(onAnswer).toHaveBeenCalledTimes(1);
        });

        // A second Enter with no dialog open must not re-resolve.
        fireEvent.keyDown(window, { key: 'Enter' });
        expect(onAnswer).toHaveBeenCalledTimes(1);
    });

    it('uses the caller-supplied labels', async () => {
        renderHarness({
            title: 'Cancel batch job?',
            message: 'Pending requests are dropped.',
            confirmLabel: 'Cancel job',
            cancelLabel: 'Keep running',
            variant: 'warning',
        });
        expect(await screen.findByText('Cancel job')).toBeInTheDocument();
        expect(screen.getByText('Keep running')).toBeInTheDocument();
    });
});

describe('ConfirmationDialog — standalone', () => {
    const renderDialog = (props: Partial<React.ComponentProps<typeof ConfirmationDialog>> = {}) => {
        const onCancel = vi.fn();
        const onConfirm = vi.fn();
        const view = render(
            <ConfirmationDialog
                title="Delete server?"
                message="Removes the connection."
                onCancel={onCancel}
                onConfirm={onConfirm}
                {...props}
            />
        );
        return { onCancel, onConfirm, unmount: view.unmount };
    };

    it('defaults to the danger variant, whose confirm label is Delete', () => {
        renderDialog();
        const confirmBtn = screen.getByText('Delete');
        expect(confirmBtn.className).toContain('bg-red-600');
    });

    it('uses Continue for the warning variant and OK for info', () => {
        const { unmount } = renderDialog({ variant: 'warning' });
        expect(screen.getByText('Continue').className).toContain('bg-amber-600');
        unmount();

        renderDialog({ variant: 'info' });
        expect(screen.getByText('OK').className).toContain('bg-primary-500');
    });

    it('renders an optional note block only when given one', () => {
        const { unmount } = renderDialog();
        expect(screen.queryByText('Heads up')).toBeNull();
        unmount();

        renderDialog({ note: 'Heads up' });
        expect(screen.getByText('Heads up')).toBeInTheDocument();
    });

    it('disables every control and ignores keys while loading', () => {
        const { onCancel, onConfirm } = renderDialog({ loading: true });

        expect(screen.getByText('Cancel')).toBeDisabled();
        expect(screen.getByLabelText('Close')).toBeDisabled();
        expect(screen.getByText('Delete').closest('button')).toBeDisabled();

        fireEvent.keyDown(window, { key: 'Enter' });
        fireEvent.keyDown(window, { key: 'Escape' });
        expect(onConfirm).not.toHaveBeenCalled();
        expect(onCancel).not.toHaveBeenCalled();
    });

    it('stops listening for keys once unmounted', () => {
        const { onConfirm, unmount } = renderDialog({ variant: 'info' });
        fireEvent.keyDown(window, { key: 'Enter' });
        expect(onConfirm).toHaveBeenCalledTimes(1);
        unmount();
        fireEvent.keyDown(window, { key: 'Enter' });
        expect(onConfirm).toHaveBeenCalledTimes(1);
    });

    it('accepts rich message content, not just a string', () => {
        renderDialog({ message: <em>careful now</em> });
        expect(screen.getByText('careful now')).toBeInTheDocument();
    });
});

describe('ConfirmationDialog: a modal dialog, and Enter never deletes', () => {
    const renderDialog = (props: Partial<React.ComponentProps<typeof ConfirmationDialog>> = {}) => {
        const onCancel = vi.fn();
        const onConfirm = vi.fn();
        const view = render(
            <ConfirmationDialog
                title="Delete server?"
                message="Removes the connection."
                onCancel={onCancel}
                onConfirm={onConfirm}
                {...props}
            />
        );
        return { onCancel, onConfirm, unmount: view.unmount };
    };

    it('is a modal dialog named by its title and described by its message', () => {
        renderDialog({ note: 'Cannot be undone.' });
        const dialog = screen.getByRole('dialog', { name: 'Delete server?' });
        expect(dialog).toHaveAttribute('aria-modal', 'true');
        expect(dialog).toHaveAccessibleDescription(/Removes the connection\./);
    });

    it('two dialogs at once each name their own title', () => {
        render(
            <>
                <ConfirmationDialog title="First" message="a" onCancel={() => {}} onConfirm={() => {}} />
                <ConfirmationDialog title="Second" message="b" onCancel={() => {}} onConfirm={() => {}} />
            </>
        );
        expect(screen.getByRole('dialog', { name: 'First' })).toBeInTheDocument();
        expect(screen.getByRole('dialog', { name: 'Second' })).toBeInTheDocument();
    });

    it('a danger dialog opens with Cancel focused, and Enter does not confirm it', () => {
        const { onConfirm, onCancel } = renderDialog();
        expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
        fireEvent.keyDown(window, { key: 'Enter' });
        fireEvent.keyDown(document.body, { key: 'Enter' });
        expect(onConfirm).not.toHaveBeenCalled();
        expect(onCancel).not.toHaveBeenCalled();
    });

    it('Escape still cancels a danger dialog', () => {
        const { onCancel, onConfirm } = renderDialog();
        fireEvent.keyDown(window, { key: 'Escape' });
        expect(onCancel).toHaveBeenCalledTimes(1);
        expect(onConfirm).not.toHaveBeenCalled();
    });

    it('a danger dialog confirms only by its own button', () => {
        const { onConfirm } = renderDialog();
        fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
        expect(onConfirm).toHaveBeenCalledTimes(1);
    });

    it.each(['warning', 'info'] as const)('a %s dialog opens with its confirm button focused, and Enter confirms', (variant) => {
        const { onConfirm } = renderDialog({ variant });
        const confirmBtn = screen.getByRole('button', { name: variant === 'warning' ? 'Continue' : 'OK' });
        expect(confirmBtn).toHaveFocus();
        fireEvent.keyDown(window, { key: 'Enter' });
        expect(onConfirm).toHaveBeenCalledTimes(1);
    });

    it('Enter on a focused Cancel button never also confirms', () => {
        const { onConfirm } = renderDialog({ variant: 'warning' });
        const cancel = screen.getByRole('button', { name: 'Cancel' });
        cancel.focus();
        fireEvent.keyDown(cancel, { key: 'Enter' });
        expect(onConfirm).not.toHaveBeenCalled();
    });

    it('keeps Tab inside the dialog', () => {
        renderDialog();
        const close = screen.getByRole('button', { name: 'Close' });
        const confirmBtn = screen.getByRole('button', { name: 'Delete' });
        confirmBtn.focus();
        fireEvent.keyDown(confirmBtn, { key: 'Tab' });
        expect(close).toHaveFocus();
        fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
        expect(confirmBtn).toHaveFocus();
    });

    it('gives focus back to what had it when the dialog closes', () => {
        render(<button>opener</button>);
        const opener = screen.getByRole('button', { name: 'opener' });
        opener.focus();
        const { unmount } = renderDialog();
        expect(opener).not.toHaveFocus();
        unmount();
        expect(opener).toHaveFocus();
    });
});

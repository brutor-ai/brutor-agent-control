/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The dialog the trust bundle and denial actions open in: labelled by its
 * title, modal, focus moved into it and kept there (Tab and Shift+Tab wrap),
 * Escape closes it unless it is busy, and focus returns to what opened it.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';

import AccessibleDialog from '../AccessibleDialog';

afterEach(cleanup);

function Harness({ busy = false, onClose = vi.fn() }: { busy?: boolean; onClose?: () => void }) {
    const [open, setOpen] = useState(false);
    return (
        <>
            <button onClick={() => setOpen(true)}>opener</button>
            {open && (
                <AccessibleDialog
                    title="Distrust now"
                    description="Every agent is refused."
                    busy={busy}
                    onClose={() => {
                        onClose();
                        setOpen(false);
                    }}
                    testId="dlg"
                    footer={<button>last</button>}
                >
                    <input aria-label="first" />
                </AccessibleDialog>
            )}
        </>
    );
}

describe('AccessibleDialog', () => {
    it('is a labelled, described modal dialog with focus inside it', () => {
        render(<Harness />);
        fireEvent.click(screen.getByText('opener'));
        const dialog = screen.getByRole('dialog', { name: 'Distrust now' });
        expect(dialog).toHaveAttribute('aria-modal', 'true');
        expect(dialog).toHaveAccessibleDescription('Every agent is refused.');
        expect(dialog.contains(document.activeElement)).toBe(true);
    });

    it('keeps Tab and Shift+Tab inside the dialog', () => {
        render(<Harness />);
        fireEvent.click(screen.getByText('opener'));
        const dialog = screen.getByRole('dialog');
        screen.getByText('last').focus();
        fireEvent.keyDown(dialog, { key: 'Tab' });
        expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close' }));
        fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true });
        expect(document.activeElement).toBe(screen.getByText('last'));
    });

    it('closes on Escape and gives focus back to what opened it', () => {
        const onClose = vi.fn();
        render(<Harness onClose={onClose} />);
        const opener = screen.getByText('opener');
        opener.focus();
        fireEvent.click(opener);
        fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
        expect(onClose).toHaveBeenCalled();
        expect(screen.queryByRole('dialog')).toBeNull();
        expect(document.activeElement).toBe(opener);
    });

    it('does not close on Escape while busy', () => {
        const onClose = vi.fn();
        render(<Harness busy onClose={onClose} />);
        fireEvent.click(screen.getByText('opener'));
        fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
        expect(onClose).not.toHaveBeenCalled();
    });
});

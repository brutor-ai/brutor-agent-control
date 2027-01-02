/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** A message of success lets the click through to what lies under it; it can still be closed. */

import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { ToastProvider, useToast, type ToastType } from '../Toast';

const Says = ({ type }: { type: ToastType }) => {
    const toast = useToast();
    return <button onClick={() => { toast[type]('Saved'); }}>Say it</button>;
};

describe('a message', () => {
    it.each<[ToastType, boolean]>([['success', false], ['info', false], ['warning', true], ['error', true]])('of %s takes the pointer: %s', (type, takes) => {
        render(<ToastProvider><Says type={type} /></ToastProvider>);
        fireEvent.click(screen.getByRole('button', { name: 'Say it' }));
        const close = screen.getByRole('button', { name: 'Close message' });
        expect(close).toHaveClass('pointer-events-auto');
        const box = close.parentElement?.parentElement as HTMLElement;
        expect(box.classList.contains('pointer-events-auto')).toBe(takes);
        // In the middle of the window, not over the buttons at the right of a page's head.
        expect(box.parentElement).toHaveClass('items-center', 'pointer-events-none');
        fireEvent.click(close);
        expect(screen.queryByText('Saved')).toBeNull();
    });
});

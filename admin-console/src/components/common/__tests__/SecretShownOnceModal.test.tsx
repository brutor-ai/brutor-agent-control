/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The one dialog that shows a secret once (a new API key, an integration
 * credential's secret; the rotation dialog uses its body): the warning, the
 * secret with a copy button, what else to say, and Done. It writes nothing
 * to browser storage.
 */

import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import SecretShownOnceModal, { SecretShownOnce } from '../SecretShownOnceModal';

let writeText: ReturnType<typeof vi.fn>;
let setItem: MockInstance<Storage['setItem']>;

beforeEach(() => {
    writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    setItem = vi.spyOn(Storage.prototype, 'setItem');
});
afterEach(() => setItem.mockRestore());

describe('SecretShownOnceModal', () => {
    it('shows the secret once with the warning, copies it, and closes on Done', () => {
        const onClose = vi.fn();
        render(
            <SecretShownOnceModal title="API key created" subtitle="dev key" label="Your API key" secret="bk_secret" testId="s" onClose={onClose}>
                <p>prefix bk_</p>
            </SecretShownOnceModal>,
        );
        expect(screen.getByRole('dialog', { name: 'API key created' })).toHaveTextContent('dev key');
        expect(screen.getByRole('alert')).toHaveTextContent('only time it is shown');
        expect(screen.getByTestId('s')).toHaveTextContent('bk_secret');
        expect(screen.getByText('prefix bk_')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
        expect(writeText).toHaveBeenCalledWith('bk_secret');
        expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Done' }));
        fireEvent.click(screen.getByRole('button', { name: 'Close' }));
        expect(onClose).toHaveBeenCalledTimes(2);
        expect(setItem).not.toHaveBeenCalled();
    });

    it('takes the warning a caller gives', () => {
        render(<SecretShownOnce secret="x" label="The new key" warning="Copy it before the overlap ends." />);
        expect(screen.getByRole('alert')).toHaveTextContent('Copy it before the overlap ends.');
    });
});

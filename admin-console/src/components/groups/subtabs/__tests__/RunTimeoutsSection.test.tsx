/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ set: vi.fn() }));
const auth = vi.hoisted(() => ({ gatewayClient: { setAISystemRunTimeouts: (...a: unknown[]): unknown => mocks.set(...a) } }));
vi.mock('../../../../hooks/useAuth', () => ({ useAuth: () => auth }));

import RunTimeoutsSection from '../RunTimeoutsSection';

describe('RunTimeoutsSection', () => {
    beforeEach(() => mocks.set.mockReset().mockResolvedValue(undefined));

    it('states both defaults', () => {
        render(<RunTimeoutsSection groupId="g" idleSeconds={null} a2aPendingSeconds={null} onSaved={vi.fn()} />);
        expect(screen.getByTestId('idle-default')).toHaveTextContent('24 hours');
        expect(screen.getByTestId('a2a-pending-default')).toHaveTextContent('1 hour');
    });

    it('saves the A2A pending timeout in seconds', async () => {
        const onSaved = vi.fn();
        render(<RunTimeoutsSection groupId="g" idleSeconds={null} a2aPendingSeconds={null} onSaved={onSaved} />);
        fireEvent.change(screen.getByTestId('a2a-pending-minutes'), { target: { value: '90' } });
        fireEvent.click(screen.getByTestId('run-timeouts-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(mocks.set).toHaveBeenCalledWith('g', { a2a_pending_timeout_seconds: 5400 });
    });

    it('refuses a value outside 1 minute to 24 hours without a request', () => {
        render(<RunTimeoutsSection groupId="g" idleSeconds={null} a2aPendingSeconds={null} onSaved={vi.fn()} />);
        fireEvent.change(screen.getByTestId('a2a-pending-minutes'), { target: { value: '1441' } });
        fireEvent.click(screen.getByTestId('run-timeouts-save'));
        expect(screen.getByTestId('a2a-pending-problem')).toBeInTheDocument();
        expect(mocks.set).not.toHaveBeenCalled();
    });

    it('an emptied field restores the default (null)', async () => {
        render(<RunTimeoutsSection groupId="g" idleSeconds={null} a2aPendingSeconds={7200} onSaved={vi.fn()} />);
        fireEvent.change(screen.getByTestId('a2a-pending-minutes'), { target: { value: '' } });
        fireEvent.click(screen.getByTestId('run-timeouts-save'));
        await waitFor(() => expect(mocks.set).toHaveBeenCalledWith('g', { a2a_pending_timeout_seconds: null }));
    });

    it('saves the idle window in hours', async () => {
        render(<RunTimeoutsSection groupId="g" idleSeconds={null} a2aPendingSeconds={null} onSaved={vi.fn()} />);
        fireEvent.change(screen.getByTestId('idle-hours'), { target: { value: '48' } });
        fireEvent.click(screen.getByTestId('run-timeouts-save'));
        await waitFor(() => expect(mocks.set).toHaveBeenCalledWith('g', { run_idle_timeout_seconds: 172800 }));
    });
});

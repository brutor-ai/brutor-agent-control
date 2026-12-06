/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The device sign-in page: the person sees what asked before deciding, the
 * warning about codes they did not start comes before the buttons, the
 * decision goes to the code looked up, and a failure is shown, not
 * swallowed.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const lookUpDeviceSignIn = vi.fn();
const approveDeviceSignIn = vi.fn();
const denyDeviceSignIn = vi.fn();
const gateway = { gatewayClient: { lookUpDeviceSignIn, approveDeviceSignIn, denyDeviceSignIn } };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));

import DeviceSignInPage from '../DeviceSignInPage';

const VIEW = {
    user_code: 'BCDF-GHJK',
    client_kind: 'cli',
    client: 'brutor/0.12.0 (darwin-arm64; agent=claude-code)',
    host_label: 'dev-laptop',
    ip_address: '10.1.2.3',
    user_agent: 'brutor/0.12.0',
    requested_scope: ['admin:audit:read', 'service_account:manage'],
    read_only: false,
    granted_scope: ['admin:audit:read'],
    not_held: ['service_account:manage'],
    created_at: '2026-11-26T10:00:00Z',
    expires_at: '2026-11-26T10:10:00Z',
};

describe('DeviceSignInPage', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        lookUpDeviceSignIn.mockResolvedValue(VIEW);
        approveDeviceSignIn.mockResolvedValue({ user_code: 'BCDF-GHJK', status: 'approved', granted_scope: ['admin:audit:read'] });
        denyDeviceSignIn.mockResolvedValue({ user_code: 'BCDF-GHJK', status: 'denied', granted_scope: null });
    });

    afterEach(() => cleanup());

    it('looks up the code the address carried and shows what asked', async () => {
        render(<DeviceSignInPage initialCode="BCDF-GHJK" />);
        await screen.findByText('dev-laptop');
        expect(lookUpDeviceSignIn).toHaveBeenCalledWith('BCDF-GHJK');
        expect(screen.getByText('10.1.2.3')).toBeTruthy();
        expect(screen.getByText(VIEW.client)).toBeTruthy();
        expect(screen.getAllByText('admin:audit:read').length).toBe(2);
        expect(screen.getAllByText('service_account:manage').length).toBe(2);
        expect(screen.getByText(/Never approve a code someone sent you/)).toBeTruthy();
    });

    it('asks nothing for an address without a code, and takes a typed one', async () => {
        render(<DeviceSignInPage initialCode="" />);
        expect(lookUpDeviceSignIn).not.toHaveBeenCalled();
        const button = screen.getByRole('button', { name: /Continue/ });
        expect((button as HTMLButtonElement).disabled).toBe(true);
        fireEvent.change(screen.getByLabelText('Code from your terminal'), { target: { value: 'bcdf ghjk' } });
        fireEvent.click(button);
        await screen.findByText('dev-laptop');
        expect(lookUpDeviceSignIn).toHaveBeenCalledWith('BCDF-GHJK');
    });

    it('approves the code it looked up', async () => {
        render(<DeviceSignInPage initialCode="BCDF-GHJK" />);
        fireEvent.click(await screen.findByRole('button', { name: /Approve/ }));
        await screen.findByText(/Your terminal is signed in/);
        expect(approveDeviceSignIn).toHaveBeenCalledWith('BCDF-GHJK');
        expect(denyDeviceSignIn).not.toHaveBeenCalled();
    });

    it('denies it', async () => {
        render(<DeviceSignInPage initialCode="BCDF-GHJK" />);
        fireEvent.click(await screen.findByRole('button', { name: /Deny/ }));
        await screen.findByText(/gets no session/);
        expect(denyDeviceSignIn).toHaveBeenCalledWith('BCDF-GHJK');
    });

    it('shows a code nobody waits with', async () => {
        lookUpDeviceSignIn.mockRejectedValue(new Error('No sign-in waits with this code'));
        render(<DeviceSignInPage initialCode="BCDF-GHJK" />);
        await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('No sign-in waits'));
        expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull();
    });

    it('cannot approve a request that would grant nothing', async () => {
        lookUpDeviceSignIn.mockResolvedValue({ ...VIEW, granted_scope: [] });
        render(<DeviceSignInPage initialCode="BCDF-GHJK" />);
        const approve = await screen.findByRole('button', { name: /Approve/ });
        expect((approve as HTMLButtonElement).disabled).toBe(true);
    });
});

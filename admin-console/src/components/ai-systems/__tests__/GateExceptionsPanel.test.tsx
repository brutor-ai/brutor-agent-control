/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The gate exceptions of an AI System: listed with who granted each and
 * why, granted with a justification and an end within 180 days, revoked
 * (the Control Plane keeps the row). Never offered to a high-risk system.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const fetchGateExceptions = vi.fn();
const grantGateException = vi.fn();
const revokeGateException = vi.fn();
const gatewayClient = { fetchGateExceptions, grantGateException, revokeGateException };
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ gatewayClient }) }));

import GateExceptionsPanel from '../GateExceptionsPanel';

const ACTIVE = {
    id: 'gx-1',
    ai_system_id: 'sys-1',
    requirement: 'workload_identity_enforced',
    granted_level: 'bound_key',
    justification: 'The vendor appliance cannot run a SPIFFE agent before March.',
    granted_by: 'admin',
    granted_at: '2026-11-19T10:00:00Z',
    expires_at: '2027-01-19T00:00:00Z',
    active: true,
    revoked_at: null,
    revoked_by: null,
};
const REVOKED = { ...ACTIVE, id: 'gx-0', active: false, revoked_at: '2026-11-01T00:00:00Z', revoked_by: 'ops' };

const show = (props: Partial<React.ComponentProps<typeof GateExceptionsPanel>> = {}) =>
    render(<GateExceptionsPanel aiSystemId="sys-1" riskTier="limited" frameworks={{}} canManage {...props} />);

describe('GateExceptionsPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        fetchGateExceptions.mockResolvedValue({ items: [ACTIVE, REVOKED], total: 2 });
        grantGateException.mockResolvedValue(ACTIVE);
        revokeGateException.mockResolvedValue(undefined);
    });
    afterEach(cleanup);

    it('lists each exception with its state, who granted it, why, and until when', async () => {
        show();
        const active = await screen.findByTestId('gate-exception-gx-1');
        expect(active).toHaveTextContent('Active');
        expect(active).toHaveTextContent('admin');
        expect(active).toHaveTextContent('The vendor appliance cannot run a SPIFFE agent before March.');
        expect(screen.getByTestId('gate-exception-gx-0')).toHaveTextContent(/Revoked by ops/);
        expect(fetchGateExceptions).toHaveBeenCalledWith('sys-1');
    });

    it('says what an exception weakens: the system is served at bound_key, network-attributed', async () => {
        show();
        expect(await screen.findByTestId('gate-exceptions-explained')).toHaveTextContent(/bound_key/);
        expect(screen.getByTestId('gate-exceptions-explained')).toHaveTextContent(/attributed to this agent/);
    });

    it('grants with the justification and the end of the chosen day, then reloads', async () => {
        fetchGateExceptions.mockResolvedValue({ items: [], total: 0 });
        show();
        fireEvent.click(await screen.findByRole('button', { name: 'Grant an exception' }));
        fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'The appliance gets workload identity in March.' } });
        const end = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
        fireEvent.change(screen.getByLabelText('Ends on'), { target: { value: end } });
        fireEvent.click(screen.getByRole('button', { name: 'Grant' }));
        await waitFor(() =>
            expect(grantGateException).toHaveBeenCalledWith('sys-1', { justification: 'The appliance gets workload identity in March.', expires_at: `${end}T00:00:00.000Z` }),
        );
        await waitFor(() => expect(fetchGateExceptions).toHaveBeenCalledTimes(2));
    });

    it('refuses a short justification or an end past 180 days before sending', async () => {
        fetchGateExceptions.mockResolvedValue({ items: [], total: 0 });
        show();
        fireEvent.click(await screen.findByRole('button', { name: 'Grant an exception' }));
        fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'too short' } });
        fireEvent.change(screen.getByLabelText('Ends on'), { target: { value: new Date(Date.now() + 200 * 86_400_000).toISOString().slice(0, 10) } });
        expect(screen.getByText(/Between 20 and 4000 characters/)).toBeInTheDocument();
        expect(screen.getByText(/lasts at most 180 days/)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Grant' })).toBeDisabled();
    });

    it('shows the refusal of a grant', async () => {
        fetchGateExceptions.mockResolvedValue({ items: [], total: 0 });
        grantGateException.mockRejectedValue(new GatewayAPIError('refused', 409, undefined, { detail: { code: 'exception_exists', message: 'm' } }));
        show();
        fireEvent.click(await screen.findByRole('button', { name: 'Grant an exception' }));
        fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'The appliance gets workload identity in March.' } });
        fireEvent.change(screen.getByLabelText('Ends on'), { target: { value: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10) } });
        fireEvent.click(screen.getByRole('button', { name: 'Grant' }));
        expect(await screen.findByText(/already has an active exception/)).toBeInTheDocument();
    });

    it('revokes an active exception after a second click, then reloads', async () => {
        show();
        const row = within(await screen.findByTestId('gate-exception-gx-1'));
        fireEvent.click(row.getByRole('button', { name: 'Revoke' }));
        expect(revokeGateException).not.toHaveBeenCalled();
        fireEvent.click(row.getByRole('button', { name: 'Confirm revoke' }));
        await waitFor(() => expect(revokeGateException).toHaveBeenCalledWith('sys-1', 'gx-1'));
        await waitFor(() => expect(fetchGateExceptions).toHaveBeenCalledTimes(2));
        expect(within(screen.getByTestId('gate-exception-gx-0')).queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    });

    it('offers no grant to a high-risk system, unacceptable included, and says why', async () => {
        for (const tier of ['high', 'unacceptable']) {
            show({ riskTier: tier });
            expect(await screen.findByTestId('gate-exceptions-high-risk')).toHaveTextContent(/high-risk/);
            expect(screen.queryByRole('button', { name: 'Grant an exception' })).not.toBeInTheDocument();
            cleanup();
        }
    });

    it("offers no grant to a system Korea's framework classifies high-impact, whatever its EU tier", async () => {
        show({ riskTier: 'limited', frameworks: { korea: { classification: 'high_impact' } } });
        expect(await screen.findByTestId('gate-exceptions-high-risk')).toHaveTextContent(/high-risk/);
        expect(screen.queryByRole('button', { name: 'Grant an exception' })).not.toBeInTheDocument();
    });

    it('without the manage permission lists but neither grants nor revokes', async () => {
        show({ canManage: false });
        await screen.findByTestId('gate-exception-gx-1');
        expect(screen.queryByRole('button', { name: 'Grant an exception' })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    });

    it('a list it cannot read is said, not shown as none', async () => {
        fetchGateExceptions.mockRejectedValue(new Error('could not be read'));
        show();
        expect(await screen.findByTestId('gate-exceptions-error')).toHaveTextContent('could not be read');
        expect(screen.queryByTestId('gate-exceptions-none')).not.toBeInTheDocument();
    });
});

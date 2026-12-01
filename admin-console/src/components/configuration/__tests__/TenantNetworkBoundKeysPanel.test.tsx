/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant → Workload Identity: network-bound keys accepted in
 * production.
 *
 * Off by default. It weakens attribution, and the panel says so before it is
 * turned on: a network-bound key proves the network, not the workload, so
 * other systems on the same network holding a copy of the key are attributed
 * to the agent. It lists the six guardrails, takes the two minimum prefix
 * lengths (only tighter than /28 and /64), and asks for a confirmation.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import { NETWORK_BOUND_GUARDRAILS, NETWORK_BOUND_RISK } from '../../../lib/identityPolicy';

const mockUpdate = vi.fn();
const granted = new Set<string>();

vi.mock('../../../hooks/useAuth', () => {
    const gatewayClient = { updateTenantNetworkBoundKeys: (...a: unknown[]): unknown => mockUpdate(...a) };
    return { useAuth: () => ({ gatewayClient, hasPermission: (permission: string) => granted.has(permission) }) };
});

import TenantNetworkBoundKeysPanel from '../TenantNetworkBoundKeysPanel';

const ON = { min_ipv4_prefix_length: 29, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' };

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('identity_policy:manage');
    mockUpdate.mockImplementation((value: { min_ipv4_prefix_length?: number; min_ipv6_prefix_length?: number } | null) =>
        Promise.resolve(value === null ? null : { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, ...value, enabled_at: '2026-11-19T12:00:00Z', enabled_by: 'admin' }),
    );
});

describe('TenantNetworkBoundKeysPanel', () => {
    it('is off by default, and says plainly what turning it on weakens', () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} />);
        expect(screen.getByTestId('network-bound-state')).toHaveTextContent(/Off/);
        const risk = screen.getByTestId('network-bound-risk');
        expect(risk).toHaveTextContent(NETWORK_BOUND_RISK);
        expect(risk).toHaveTextContent(/other system on the same network .* is attributed to this agent/);
    });

    it('lists the six guardrails', () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} />);
        const list = screen.getByTestId('network-bound-guardrails');
        expect(within(list).getAllByRole('listitem')).toHaveLength(6);
        for (const guardrail of NETWORK_BOUND_GUARDRAILS) expect(list).toHaveTextContent(guardrail);
    });

    it('turns it on only after a confirmation that repeats the risk, with the lengths chosen', async () => {
        const onSaved = vi.fn();
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} onSaved={onSaved} />);
        fireEvent.change(screen.getByLabelText(/Narrowest IPv4/), { target: { value: '30' } });
        fireEvent.click(screen.getByRole('button', { name: 'Turn on…' }));
        expect(mockUpdate).not.toHaveBeenCalled();
        const dialog = screen.getByRole('dialog', { name: /network-bound keys in production/i });
        expect(dialog).toHaveTextContent(NETWORK_BOUND_RISK);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Turn on' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith({ min_ipv4_prefix_length: 30, min_ipv6_prefix_length: 64 }));
        // The state line exists before the save settles; wait for its text.
        await waitFor(() => expect(screen.getByTestId('network-bound-state')).toHaveTextContent(/On since .* by admin/));
        expect(onSaved).toHaveBeenCalledWith(expect.objectContaining({ min_ipv4_prefix_length: 30 }));
    });

    it('cancelling the confirmation sends nothing', () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} />);
        fireEvent.click(screen.getByRole('button', { name: 'Turn on…' }));
        fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
        expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
        expect(mockUpdate).not.toHaveBeenCalled();
    });

    it('refuses a length wider than the defaults before sending', () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} />);
        fireEvent.change(screen.getByLabelText(/Narrowest IPv4/), { target: { value: '24' } });
        expect(screen.getByTestId('network-bound-lengths-problem')).toHaveTextContent(/IPv4 \/28 to \/32 and IPv6 \/64 to \/128/);
        expect(screen.getByRole('button', { name: 'Turn on…' })).toBeDisabled();
    });

    it('shows a setting that is on, who turned it on and when, and turns it off', async () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default', network_bound_keys_in_production: ON }} />);
        expect(screen.getByTestId('network-bound-state')).toHaveTextContent(/On since .* by admin/);
        expect(screen.getByTestId('network-bound-state')).toHaveTextContent('/29');
        fireEvent.click(screen.getByRole('button', { name: 'Turn off' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith(null));
        // The state line exists before the save settles; wait for its text.
        await waitFor(() => expect(screen.getByTestId('network-bound-state')).toHaveTextContent(/Off/));
    });

    it('tightens the lengths of a setting that is on', async () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default', network_bound_keys_in_production: ON }} />);
        fireEvent.change(screen.getByLabelText(/Narrowest IPv6/), { target: { value: '96' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save lengths' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith({ min_ipv4_prefix_length: 29, min_ipv6_prefix_length: 96 }));
    });

    it('without the manage permission shows the setting and names the permission', () => {
        granted.clear();
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default', network_bound_keys_in_production: ON }} />);
        expect(screen.getByTestId('network-bound-no-manage')).toHaveTextContent('identity_policy:manage');
        expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
    });

    it('shows the refusal of the Control Plane', async () => {
        mockUpdate.mockRejectedValue(new GatewayAPIError('refused', 422, undefined, { detail: { code: 'network_bound_setting_invalid', message: 'Only tighter than /28.' } }));
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default' }} />);
        fireEvent.click(screen.getByRole('button', { name: 'Turn on…' }));
        fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Turn on' }));
        expect(await screen.findByTestId('network-bound-error')).toHaveTextContent('Only tighter than /28.');
    });

    it('a stored value it cannot read is said, never shown as off', () => {
        render(<TenantNetworkBoundKeysPanel tenant={{ id: 'default', network_bound_keys_in_production: 'yes' }} />);
        expect(screen.getByTestId('network-bound-error')).toHaveTextContent(/could not be read/);
        expect(screen.queryByText(/^Off/)).not.toBeInTheDocument();
    });
});

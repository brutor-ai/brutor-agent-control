/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { TabNavigationProvider } from '../../../context/TabNavigationContext';
import { refusedAddressIn, reportRefusedAddress } from '../../../lib/allowedAddresses';
import type { AllowedAddress, AllowedAddresses } from '../../../lib/gatewayApi/allowedAddresses';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import PrivateAddressesPage from '../PrivateAddressesPage';
import RefusedAddressNotice from '../RefusedAddressNotice';

const client = {
    getAllowedAddresses: vi.fn(),
    allowAddress: vi.fn(),
    changeAllowedAddress: vi.fn(),
    removeAllowedAddress: vi.fn(),
    testAddress: vi.fn(),
    getTwoFactorStatus: vi.fn(),
};
const granted = new Set<string>();
vi.mock('../../../hooks/useAuth', () => ({
    useAuth: () => ({ gatewayClient: client, hasPermission: (permission: string) => granted.has(permission) }),
}));

const entry = (over: Partial<AllowedAddress> = {}): AllowedAddress => ({
    id: 'e1', address: 'mcp.corp.example', reason: 'The warehouse', added_by: 'admin', added_at: '2026-12-27T10:00:00Z',
    expires_at: null, state: 'in_force', problem: null, ...over,
});
const list = (over: Partial<AllowedAddresses> = {}): AllowedAddresses => ({
    entries: [entry()], from_configuration: ['witness'], limits: [], locked: false, most: 200, ...over,
});

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('allowed_address:read');
    granted.add('allowed_address:manage');
    client.getAllowedAddresses.mockResolvedValue(list());
    client.getTwoFactorStatus.mockResolvedValue({ prove_with: ['password'] });
});

const show = (toAdd?: string) => render(<PrivateAddressesPage toAdd={toAdd} />, { wrapper: ConfirmationProvider });
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));

describe('the page of private addresses', () => {
    it('shows what is allowed, and what the configuration allows as fixed', async () => {
        show();
        const row = await screen.findByTestId('address-mcp.corp.example');
        expect(row).toHaveTextContent('The warehouse');
        expect(row).toHaveTextContent('In force');
        const fixed = screen.getByTestId('configured-witness');
        expect(fixed).toHaveTextContent('From the configuration');
        expect(within(fixed).queryByRole('button')).toBeNull();
    });

    it('allows an address after the person showed that it is them', async () => {
        client.allowAddress.mockResolvedValue(entry({ address: '10.20.0.7' }));
        show('10.20.0.7');
        await screen.findByTestId('address-mcp.corp.example');
        expect(screen.getByLabelText('Address')).toHaveValue('10.20.0.7');
        type('Reason', 'A new server');
        press('Allow the address');
        expect(client.allowAddress).not.toHaveBeenCalled();
        fireEvent.change(await screen.findByLabelText('Your current password'), { target: { value: 'secret words' } });
        press('Allow it');
        expect(await screen.findByText(/10\.20\.0\.7 is allowed/)).toBeInTheDocument();
        expect(client.allowAddress).toHaveBeenCalledWith({
            address: '10.20.0.7', reason: 'A new server', expires_at: null, proof: { current_password: 'secret words' },
        });
    });

    it('asks for no proof when an entry is to end sooner, and for one when it is to hold longer', async () => {
        client.getAllowedAddresses.mockResolvedValue(list({ entries: [entry({ expires_at: '2030-01-10T10:00:00Z' })] }));
        client.changeAllowedAddress.mockResolvedValue(entry());
        show();
        await screen.findByTestId('address-mcp.corp.example');
        press('Change mcp.corp.example');
        const form = within(screen.getByRole('button', { name: 'Save' }).closest('form') as HTMLElement);
        fireEvent.change(form.getByLabelText('Ends'), { target: { value: '2030-02-01T10:00' } });
        press('Save');
        expect(await screen.findByText('Show that it is you')).toBeInTheDocument();
        expect(client.changeAllowedAddress).not.toHaveBeenCalled();
        fireEvent.change(form.getByLabelText('Ends'), { target: { value: '2030-01-05T10:00' } });
        press('Save');
        await waitFor(() => expect(client.changeAllowedAddress).toHaveBeenCalledTimes(1));
        expect(client.changeAllowedAddress.mock.calls[0][1]).not.toHaveProperty('proof');
    });

    it('takes an answer of the test away once the list has changed', async () => {
        client.testAddress.mockResolvedValue({ host: '10.20.0.9', allowed: false, because: 'It is a private address.', by: null, add: '10.20.0.9' });
        client.removeAllowedAddress.mockResolvedValue(undefined);
        show();
        await screen.findByTestId('address-mcp.corp.example');
        type('Address or URL', 'http://10.20.0.9/mcp');
        press('Test');
        await screen.findByTestId('address-answer');
        press('Remove mcp.corp.example');
        press('Remove');
        await waitFor(() => expect(screen.queryByTestId('address-answer')).toBeNull());
        expect(screen.getByLabelText('Address or URL')).toHaveValue('http://10.20.0.9/mcp');
    });

    it('removes an entry after a confirmation', async () => {
        client.removeAllowedAddress.mockResolvedValue(undefined);
        show();
        await screen.findByTestId('address-mcp.corp.example');
        press('Remove mcp.corp.example');
        press('Remove');
        await waitFor(() => expect(client.removeAllowedAddress).toHaveBeenCalledWith('e1'));
    });

    it('says what the policy answers, and offers to add what would allow it', async () => {
        client.testAddress.mockResolvedValue({ host: '10.20.0.9', allowed: false, because: 'It is a private address.', by: null, add: '10.20.0.9' });
        show();
        await screen.findByTestId('address-mcp.corp.example');
        type('Address or URL', 'http://10.20.0.9/mcp');
        press('Test');
        expect(await screen.findByTestId('address-answer')).toHaveTextContent('10.20.0.9 is refused. It is a private address.');
        press('Allow 10.20.0.9');
        expect(screen.getByLabelText('Address')).toHaveValue('10.20.0.9');
    });

    it('is read only where the operator has locked it, and says whom to ask', async () => {
        client.getAllowedAddresses.mockResolvedValue(list({ locked: true }));
        show('10.20.0.7');
        expect(await screen.findByText(/has locked this list/)).toHaveTextContent('10.20.0.7');
        expect(screen.queryByRole('button', { name: /^(Change|Remove|Allow) / })).toBeNull();
        expect(screen.getByRole('button', { name: 'Test' })).toBeInTheDocument();
    });

    it('offers a reader no change', async () => {
        granted.delete('allowed_address:manage');
        show();
        await screen.findByTestId('address-mcp.corp.example');
        expect(screen.queryByRole('button', { name: /^(Change|Remove|Allow|Test)/ })).toBeNull();
    });

    it('has a help text at every field', async () => {
        show();
        await screen.findByTestId('address-mcp.corp.example');
        for (const input of screen.getAllByRole('textbox')) {
            const label = document.querySelector(`label[for="${input.id}"]`)?.textContent ?? 'none';
            expect(screen.getByRole('button', { name: `Help: ${label}` })).toBeInTheDocument();
        }
    });
});

// The sentences of the Control Plane (`outbound_policy.refusal_message`, `OutboundRefused`).
const HOW = 'Private addresses are refused by default (SSRF). To allow an internal destination, the administrator adds it.';
const OF_A_FORM = `MCP server base URL 'http://10.0.0.5:9000/mcp' is refused by the outbound destination policy: private (RFC 1918) address. ${HOW}`;
const OF_A_CALL = `outbound destination 'mcp.corp.example' refused by policy: mcp.corp.example resolves to a private (RFC 1918) address. ${HOW}`;

describe('the notice about a refused address', () => {
    it('reads the host to allow from what the Control Plane says, and nothing from other texts', () => {
        expect(refusedAddressIn(OF_A_FORM)).toEqual({ host: '10.0.0.5', locked: false });
        expect(refusedAddressIn(OF_A_CALL)).toEqual({ host: 'mcp.corp.example', locked: false });
        expect(refusedAddressIn(OF_A_FORM.replace('10.0.0.5', '[fd12::1]'))?.host).toBe('fd12::1');
        expect(refusedAddressIn("URL 'http://169.254.169.254/' is refused by the outbound destination policy: link-local address. This range is never allowed.")).toBeNull();
        expect(refusedAddressIn('Private addresses are refused by default')).toBeNull();
    });

    const openTab = vi.fn();
    const notice = (platform = false) => render(<TabNavigationProvider openTab={openTab}><RefusedAddressNotice platform={platform} /></TabNavigationProvider>);

    it('leads who may allow it to the page, with the address filled in', () => {
        notice();
        expect(screen.queryByTestId('refused-address')).toBeNull();
        act(() => reportRefusedAddress({ status: 'error', message: OF_A_FORM }));
        press('Open Private addresses');
        expect(openTab).toHaveBeenCalledWith('config:private-addresses:10.0.0.5');
        expect(screen.queryByTestId('refused-address')).toBeNull();
    });

    it('opens the page of a system administrator for one', () => {
        notice(true);
        act(() => reportRefusedAddress(OF_A_CALL));
        press('Open Private addresses');
        expect(openTab).toHaveBeenLastCalledWith('platform-private-addresses:mcp.corp.example');
    });

    it('says whom to ask, to somebody who may not and where the list is locked', () => {
        granted.clear();
        notice();
        act(() => reportRefusedAddress(OF_A_CALL));
        expect(screen.getByTestId('refused-address')).toHaveTextContent('Ask the administrator of this installation to add mcp.corp.example');
        expect(screen.queryByRole('button', { name: /Open/ })).toBeNull();
        granted.add('allowed_address:manage');
        act(() => reportRefusedAddress(`${OF_A_CALL} The list of allowed addresses is locked here: ask.`));
        expect(screen.getByTestId('refused-address')).toHaveTextContent('Ask whoever runs this installation');
        expect(screen.queryByRole('button', { name: /Open/ })).toBeNull();
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Create API Key for a resource group.
 *
 * Pinned: the payload for each access mode (a shared key must never carry a
 * user id, even if one was picked before switching back), the agent binding, and
 * that the freshly minted key reaches the parent, since that is the one moment
 * its secret can be shown.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import type { ResourceGroup } from '../../../../lib/groupTypes';
import { GatewayAPIError } from '../../../../lib/gatewayApi/base';

const gatewayClient = { listAgentIdentities: vi.fn() };
const gateway = { createGroupAPIKey: vi.fn(), fetchEndUsers: vi.fn(), gatewayClient };

vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => gateway }));

import CreateGroupKeyModal from '../CreateGroupKeyModal';

const GROUP = { id: 'rg-1', name: 'eng', display_name: 'Engineering' } as ResourceGroup;
const onClose = vi.fn();
const onKeyCreated = vi.fn();

const ALICE = { id: 7, email: 'alice@acme.test', first_name: 'Alice', last_name: 'Lund', is_active: true, is_verified: true };
const BOB = { id: 8, email: 'bob@acme.test', is_active: true, is_verified: true };

const renderModal = () => render(<CreateGroupKeyModal group={GROUP} onClose={onClose} onKeyCreated={onKeyCreated} />);
const typeName = (v: string) =>
    fireEvent.change(screen.getByPlaceholderText('e.g., Production API Key'), { target: { value: v } });
const submit = () => fireEvent.click(screen.getByRole('button', { name: 'Create Key' }));
const userRadio = () => screen.getByRole('radio', { name: /User-Specific Access/ });
const search = () => screen.findByPlaceholderText('Search by username or email...');

/** The end-users route as it answers: `search` matched on the server, one page of `limit`, and the total. */
const serveUsers = (all: Array<{ id: number; email: string; username?: string }>) =>
    ({ search: term, limit = 100 }: { search?: string; limit?: number }) => {
        const hits = all.filter((u) => !term || u.email.includes(term) || (u.username ?? '').includes(term));
        return Promise.resolve({ users: hits.slice(0, limit), pagination: { total: hits.length } });
    };

describe('CreateGroupKeyModal', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(console, 'log').mockImplementation(() => {});
        gateway.createGroupAPIKey.mockReset();
        gateway.fetchEndUsers.mockReset();
        gatewayClient.listAgentIdentities.mockReset();
        gateway.createGroupAPIKey.mockResolvedValue({ id: 'k1', key: 'sk-secret' });
        gateway.fetchEndUsers.mockImplementation(serveUsers([ALICE, BOB]));
        gatewayClient.listAgentIdentities.mockResolvedValue({ agents: [{ id: 'ag-1', name: 'Scout' }] });
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('creates a shared key, omitting everything left blank, and hands it to the parent', async () => {
        renderModal();
        expect(screen.getByText('Engineering')).toBeInTheDocument();
        typeName('  CI key  ');
        submit();
        await waitFor(() =>
            expect(gateway.createGroupAPIKey).toHaveBeenCalledWith('rg-1', {
                name: 'CI key',
                description: undefined,
                access_mode: 'shared',
                user_id: undefined,
                expires_at: undefined,
                agent_id: undefined,
            }),
        );
        expect(onKeyCreated).toHaveBeenCalledWith({ id: 'k1', key: 'sk-secret' });
        expect(onClose).toHaveBeenCalledTimes(1);
        expect(gateway.fetchEndUsers).not.toHaveBeenCalled();
    });

    it('sends description, expiry and the agent binding', async () => {
        renderModal();
        await screen.findByRole('option', { name: 'Scout' });
        typeName('agent key');
        fireEvent.change(screen.getByPlaceholderText('What will this key be used for?'), { target: { value: ' for Scout ' } });
        fireEvent.change(document.querySelector('input[type="datetime-local"]') as HTMLInputElement, {
            target: { value: '2027-01-01T00:00' },
        });
        fireEvent.change(screen.getByRole('combobox'), { target: { value: 'ag-1' } });
        submit();
        await waitFor(() =>
            expect(gateway.createGroupAPIKey).toHaveBeenCalledWith('rg-1', {
                name: 'agent key',
                description: 'for Scout',
                access_mode: 'shared',
                user_id: undefined,
                expires_at: '2027-01-01T00:00',
                agent_id: 'ag-1',
            }),
        );
    });

    it('a blank name is refused', async () => {
        renderModal();
        typeName('   ');
        submit();
        expect(await screen.findByText('Name is required')).toBeInTheDocument();
        expect(gateway.createGroupAPIKey).not.toHaveBeenCalled();
    });

    it('user mode loads active users and requires one before Create is enabled', async () => {
        renderModal();
        typeName('personal');
        fireEvent.click(userRadio());
        await waitFor(() => expect(gateway.fetchEndUsers).toHaveBeenCalledWith({ active_only: true, limit: 100 }));
        await search();
        expect(screen.getByRole('button', { name: 'Create Key' })).toBeDisabled();
    });

    it('searches users, and sends the chosen id as a user-specific key', async () => {
        renderModal();
        typeName('personal');
        fireEvent.click(userRadio());
        const input = await search();

        fireEvent.focus(input);
        expect(screen.getByText('Alice Lund')).toBeInTheDocument();
        expect(screen.getByText('ID: 8')).toBeInTheDocument();

        fireEvent.change(input, { target: { value: 'zzz' } });
        expect(await screen.findByText('No users found matching your search')).toBeInTheDocument();
        expect(gateway.fetchEndUsers).toHaveBeenLastCalledWith({ active_only: true, limit: 100, search: 'zzz' });

        fireEvent.change(input, { target: { value: 'alice' } });
        fireEvent.click(await screen.findByText('Alice Lund'));
        expect((input as HTMLInputElement).value).toBe('Alice Lund (alice@acme.test)');
        expect(screen.getByText('User ID: 7')).toBeInTheDocument();

        submit();
        await waitFor(() => expect(gateway.createGroupAPIKey).toHaveBeenCalled());
        expect(gateway.createGroupAPIKey.mock.calls[0][1]).toMatchObject({ access_mode: 'user', user_id: 7 });
    });

    it('finds a user past the first page on the server, and says when more match than it shows', async () => {
        const many = Array.from({ length: 250 }, (_, i) => ({ id: 1000 + i, email: `user${i}@acme.test`, is_active: true, is_verified: true }));
        gateway.fetchEndUsers.mockImplementation(serveUsers(many));
        renderModal();
        typeName('personal');
        fireEvent.click(userRadio());
        const input = await search();
        fireEvent.focus(input);
        expect(await screen.findByText('user0@acme.test')).toBeInTheDocument();
        expect(screen.queryByText('user240@acme.test')).toBeNull();
        expect(screen.getByTestId('end-user-matches-note')).toHaveTextContent('Showing 100 of 250 matching end users');

        fireEvent.change(input, { target: { value: 'user240' } });
        fireEvent.click(await screen.findByText('user240@acme.test'));
        expect(screen.getByText('User ID: 1240')).toBeInTheDocument();
        expect(screen.queryByTestId('end-user-matches-note')).toBeNull();
        submit();
        await waitFor(() => expect(gateway.createGroupAPIKey).toHaveBeenCalled());
        expect(gateway.createGroupAPIKey.mock.calls[0][1]).toMatchObject({ access_mode: 'user', user_id: 1240 });
    });

    it('clearing the search clears the selection', async () => {
        renderModal();
        fireEvent.click(userRadio());
        const input = await search();
        fireEvent.focus(input);
        fireEvent.click(screen.getByText('bob@acme.test'));
        expect(screen.getByText('User ID: 8')).toBeInTheDocument();
        fireEvent.change(input, { target: { value: '' } });
        expect(screen.queryByText('User ID: 8')).toBeNull();
        expect(screen.getByRole('button', { name: 'Create Key' })).toBeDisabled();
    });

    it('a user picked before switching back to shared is not sent', async () => {
        renderModal();
        typeName('k');
        fireEvent.click(userRadio());
        const input = await search();
        fireEvent.focus(input);
        fireEvent.click(screen.getByText('bob@acme.test'));

        fireEvent.click(screen.getByRole('radio', { name: /Shared Access/ }));
        submit();
        await waitFor(() => expect(gateway.createGroupAPIKey).toHaveBeenCalled());
        expect(gateway.createGroupAPIKey.mock.calls[0][1]).toMatchObject({ access_mode: 'shared', user_id: undefined });
    });

    it('a failed user load is reported and can be retried', async () => {
        gateway.fetchEndUsers.mockRejectedValueOnce(new Error('You do not have the permission end_users:read'));
        renderModal();
        fireEvent.click(userRadio());
        expect(await screen.findByText('Failed to load users: You do not have the permission end_users:read')).toBeInTheDocument();

        fireEvent.click(screen.getByRole('button', { name: 'Refresh user list' }));
        await waitFor(() => expect(gateway.fetchEndUsers).toHaveBeenCalledTimes(2));
        fireEvent.focus(await search());
        expect(await screen.findByText('Alice Lund')).toBeInTheDocument();
    });

    it('clicking outside closes the user dropdown', async () => {
        renderModal();
        fireEvent.click(userRadio());
        fireEvent.focus(await search());
        expect(screen.getByText('Alice Lund')).toBeInTheDocument();
        fireEvent.mouseDown(document.body);
        expect(screen.queryByText('Alice Lund')).toBeNull();
    });

    it('a refused create shows why and keeps the modal open', async () => {
        gateway.createGroupAPIKey.mockRejectedValue(new Error('quota exceeded'));
        renderModal();
        typeName('k');
        submit();
        expect(await screen.findByText('quota exceeded')).toBeInTheDocument();
        expect(onKeyCreated).not.toHaveBeenCalled();
        expect(onClose).not.toHaveBeenCalled();
    });

    it('a failed agent list just offers no binding; a bare array response also works', async () => {
        gatewayClient.listAgentIdentities.mockRejectedValueOnce(new Error('x'));
        renderModal();
        await waitFor(() => expect(gatewayClient.listAgentIdentities).toHaveBeenCalled());
        expect(screen.getAllByRole('option')).toHaveLength(1);
        cleanup();

        gatewayClient.listAgentIdentities.mockResolvedValueOnce([{ id: 'ag-2', name: 'Bare' }]);
        renderModal();
        expect(await screen.findByRole('option', { name: 'Bare' })).toBeInTheDocument();
    });

    it('Cancel closes without creating', () => {
        renderModal();
        fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
        expect(onClose).toHaveBeenCalledTimes(1);
        expect(gateway.createGroupAPIKey).not.toHaveBeenCalled();
    });

    it('asks for the name first, and compares a key with workload identity below it', () => {
        renderModal();
        const name = screen.getByLabelText(/^Key Name/);
        expect(name).toHaveFocus();
        const fields = [...document.querySelectorAll('form input, form textarea, form select, form [data-testid="trade-offs-keys"]')];
        expect(fields[0]).toBe(name);
        expect(fields[1]).toBe(screen.getByTestId('trade-offs-keys'));
    });

    it('shows what an API key and workload identity prove, and what production needs, with the guide', () => {
        renderModal();
        const box = screen.getByTestId('trade-offs-keys');
        expect(box).toHaveTextContent(/API key/);
        expect(box).not.toHaveTextContent(/bound key/i);
        expect(box).toHaveTextContent(/In production\s*Refused, unless/);
        expect(screen.getByRole('link', { name: /choosing how agents authenticate/i })).toHaveAttribute(
            'href',
            'https://docs.brutor.ai/build-demo-system-agent/identity/choosing/',
        );
    });

    it('a create the identity policy refuses says what the policy requires', async () => {
        gateway.createGroupAPIKey.mockRejectedValue(
            new GatewayAPIError('refused', 422, undefined, {
                detail: {
                    message: 'refused',
                    code: 'key_refused_by_identity_policy',
                    effective_policy: { mode: 'enforce', min_assurance: 'workload', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: null, network_findings_include_workload: false, key_refused_network_classes: [] },
                    sources: { min_assurance: { kind: 'lifecycle', group_id: 'rg-1', group_name: 'eng', stage: 'active' } },
                },
            }),
        );
        renderModal();
        typeName('k');
        submit();
        expect(await screen.findByText(/requires credential level workload \(this group \(lifecycle: active\)\)/)).toBeInTheDocument();
        expect(onClose).not.toHaveBeenCalled();
    });

    it('a create refused for its expiry says the ceiling', async () => {
        gateway.createGroupAPIKey.mockRejectedValue(
            new GatewayAPIError('refused', 422, undefined, {
                detail: {
                    message: 'An expiry is required.',
                    code: 'key_expiry_required',
                    effective_policy: { mode: 'audit', min_assurance: 'key', allow_user_keys: true, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 30, network_findings_include_workload: false, key_refused_network_classes: [] },
                    sources: {},
                },
            }),
        );
        renderModal();
        typeName('k');
        submit();
        expect(await screen.findByText(/at most 30 days/)).toBeInTheDocument();
    });
});

describe('CreateGroupKeyModal: the networks a key is bound to', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        gateway.createGroupAPIKey.mockResolvedValue({ id: 'k1', key: 'sk-secret' });
        gatewayClient.listAgentIdentities.mockResolvedValue({ agents: [] });
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    const networks = () => screen.getByLabelText(/Allowed networks/);

    it('sends the networks typed, one per line or comma', async () => {
        renderModal();
        typeName('Screener');
        fireEvent.change(networks(), { target: { value: '10.1.2.16/28,\n2001:db8:1:2::/64\n' } });
        submit();
        await waitFor(() => expect(gateway.createGroupAPIKey).toHaveBeenCalled());
        expect(gateway.createGroupAPIKey.mock.calls[0][1]).toMatchObject({ allowed_cidrs: ['10.1.2.16/28', '2001:db8:1:2::/64'] });
    });

    it('sends no networks when none are typed', async () => {
        renderModal();
        typeName('Plain');
        submit();
        await waitFor(() => expect(gateway.createGroupAPIKey).toHaveBeenCalled());
        expect(gateway.createGroupAPIKey.mock.calls[0][1]).not.toHaveProperty('allowed_cidrs', expect.anything());
    });

    it('names a network the Control Plane would refuse, and does not send', () => {
        renderModal();
        typeName('Screener');
        fireEvent.change(networks(), { target: { value: '10.1.2.7/24' } });
        expect(screen.getByTestId('create-key-cidrs-problems')).toHaveTextContent('10.1.2.7/24: host bits set');
        expect(screen.getByRole('button', { name: 'Create Key' })).toBeDisabled();
    });

    it('says the level the key reaches: bound_key with networks and an expiry, key otherwise', () => {
        renderModal();
        expect(screen.getByTestId('create-key-level')).toHaveTextContent(/level key/);
        fireEvent.change(networks(), { target: { value: '10.1.2.16/28' } });
        expect(screen.getByTestId('create-key-level')).toHaveTextContent(/level key: a bound key needs an expiry date/);
        fireEvent.change(screen.getByLabelText(/Expiration Date/), { target: { value: '2099-01-01T00:00' } });
        expect(screen.getByTestId('create-key-level')).toHaveTextContent(/bound_key · network-attributed/);
        expect(screen.getByTestId('create-key-level')).toHaveTextContent(/attributed by network and key, not by workload/);
    });

    it('a network too wide for a lowered production floor is the refusal the Control Plane names', async () => {
        gateway.createGroupAPIKey.mockRejectedValue(
            new GatewayAPIError('refused', 422, undefined, {
                detail: { code: 'allowed_cidrs_too_wide', message: 'm', entries: ['10.1.0.0/16'], min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64 },
            }),
        );
        renderModal();
        typeName('Screener');
        fireEvent.change(networks(), { target: { value: '10.1.0.0/16' } });
        submit();
        expect(await screen.findByText(/at least \/28 \(IPv4\).*too wide: 10\.1\.0\.0\/16/)).toBeInTheDocument();
    });
});

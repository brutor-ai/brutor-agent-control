/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * End user details — federation links: the identity provider subjects the
 * user is. Each was linked by the user connecting an OAuth MCP server in the
 * Portal or by an administrator here. An administrator lists, adds and
 * removes them; after every change the details are read again from the
 * server, never assumed.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const mockFetchEndUsers = vi.fn();
const mockFetchEndUserDetails = vi.fn();
const mockFetchIdPConfigs = vi.fn();
const mockAddLink = vi.fn();
const mockRemoveLink = vi.fn();

const mockGateway = {
    fetchEndUsers: mockFetchEndUsers,
    fetchEndUserDetails: mockFetchEndUserDetails,
    fetchIdPConfigs: mockFetchIdPConfigs,
    updateEndUserStatus: vi.fn(),
    deleteEndUser: vi.fn(),
    exportEndUsers: vi.fn(),
    gatewayClient: {
        addEndUserFederationLink: mockAddLink,
        removeEndUserFederationLink: mockRemoveLink,
    },
};

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => mockGateway,
}));

import EndUsersListTab from '../EndUsersListTab';

vi.setConfig({ testTimeout: 20_000 });

const base = {
    id: 7,
    username: 'alice',
    email: 'alice@acme.test',
    is_verified: true,
    is_active: true,
    created_at: '2026-07-01T00:00:00Z',
    federation_links: [],
};
const github = {
    id: 'link-1',
    end_user_id: 7,
    idp_server_id: 'idp-github',
    idp_subject: '4242',
    linked_at: '2026-11-01T10:00:00Z',
    linked_by: 'person',
    linked_by_admin: null,
};
const okta = {
    id: 'link-2',
    end_user_id: 7,
    idp_server_id: 'idp-okta',
    idp_subject: '00u-alice',
    linked_at: '2026-11-02T10:00:00Z',
    linked_by: 'administrator',
    linked_by_admin: 'admin',
};
const withLinks = (...links: unknown[]) => ({ ...base, federation_links: links });

async function openDetails() {
    render(<EndUsersListTab />);
    fireEvent.click(await screen.findByTitle('View Details'));
    return screen.findByTestId('federation-links');
}

describe('EndUsersListTab federation links', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        mockFetchEndUsers.mockResolvedValue({
            users: [base],
            pagination: { total: 1, offset: 0, limit: 100, returned: 1 },
            filters: {},
        });
        mockFetchIdPConfigs.mockResolvedValue({
            idps: {
                'idp-github': { id: 'idp-github', name: 'GitHub' },
                'idp-okta': { id: 'idp-okta', name: 'Okta' },
            },
            total: 2,
            enabled_count: 2,
            accessed_by: null,
        });
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('lists every link with its provider, subject and who made it', async () => {
        mockFetchEndUserDetails.mockResolvedValue(withLinks(github, okta));
        const section = await openDetails();
        const rows = within(section).getAllByTestId('federation-link-row');
        expect(rows).toHaveLength(2);
        // The providers' names arrive on their own request.
        expect(await within(rows[0]).findByText('GitHub')).toBeTruthy();
        expect(within(rows[0]).queryByText('idp-github')).toBeNull();
        expect(within(rows[0]).getByText('4242')).toBeTruthy();
        expect(within(rows[0]).getByText(/the user, in the portal/i)).toBeTruthy();
        expect(within(rows[1]).getByText('Okta')).toBeTruthy();
        expect(within(rows[1]).getByText(/administrator admin/i)).toBeTruthy();
    });

    it('adds a link for the chosen provider and subject, then reads the user again', async () => {
        mockFetchEndUserDetails.mockResolvedValueOnce(base).mockResolvedValueOnce(withLinks(okta));
        mockAddLink.mockResolvedValue(okta);
        const section = await openDetails();
        expect(within(section).getByText(/not linked/i)).toBeTruthy();
        fireEvent.click(within(section).getByRole('button', { name: /add link/i }));
        // The select exists before the providers answer; its options come with them.
        await within(section).findByRole('option', { name: 'Okta' });
        fireEvent.change(within(section).getByLabelText(/identity provider/i), { target: { value: 'idp-okta' } });
        fireEvent.change(within(section).getByLabelText(/subject/i), { target: { value: '00u-alice' } });
        fireEvent.click(within(section).getByRole('button', { name: /^link$/i }));
        await waitFor(() => expect(mockAddLink).toHaveBeenCalledWith(7, { idp_server_id: 'idp-okta', idp_subject: '00u-alice' }));
        await waitFor(() => expect(mockFetchEndUserDetails).toHaveBeenCalledTimes(2));
        const after = await screen.findByTestId('federation-links');
        await waitFor(() => expect(within(after).getAllByTestId('federation-link-row')).toHaveLength(1));
    });

    // The providers are read on their own request. Until it answers, a link
    // says its provider is loading, never flashes the raw id; once it
    // answers, the provider's name is shown and the id is not.
    it('shows no raw provider id while the providers load, then the name', async () => {
        let answer: (v: unknown) => void = () => {};
        mockFetchIdPConfigs.mockReturnValue(new Promise((resolve) => { answer = resolve; }));
        mockFetchEndUserDetails.mockResolvedValue(withLinks(github));
        const section = await openDetails();
        const [row] = within(section).getAllByTestId('federation-link-row');
        expect(within(row).getByTestId('federation-provider-loading')).toHaveTextContent(/loading/i);
        expect(within(row).queryByText('idp-github')).toBeNull();
        expect(within(row).getByRole('button', { name: /remove/i }).getAttribute('aria-label')).not.toMatch(/idp-github/);
        answer({
            idps: { 'idp-github': { id: 'idp-github', name: 'GitHub' } },
            total: 1,
            enabled_count: 1,
            accessed_by: null,
        });
        expect(await within(row).findByText('GitHub')).toBeTruthy();
        expect(within(row).queryByText('idp-github')).toBeNull();
        expect(within(row).queryByTestId('federation-provider-loading')).toBeNull();
        expect(within(row).getByRole('button', { name: 'Remove the link to GitHub' })).toBeTruthy();
    });

    it('says the identity providers could not be listed, and still shows the links by provider id', async () => {
        mockFetchIdPConfigs.mockRejectedValue(new Error('idps refused'));
        mockFetchEndUserDetails.mockResolvedValue(withLinks(github));
        const section = await openDetails();
        expect(await within(section).findByTestId('federation-providers-failure')).toHaveTextContent(/shown by provider id: idps refused/);
        expect(within(section).getAllByTestId('federation-link-row')).toHaveLength(1);
    });

    it('will not send a blank subject or no provider', async () => {
        mockFetchEndUserDetails.mockResolvedValue(base);
        const section = await openDetails();
        fireEvent.click(within(section).getByRole('button', { name: /add link/i }));
        await within(section).findByLabelText(/identity provider/i);
        fireEvent.change(within(section).getByLabelText(/subject/i), { target: { value: '   ' } });
        expect(within(section).getByRole<HTMLButtonElement>('button', { name: /^link$/i }).disabled).toBe(true);
        expect(mockAddLink).not.toHaveBeenCalled();
    });

    it('shows a conflict the server refused and keeps the form', async () => {
        mockFetchEndUserDetails.mockResolvedValue(base);
        mockAddLink.mockRejectedValue(
            new Error('This subject of the identity provider is already linked to another person of the tenant.'),
        );
        const section = await openDetails();
        fireEvent.click(within(section).getByRole('button', { name: /add link/i }));
        // The select exists before the providers answer; its options come with them.
        await within(section).findByRole('option', { name: 'GitHub' });
        fireEvent.change(within(section).getByLabelText(/identity provider/i), { target: { value: 'idp-github' } });
        fireEvent.change(within(section).getByLabelText(/subject/i), { target: { value: '4242' } });
        fireEvent.click(within(section).getByRole('button', { name: /^link$/i }));
        const alert = await within(section).findByRole('alert');
        expect(alert.textContent).toMatch(/already linked to another person/i);
        expect(within(section).getByLabelText<HTMLInputElement>(/subject/i).value).toBe('4242');
        expect(mockFetchEndUserDetails).toHaveBeenCalledTimes(1);
    });

    it('removes one link by its id, then reads the user again', async () => {
        mockFetchEndUserDetails.mockResolvedValueOnce(withLinks(github, okta)).mockResolvedValueOnce(withLinks(okta));
        mockRemoveLink.mockResolvedValue({ success: true, removed: github });
        const section = await openDetails();
        const [first] = within(section).getAllByTestId('federation-link-row');
        fireEvent.click(within(first).getByRole('button', { name: /remove/i }));
        await waitFor(() => expect(mockRemoveLink).toHaveBeenCalledWith(7, 'link-1'));
        await waitFor(() => expect(mockFetchEndUserDetails).toHaveBeenCalledTimes(2));
        const after = await screen.findByTestId('federation-links');
        await waitFor(() => expect(within(after).getAllByTestId('federation-link-row')).toHaveLength(1));
        expect(within(after).queryByText('4242')).toBeNull();
    });

    it('shows a refused removal and keeps the link on screen', async () => {
        mockFetchEndUserDetails.mockResolvedValue(withLinks(github));
        mockRemoveLink.mockRejectedValue(new Error('Permission denied'));
        const section = await openDetails();
        fireEvent.click(within(section).getByRole('button', { name: /remove/i }));
        expect(await within(section).findByRole('alert')).toBeTruthy();
        expect(within(section).getByText('4242')).toBeTruthy();
    });

    it('names a provider it cannot read by its id', async () => {
        mockFetchIdPConfigs.mockRejectedValue(new Error('down'));
        mockFetchEndUserDetails.mockResolvedValue(withLinks(github));
        const section = await openDetails();
        expect(await within(section).findByText('idp-github')).toBeTruthy();
        expect(within(section).queryByTestId('federation-provider-loading')).toBeNull();
    });

    it('names a linked provider the list does not hold by its id', async () => {
        mockFetchEndUserDetails.mockResolvedValue(withLinks({ ...github, idp_server_id: 'idp-retired' }));
        const section = await openDetails();
        expect(await within(section).findByText('idp-retired')).toBeTruthy();
    });
});

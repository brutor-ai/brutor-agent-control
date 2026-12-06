/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test for Resources → Agents → Identities (definition surface).
 */

import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import AgentIdentitiesResourceTab from '../components/agent/AgentIdentitiesResourceTab';

const _toast = { showToast: vi.fn(), success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() };
vi.mock('../components/common/Toast', () => ({ useToast: () => _toast }));

const mockList = vi.fn();
const mockCreate = vi.fn();
const mockUpdate = vi.fn();
const mockRevoke = vi.fn();
const mockMembers = vi.fn();
const mockCheckClaims = vi.fn();
const mockDelete = vi.fn();
const granted = new Set<string>(['agent_identity:delete']);
vi.mock('../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

const _client = {
    listAgentIdentities: mockList,
    createAgentIdentity: mockCreate,
    updateAgentIdentity: mockUpdate,
    revokeAgentIdentity: mockRevoke,
    listAgentMemberships: mockMembers,
    checkRequiredClaims: mockCheckClaims,
    deleteAgentIdentity: mockDelete,
    addAgentMembership: vi.fn(),
    removeAgentMembership: vi.fn(),
    // The certificate denials of a stored identity, listed in its dialog.
    listCertificateDenials: vi.fn().mockResolvedValue({ denials: [], total: 0 }),
};
const _fetchTree = vi.fn().mockResolvedValue({ tree: [] });
const _fetchIdps = vi.fn();
vi.mock('../hooks/useGateway', () => ({
    useGateway: () => ({ gatewayClient: _client, fetchGroupHierarchyTree: _fetchTree, fetchIdPConfigs: _fetchIdps }),
}));

const GUID = '0b9c7d3e-1111-4c2a-9e3f-1234567890ab';
const IDPS = {
    spire: { id: 'spire', name: 'SPIRE', enabled: true, protocol: 'oidc', issuer: 'https://spire.test', workload_kind: 'spiffe', spiffe_trust_domain: 'example.org' },
    gh: { id: 'gh', name: 'GitHub', enabled: true, protocol: 'oidc', issuer: 'https://token.actions.githubusercontent.com', workload_kind: 'github_actions' },
    entra: { id: 'entra', name: 'Entra', enabled: true, protocol: 'oidc', issuer: `https://login.microsoftonline.com/${GUID}/v2.0`, workload_kind: 'entra' },
    sso: { id: 'sso', name: 'Okta SSO', enabled: true, protocol: 'oidc', issuer: 'https://okta.test', workload_kind: null },
};

function agent(over = {}) {
    return {
        id: 'agent-1', tenant_id: 't', name: 'billing-bot', source: 'manual',
        enabled: true, status: 'active', default_deny: true, enforcement_mode: 'enforce', ...over,
    };
}

beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue({ agents: [agent()], total: 1 });
    mockMembers.mockResolvedValue({ memberships: [], total: 0 });
    mockCreate.mockResolvedValue(agent({ id: 'agent-2', name: 'new-bot' }));
    mockRevoke.mockResolvedValue(agent({ enabled: false, status: 'suspended' }));
    _fetchIdps.mockResolvedValue({ idps: IDPS, total: 4, enabled_count: 4 });
    mockCheckClaims.mockResolvedValue({ valid: true, problems: [], preset_problem: null });
    mockDelete.mockResolvedValue({ agent: agent({ status: 'deleted', enabled: false }), grants_removed: 2, memberships_removed: 1, api_keys_revoked: ['key-1'] });
    granted.clear();
    granted.add('agent_identity:delete');
});

describe('AgentIdentitiesResourceTab', () => {
    it('lists agent identities with default-deny posture', async () => {
        render(<AgentIdentitiesResourceTab />);
        await waitFor(() => expect(screen.getByText('billing-bot')).toBeInTheDocument());
        expect(mockList).toHaveBeenCalled();
        expect(screen.getAllByText('deny').length).toBeGreaterThan(0);
    });

    it('creates a new agent identity', async () => {
        render(<AgentIdentitiesResourceTab />);
        await waitFor(() => expect(screen.getByText('billing-bot')).toBeInTheDocument());
        fireEvent.click(screen.getByText('New Agent'));
        const input = await screen.findByPlaceholderText('billing-bot');
        fireEvent.change(input, { target: { value: 'invoice-agent' } });
        fireEvent.click(screen.getByText('Create'));
        await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(
            expect.objectContaining({ name: 'invoice-agent', default_deny: true }),
        ));
    });

    it('opens the merged Edit dialog: identity fields + memberships (not grants)', async () => {
        render(<AgentIdentitiesResourceTab />);
        await waitFor(() => expect(screen.getByText('billing-bot')).toBeInTheDocument());
        // Single "Edit" action (Manage + Edit merged) opens the form dialog.
        fireEvent.click(screen.getByText('Edit'));
        await waitFor(() => expect(mockMembers).toHaveBeenCalledWith('agent-1'));
        expect(screen.getByText(/Resource-group memberships/)).toBeInTheDocument();
        // Grants are NOT managed here — they live under Agent Policies.
        expect(screen.getAllByText(/Governance → Agent Policies/).length).toBeGreaterThan(0);
    });

    describe('an identity past its expiry', () => {
        // The gateway refuses it at request time; its stored status stays
        // "active". The expiry is read on the browser's clock.
        const NOW = Date.parse('2026-11-13T12:00:00Z');
        const EXPIRED = '2026-11-12T08:30:00+00:00';

        beforeEach(() => {
            vi.spyOn(Date, 'now').mockReturnValue(NOW);
        });
        afterEach(() => {
            vi.restoreAllMocks();
        });

        it('is listed as expired, not as active, with the server\'s value', async () => {
            mockList.mockResolvedValue({
                agents: [agent({ expires_at: EXPIRED }), agent({ id: 'agent-2', name: 'fresh-bot', expires_at: '2027-01-01T00:00:00+00:00' })],
                total: 2,
            });
            render(<AgentIdentitiesResourceTab />);
            const expired = await screen.findByTestId('agent-status-agent-1');
            expect(expired).toHaveTextContent('expired');
            expect(expired).not.toHaveTextContent('active');
            expect(expired).toHaveAttribute(
                'title',
                'This identity expired (expires_at 2026-11-12T08:30:00+00:00). The gateway refuses every request made with it. Its stored status is still "active": nothing changes it when the expiry passes.',
            );
            expect(screen.getByTestId('agent-status-agent-2')).toHaveTextContent('active');
        });

        it('says so in the identity\'s dialog', async () => {
            mockList.mockResolvedValue({ agents: [agent({ expires_at: EXPIRED })], total: 1 });
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('Edit'));
            expect(await screen.findByTestId('agent-expired-note')).toHaveTextContent(
                'This identity expired (expires_at 2026-11-12T08:30:00+00:00). The gateway refuses every request made with it. Its stored status is still "active": nothing changes it when the expiry passes.',
            );
        });

        it('an identity that still stands shows its expiry in the dialog, and no note', async () => {
            mockList.mockResolvedValue({ agents: [agent({ expires_at: '2027-01-01T00:00:00+00:00' })], total: 1 });
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('Edit'));
            expect(await screen.findByTestId('agent-expiry')).toHaveTextContent('Expires 2027-01-01T00:00:00+00:00');
            expect(screen.queryByTestId('agent-expired-note')).toBeNull();
        });
    });

    describe('the expiry of an identity, in its dialog', () => {
        const NOW = Date.parse('2026-11-13T12:00:00Z');
        /** What the dialog sends for a local date and time typed into the field. */
        const sent = (local: string): string => new Date(local).toISOString();

        beforeEach(() => {
            vi.spyOn(Date, 'now').mockReturnValue(NOW);
            mockUpdate.mockResolvedValue(agent());
        });
        afterEach(() => {
            vi.restoreAllMocks();
        });

        const openEdit = async (over = {}) => {
            mockList.mockResolvedValue({ agents: [agent(over)], total: 1 });
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('Edit'));
            await waitFor(() => expect(mockMembers).toHaveBeenCalledWith('agent-1'));
            return screen.getByLabelText<HTMLInputElement>('Expires');
        };

        it('states the rule in plain words', async () => {
            await openEdit();
            expect(screen.getByTestId('agent-expiry-rule')).toHaveTextContent(
                'Leave empty for an identity that does not expire. The gateway refuses an identity that is past its expiry at the next request. To renew an expired identity, set a later time or clear the field.',
            );
        });

        it('a new identity is created without an expiry unless one is set', async () => {
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('New Agent'));
            fireEvent.change(await screen.findByPlaceholderText('billing-bot'), { target: { value: 'invoice-agent' } });
            expect(screen.getByLabelText('Expires')).toHaveValue('');
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalled());
            expect(mockCreate.mock.calls[0][0]).not.toHaveProperty('expires_at');
        });

        it('a new identity is created with the expiry that is set, as an instant with its zone', async () => {
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('New Agent'));
            fireEvent.change(await screen.findByPlaceholderText('billing-bot'), { target: { value: 'invoice-agent' } });
            fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2027-03-01T09:00' } });
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(expect.objectContaining({ expires_at: sent('2027-03-01T09:00') })));
            expect(sent('2027-03-01T09:00')).toMatch(/Z$/);
        });

        it('opens on the stored expiry, in the reader\'s own time, and does not send it back when it is not touched', async () => {
            const field = await openEdit({ expires_at: '2027-01-01T00:00:00+00:00' });
            expect(sent(field.value)).toBe('2027-01-01T00:00:00.000Z');
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
            expect(mockUpdate.mock.calls[0][1]).not.toHaveProperty('expires_at');
        });

        it('a stored expiry without a zone is the server\'s, which is UTC', async () => {
            const field = await openEdit({ expires_at: '2027-01-01T00:00:00' });
            expect(sent(field.value)).toBe('2027-01-01T00:00:00.000Z');
        });

        it('renews an expired identity: a later time is sent', async () => {
            const field = await openEdit({ expires_at: '2026-11-12T08:30:00+00:00' });
            expect(screen.getByTestId('agent-expired-note')).toBeInTheDocument();
            fireEvent.change(field, { target: { value: '2027-06-30T18:00' } });
            expect(screen.queryByTestId('agent-expiry-passed')).toBeNull();
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('agent-1', expect.objectContaining({ expires_at: sent('2027-06-30T18:00') })));
        });

        it('clears the expiry: null is sent, which the control plane stores as no expiry', async () => {
            const field = await openEdit({ expires_at: '2026-11-12T08:30:00+00:00' });
            fireEvent.click(screen.getByRole('button', { name: 'No expiry' }));
            expect(field).toHaveValue('');
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('agent-1', expect.objectContaining({ expires_at: null })));
        });

        it('has nothing to clear on an identity without an expiry, and sends none', async () => {
            await openEdit();
            expect(screen.queryByRole('button', { name: 'No expiry' })).toBeNull();
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
            expect(mockUpdate.mock.calls[0][1]).not.toHaveProperty('expires_at');
        });

        it('says what a time that has passed means, and still saves it', async () => {
            const field = await openEdit();
            fireEvent.change(field, { target: { value: '2026-01-01T00:00' } });
            expect(screen.getByTestId('agent-expiry-passed')).toHaveTextContent(
                'This time has passed. Saved like this, the gateway refuses this identity from its next request.',
            );
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('agent-1', expect.objectContaining({ expires_at: sent('2026-01-01T00:00') })));
        });
    });

    describe('the workload issuer of an identity', () => {
        const openNew = async () => {
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('New Agent'));
            fireEvent.change(await screen.findByPlaceholderText('billing-bot'), { target: { value: 'invoice-agent' } });
            await waitFor(() => expect(_fetchIdps).toHaveBeenCalled());
            return screen.getByLabelText<HTMLSelectElement>('Workload issuer');
        };
        const subject = () => screen.getByLabelText<HTMLInputElement>(/^IdP subject/);

        it('offers the workload issuers, not the providers agents do not authenticate with', async () => {
            const select = await openNew();
            await waitFor(() => expect(select.querySelectorAll('option').length).toBeGreaterThan(1));
            expect(Array.from(select.querySelectorAll('option')).map((o) => o.textContent)).toEqual([
                'None',
                'SPIRE (SPIFFE / SPIRE)',
                'GitHub (GitHub Actions)',
                'Entra (Microsoft Entra managed identity)',
            ]);
        });

        it('says what is wrong with a subject for the issuer\'s kind, and the server still decides', async () => {
            const select = await openNew();
            await waitFor(() => expect(select.querySelectorAll('option').length).toBe(4));
            fireEvent.change(select, { target: { value: 'spire' } });
            expect(subject().placeholder).toBe('spiffe://example.org/agents/billing');
            fireEvent.change(subject(), { target: { value: 'spiffe://other.org/x' } });
            expect(screen.getByTestId('agent-subject-problem')).toHaveTextContent(/trust domain, example\.org/);
            fireEvent.change(subject(), { target: { value: 'spiffe://example.org/agents/invoice' } });
            expect(screen.queryByTestId('agent-subject-problem')).toBeNull();
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(expect.objectContaining({
                idp_server_id: 'spire',
                idp_subject: 'spiffe://example.org/agents/invoice',
            })));
            expect(mockCreate.mock.calls[0][0]).not.toHaveProperty('required_claims');
        });

        it('starts a GitHub Actions identity with the claims it must pin, asks the Control Plane about them, and sends them typed', async () => {
            const select = await openNew();
            await waitFor(() => expect(select.querySelectorAll('option').length).toBe(4));
            fireEvent.change(select, { target: { value: 'gh' } });
            const names = screen.getAllByLabelText<HTMLInputElement>('Claim name').map((i) => i.value);
            expect(names).toEqual(['repository', 'environment']);
            await waitFor(() =>
                expect(mockCheckClaims).toHaveBeenLastCalledWith({ required_claims: { repository: '', environment: '' }, idp_server_id: 'gh' }),
            );
            const values = screen.getAllByLabelText<HTMLInputElement>('Claim value');
            fireEvent.change(values[0], { target: { value: 'acme/invoices' } });
            fireEvent.change(values[1], { target: { value: 'production' } });
            await waitFor(() =>
                expect(mockCheckClaims).toHaveBeenLastCalledWith({ required_claims: { repository: 'acme/invoices', environment: 'production' }, idp_server_id: 'gh' }),
            );
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(expect.objectContaining({
                idp_server_id: 'gh',
                required_claims: { repository: 'acme/invoices', environment: 'production' },
            })));
        });

        it('pre-fills an Entra identity\'s tenant from the issuer', async () => {
            const select = await openNew();
            await waitFor(() => expect(select.querySelectorAll('option').length).toBe(4));
            fireEvent.change(select, { target: { value: 'entra' } });
            expect(screen.getAllByLabelText<HTMLInputElement>('Claim name').map((i) => i.value)).toEqual(['tid']);
            expect(screen.getAllByLabelText<HTMLInputElement>('Claim value')[0].value).toBe(GUID);
            expect(screen.queryByTestId('claims-hint')).toBeNull();
        });

        it('shows what the issuer\'s preset needs pinned, in the Control Plane\'s words', async () => {
            mockCheckClaims.mockResolvedValue({ valid: true, problems: [], preset_problem: 'required_claims must pin environment or job_workflow_ref' });
            const select = await openNew();
            await waitFor(() => expect(select.querySelectorAll('option').length).toBe(4));
            fireEvent.change(select, { target: { value: 'gh' } });
            expect(await screen.findByTestId('claims-hint')).toHaveTextContent('required_claims must pin environment or job_workflow_ref');
        });

        it('does not save claims the Control Plane says it would refuse, and shows why', async () => {
            mockCheckClaims.mockResolvedValue({
                valid: false,
                problems: [{ member: 'exp', problem: 'is checked by the verifier and cannot be pinned' }],
                preset_problem: null,
            });
            await openNew();
            fireEvent.click(screen.getByRole('button', { name: /Add claim/ }));
            fireEvent.change(screen.getByLabelText('Claim name'), { target: { value: 'exp' } });
            fireEvent.change(screen.getByLabelText('Claim value'), { target: { value: '1' } });
            expect(await screen.findByTestId('claims-problems')).toHaveTextContent('exp: is checked by the verifier and cannot be pinned');
            expect(screen.getByText('Create')).toBeDisabled();
        });

        it('saves an empty pinned value, which the Control Plane accepts', async () => {
            await openNew();
            fireEvent.click(screen.getByRole('button', { name: /Add claim/ }));
            fireEvent.change(screen.getByLabelText('Claim name'), { target: { value: 'environment' } });
            await waitFor(() => expect(mockCheckClaims).toHaveBeenLastCalledWith({ required_claims: { environment: '' }, idp_server_id: null }));
            expect(screen.queryByTestId('claims-problems')).toBeNull();
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(expect.objectContaining({ required_claims: { environment: '' } })));
        });

        it('lets the Control Plane decide at save when its check cannot be reached', async () => {
            mockCheckClaims.mockRejectedValue(new Error('HTTP 503'));
            await openNew();
            fireEvent.click(screen.getByRole('button', { name: /Add claim/ }));
            fireEvent.change(screen.getByLabelText('Claim name'), { target: { value: 'environment' } });
            fireEvent.change(screen.getByLabelText('Claim value'), { target: { value: 'prod' } });
            expect(await screen.findByTestId('claims-check-unavailable')).toBeInTheDocument();
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(mockCreate).toHaveBeenCalledWith(expect.objectContaining({ required_claims: { environment: 'prod' } })));
        });

        it('opens a stored identity with its issuer and claims, and clears them with null', async () => {
            mockUpdate.mockResolvedValue(agent());
            mockList.mockResolvedValue({ agents: [agent({ idp_server_id: 'gh', idp_subject: 'repo:acme/x:environment:prod', required_claims: { repository_id: 7, environment: 'prod' } })], total: 1 });
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('Edit'));
            await waitFor(() => expect(screen.getByLabelText<HTMLSelectElement>('Workload issuer').value).toBe('gh'));
            expect(screen.getAllByLabelText<HTMLSelectElement>('Claim type').map((s) => s.value)).toEqual(['integer', 'string']);
            while (screen.queryAllByRole('button', { name: /^Remove/ }).length > 0) fireEvent.click(screen.getAllByRole('button', { name: /^Remove/ })[0]);
            fireEvent.click(screen.getByText('Save Changes'));
            await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('agent-1', expect.objectContaining({ idp_server_id: 'gh', required_claims: null })));
        });

        it('shows a coded refusal in the dialog\'s words', async () => {
            mockCreate.mockRejectedValueOnce(Object.assign(new Error('HTTP 422'), {
                status: 422,
                details: { detail: { code: 'required_claims_missing_for_preset', message: 'GitHub Actions identities must pin repository and environment.' } },
            }));
            await openNew();
            fireEvent.click(screen.getByText('Create'));
            await waitFor(() => expect(_toast.error).toHaveBeenCalledWith('GitHub Actions identities must pin repository and environment.'));
        });

        it('still opens when the providers cannot be read, and says so', async () => {
            _fetchIdps.mockRejectedValue(new Error('HTTP 500'));
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByText('New Agent'));
            expect(await screen.findByText(/Failed to load the identity providers/)).toBeInTheDocument();
        });
    });

    it('revokes an agent', async () => {
        render(<AgentIdentitiesResourceTab />);
        await waitFor(() => expect(screen.getByText('billing-bot')).toBeInTheDocument());
        fireEvent.click(screen.getByText('Revoke'));
        await waitFor(() => expect(mockRevoke).toHaveBeenCalledWith('agent-1'));
    });

    describe('deleting an identity', () => {
        const openDelete = async () => {
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            fireEvent.click(screen.getByRole('button', { name: 'Delete billing-bot' }));
            return screen.getByRole('dialog', { name: /Delete agent identity billing-bot/ });
        };

        it('asks for the name to be typed, says what goes with the identity, and deletes it', async () => {
            const dialog = await openDelete();
            expect(dialog).toHaveTextContent(/kept as a tombstone/);
            expect(dialog).toHaveTextContent(/grants and resource-group memberships are removed/);
            expect(dialog).toHaveTextContent(/API keys are revoked/);
            const confirm = screen.getByRole('button', { name: 'Delete identity' });
            expect(confirm).toBeDisabled();
            fireEvent.change(screen.getByLabelText(/Type billing-bot to confirm/), { target: { value: 'billing' } });
            expect(confirm).toBeDisabled();
            fireEvent.change(screen.getByLabelText(/Type billing-bot to confirm/), { target: { value: 'billing-bot' } });
            fireEvent.click(confirm);
            await waitFor(() => expect(mockDelete).toHaveBeenCalledWith('agent-1'));
            await waitFor(() => expect(_toast.success).toHaveBeenCalledWith('Agent identity billing-bot deleted', '2 grants and 1 membership removed, 1 API key revoked.'));
            expect(mockList).toHaveBeenCalledTimes(2);
        });

        it('names the runs and holds that refuse the delete, and keeps the dialog open', async () => {
            mockDelete.mockRejectedValueOnce(Object.assign(new Error('HTTP 409'), {
                status: 409,
                details: { detail: { code: 'agent_identity_in_use', message: 'Agent identity \'billing-bot\' is not deleted.', open_runs: ['task-7'], pending_approvals: ['hold-3'] } },
            }));
            await openDelete();
            fireEvent.change(screen.getByLabelText(/Type billing-bot to confirm/), { target: { value: 'billing-bot' } });
            fireEvent.click(screen.getByRole('button', { name: 'Delete identity' }));
            const refusal = await screen.findByTestId('agent-delete-refusal');
            expect(refusal).toHaveTextContent('Agent identity \'billing-bot\' is not deleted.');
            expect(refusal).toHaveTextContent('task-7');
            expect(refusal).toHaveTextContent('hold-3');
            expect(screen.getByRole('dialog', { name: /Delete agent identity/ })).toBeInTheDocument();
        });

        it('offers no delete to an administrator without agent_identity:delete', async () => {
            granted.clear();
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            expect(screen.queryByRole('button', { name: 'Delete billing-bot' })).toBeNull();
        });

        it('lists deleted identities only when asked, as tombstones without actions', async () => {
            render(<AgentIdentitiesResourceTab />);
            await screen.findByText('billing-bot');
            expect(mockList).toHaveBeenLastCalledWith({ include_deleted: false });
            mockList.mockResolvedValue({ agents: [agent({ status: 'deleted', enabled: false, deleted_at: '2026-11-20T10:00:00+00:00', deleted_by: 'admin' })], total: 1 });
            fireEvent.click(screen.getByLabelText('Show deleted identities'));
            await waitFor(() => expect(mockList).toHaveBeenLastCalledWith({ include_deleted: true }));
            expect(await screen.findByTestId('agent-status-agent-1')).toHaveTextContent('deleted');
            expect(screen.queryByRole('button', { name: 'Delete billing-bot' })).toBeNull();
            expect(screen.queryByText('Revoke')).toBeNull();
        });
    });
});

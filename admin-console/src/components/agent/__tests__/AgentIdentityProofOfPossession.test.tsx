/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An agent identity's proof of possession: its credential binding (which
 * forms authenticate it, with the compact trade-off beside the choice, mutual
 * TLS offered only where the agent can present a certificate), and its
 * certificate denials (listed, added by PEM or thumbprint with a reason,
 * removed), every refusal in words.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const _toast = { showToast: vi.fn(), success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() };
vi.mock('../../common/Toast', () => ({ useToast: () => _toast }));
const granted = new Set<string>();
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

const client = {
    listAgentIdentities: vi.fn(),
    createAgentIdentity: vi.fn(),
    updateAgentIdentity: vi.fn(),
    revokeAgentIdentity: vi.fn(),
    listAgentMemberships: vi.fn(),
    checkRequiredClaims: vi.fn(),
    deleteAgentIdentity: vi.fn(),
    addAgentMembership: vi.fn(),
    removeAgentMembership: vi.fn(),
    listAgentReleases: vi.fn(),
    listCertificateDenials: vi.fn(),
    createCertificateDenial: vi.fn(),
    deleteCertificateDenial: vi.fn(),
};
const fetchTree = vi.fn();
const fetchIdps = vi.fn();
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client, fetchGroupHierarchyTree: fetchTree, fetchIdPConfigs: fetchIdps }) }));

import AgentIdentitiesResourceTab from '../AgentIdentitiesResourceTab';

const IDPS = {
    spire: { id: 'spire', name: 'SPIRE', enabled: true, protocol: 'oidc', issuer: 'spiffe://example.org', workload_kind: 'spiffe', spiffe_trust_domain: 'example.org', trust_bundle_sources: [{ id: 'tbsrc-1' }] },
    k8s: { id: 'k8s', name: 'Cluster', enabled: true, protocol: 'oidc', issuer: 'https://k8s.test', workload_kind: 'kubernetes' },
};
const X5T = 'Zx9_-abcdefghijklmnopqrstuvwxyz0123456789AB';
const agent = (over: Record<string, unknown> = {}) => ({
    id: 'agent-1', tenant_id: 't', name: 'billing-bot', source: 'idp', enabled: true, status: 'active', default_deny: true, enforcement_mode: 'enforce',
    idp_server_id: 'spire', idp_subject: 'spiffe://example.org/billing', credential_binding: 'any', ...over,
});
const DENIAL = { id: 'certdeny-1', x5t_s256: X5T, spiffe_id: 'spiffe://example.org/billing', not_after: '2026-11-22T11:00:00Z', reason: 'stolen laptop', created_by: 'alice', created_at: '2026-11-22T10:00:00Z' };

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    granted.clear();
    client.listAgentIdentities.mockResolvedValue({ agents: [agent()], total: 1 });
    client.listAgentMemberships.mockResolvedValue({ memberships: [], total: 0 });
    client.listAgentReleases.mockResolvedValue({ releases: [], total: 0, approved_versions: [], implementation_name: null, require_release: false, current_release_id: null, agent_id: 'agent-1' });
    client.checkRequiredClaims.mockResolvedValue({ valid: true, problems: [], preset_problem: null });
    client.updateAgentIdentity.mockResolvedValue(agent());
    client.createAgentIdentity.mockResolvedValue(agent({ id: 'agent-2' }));
    client.listCertificateDenials.mockResolvedValue({ denials: [{ ...DENIAL }], total: 1 });
    client.createCertificateDenial.mockResolvedValue({ ...DENIAL, id: 'certdeny-2' });
    client.deleteCertificateDenial.mockResolvedValue(undefined);
    fetchTree.mockResolvedValue({ tree: [] });
    fetchIdps.mockResolvedValue({ idps: IDPS, total: 2, enabled_count: 2 });
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

async function edit() {
    render(<AgentIdentitiesResourceTab />);
    fireEvent.click(await screen.findByText('Edit'));
    return screen.findByLabelText('Credential binding');
}

describe('the credential binding', () => {
    it('shows the stored binding with the compact trade-off, and sends a change', async () => {
        const select = await edit();
        expect(select).toHaveValue('any');
        const table = screen.getByTestId('trade-offs-bindings');
        expect(within(table).getByTestId('trade-off-pop')).toHaveTextContent(/Proof of possession only/);
        expect(within(table).getByTestId('trade-off-any')).toHaveAttribute('data-selected', 'true');
        fireEvent.change(select, { target: { value: 'pop' } });
        expect(within(table).getByTestId('trade-off-pop')).toHaveAttribute('data-selected', 'true');
        fireEvent.click(screen.getByText('Save Changes'));
        await waitFor(() => expect(client.updateAgentIdentity).toHaveBeenCalledWith('agent-1', expect.objectContaining({ credential_binding: 'pop' })));
    });

    it('does not send an unchanged binding', async () => {
        await edit();
        fireEvent.click(screen.getByText('Save Changes'));
        await waitFor(() => expect(client.updateAgentIdentity).toHaveBeenCalled());
        expect(client.updateAgentIdentity.mock.calls[0][1]).not.toHaveProperty('credential_binding');
    });

    it('offers mutual TLS only to an agent that can present a certificate, and says why not', async () => {
        client.listAgentIdentities.mockResolvedValue({ agents: [agent({ idp_server_id: 'k8s', idp_subject: 'system:serviceaccount:a:b' })], total: 1 });
        await edit();
        expect(screen.getByRole('option', { name: /Mutual TLS only/ })).toBeDisabled();
        expect(screen.getByTestId('binding-mtls-unavailable')).toHaveTextContent(/Only an agent of a SPIFFE issuer/);
    });

    it('creates an identity with the binding chosen', async () => {
        render(<AgentIdentitiesResourceTab />);
        fireEvent.click(await screen.findByText('New Agent'));
        fireEvent.change(await screen.findByPlaceholderText('billing-bot'), { target: { value: 'pop-bot' } });
        fireEvent.change(screen.getByLabelText('Credential binding'), { target: { value: 'token' } });
        fireEvent.click(screen.getByText('Create'));
        await waitFor(() => expect(client.createAgentIdentity).toHaveBeenCalledWith(expect.objectContaining({ name: 'pop-bot', credential_binding: 'token' })));
    });

    it('puts the Control Plane\'s binding refusal into words', async () => {
        client.updateAgentIdentity.mockRejectedValue(new GatewayAPIError('x', 422, undefined, { detail: { code: 'credential_binding_unavailable', binding: 'mtls', reason: 'no_trust_bundle', message: 'raw' } }));
        const select = await edit();
        fireEvent.change(select, { target: { value: 'mtls' } });
        fireEvent.click(screen.getByText('Save Changes'));
        await waitFor(() => expect(_toast.error).toHaveBeenCalledWith(expect.stringMatching(/cannot be bound to mtls: .*trust bundle/)));
    });
});

describe('certificate denials', () => {
    it('counts an agent\'s denied certificates in the list, from its record', async () => {
        client.listAgentIdentities.mockResolvedValue({ agents: [agent({ certificate_denial_count: 3 }), agent({ id: 'agent-2', name: 'clean-bot', certificate_denial_count: 0 })], total: 2 });
        render(<AgentIdentitiesResourceTab />);
        expect(await screen.findByTestId('agent-denials-agent-1')).toHaveTextContent('3 certificates denied');
        expect(screen.queryByTestId('agent-denials-agent-2')).toBeNull();
        expect(client.listCertificateDenials).not.toHaveBeenCalled();
    });

    it('lists the denials of the agent; a reader adds and removes none', async () => {
        await edit();
        const row = await screen.findByTestId('denial-certdeny-1');
        expect(row).toHaveTextContent(X5T);
        expect(row).toHaveTextContent('stolen laptop');
        expect(row).toHaveTextContent('alice');
        expect(screen.queryByRole('button', { name: /Deny a certificate/ })).toBeNull();
        expect(within(row).queryByRole('button', { name: /Remove/ })).toBeNull();
    });

    it('denies a certificate by its thumbprint with a reason', async () => {
        granted.add('agent_identity:write');
        await edit();
        fireEvent.click(await screen.findByRole('button', { name: /Deny a certificate/ }));
        const dialog = screen.getByRole('dialog', { name: /Deny a certificate of billing-bot/ });
        fireEvent.click(within(dialog).getByLabelText(/By thumbprint/));
        fireEvent.change(within(dialog).getByLabelText(/x5t#S256/), { target: { value: 'too-short' } });
        expect(within(dialog).getByTestId('denial-problem')).toHaveTextContent(/43 base64url/);
        fireEvent.change(within(dialog).getByLabelText(/x5t#S256/), { target: { value: X5T } });
        fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: 'leaked' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Deny' }));
        await waitFor(() => expect(client.createCertificateDenial).toHaveBeenCalledWith('agent-1', { x5t_s256: X5T, reason: 'leaked' }));
    });

    it('denies a certificate by its PEM, and shows a refusal by its problem code', async () => {
        granted.add('agent_identity:write');
        client.createCertificateDenial.mockRejectedValue(new GatewayAPIError('x', 422, undefined, { detail: { code: 'certificate_denial_invalid', problem: 'wrong_agent', message: 'raw' } }));
        await edit();
        fireEvent.click(await screen.findByRole('button', { name: /Deny a certificate/ }));
        const dialog = screen.getByRole('dialog', { name: /Deny a certificate of billing-bot/ });
        fireEvent.change(within(dialog).getByLabelText(/Certificate \(PEM\)/), { target: { value: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----' } });
        fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: 'leaked' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Deny' }));
        expect(await within(dialog).findByRole('alert')).toHaveTextContent(/issued to another workload/);
    });

    it('removes a denial after saying what it does', async () => {
        granted.add('agent_identity:write');
        await edit();
        const row = await screen.findByTestId('denial-certdeny-1');
        fireEvent.click(within(row).getByRole('button', { name: /Remove/ }));
        const dialog = screen.getByRole('dialog', { name: /Remove this denial/ });
        expect(dialog).toHaveTextContent(/authenticates again/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
        await waitFor(() => expect(client.deleteCertificateDenial).toHaveBeenCalledWith('agent-1', 'certdeny-1'));
    });
});

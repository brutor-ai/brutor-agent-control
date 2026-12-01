/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Integrations → Credentials: the methods in the order OIDC,
 * mTLS, shared secret (the fallback, at most 90 days); the secret shown once
 * and never kept; rotate, renew, suspend, reinstate and revoke, each asked
 * first; read-only without the manage permission; an Inbox action opens the
 * credential it names.
 */

import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const mock = {
    list: vi.fn(),
    create: vi.fn(),
    rotate: vi.fn(),
    renew: vi.fn(),
    suspend: vi.fn(),
    reinstate: vi.fn(),
    revoke: vi.fn(),
    idps: vi.fn(),
};
const granted = new Set<string>();

vi.mock('../../../hooks/useAuth', () => {
    const gatewayClient = {
        listIntegrationCredentials: (...a: unknown[]): unknown => mock.list(...a),
        createIntegrationCredential: (...a: unknown[]): unknown => mock.create(...a),
        rotateIntegrationCredential: (...a: unknown[]): unknown => mock.rotate(...a),
        renewIntegrationCredential: (...a: unknown[]): unknown => mock.renew(...a),
        suspendIntegrationCredential: (...a: unknown[]): unknown => mock.suspend(...a),
        reinstateIntegrationCredential: (...a: unknown[]): unknown => mock.reinstate(...a),
        revokeIntegrationCredential: (...a: unknown[]): unknown => mock.revoke(...a),
        fetchIdPConfigs: (...a: unknown[]): unknown => mock.idps(...a),
    };
    return { useAuth: () => ({ gatewayClient, hasPermission: (p: string) => granted.has(p), user: { tenant_id: 'default' } }) };
});

import IntegrationCredentialsPanel from '../IntegrationCredentialsPanel';
import { createBody, partnerIdps, type IntegrationCredential } from '../../../lib/integrations';

const BASE: IntegrationCredential = {
    id: 'int-sec',
    name: 'acme poster',
    source_name: 'acme-sec',
    auth_method: 'secret',
    key_prefix: 'brutor_int_abcde',
    oidc_idp_server_id: null,
    oidc_subject: null,
    oidc_audience: null,
    mtls_idp_server_id: null,
    mtls_spiffe_id: null,
    scope: 'findings:write',
    created_by: 'admin',
    created_at: '2026-11-23T12:00:00Z',
    rotated_at: null,
    expires_at: '2027-02-21T12:00:00Z',
    previous_key_expires_at: null,
    revoked_at: null,
    revoked_by: null,
    suspended_at: null,
    suspended_reason: null,
    last_used_at: null,
    state: 'active',
};
const OIDC: IntegrationCredential = { ...BASE, id: 'int-oidc', name: 'acme oidc', auth_method: 'oidc', key_prefix: null, oidc_idp_server_id: 'idp-jwt', oidc_subject: 'acme', oidc_audience: 'brutor-integrations:default', state: 'expiring' };
const SUSPENDED: IntegrationCredential = { ...BASE, id: 'int-susp', name: 'acme old', state: 'suspended', suspended_at: '2026-11-23T11:00:00Z', suspended_reason: 'rate_abuse' };
const REVOKED: IntegrationCredential = { ...BASE, id: 'int-rev', name: 'acme gone', state: 'revoked', revoked_at: '2026-11-22T00:00:00Z' };

const IDPS = {
    idps: {
        'idp-jwt': { id: 'idp-jwt', name: 'Acme issuer', protocol: 'oidc', workload_kind: 'generic_oidc', jwks_uri: 'https://acme/jwks' },
        'idp-spiffe': { id: 'idp-spiffe', name: 'Acme mesh', protocol: 'oidc', workload_kind: 'spiffe', spiffe_trust_domain: 'acme.example' },
        'idp-aws': { id: 'idp-aws', name: 'AWS', protocol: 'oidc', workload_kind: 'aws_iam', jwks_uri: 'x' },
        'idp-person': { id: 'idp-person', name: 'Okta', protocol: 'oidc', workload_kind: null, jwks_uri: 'x' },
        'idp-nojwks': { id: 'idp-nojwks', name: 'No JWKS', protocol: 'oidc', workload_kind: 'generic_oidc' },
    },
};

let setItem: MockInstance<Storage['setItem']>;

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('integration_credentials:read');
    granted.add('integration_credentials:manage');
    mock.list.mockResolvedValue([BASE, OIDC, SUSPENDED, REVOKED]);
    mock.idps.mockResolvedValue(IDPS);
    setItem = vi.spyOn(Storage.prototype, 'setItem');
});

afterEach(() => {
    setItem.mockRestore();
    cleanup();
});

describe('the identity providers a credential may name', () => {
    it('are JWT workload issuers with a JWKS for OIDC, SPIFFE providers for mTLS', () => {
        expect(partnerIdps(IDPS)).toEqual([
            { id: 'idp-jwt', name: 'Acme issuer', method: 'oidc', trust_domain: null },
            { id: 'idp-spiffe', name: 'Acme mesh', method: 'mtls', trust_domain: 'acme.example' },
        ]);
        expect(partnerIdps(null)).toEqual([]);
    });
});

describe('the create body', () => {
    const draft = { method: 'oidc' as const, name: 'n', source_name: 'acme-sec', expires: '', oidc_idp: 'idp-jwt', oidc_subject: 's', oidc_audience: '', mtls_idp: 'idp-spiffe', mtls_spiffe_id: 'spiffe://acme.example/poster' };

    it('carries the method’s fields only, and the audience only when typed', () => {
        expect(createBody(draft).body).toEqual({ name: 'n', source_name: 'acme-sec', auth_method: 'oidc', oidc_idp_server_id: 'idp-jwt', oidc_subject: 's' });
        expect(createBody({ ...draft, method: 'mtls' }).body).toEqual({ name: 'n', source_name: 'acme-sec', auth_method: 'mtls', mtls_idp_server_id: 'idp-spiffe', mtls_spiffe_id: 'spiffe://acme.example/poster' });
        expect(createBody({ ...draft, method: 'secret' }).body).toEqual({ name: 'n', source_name: 'acme-sec', auth_method: 'secret' });
    });

    it('is withheld with the problem named', () => {
        expect(createBody({ ...draft, source_name: 'Acme Sec' }).problems.source_name).toMatch(/lower-case/);
        expect(createBody({ ...draft, oidc_subject: ' ' }).problems.oidc_subject).toBeTruthy();
        expect(createBody({ ...draft, method: 'mtls', mtls_spiffe_id: 'spiffe://acme.example' }).problems.mtls_spiffe_id).toBeTruthy();
        const far = new Date(Date.now() + 100 * 86_400_000).toISOString().slice(0, 10);
        expect(createBody({ ...draft, method: 'secret', expires: far }).problems.expires).toBe('At most 90 days from now.');
        expect(createBody({ ...draft, method: 'oidc', expires: far }).problems.expires).toBeUndefined();
    });
});

describe('the list', () => {
    it('shows each credential with its method, state and expiry; expiring and suspended stand out', async () => {
        render(<IntegrationCredentialsPanel />);
        const table = await screen.findByTestId('integration-credentials-table');
        expect(within(table).getByTestId('integration-credential-int-sec')).toHaveTextContent('Shared secret');
        expect(within(table).getByTestId('integration-credential-int-sec')).toHaveTextContent('fallback');
        expect(within(table).getByTestId('integration-state-int-oidc')).toHaveTextContent('Expiring (14 days or less)');
        expect(within(table).getByTestId('integration-credential-int-susp')).toHaveTextContent('too many requests over its limits (automatic)');
        await waitFor(() => expect(within(table).getByTestId('integration-credential-int-oidc')).toHaveTextContent('Acme issuer, sub acme, aud brutor-integrations:default'));
    });

    it('offers each action only where it applies', async () => {
        render(<IntegrationCredentialsPanel />);
        const row = (id: string) => within(screen.getByTestId(`integration-credential-${id}`));
        await screen.findByTestId('integration-credentials-table');
        expect(row('int-sec').getByRole('button', { name: 'Rotate' })).toBeInTheDocument();
        expect(row('int-sec').queryByRole('button', { name: 'Renew' })).toBeNull();
        expect(row('int-sec').getByRole('button', { name: 'Suspend' })).toBeInTheDocument();
        expect(row('int-oidc').getByRole('button', { name: 'Renew' })).toBeInTheDocument();
        expect(row('int-oidc').queryByRole('button', { name: 'Rotate' })).toBeNull();
        expect(row('int-susp').getByRole('button', { name: 'Reinstate' })).toBeInTheDocument();
        expect(row('int-susp').queryByRole('button', { name: 'Suspend' })).toBeNull();
        expect(row('int-rev').queryAllByRole('button')).toEqual([]);
    });

    it('is read-only without the manage permission', async () => {
        granted.delete('integration_credentials:manage');
        render(<IntegrationCredentialsPanel />);
        await screen.findByTestId('integration-credentials-table');
        expect(screen.queryByRole('button', { name: /New credential/ })).toBeNull();
        expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull();
        expect(mock.idps).not.toHaveBeenCalled();
    });

    it('highlights the credential an Inbox action opened', async () => {
        render(<IntegrationCredentialsPanel focusCredentialId="int-oidc" />);
        expect(await screen.findByTestId('integration-credential-int-oidc')).toHaveClass('bg-primary-pale');
        expect(screen.getByTestId('integration-credential-int-sec')).not.toHaveClass('bg-primary-pale');
    });
});

describe('creating', () => {
    it('offers OIDC and mTLS first as recommended, the shared secret last as the fallback', async () => {
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(await screen.findByRole('button', { name: /New credential/ }));
        const methods = within(screen.getByRole('radiogroup', { name: 'Authentication method' })).getAllByRole('radio');
        expect(methods).toHaveLength(3);
        expect(screen.getByTestId('integration-method-oidc')).toHaveTextContent('recommended');
        expect(screen.getByTestId('integration-method-mtls')).toHaveTextContent('recommended');
        expect(screen.getByTestId('integration-method-secret')).toHaveTextContent('fallback');
        expect(screen.getByTestId('integration-method-secret')).toHaveTextContent('at most 90 days');
        expect((methods[0] as HTMLInputElement).checked).toBe(true);
        // The issuers offered are the JWT workload issuers only.
        const issuer = await screen.findByRole('combobox', { name: 'Token issuer' });
        await waitFor(() => expect(within(issuer).getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose…', 'Acme issuer']));
        expect(screen.getByText('Empty: brutor-integrations:default')).toBeInTheDocument();
    });

    it('creates an OIDC credential, with nothing secret to show', async () => {
        mock.create.mockResolvedValue({ credential: { ...OIDC, state: 'active' }, secret: null });
        const onCreated = vi.fn();
        render(<IntegrationCredentialsPanel onCreated={onCreated} />);
        fireEvent.click(await screen.findByRole('button', { name: /New credential/ }));
        const form = screen.getByTestId('integration-create');
        await waitFor(() => expect(within(form).getAllByRole('option').length).toBeGreaterThan(1));
        const inputs = within(form).getAllByRole('textbox');
        fireEvent.change(inputs[0], { target: { value: 'acme oidc' } });
        fireEvent.change(inputs[1], { target: { value: 'acme-sec' } });
        fireEvent.change(within(form).getByRole('combobox', { name: 'Token issuer' }), { target: { value: 'idp-jwt' } });
        fireEvent.change(inputs[2], { target: { value: 'acme-poster' } });
        fireEvent.click(within(form).getByRole('button', { name: 'Create credential' }));
        await waitFor(() =>
            expect(mock.create).toHaveBeenCalledWith({ name: 'acme oidc', source_name: 'acme-sec', auth_method: 'oidc', oidc_idp_server_id: 'idp-jwt', oidc_subject: 'acme-poster' }),
        );
        expect(await screen.findByTestId('integration-notice')).toHaveTextContent('Workload identity (OIDC)');
        expect(onCreated).toHaveBeenCalled();
        expect(screen.queryByTestId('integration-secret')).toBeNull();
    });

    it('creates a shared secret and shows it once, never storing it; closed, it is gone', async () => {
        mock.create.mockResolvedValue({ credential: BASE, secret: 'brutor_int_THE-SECRET' });
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(await screen.findByRole('button', { name: /New credential/ }));
        const form = screen.getByTestId('integration-create');
        fireEvent.click(within(form).getAllByRole('radio')[2]);
        const inputs = within(form).getAllByRole('textbox');
        fireEvent.change(inputs[0], { target: { value: 'acme poster' } });
        fireEvent.change(inputs[1], { target: { value: 'acme-sec' } });
        fireEvent.click(within(form).getByRole('button', { name: 'Create credential' }));
        expect(await screen.findByTestId('integration-secret')).toHaveTextContent('brutor_int_THE-SECRET');
        expect(screen.getByRole('dialog', { name: 'Integration credential created' })).toHaveTextContent('Authorization: Bearer');
        fireEvent.click(screen.getByRole('button', { name: 'Done' }));
        expect(screen.queryByTestId('integration-secret')).toBeNull();
        expect(document.body.textContent).not.toContain('brutor_int_THE-SECRET');
        expect(setItem).not.toHaveBeenCalled();
        expect(window.location.href).not.toContain('THE-SECRET');
    });

    it('shows the Control Plane’s refusal', async () => {
        mock.create.mockRejectedValue(new GatewayAPIError('x', 409, undefined, { detail: { code: 'integration_credential_identity_exists', message: 'Another credential is bound to that subject.' } }));
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(await screen.findByRole('button', { name: /New credential/ }));
        const form = screen.getByTestId('integration-create');
        fireEvent.click(within(form).getAllByRole('radio')[2]);
        const inputs = within(form).getAllByRole('textbox');
        fireEvent.change(inputs[0], { target: { value: 'n' } });
        fireEvent.change(inputs[1], { target: { value: 'acme-sec' } });
        fireEvent.click(within(form).getByRole('button', { name: 'Create credential' }));
        expect(await screen.findByTestId('integration-create-error')).toHaveTextContent('Another credential is bound to that subject.');
    });
});

describe('the actions, each asked first', () => {
    it('rotates a shared secret with an overlap, and shows the new secret once', async () => {
        mock.rotate.mockResolvedValue({ credential: { ...BASE, previous_key_expires_at: '2026-11-25T00:00:00Z' }, secret: 'brutor_int_NEXT' });
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(within(await screen.findByTestId('integration-credential-int-sec')).getByRole('button', { name: 'Rotate' }));
        const dialog = screen.getByRole('dialog', { name: 'Rotate the shared secret' });
        fireEvent.change(within(dialog).getByRole('spinbutton', { name: 'Overlap (hours)' }), { target: { value: '200' } });
        expect(within(dialog).getByRole('button', { name: 'Rotate' })).toBeDisabled();
        fireEvent.change(within(dialog).getByRole('spinbutton', { name: 'Overlap (hours)' }), { target: { value: '48' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Rotate' }));
        await waitFor(() => expect(mock.rotate).toHaveBeenCalledWith('int-sec', { overlap_hours: 48 }));
        expect(await screen.findByTestId('integration-secret')).toHaveTextContent('brutor_int_NEXT');
    });

    it('renews an OIDC binding', async () => {
        const expiresAt = '2027-11-24T00:00:00Z';
        mock.renew.mockResolvedValue({ ...OIDC, state: 'active', expires_at: expiresAt });
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(within(await screen.findByTestId('integration-credential-int-oidc')).getByRole('button', { name: 'Renew' }));
        fireEvent.click(within(screen.getByRole('dialog', { name: 'Renew the binding' })).getByRole('button', { name: 'Renew' }));
        await waitFor(() => expect(mock.renew).toHaveBeenCalledWith('int-oidc', {}));
        expect(await screen.findByTestId('integration-notice')).toHaveTextContent(`expires on ${expiresAt.slice(0, 10)}`);
    });

    it('suspends with a required reason', async () => {
        mock.suspend.mockResolvedValue({ ...BASE, state: 'suspended' });
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(within(await screen.findByTestId('integration-credential-int-sec')).getByRole('button', { name: 'Suspend' }));
        const dialog = screen.getByRole('dialog', { name: 'Suspend the credential' });
        expect(dialog).toHaveTextContent('can no longer post findings');
        expect(within(dialog).getByRole('button', { name: 'Suspend' })).toBeDisabled();
        fireEvent.change(within(dialog).getByRole('textbox', { name: 'Reason' }), { target: { value: '  partner reported a leak ' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Suspend' }));
        await waitFor(() => expect(mock.suspend).toHaveBeenCalledWith('int-sec', 'partner reported a leak'));
        expect(await screen.findByTestId('integration-notice')).toHaveTextContent('is suspended');
    });

    it('reinstates with a reason, and says why the Control Plane refused', async () => {
        mock.reinstate.mockRejectedValue(new GatewayAPIError('x', 409, undefined, { detail: { code: 'integration_credential_not_suspended' } }));
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(within(await screen.findByTestId('integration-credential-int-susp')).getByRole('button', { name: 'Reinstate' }));
        const dialog = screen.getByRole('dialog', { name: 'Reinstate the credential' });
        fireEvent.change(within(dialog).getByRole('textbox', { name: 'Reason' }), { target: { value: 'fixed' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Reinstate' }));
        expect(await screen.findByTestId('integration-dialog-error')).toHaveTextContent('The credential is not suspended.');
    });

    it('revokes after confirmation, and not without it', async () => {
        mock.revoke.mockResolvedValue(undefined);
        render(<IntegrationCredentialsPanel />);
        fireEvent.click(within(await screen.findByTestId('integration-credential-int-sec')).getByRole('button', { name: 'Revoke' }));
        expect(await screen.findByText(/cannot be undone/)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
        expect(mock.revoke).not.toHaveBeenCalled();
        fireEvent.click(within(screen.getByTestId('integration-credential-int-sec')).getByRole('button', { name: 'Revoke' }));
        // The dialog's own button: the table's rows hold the others.
        const table = screen.getByTestId('integration-credentials-table');
        const confirm = screen.getAllByRole('button', { name: 'Revoke' }).filter((b) => !table.contains(b));
        expect(confirm).toHaveLength(1);
        fireEvent.click(confirm[0]);
        await waitFor(() => expect(mock.revoke).toHaveBeenCalledWith('int-sec'));
    });
});

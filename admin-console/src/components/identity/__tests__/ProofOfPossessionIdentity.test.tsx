/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Proof of possession on an AI System's identity view: the credential binding
 * trade-offs, the credential forms panel (which forms the installation
 * offers, which each agent can present and why not), the level badge, and
 * the credentials list that groups an agent's X.509-SVIDs by SPIFFE ID with
 * a certificate count and shows its denials.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';

const client = { fetchCredentialForms: vi.fn(), listCertificateDenials: vi.fn() };
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ gatewayClient: client, hasPermission: () => true }) }));

import { BindingTradeOffs } from '../IdentityTradeOffs';
import CredentialFormsPanel from '../CredentialFormsPanel';
import IdentityCredentialsTable from '../IdentityCredentialsTable';
import LevelBadge from '../LevelBadge';
import { parseCredentialForms } from '../../../lib/credentialForms';
import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import type { IdentityCredentialList } from '../../../lib/identityPolicy';

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('BindingTradeOffs', () => {
    it('compares the four bindings compactly, marks the chosen one and says how mTLS and DPoP differ', () => {
        render(<BindingTradeOffs selected="mtls" />);
        const box = screen.getByTestId('trade-offs-bindings');
        expect(within(box).getAllByTestId(/^trade-off-[a-z]+$/).map((r) => r.dataset.testid)).toEqual(['trade-off-any', 'trade-off-token', 'trade-off-mtls', 'trade-off-pop']);
        expect(within(box).getByTestId('trade-off-mtls')).toHaveAttribute('data-selected', 'true');
        expect(within(box).queryByTestId('trade-off-mtls-pros')).toBeNull();
        expect(within(box).getByTestId('trade-offs-note')).toHaveTextContent(/DPoP/);
        expect(within(box).getByTestId('trade-offs-note')).toHaveTextContent(/mutual TLS/);
    });
});

describe('LevelBadge', () => {
    it('names the level, and none outside the ladder', () => {
        const { rerender } = render(<LevelBadge level="workload_pop" />);
        expect(screen.getByTestId('level-badge')).toHaveTextContent('Workload + proof of possession');
        expect(screen.getByTestId('level-badge')).toHaveAttribute('data-level', 'workload_pop');
        rerender(<LevelBadge level={null} />);
        expect(screen.getByTestId('level-badge')).toHaveTextContent('outside the ladder');
    });
});

const FORMS = {
    required: 'workload_pop',
    stage: 'active',
    forms: [
        { form: 'workload_token', level: 'workload', credential_kind: 'workload_token', label: 'workload token (bearer)', offered: true },
        { form: 'dpop_brutor_token', level: 'workload_pop', credential_kind: 'brutor_token', label: 'DPoP-bound Brutor token', offered: true },
        { form: 'x509_svid', level: 'workload_pop', credential_kind: 'x509_svid', label: 'X.509-SVID over mutual TLS', offered: false, not_offered_reason: 'no_certificate_listener' },
    ],
    capabilities: { replica_id: 'core-1', dpop: true, mtls_listener: false, proxy_listener: false, forwarded_client_cert: 'off', forwarded_self_test: 'not_applicable', certificate_forms_available: false },
    agents: [
        {
            agent_id: 'agent-1',
            name: 'billing-bot',
            credential_binding: 'token',
            forms: [
                { form: 'workload_token', presentable: true, reasons: [] },
                { form: 'dpop_brutor_token', presentable: true, reasons: [] },
                { form: 'x509_svid', presentable: false, reasons: ['binding_excludes_form', 'form_not_offered'] },
            ],
        },
        { agent_id: 'agent-2', name: 'scorer', credential_binding: 'any', forms: [{ form: 'dpop_brutor_token', presentable: false, reasons: ['no_workload_issuer'] }] },
    ],
    total: 2,
};

describe('CredentialFormsPanel', () => {
    it('lists the forms the installation offers, at their level, and why one is not offered', async () => {
        client.fetchCredentialForms.mockResolvedValue(parseCredentialForms(FORMS));
        render(<CredentialFormsPanel aiSystemId="rg-1" />);
        const offer = await screen.findByTestId('forms-offer-x509_svid');
        expect(offer).toHaveTextContent('X.509-SVID over mutual TLS');
        expect(offer).toHaveTextContent(/Not offered: the gateway runs no mutual-TLS listener/);
        expect(screen.getByTestId('forms-offer-dpop_brutor_token')).toHaveTextContent('Offered');
        expect(screen.getByTestId('forms-capabilities')).toHaveTextContent(/No mutual-TLS listener/);
        expect(client.fetchCredentialForms).toHaveBeenCalledWith('rg-1');
    });

    it('shows for each agent which forms it can present and why not, and who reaches the required level', async () => {
        client.fetchCredentialForms.mockResolvedValue(parseCredentialForms(FORMS));
        render(<CredentialFormsPanel aiSystemId="rg-1" />);
        const row = await screen.findByTestId('forms-agent-agent-1');
        expect(row).toHaveTextContent('billing-bot');
        expect(row).toHaveTextContent('Tokens only');
        expect(within(row).getByTestId('forms-agent-agent-1-x509_svid')).toHaveTextContent(/credential binding does not admit this form/);
        expect(within(row).getByTestId('forms-agent-agent-1-dpop_brutor_token')).toHaveAttribute('data-presentable', 'true');
        expect(screen.getByTestId('forms-agent-agent-2-dpop_brutor_token')).toHaveTextContent(/no enabled workload issuer/);
        expect(screen.getByTestId('forms-required')).toHaveTextContent(/1 of 2 agents can present Workload \+ proof of possession/);
    });

    it('says the gateway could not be asked: no certificate form is offered', async () => {
        client.fetchCredentialForms.mockResolvedValue(parseCredentialForms({ ...FORMS, capabilities: null }));
        render(<CredentialFormsPanel aiSystemId="rg-1" />);
        expect(await screen.findByTestId('forms-capabilities')).toHaveTextContent(/could not be asked/);
    });

    it('shows a refusal in words', async () => {
        client.fetchCredentialForms.mockRejectedValue(new GatewayAPIError('x', 403, undefined, { detail: 'Missing permission identity_policy:read' }));
        render(<CredentialFormsPanel aiSystemId="rg-1" />);
        expect(await screen.findByTestId('forms-error')).toHaveTextContent('Missing permission identity_policy:read');
    });
});

const CREDENTIALS: IdentityCredentialList = {
    items: [
        {
            credential_ref: 'x509:spiffe://example.org/billing',
            credential_kind: 'x509_svid',
            credential_assurance: 'workload_pop',
            calls: 40,
            below_policy_calls: 0,
            refused_calls: 2,
            first_seen: null,
            last_seen: '2026-11-22T10:00:00Z',
            api_key_id: null,
            api_key_name: null,
            agent_id: 'agent-1',
            token_count: null,
            networks: 0,
            last_network_class: null,
            certificate_count: 3,
            certificate_denial_count: 2,
        },
        {
            credential_ref: 'workload:spiffe://example.org/billing',
            credential_kind: 'brutor_token',
            credential_assurance: 'workload',
            calls: 5,
            below_policy_calls: 0,
            refused_calls: 0,
            first_seen: null,
            last_seen: null,
            api_key_id: null,
            api_key_name: null,
            agent_id: 'agent-1',
            token_count: 7,
            networks: 0,
            last_network_class: null,
            certificate_count: null,
            certificate_denial_count: 2,
        },
    ],
    total: 2,
};

describe('IdentityCredentialsTable', () => {
    it('lists an agent\'s X.509-SVIDs once per SPIFFE ID with the number of certificates and of its denials, and Brutor tokens with theirs', () => {
        render(<IdentityCredentialsTable credentials={CREDENTIALS} days={30} />);
        const row = screen.getByTestId('credential-x509:spiffe://example.org/billing');
        expect(row).toHaveTextContent('spiffe://example.org/billing');
        expect(row).toHaveTextContent('3 certificates');
        expect(within(row).getByTestId('level-badge')).toHaveTextContent('Workload + proof of possession');
        expect(screen.getByTestId('credential-workload:spiffe://example.org/billing')).toHaveTextContent('7 tokens');
        // The count is on the item: no call per agent.
        expect(within(row).getByTestId('credential-denials-agent-1')).toHaveTextContent('2 certificates denied');
        expect(within(screen.getByTestId('credential-workload:spiffe://example.org/billing')).queryByTestId('credential-denials-agent-1')).toBeNull();
        expect(client.listCertificateDenials).not.toHaveBeenCalled();
    });
});

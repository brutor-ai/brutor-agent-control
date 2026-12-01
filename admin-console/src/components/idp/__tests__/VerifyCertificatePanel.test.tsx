/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Verify a certificate": paste a chain and see each check the gateway makes,
 * the certificate's SPIFFE ID, lifetime and full x5t#S256, the agent, its
 * binding and the verdict; deny the certificate from the result. The chain
 * is kept in its field only and emptied once the answer is in.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import type { VerifyCertificateResult } from '../../../lib/trustBundles';

const verifyIdpCertificate = vi.fn();
const createCertificateDenial = vi.fn();
const searchAISystems = vi.fn();
const granted = new Set<string>();
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: { verifyIdpCertificate, createCertificateDenial, searchAISystems } }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

import VerifyCertificatePanel from '../VerifyCertificatePanel';

const PEM = '-----BEGIN CERTIFICATE-----\nMARKER-CHAIN-77\n-----END CERTIFICATE-----';
const X5T = 'Zx9_-abcdefghijklmnopqrstuvwxyz0123456789AB';

const RESULT: VerifyCertificateResult = {
    verified: true,
    checks: [
        { check: 'format', status: 'pass', detail: null },
        { check: 'denied', status: 'pass', detail: null },
        { check: 'revocation', status: 'skipped', detail: 'no revocation source named' },
    ],
    certificate: { spiffe_id: 'spiffe://example.org/billing', sha256_prefix: '0123456789abcdef', not_before: '2026-11-22T10:00:00Z', not_after: '2026-11-22T11:00:00Z', lifetime_s: 3600 },
    x5t_s256: X5T,
    agent: { id: 'agent-1', name: 'billing-bot', stands: true },
    credential_binding: 'pop',
    acting_group: { id: 'rg-1', name: 'Loans' },
    level: 'workload_pop',
    verdict: { outcome: 'met', reason: null, required: 'workload_pop' },
    note: 'A certificate is public: this checks the chain and the mapping, not possession of the key.',
};

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    granted.clear();
    verifyIdpCertificate.mockResolvedValue(RESULT);
    createCertificateDenial.mockResolvedValue({ id: 'certdeny-1', x5t_s256: X5T, reason: 'r' });
    searchAISystems.mockResolvedValue({ groups: [], total: 0 });
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

function verify() {
    render(<VerifyCertificatePanel idp={{ id: 'spire', name: 'SPIRE' }} onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText(/^Certificate chain/), { target: { value: PEM } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
}

describe('VerifyCertificatePanel', () => {
    it('sends the chain and shows each check, the certificate, its full x5t#S256 and the verdict', async () => {
        verify();
        await waitFor(() => expect(verifyIdpCertificate).toHaveBeenCalledWith('spire', { certificate_pem: PEM, resource_group_id: null }));
        expect(await screen.findByTestId('verify-cert-outcome')).toHaveTextContent('Verified');
        expect(screen.getByTestId('verify-cert-check-denied')).toHaveAttribute('data-status', 'pass');
        expect(screen.getByTestId('verify-cert-check-denied')).toHaveTextContent('Not denied');
        expect(screen.getByTestId('verify-cert-x5t')).toHaveTextContent(X5T);
        expect(screen.getByTestId('verify-cert-certificate')).toHaveTextContent('spiffe://example.org/billing');
        expect(screen.getByTestId('verify-cert-certificate')).toHaveTextContent('3600 s');
        expect(screen.getByTestId('verify-cert-binding')).toHaveTextContent(/Proof of possession only/);
        expect(screen.getByTestId('verify-cert-note')).toHaveTextContent(/not possession of the key/);
        // The chain is not kept once the answer is in.
        expect(screen.getByLabelText<HTMLTextAreaElement>(/^Certificate chain/).value).toBe('');
    });

    it('says why the gateway could not verify, without the chain', async () => {
        verifyIdpCertificate.mockRejectedValue(new GatewayAPIError('x MARKER-CHAIN-77', 503, undefined, { detail: { code: 'verify_certificate_core_unavailable', message: 'raw' } }));
        verify();
        const alert = await screen.findByRole('alert');
        expect(alert).toHaveTextContent(/gateway could not be reached/);
        expect(alert).not.toHaveTextContent('MARKER-CHAIN');
    });

    it('offers no denial without agent_identity:write', async () => {
        verify();
        await screen.findByTestId('verify-cert-x5t');
        expect(screen.queryByRole('button', { name: /Deny this certificate/ })).toBeNull();
    });

    it('denies the certificate for the agent it names, by its thumbprint, with a reason', async () => {
        granted.add('agent_identity:write');
        verify();
        fireEvent.click(await screen.findByRole('button', { name: /Deny this certificate/ }));
        const form = screen.getByTestId('verify-cert-deny');
        fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: 'stolen laptop' } });
        fireEvent.click(within(form).getByRole('button', { name: 'Deny' }));
        await waitFor(() => expect(createCertificateDenial).toHaveBeenCalledWith('agent-1', { x5t_s256: X5T, reason: 'stolen laptop' }));
        expect(await screen.findByTestId('verify-cert-denied')).toHaveTextContent(/refused on its next request/);
    });
});

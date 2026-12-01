/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Adding and changing a trust bundle source: the fields each kind takes, the
 * bootstrap PEM shown for an https_spiffe endpoint in the provider's own
 * trust domain and refused, with the reason, for one in another; a PEM with
 * a private key refused before it is sent; the Control Plane's refusal shown
 * at its field.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import { idpTrustOf } from '../../../lib/trustBundles';
import { SPIRE_IDP } from '../../../test/idp/trustBundleFixtures';

const client = { createTrustBundleSource: vi.fn(), updateTrustBundleSource: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

import TrustBundleSourceDialog from '../TrustBundleSourceDialog';

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
const trust = idpTrustOf(SPIRE_IDP);
const onSaved = vi.fn();
const onClose = vi.fn();

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    client.createTrustBundleSource.mockResolvedValue({});
    client.updateTrustBundleSource.mockResolvedValue({});
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

const add = () => render(<TrustBundleSourceDialog idpId="spire" trustDomain="example.org" source={null} onClose={onClose} onSaved={onSaved} />);

describe('TrustBundleSourceDialog: a new source', () => {
    it('adds an https_web endpoint', async () => {
        add();
        expect(screen.getByRole('dialog', { name: 'Add a trust bundle source' })).toBeInTheDocument();
        fireEvent.click(screen.getByLabelText(/Bundle endpoint \(WebPKI\)/));
        fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'Mirror' } });
        fireEvent.change(screen.getByLabelText('URL'), { target: { value: 'https://bundles.example.org/x' } });
        expect(screen.queryByLabelText(/Endpoint SPIFFE ID/)).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Add source' }));
        await waitFor(() => expect(client.createTrustBundleSource).toHaveBeenCalledWith('spire', { kind: 'https_web', label: 'Mirror', url: 'https://bundles.example.org/x' }));
        expect(onSaved).toHaveBeenCalled();
    });

    it('asks for a bootstrap PEM for an https_spiffe endpoint in the own trust domain', async () => {
        add();
        fireEvent.click(screen.getByLabelText(/SPIFFE authentication/));
        fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'SPIRE' } });
        fireEvent.change(screen.getByLabelText('URL'), { target: { value: 'https://spire-server:8443' } });
        fireEvent.change(screen.getByLabelText(/Endpoint SPIFFE ID/), { target: { value: 'spiffe://example.org/spire/server' } });
        expect(screen.getByTestId('bootstrap-rule')).toHaveTextContent(/own trust domain/);
        expect(screen.getByRole('button', { name: 'Add source' })).toBeDisabled();
        fireEvent.change(screen.getByLabelText(/Bootstrap PEM/), { target: { value: PEM } });
        fireEvent.click(screen.getByRole('button', { name: 'Add source' }));
        await waitFor(() =>
            expect(client.createTrustBundleSource).toHaveBeenCalledWith('spire', {
                kind: 'https_spiffe',
                label: 'SPIRE',
                url: 'https://spire-server:8443',
                endpoint_spiffe_id: 'spiffe://example.org/spire/server',
                bootstrap_pem: PEM,
            }),
        );
    });

    it('refuses a bootstrap PEM for an endpoint in another trust domain, and says why', () => {
        add();
        fireEvent.click(screen.getByLabelText(/SPIFFE authentication/));
        fireEvent.change(screen.getByLabelText(/Endpoint SPIFFE ID/), { target: { value: 'spiffe://partner.test/bundle' } });
        expect(screen.getByTestId('bootstrap-rule')).toHaveTextContent(/trust domain partner.test/);
        expect(screen.queryByLabelText(/Bootstrap PEM/)).toBeNull();
    });

    it('refuses a PEM that holds a private key before it is sent', () => {
        add();
        fireEvent.click(screen.getByLabelText(/PEM document/));
        fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'Offline' } });
        fireEvent.change(screen.getByLabelText('PEM'), { target: { value: `${PEM}\n-----BEGIN PRIVATE KEY-----` } });
        expect(screen.getByTestId('source-problem')).toHaveTextContent(/private key/);
        expect(screen.getByRole('button', { name: 'Add source' })).toBeDisabled();
    });

    it('shows the Control Plane\'s refusal at its field', async () => {
        client.createTrustBundleSource.mockRejectedValue(
            new GatewayAPIError('x', 422, undefined, { detail: { code: 'trust_bundle_invalid', field: 'url', problem: 'duplicate_url', message: 'raw' } }),
        );
        add();
        fireEvent.click(screen.getByLabelText(/Bundle endpoint \(WebPKI\)/));
        fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'Mirror' } });
        fireEvent.change(screen.getByLabelText('URL'), { target: { value: 'https://bundles.example.org/x' } });
        fireEvent.click(screen.getByRole('button', { name: 'Add source' }));
        expect(await screen.findByTestId('source-field-error-url')).toHaveTextContent(/Another source of this identity provider has this URL/);
        expect(onSaved).not.toHaveBeenCalled();
    });
});

describe('TrustBundleSourceDialog: a stored source', () => {
    it('changes only what was changed, and keeps the kind', async () => {
        render(<TrustBundleSourceDialog idpId="spire" trustDomain="example.org" source={trust.sources[0]} onClose={onClose} onSaved={onSaved} />);
        expect(screen.getByRole('dialog', { name: /Edit the source SPIRE server/ })).toBeInTheDocument();
        expect(screen.queryByLabelText(/PEM document/)).toBeNull();
        expect(screen.getByTestId('bootstrap-summary')).toHaveTextContent('CN=SPIRE CA');
        fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'SPIRE (primary)' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save source' }));
        await waitFor(() => expect(client.updateTrustBundleSource).toHaveBeenCalledWith('spire', 'tbsrc-1', { label: 'SPIRE (primary)' }));
    });
});

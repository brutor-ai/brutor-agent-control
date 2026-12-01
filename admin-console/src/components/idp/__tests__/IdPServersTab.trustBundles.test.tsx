/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity providers list and trust bundles: a SPIFFE provider shows the
 * state of its trust bundle as the gateway reports it, and has "Trust
 * bundle" and "Verify a certificate"; another provider has neither.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';

const shared = vi.hoisted(() => () => import('../../../test/idp/idpServersTab'));
const status = vi.hoisted(() => ({ fetchTrustBundleStatus: vi.fn() }));
vi.mock('../../../hooks/useGateway', async () => {
    const { gateway } = await shared();
    return { useGateway: () => ({ ...gateway, gatewayClient: status }) };
});
vi.mock('../../../components/common/Toast', async () => (await shared()).toastModule());
vi.mock('../IdPServerForm', async () => (await shared()).formModule());
vi.mock('../TrustBundlePanel', () => ({
    default: (p: { idp: { id: string }; onClose: () => void }) => (
        <div data-testid="trust-panel">
            {p.idp.id}
            <button onClick={p.onClose}>trust-close</button>
        </div>
    ),
}));
vi.mock('../VerifyCertificatePanel', () => ({
    default: (p: { idp: { id: string } }) => <div data-testid="verify-cert-panel">{p.idp.id}</div>,
}));

import IdPServersTab from '../IdPServersTab';
import { WithBuiltinSlots } from '../../../test/builtinSlots';
import { gateway, OKTA, resetIdPServersTab, rowOf } from '../../../test/idp/idpServersTab';
import { parseTrustBundleStatus } from '../../../lib/trustBundles';
import { SPIRE_IDP, STATUS } from '../../../test/idp/trustBundleFixtures';

describe('IdPServersTab and trust bundles', () => {
    beforeEach(() => {
        resetIdPServersTab();
        gateway.fetchIdPConfigs.mockResolvedValue({ idps: { okta: OKTA, spire: SPIRE_IDP } });
        status.fetchTrustBundleStatus.mockReset().mockResolvedValue(parseTrustBundleStatus({ ...STATUS, state: 'stale' }));
    });
    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('shows the trust bundle state of a SPIFFE provider, and none for another', async () => {
        render(<IdPServersTab />, { wrapper: WithBuiltinSlots });
        await screen.findByText('SPIRE');
        expect(await within(rowOf('SPIRE')).findByTestId('idp-bundle-state')).toHaveTextContent('Stale');
        expect(status.fetchTrustBundleStatus).toHaveBeenCalledWith('spire');
        expect(within(rowOf('Okta')).queryByTestId('idp-bundle-state')).toBeNull();
    });

    it('says when the state could not be read', async () => {
        status.fetchTrustBundleStatus.mockRejectedValue(new Error('down'));
        render(<IdPServersTab />, { wrapper: WithBuiltinSlots });
        await screen.findByText('SPIRE');
        expect(await within(rowOf('SPIRE')).findByTestId('idp-bundle-state')).toHaveTextContent(/unknown/i);
    });

    it('opens the trust bundle and "Verify a certificate" of a SPIFFE provider; another provider has neither', async () => {
        render(<IdPServersTab />, { wrapper: WithBuiltinSlots });
        await screen.findByText('SPIRE');
        expect(within(rowOf('Okta')).getByTitle(/Trust bundle is not available/)).toBeDisabled();
        expect(within(rowOf('Okta')).getByTitle(/Verify a certificate is not available/)).toBeDisabled();
        fireEvent.click(within(rowOf('SPIRE')).getByTitle('Trust bundle'));
        expect(screen.getByTestId('trust-panel')).toHaveTextContent('spire');
        fireEvent.click(screen.getByText('trust-close'));
        expect(screen.queryByTestId('trust-panel')).toBeNull();
        fireEvent.click(within(rowOf('SPIRE')).getByTitle('Verify a certificate'));
        expect(screen.getByTestId('verify-cert-panel')).toHaveTextContent('spire');
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The trust bundle of a SPIFFE identity provider, the operator's tool during
 * an incident: its state (with when a grace ends and who distrusted it, when
 * and why), its sources and each one's state, the merged authorities, the
 * revocation caches, the grace, quorum and revocation mode, and the two
 * emergency actions, Distrust now and Re-trust. A viewer without
 * `idp:server:update` changes nothing; every refusal is put into words.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import { SPIRE_IDP, STATUS } from '../../../test/idp/trustBundleFixtures';

const client = {
    fetchIdPConfig: vi.fn(),
    fetchTrustBundleStatus: vi.fn(),
    updateIdPTrustSettings: vi.fn(),
    createTrustBundleSource: vi.fn(),
    updateTrustBundleSource: vi.fn(),
    deleteTrustBundleSource: vi.fn(),
    distrustTrustBundle: vi.fn(),
    retrustTrustBundle: vi.fn(),
};
const granted = new Set<string>();
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

import TrustBundlePanel from '../TrustBundlePanel';
import { parseTrustBundleStatus } from '../../../lib/trustBundles';

const refused = (status: number, detail: Record<string, unknown>) => new GatewayAPIError('refused', status, undefined, { detail });
const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';

function open() {
    return render(<TrustBundlePanel idp={{ id: 'spire', name: 'SPIRE' }} onClose={() => {}} />);
}

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    granted.clear();
    client.fetchIdPConfig.mockResolvedValue({ idp: SPIRE_IDP });
    client.fetchTrustBundleStatus.mockResolvedValue(parseTrustBundleStatus(STATUS));
    for (const fn of [client.updateIdPTrustSettings, client.createTrustBundleSource, client.updateTrustBundleSource, client.deleteTrustBundleSource, client.distrustTrustBundle, client.retrustTrustBundle]) {
        fn.mockResolvedValue({});
    }
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('TrustBundlePanel: what the gateway serves', () => {
    it('is a labelled dialog that says it shows one gateway instance', async () => {
        open();
        const dialog = await screen.findByRole('dialog', { name: /Trust bundle: SPIRE/ });
        expect(dialog).toHaveAttribute('aria-modal', 'true');
        expect(await screen.findByTestId('trust-replica')).toHaveTextContent(/one gateway instance.*core-1/);
    });

    it('shows the provider in grace with when it goes stale', async () => {
        open();
        const badge = await screen.findByTestId('trust-state');
        expect(badge).toHaveTextContent('In grace');
        expect(badge).toHaveTextContent(/stale at/);
        expect(badge).toHaveAttribute('data-state', 'grace');
    });

    it('lists each source with its kind, URL or PEM summary, endpoint ID, state and how it was verified', async () => {
        open();
        const row = await screen.findByTestId('trust-source-tbsrc-1');
        expect(row).toHaveTextContent('SPIRE server');
        expect(row).toHaveTextContent('https://spire-server:8443');
        expect(row).toHaveTextContent('spiffe://example.org/spire/server');
        expect(row).toHaveTextContent(/its latest bundle/);
        expect(within(row).getByTestId('source-state-tbsrc-1')).toHaveTextContent('In grace');
        expect(row).toHaveTextContent(/the endpoint could not be reached/);
        expect(screen.getByTestId('trust-source-tbsrc-2')).toHaveTextContent(/1 authority/);
        // A state this console does not know is shown as it was answered, not as a known one.
        expect(screen.getByTestId('source-state-tbsrc-4')).toHaveTextContent('sideways');
    });

    it('shows the merged authorities with how many sources publish each, the JWT authorities and kid conflicts', async () => {
        open();
        const merged = await screen.findByTestId('trust-authorities');
        expect(merged).toHaveTextContent('CN=SPIRE CA');
        expect(merged).toHaveTextContent('ab'.repeat(32));
        expect(merged).toHaveTextContent(/2 of 4 sources/);
        expect(screen.getByTestId('trust-jwt-authorities')).toHaveTextContent('k1');
        expect(screen.getByTestId('trust-kid-conflicts')).toHaveTextContent('k2');
    });

    it('shows the revocation caches and the denials', async () => {
        open();
        const block = await screen.findByTestId('trust-revocation');
        expect(block).toHaveTextContent('http://ca.test/crl');
        expect(block).toHaveTextContent(/3 entries/);
        expect(block).toHaveTextContent(/12 cached/);
        expect(screen.getByTestId('trust-denials')).toHaveTextContent('4');
    });

    it('shows a distrusted trust domain with who, when and why', async () => {
        client.fetchTrustBundleStatus.mockResolvedValue(
            parseTrustBundleStatus({ ...STATUS, state: 'distrusted', distrusted_at: '2026-11-22T10:00:00Z', distrusted_by: 'alice', distrust_reason: 'CA key leaked' }),
        );
        open();
        const badge = await screen.findByTestId('trust-state');
        expect(badge).toHaveTextContent('Distrusted');
        expect(screen.getByTestId('trust-distrust')).toHaveTextContent(/alice/);
        expect(screen.getByTestId('trust-distrust')).toHaveTextContent(/CA key leaked/);
        expect(screen.getByTestId('trust-distrust')).toHaveTextContent(/2026-11-22T10:00:00Z/);
    });

    it('shows a provider without a source as not loaded, and says why', async () => {
        client.fetchIdPConfig.mockResolvedValue({ idp: { ...SPIRE_IDP, trust_bundle_sources: [] } });
        client.fetchTrustBundleStatus.mockResolvedValue(parseTrustBundleStatus({ state: 'not_loaded', sources: [], detail: 'no_trust_bundle_source' }));
        open();
        const badge = await screen.findByTestId('trust-state');
        expect(badge).toHaveAttribute('data-state', 'not_loaded');
        expect(badge).toHaveTextContent('Not loaded');
        expect(screen.getByTestId('trust-state-detail')).toHaveTextContent(/no trust bundle source: no certificate of this trust domain authenticates/i);
        expect(client.fetchTrustBundleStatus).toHaveBeenCalledWith('spire');
    });

    it('says the gateway could not be reached, and still shows the configuration', async () => {
        client.fetchTrustBundleStatus.mockRejectedValue(refused(503, { code: 'trust_bundle_status_core_unavailable', message: 'x' }));
        open();
        expect(await screen.findByTestId('trust-status-error')).toHaveTextContent(/gateway could not be reached/);
        expect(screen.getByTestId('trust-source-tbsrc-1')).toBeInTheDocument();
    });
});

describe('TrustBundlePanel: settings', () => {
    it('shows the grace in hours and minutes, the quorum and the revocation mode with its consequence; a reader changes nothing', async () => {
        open();
        expect(await screen.findByLabelText('Grace hours')).toHaveValue(1);
        expect(screen.getByLabelText('Grace minutes')).toHaveValue(30);
        expect(screen.getByLabelText('Quorum')).toHaveValue(2);
        expect(screen.getByTestId('trust-quorum-meaning')).toHaveTextContent('an authority is trusted when at least 2 sources publish it');
        expect(screen.getByLabelText(/Required/)).toBeChecked();
        expect(screen.getByTestId('revocation-consequence-require')).toHaveTextContent(/certificates that name none are refused/);
        expect(screen.getByLabelText('Grace hours')).toBeDisabled();
        expect(screen.queryByRole('button', { name: 'Save settings' })).toBeNull();
        expect(screen.queryByRole('button', { name: /Distrust now/ })).toBeNull();
        expect(screen.queryByRole('button', { name: /Add source/ })).toBeNull();
    });

    it('explains a grace of 0 and saves only what changed', async () => {
        granted.add('idp:server:update');
        open();
        fireEvent.change(await screen.findByLabelText('Grace hours'), { target: { value: '0' } });
        fireEvent.change(screen.getByLabelText('Grace minutes'), { target: { value: '0' } });
        expect(screen.getByTestId('trust-grace-zero')).toHaveTextContent(/fail closed at the first failed refresh/i);
        fireEvent.click(screen.getByRole('button', { name: 'Save settings' }));
        await waitFor(() => expect(client.updateIdPTrustSettings).toHaveBeenCalledWith('spire', { trust_bundle_grace_s: 0 }));
    });

    it('refuses a quorum above the number of sources before sending it', async () => {
        granted.add('idp:server:update');
        open();
        fireEvent.change(await screen.findByLabelText('Quorum'), { target: { value: '5' } });
        expect(screen.getByTestId('trust-settings-problem')).toHaveTextContent(/at most 4/);
        expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled();
    });

    it('shows the Control Plane\'s refusal of a setting in words', async () => {
        granted.add('idp:server:update');
        client.updateIdPTrustSettings.mockRejectedValue(refused(422, { code: 'trust_bundle_invalid', field: 'certificate_revocation_mode', problem: 'revocation_mode_invalid', message: 'raw' }));
        open();
        fireEvent.click(await screen.findByLabelText(/Where published/));
        fireEvent.click(screen.getByRole('button', { name: 'Save settings' }));
        expect(await screen.findByTestId('trust-settings-error')).toHaveTextContent(/^Revocation mode: /);
    });
});

describe('TrustBundlePanel: Distrust now', () => {
    it('needs a reason, states that every agent is refused within 30 seconds, and sends the reason', async () => {
        granted.add('idp:server:update');
        open();
        fireEvent.click(await screen.findByRole('button', { name: /Distrust now/ }));
        const dialog = screen.getByRole('dialog', { name: /Distrust example.org now/ });
        expect(dialog).toHaveTextContent('every agent of this trust domain is refused within 30 seconds');
        const confirm = within(dialog).getByRole('button', { name: 'Distrust now' });
        expect(confirm).toBeDisabled();
        fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: 'CA key leaked' } });
        fireEvent.click(confirm);
        await waitFor(() => expect(client.distrustTrustBundle).toHaveBeenCalledWith('spire', 'CA key leaked'));
        await waitFor(() => expect(client.fetchTrustBundleStatus).toHaveBeenCalledTimes(2));
    });

    it('shows the refusal of an already distrusted trust domain', async () => {
        granted.add('idp:server:update');
        client.distrustTrustBundle.mockRejectedValue(refused(409, { code: 'trust_bundle_already_distrusted', message: 'x' }));
        open();
        fireEvent.click(await screen.findByRole('button', { name: /Distrust now/ }));
        const dialog = screen.getByRole('dialog', { name: /Distrust example.org now/ });
        fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: 'again' } });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Distrust now' }));
        expect(await within(dialog).findByRole('alert')).toHaveTextContent(/already distrusted/);
    });
});

describe('TrustBundlePanel: Re-trust', () => {
    const distrusted = { ...SPIRE_IDP, trust_bundle_distrusted_at: '2026-11-22T10:00:00Z', trust_bundle_distrusted_by: 'alice', trust_bundle_distrust_reason: 'leak' };

    it('asks for the trust domain typed and the material of every PEM and own-domain https_spiffe source, and sends them', async () => {
        granted.add('idp:server:update');
        client.fetchIdPConfig.mockResolvedValue({ idp: distrusted });
        open();
        fireEvent.click(await screen.findByRole('button', { name: /Re-trust/ }));
        const dialog = screen.getByRole('dialog', { name: /Re-trust example.org/ });
        const confirm = within(dialog).getByRole('button', { name: 'Re-trust' });
        // One field per source that needs material, none for the others.
        expect(within(dialog).getByLabelText('New bootstrap PEM for SPIRE server')).toBeInTheDocument();
        expect(within(dialog).getByLabelText('New PEM for Offline copy')).toBeInTheDocument();
        expect(within(dialog).queryByLabelText(/Mirror/)).toBeNull();
        expect(within(dialog).queryByLabelText(/Federated/)).toBeNull();
        fireEvent.change(within(dialog).getByLabelText(/Type the trust domain/), { target: { value: 'example.or' } });
        fireEvent.change(within(dialog).getByLabelText('New bootstrap PEM for SPIRE server'), { target: { value: PEM } });
        fireEvent.change(within(dialog).getByLabelText('New PEM for Offline copy'), { target: { value: PEM } });
        expect(confirm).toBeDisabled();
        fireEvent.change(within(dialog).getByLabelText(/Type the trust domain/), { target: { value: 'example.org' } });
        fireEvent.click(confirm);
        await waitFor(() =>
            expect(client.retrustTrustBundle).toHaveBeenCalledWith('spire', 'example.org', [
                { id: 'tbsrc-1', bootstrap_pem: PEM },
                { id: 'tbsrc-2', pem: PEM },
            ]),
        );
    });

    it('offers no Distrust now on a distrusted domain, and no source change', async () => {
        granted.add('idp:server:update');
        client.fetchIdPConfig.mockResolvedValue({ idp: distrusted });
        open();
        await screen.findByRole('button', { name: /Re-trust/ });
        expect(screen.queryByRole('button', { name: /Distrust now/ })).toBeNull();
        expect(screen.getByRole('button', { name: /Add source/ })).toBeDisabled();
    });
});

describe('TrustBundlePanel: sources', () => {
    it('removes a source after saying what it does', async () => {
        granted.add('idp:server:update');
        open();
        const row = await screen.findByTestId('trust-source-tbsrc-3');
        fireEvent.click(within(row).getByRole('button', { name: 'Remove Mirror' }));
        const dialog = screen.getByRole('dialog', { name: /Remove the source Mirror/ });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
        await waitFor(() => expect(client.deleteTrustBundleSource).toHaveBeenCalledWith('spire', 'tbsrc-3'));
    });

    it('shows the refusal of a removal that leaves fewer sources than the quorum', async () => {
        granted.add('idp:server:update');
        client.deleteTrustBundleSource.mockRejectedValue(refused(422, { code: 'trust_bundle_invalid', field: 'trust_bundle_quorum', problem: 'quorum_above_sources', message: 'x' }));
        open();
        const row = await screen.findByTestId('trust-source-tbsrc-3');
        fireEvent.click(within(row).getByRole('button', { name: 'Remove Mirror' }));
        const dialog = screen.getByRole('dialog', { name: /Remove the source Mirror/ });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
        expect(await within(dialog).findByRole('alert')).toHaveTextContent(/more than the number of sources/);
    });
});

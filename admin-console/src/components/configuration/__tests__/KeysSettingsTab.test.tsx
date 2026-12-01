/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Keys: the installation keyring.
 *
 * It shows the key backends (which is active, how each keeps its key, its
 * health), every version with its state and which one seals, and what the
 * re-encryption job left under each key id. With `keyring:manage` it stages
 * a version, records an activation and retires a version, each irreversible
 * step after a confirmation; it never offers to retire a version values are
 * still under, and it shows the Control Plane's refusal as it is.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import type { IssuersStatus, KeyringStatus } from '../../../lib/gatewayApi/keyring';
import { duration, remainingUnder, retirable } from '../../../lib/keyring';

const client = {
    getKeyringStatus: vi.fn(),
    stageKeyVersion: vi.fn(),
    activateKeyVersion: vi.fn(),
    retireKeyVersion: vi.fn(),
    reencryptNow: vi.fn(),
    getIssuersStatus: vi.fn(),
    stageIssuerKey: vi.fn(),
    retireIssuerKey: vi.fn(),
    rewrapRoots: vi.fn(),
};
const granted = new Set<string>();

vi.mock('../../../hooks/useAuth', () => ({
    useAuth: () => ({ gatewayClient: client, hasPermission: (permission: string) => granted.has(permission) }),
}));

import KeysSettingsTab from '../KeysSettingsTab';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';

const NOW = 1_800_000_000;

function version(kid: string, state: string, extra: Partial<KeyringStatus['versions'][number]> = {}) {
    return {
        kid, state, recorded_state: state, encrypting: state === 'active', origin: 'wrapped', backend: 'local',
        key_ref: 'local:0011223344556677', created_at: NOW - 5000, activate_at: null, deactivated_at: null,
        retired_at: null, retirable_at: null, created_by: 'admin', keys_asserted_ids: false, ...extra,
    };
}

function status(over: Partial<KeyringStatus> = {}): KeyringStatus {
    return {
        now: NOW, active_backend: 'aws-kms', require_hsm: true, encrypting_kid: 'kr-000000000002', recorded: true, asserted_ids_kid: 'boot-0011223344556677',
        activation_floor_secs: 300, retirement_wait_secs: 608460,
        backends: [
            { backend: 'local', active: false, key_ref: 'local:0011223344556677', healthy: true, protection: 'process',
              detail: 'the key-encryption key is derived from ENCRYPTION_KEY in this process', probed_at: NOW },
            { backend: 'aws-kms', active: true, key_ref: 'arn:aws:kms:eu-west-1:123456789012:key/k', healthy: false,
              protection: 'unknown', detail: 'AccessDeniedException: not authorized to kms:Decrypt', probed_at: NOW },
        ],
        versions: [
            version('boot-0011223344556677', 'decrypt_only', { origin: 'bootstrap', backend: null, deactivated_at: NOW - 400, retirable_at: NOW - 100 }),
            version('kr-000000000002', 'active'),
        ],
        reencryption: [
            { store: 'mcp_servers.auth_token', encrypting_kid: 'kr-000000000002', finished_at: '2026-11-20T10:00:00Z',
              scanned: 4, rewrapped: 4, conflicts: 0, failed: 0, remaining: {} },
        ],
        ...over,
    };
}

function issuer(name: string, lifetime: number, keys: IssuersStatus['issuers'][number]['keys']) {
    return {
        issuer: name, iss: `urn:brutor:control-plane:${name}`, aud: ['urn:brutor:control-plane'], typ: `brutor-${name}+jwt`,
        session_typ: name === 'sign-in' ? null : name.replace('-session', ''),
        alg: 'ES256', jwks_uri: `/v1/issuers/${name}/jwks.json`, max_token_lifetime_secs: lifetime,
        default_overlap_secs: lifetime + 60, activation_delay_min_secs: 120, leeway_secs: 60, signs: `${name} tokens`, keys,
    };
}

function issuerKey(kid: string, keyStatus: string, extra: Partial<IssuersStatus['issuers'][number]['keys'][number]> = {}) {
    return {
        kid, algorithm: 'ES256', status: keyStatus, recorded_status: keyStatus, created_at: '2026-11-22T10:00:00+00:00',
        created_by: 'start bootstrap', activate_at: null, retire_after: null, retired_at: null, ...extra,
    };
}

function issuers(): IssuersStatus {
    return {
        issuers: [
            issuer('admin-session', 28800, [
                issuerKey('kid-new', 'active'),
                issuerKey('kid-old', 'retiring', { retire_after: '2026-11-22T18:01:00+00:00' }),
            ]),
            issuer('sign-in', 600, [issuerKey('kid-sign', 'active')]),
        ],
    };
}

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('keyring:read');
    client.getKeyringStatus.mockResolvedValue(status());
    client.getIssuersStatus.mockResolvedValue(issuers());
});

describe('remainingUnder and retirable', () => {
    it('sum every column and refuse a version values are under, or too soon', () => {
        const s = status({ reencryption: [
            { store: 'a.b', encrypting_kid: 'k', finished_at: '', scanned: 1, rewrapped: 0, conflicts: 0, failed: 1, remaining: { 'boot-0011223344556677': 1 } },
            { store: 'c.d', encrypting_kid: 'k', finished_at: '', scanned: 1, rewrapped: 0, conflicts: 1, failed: 0, remaining: { 'boot-0011223344556677': 2 } },
        ] });
        expect(remainingUnder(s, 'boot-0011223344556677')).toBe(3);
        expect(retirable(s, s.versions[0])).toBe(false);
        expect(retirable(status(), status().versions[0])).toBe(true);
        const soon = status({ versions: [version('kr-a', 'decrypt_only', { retirable_at: NOW + 1 })] });
        expect(retirable(soon, soon.versions[0])).toBe(false);
    });
});

describe('KeysSettingsTab', () => {
    it('shows the versions, which one seals, and the last pass of each column', async () => {
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        expect(await screen.findByTestId('keys-encrypting')).toHaveTextContent('kr-000000000002');
        const row = screen.getByTestId('key-kr-000000000002');
        expect(row).toHaveTextContent('(seals)');
        expect(row).toHaveTextContent('active');
        expect(screen.getByTestId('keys-reencryption')).toHaveTextContent('mcp_servers.auth_token');
        // A reader is offered no change.
        expect(screen.queryByTestId('keys-rotation')).toBeNull();
        expect(screen.queryByRole('button', { name: 'Retire' })).toBeNull();
    });

    it('is not shown without keyring:read', () => {
        granted.clear();
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        expect(screen.getByText(/needs the permission keyring:read/)).toBeInTheDocument();
        expect(client.getKeyringStatus).not.toHaveBeenCalled();
    });

    it('stages a version with the delay chosen, never below the floor', async () => {
        granted.add('keyring:manage');
        client.stageKeyVersion.mockResolvedValue({ action: 'keyring_version_stage', kid: 'kr-000000000003', details: {} });
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const stage = await screen.findByRole('button', { name: 'Stage a new version' });
        fireEvent.change(screen.getByLabelText(/Activation delay/), { target: { value: '120' } });
        expect(stage).toBeDisabled();
        fireEvent.change(screen.getByLabelText(/Activation delay/), { target: { value: '900' } });
        fireEvent.click(stage);
        await waitFor(() => expect(client.stageKeyVersion).toHaveBeenCalledWith({ activation_delay_secs: 900 }));
        expect(await screen.findByTestId('keys-notice')).toHaveTextContent('staged');
        expect(client.getKeyringStatus).toHaveBeenCalledTimes(2);
    });

    it('says how long a replaced version decrypts before it may be retired, from the status', async () => {
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        expect(await screen.findByText(/7 days, 1 hour and 1 minute/)).toBeInTheDocument();
        expect(duration(86460)).toBe('1 day and 1 minute');
        expect(duration(605)).toBe('10 minutes and 5 seconds');
        expect(duration(0)).toBe('0 seconds');
        expect(duration(86460)).toBe('1 day and 1 minute');
    });

    it('retires only after a confirmation that says it cannot be undone', async () => {
        granted.add('keyring:manage');
        client.retireKeyVersion.mockResolvedValue({ action: 'keyring_version_retire', kid: 'boot-0011223344556677', details: {} });
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const row = await screen.findByTestId('key-boot-0011223344556677');
        fireEvent.click(within(row).getByRole('button', { name: 'Retire' }));
        expect(client.retireKeyVersion).not.toHaveBeenCalled();
        const dialog = screen.getByTestId('keys-confirm');
        expect(dialog).toHaveTextContent(/never decrypts again.*cannot be undone/);
        // What it costs a backup, plainly.
        expect(dialog).toHaveTextContent(/derived from ENCRYPTION_KEY, not stored: a backup made under it still opens/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Retire' }));
        await waitFor(() => expect(client.retireKeyVersion).toHaveBeenCalledWith('boot-0011223344556677'));
    });

    it('does not offer to retire a version values are still under', async () => {
        granted.add('keyring:manage');
        client.getKeyringStatus.mockResolvedValue(status({ reencryption: [
            { store: 'mcp_servers.auth_token', encrypting_kid: 'kr-000000000002', finished_at: '', scanned: 2, rewrapped: 1,
              conflicts: 0, failed: 1, remaining: { 'boot-0011223344556677': 1 } },
        ] }));
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const row = await screen.findByTestId('key-boot-0011223344556677');
        expect(row).toHaveTextContent('1');
        expect(within(row).getByRole('button', { name: 'Retire' })).toBeDisabled();
    });

    it("shows the Control Plane's refusal as it is", async () => {
        granted.add('keyring:manage');
        client.reencryptNow.mockRejectedValue(
            new GatewayAPIError('conflict', 409, undefined, { detail: { code: 'keyring_reencrypt', message: 'Another process is running the re-encryption job.' } }),
        );
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        fireEvent.click(await screen.findByRole('button', { name: /Re-encrypt now/ }));
        expect(await screen.findByRole('alert')).toHaveTextContent('Another process is running the re-encryption job.');
    });

    it('shows each key backend, the active one, its key protection and its health', async () => {
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const aws = await screen.findByTestId('backend-aws-kms');
        expect(aws).toHaveTextContent('active');
        expect(aws).toHaveTextContent('unhealthy');
        expect(aws).toHaveTextContent('AccessDeniedException');
        const local = screen.getByTestId('backend-local');
        expect(local).toHaveTextContent('healthy');
        expect(local).toHaveTextContent('derived from ENCRYPTION_KEY');
        expect(screen.getByTestId('keys-backends')).toHaveTextContent(/outside a hardware security module is refused/);
    });

    it('re-wraps every root under the active backend after a confirmation', async () => {
        granted.add('keyring:manage');
        client.rewrapRoots.mockResolvedValue({ action: 'keyring_rewrap', kid: 'kr-000000000002', details: {} });
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        fireEvent.click(await screen.findByRole('button', { name: 'Re-wrap under aws-kms' }));
        expect(client.rewrapRoots).not.toHaveBeenCalled();
        const dialog = screen.getByTestId('keys-confirm');
        expect(dialog).toHaveTextContent(/no stored value changes/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Re-wrap' }));
        await waitFor(() => expect(client.rewrapRoots).toHaveBeenCalledWith({ backend: 'aws-kms' }));
        expect(await screen.findByTestId('keys-notice')).toHaveTextContent('wrapped under aws-kms');
    });

    it('offers no re-wrap on the bootstrap version', async () => {
        granted.add('keyring:manage');
        client.getKeyringStatus.mockResolvedValue(status({ recorded: false }));
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        expect(await screen.findByRole('button', { name: 'Re-wrap under aws-kms' })).toBeDisabled();
    });

    it('says a failed read is failed, never an empty keyring', async () => {
        client.getKeyringStatus.mockRejectedValue(new GatewayAPIError('unavailable', 503));
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        await waitFor(() => expect(screen.queryByTestId('keys-versions')).toBeNull());
        expect(await screen.findByTestId('read-failed')).toHaveTextContent(/the keyring/i);
    });
});

describe('the token issuers', () => {
    it('says a duration in words', () => {
        expect(duration(28860)).toBe('8 hours and 1 minute');
        expect(duration(660)).toBe('11 minutes');
        expect(duration(3661)).toBe('1 hour, 1 minute and 1 second');
        expect(duration(0)).toBe('0 seconds');
        expect(duration(86460)).toBe('1 day and 1 minute');
    });

    it('shows each issuer, its keys and its JWK Set, and offers a reader no change', async () => {
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const admin = await screen.findByTestId('issuer-admin-session');
        expect(admin).toHaveTextContent('/v1/issuers/admin-session/jwks.json');
        expect(within(admin).getByTestId('issuer-key-kid-new')).toHaveTextContent('active');
        expect(within(admin).getByTestId('issuer-key-kid-old')).toHaveTextContent('retiring');
        expect(screen.getByTestId('issuer-sign-in')).toHaveTextContent('10 minutes');
        expect(screen.queryByRole('button', { name: 'Rotate' })).toBeNull();
        expect(screen.queryByRole('button', { name: 'Retire now' })).toBeNull();
    });

    it('rotates by staging a key, with the default overlap, after a confirmation that names both times', async () => {
        granted.add('keyring:manage');
        client.stageIssuerKey.mockResolvedValue({ issuer: 'sign-in', staged_kid: 'k2', activate_at: '2026-11-22T10:02:00+00:00', previous_kid: 'kid-sign', previous_retire_after: null });
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const signIn = await screen.findByTestId('issuer-sign-in');
        fireEvent.click(within(signIn).getByRole('button', { name: 'Rotate' }));
        expect(client.stageIssuerKey).not.toHaveBeenCalled();
        const dialog = screen.getByTestId('issuer-keys-confirm');
        expect(dialog).toHaveTextContent('signs in 2 minutes');
        expect(dialog).toHaveTextContent('for 11 minutes after that');
        fireEvent.click(within(dialog).getByRole('button', { name: 'Rotate' }));
        await waitFor(() => expect(client.stageIssuerKey).toHaveBeenCalledWith('sign-in', {}));
        expect(await screen.findByTestId('issuer-keys-notice')).toHaveTextContent('staged');
        // The reload is asked for with the notice; its read starts from the effect a commit later.
        await waitFor(() => expect(client.getIssuersStatus).toHaveBeenCalledTimes(2));
    });

    it('rotates with no overlap only after saying every administrator signs in again', async () => {
        granted.add('keyring:manage');
        client.stageIssuerKey.mockResolvedValue({ issuer: 'admin-session', staged_kid: 'k3', activate_at: '2026-11-22T10:02:00+00:00', previous_kid: 'kid-new', previous_retire_after: '2026-11-22T10:02:00+00:00' });
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const admin = await screen.findByTestId('issuer-admin-session');
        fireEvent.click(within(admin).getByRole('button', { name: 'Rotate, no overlap' }));
        const dialog = screen.getByTestId('issuer-keys-confirm');
        expect(dialog).toHaveTextContent(/stops working: every administrator, you included, signs in again.*cannot be undone/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Rotate' }));
        await waitFor(() => expect(client.stageIssuerKey).toHaveBeenCalledWith('admin-session', { overlap_secs: 0 }));
    });

    it('shows a staged key with its activation, allows no second one, and offers to end the active key now', async () => {
        granted.add('keyring:manage');
        const status = issuers();
        status.issuers[1].keys = [
            issuerKey('kid-next', 'staged', { activate_at: '2026-11-22T10:02:00+00:00' }),
            issuerKey('kid-sign', 'active', { retire_after: '2026-11-22T10:13:00+00:00' }),
        ];
        client.getIssuersStatus.mockResolvedValue(status);
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const signIn = await screen.findByTestId('issuer-sign-in');
        expect(within(signIn).getByTestId('issuer-key-kid-next')).toHaveTextContent('staged');
        expect(within(signIn).getByRole('button', { name: 'Rotate' })).toBeDisabled();
        fireEvent.click(within(within(signIn).getByTestId('issuer-key-kid-sign')).getByRole('button', { name: 'Retire now' }));
        expect(screen.getByTestId('issuer-keys-confirm')).toHaveTextContent(/nothing is signed until the staged key's activation/);
        // The active key of an issuer with nothing staged is never offered.
        expect(within(screen.getByTestId('issuer-key-kid-new')).queryByRole('button', { name: 'Retire now' })).toBeNull();
    });

    it('ends a retiring key now after a confirmation, and shows a refusal as it is', async () => {
        granted.add('keyring:manage');
        client.retireIssuerKey.mockRejectedValue(
            new GatewayAPIError('conflict', 409, undefined, { detail: { code: 'issuer_key_retire', message: 'the key kid-old of admin-session is already retired' } }),
        );
        render(<KeysSettingsTab />, { wrapper: ConfirmationProvider });
        const row = await screen.findByTestId('issuer-key-kid-old');
        fireEvent.click(within(row).getByRole('button', { name: 'Retire now' }));
        const dialog = screen.getByTestId('issuer-keys-confirm');
        expect(dialog).toHaveTextContent(/stops working at once.*cannot be undone/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Retire' }));
        await waitFor(() => expect(client.retireIssuerKey).toHaveBeenCalledWith('admin-session', 'kid-old'));
        expect(await screen.findByRole('alert')).toHaveTextContent('already retired');
    });
});

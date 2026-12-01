/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The cases of Settings -> Keys retiring the keying version, the one that
 * keys the asserted run and session ids (`keys_asserted_ids`), shared by
 * the Community half (`components/configuration/__tests__/`) and the
 * Enterprise half (`enterprise/src/host/components/configuration/__tests__/`):
 * the page is the same in both builds, and each build runs these cases on it.
 *
 * Retiring that version splits the asserted ids: every run and session a
 * client asserts again starts anew under the next version's key. The
 * Control Plane refuses it (409) unless the retirement says
 * `split_asserted_ids`. The page offers a checkbox for it on that version
 * only, asks again in a danger dialog that says plainly what changes, and
 * sends `split_asserted_ids` only once that dialog is confirmed. Without the
 * box it sends the plain retirement and shows the Control Plane's reason.
 *
 * A `vi.mock` cannot be shared (it is hoisted in the file it is written in):
 * each test file mocks `hooks/useAuth` with `authModule()` and calls
 * `describeKeyingVersionRetirement` with how it renders the page.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../lib/gatewayApi/base';
import type { KeyringStatus } from '../../lib/gatewayApi/keyring';

export const client = {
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
export const granted = new Set<string>();

/** `hooks/useAuth`. */
export const authModule = () => ({
    useAuth: () => ({ gatewayClient: client, hasPermission: (permission: string) => granted.has(permission) }),
});

const NOW = 1_800_000_000;
/** The keying version: the oldest that decrypts. */
export const KEYING = 'kr-000000000001';
/** A replaced version that keys nothing. */
export const PLAIN = 'kr-000000000002';
const ACTIVE = 'kr-000000000003';

type Version = KeyringStatus['versions'][number];

function version(kid: string, state: string, extra: Partial<Version> = {}): Version {
    return {
        kid, state, recorded_state: state, encrypting: state === 'active', origin: 'wrapped', backend: 'local',
        key_ref: 'local:0011223344556677', created_at: NOW - 5000, activate_at: null, deactivated_at: NOW - 400,
        retired_at: null, retirable_at: NOW - 100, created_by: 'admin', keys_asserted_ids: false, ...extra,
    };
}

export function keyringStatus(): KeyringStatus {
    return {
        now: NOW, active_backend: 'local', require_hsm: false, encrypting_kid: ACTIVE, recorded: true, asserted_ids_kid: KEYING,
        activation_floor_secs: 300, retirement_wait_secs: 608460,
        backends: [
            { backend: 'local', active: true, key_ref: 'local:0011223344556677', healthy: true, protection: 'process',
              detail: 'the key-encryption key is derived from ENCRYPTION_KEY in this process', probed_at: NOW },
        ],
        versions: [
            version(KEYING, 'decrypt_only', { keys_asserted_ids: true }),
            version(PLAIN, 'decrypt_only'),
            version(ACTIVE, 'active', { deactivated_at: null, retirable_at: null }),
        ],
        reencryption: [],
    };
}

const SPLIT_BOX = /split the asserted run and session ids/i;

/** Opens the retirement of `kid` from its row: the page's own confirmation. */
async function openRetire(kid: string): Promise<HTMLElement> {
    const row = await screen.findByTestId(`key-${kid}`);
    fireEvent.click(within(row).getByRole('button', { name: 'Retire' }));
    return screen.getByTestId('keys-confirm');
}

/** The danger dialog of the split (the shared ConfirmationDialog). */
const splitDialog = () => screen.findByRole('dialog', { name: /split the asserted run and session ids/i });

export function describeKeyingVersionRetirement(edition: string, open: () => void): void {
    describe(`Settings -> Keys, retiring the keying version (${edition})`, () => {
        beforeEach(() => {
            vi.clearAllMocks();
            granted.clear();
            granted.add('keyring:read');
            granted.add('keyring:manage');
            client.getKeyringStatus.mockResolvedValue(keyringStatus());
            client.getIssuersStatus.mockResolvedValue({ issuers: [] });
            client.retireKeyVersion.mockImplementation((kid: string, body?: { split_asserted_ids?: boolean }) =>
                Promise.resolve({
                    action: 'keyring_version_retire', kid,
                    details: body?.split_asserted_ids ? { kid, split_asserted_ids: { from: kid, to: PLAIN } } : { kid },
                }),
            );
        });

        it('marks the keying version and offers the split checkbox on its retirement only', async () => {
            open();
            const keyingRow = await screen.findByTestId(`key-${KEYING}`);
            expect(keyingRow).toHaveTextContent(/keys asserted ids/i);
            expect(screen.getByTestId(`key-${PLAIN}`)).not.toHaveTextContent(/keys asserted ids/i);

            const plain = await openRetire(PLAIN);
            expect(within(plain).queryByRole('checkbox')).toBeNull();
            expect(plain).not.toHaveTextContent(/asserted/i);
            fireEvent.click(within(plain).getByRole('button', { name: 'Cancel' }));

            const keying = await openRetire(KEYING);
            const box = within(keying).getByRole('checkbox', { name: SPLIT_BOX });
            expect(box).not.toBeChecked();
            expect(keying).toHaveTextContent(/keys the asserted run and session ids \(X-Brutor-Run-Id, X-Brutor-Session-Id\)/);
        });

        it('a reader sees which version keys the asserted ids and is offered no retirement', async () => {
            granted.delete('keyring:manage');
            open();
            expect(await screen.findByTestId(`key-${KEYING}`)).toHaveTextContent(/keys asserted ids/i);
            expect(screen.queryByRole('button', { name: 'Retire' })).toBeNull();
            expect(screen.queryByRole('checkbox', { name: SPLIT_BOX })).toBeNull();
        });

        it('asks again in a danger dialog that says the run and session ids change, and sends the split only once confirmed', async () => {
            open();
            const keying = await openRetire(KEYING);
            fireEvent.click(within(keying).getByRole('checkbox', { name: SPLIT_BOX }));
            fireEvent.click(within(keying).getByRole('button', { name: 'Retire' }));

            const dialog = await splitDialog();
            expect(client.retireKeyVersion).not.toHaveBeenCalled();
            // Plainly: the existing asserted ids change, runs split, session spend resets.
            expect(dialog).toHaveTextContent(new RegExp(`retires ${KEYING}`));
            expect(dialog).toHaveTextContent(/existing asserted run and session ids change/i);
            expect(dialog).toHaveTextContent(/a run already under way is split in two/i);
            expect(dialog).toHaveTextContent(/session's spend starts again from zero/i);
            expect(dialog).toHaveTextContent(/cannot be undone/i);

            fireEvent.click(within(dialog).getByRole('button', { name: 'Retire and split' }));
            await waitFor(() => expect(client.retireKeyVersion).toHaveBeenCalledTimes(1));
            expect(client.retireKeyVersion).toHaveBeenCalledWith(KEYING, { split_asserted_ids: true });
            expect(await screen.findByTestId('keys-notice')).toHaveTextContent(
                `${KEYING} is retired. The asserted run and session ids are keyed by ${PLAIN} from now on.`,
            );
        });

        it('sends nothing when the split dialog is cancelled, by its button or by Escape', async () => {
            open();
            const keying = await openRetire(KEYING);
            fireEvent.click(within(keying).getByRole('checkbox', { name: SPLIT_BOX }));
            fireEvent.click(within(keying).getByRole('button', { name: 'Retire' }));
            fireEvent.click(within(await splitDialog()).getByRole('button', { name: 'Cancel' }));
            await waitFor(() => expect(screen.queryByRole('dialog', { name: SPLIT_BOX })).toBeNull());

            fireEvent.click(within(screen.getByTestId('keys-confirm')).getByRole('button', { name: 'Retire' }));
            const again = await splitDialog();
            fireEvent.keyDown(again, { key: 'Escape' });
            await waitFor(() => expect(screen.queryByRole('dialog', { name: SPLIT_BOX })).toBeNull());

            await act(async () => { await Promise.resolve(); });
            expect(client.retireKeyVersion).not.toHaveBeenCalled();
        });

        it('is accessible: a labelled, described checkbox, and a modal dialog Enter never confirms', async () => {
            open();
            const keying = await openRetire(KEYING);
            const box = within(keying).getByRole('checkbox', { name: SPLIT_BOX });
            const hintId = box.getAttribute('aria-describedby');
            expect(hintId).toBeTruthy();
            expect(document.getElementById(hintId ?? '')).toHaveTextContent(/starts anew/i);

            fireEvent.click(box);
            fireEvent.click(within(keying).getByRole('button', { name: 'Retire' }));
            const dialog = await splitDialog();
            expect(dialog).toHaveAttribute('aria-modal', 'true');
            expect(dialog).toHaveAccessibleDescription(/existing asserted run and session ids change/i);
            // A danger dialog opens on Cancel, and Enter is no shortcut for its confirmation.
            expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
            fireEvent.keyDown(dialog, { key: 'Enter' });
            fireEvent.keyDown(document, { key: 'Enter' });
            await act(async () => { await Promise.resolve(); });
            expect(client.retireKeyVersion).not.toHaveBeenCalled();
            expect(screen.getByRole('dialog', { name: SPLIT_BOX })).toBeInTheDocument();
        });

        it("without the box sends the plain retirement and shows the Control Plane's reason, not a bare 409", async () => {
            const reason = `the version ${KEYING} keys the asserted run and session ids (X-Brutor-Run-Id, X-Brutor-Session-Id): `
                + 'retiring it gives them the next version\'s key, so every run and session a client asserts again starts anew, '
                + 'its spend and ceilings with it. Retire it with split_asserted_ids to accept that, or keep it decrypt_only';
            client.retireKeyVersion.mockRejectedValue(
                new GatewayAPIError('HTTP 409', 409, undefined, { detail: { code: 'keyring_version_retire', message: reason } }),
            );
            open();
            const keying = await openRetire(KEYING);
            fireEvent.click(within(keying).getByRole('button', { name: 'Retire' }));

            const alert = await screen.findByRole('alert');
            expect(client.retireKeyVersion.mock.calls).toEqual([[KEYING]]);
            expect(screen.queryByRole('dialog', { name: SPLIT_BOX })).toBeNull();
            expect(alert).toHaveTextContent(reason);
            expect(alert).not.toHaveTextContent(/HTTP 409/);
            // And where the console's answer to it is.
            expect(alert).toHaveTextContent(/tick "Split the asserted run and session ids"/i);
        });

        it('retires any other version without the split and without asking about it', async () => {
            open();
            const plain = await openRetire(PLAIN);
            fireEvent.click(within(plain).getByRole('button', { name: 'Retire' }));
            await waitFor(() => expect(client.retireKeyVersion).toHaveBeenCalledTimes(1));
            expect(client.retireKeyVersion.mock.calls).toEqual([[PLAIN]]);
            expect(screen.queryByRole('dialog', { name: SPLIT_BOX })).toBeNull();
        });

        it('never carries a ticked box over to another retirement', async () => {
            open();
            const keying = await openRetire(KEYING);
            fireEvent.click(within(keying).getByRole('checkbox', { name: SPLIT_BOX }));
            fireEvent.click(within(keying).getByRole('button', { name: 'Cancel' }));
            const plain = await openRetire(PLAIN);
            fireEvent.click(within(plain).getByRole('button', { name: 'Cancel' }));

            const again = await openRetire(KEYING);
            expect(within(again).getByRole('checkbox', { name: SPLIT_BOX })).not.toBeChecked();
            fireEvent.click(within(again).getByRole('button', { name: 'Retire' }));
            await waitFor(() => expect(client.retireKeyVersion).toHaveBeenCalledTimes(1));
            expect(client.retireKeyVersion.mock.calls).toEqual([[KEYING]]);
        });
    });
}

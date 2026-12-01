/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The tenant's card signing keys, their rotation and the rule for unsigned
 * cards. Load-bearing on this screen:
 *
 *   - the JWK Set URL a partner fetches, derived from the tenant id;
 *   - every key with its state, so an operator sees which key signs, which
 *     is staged and which is still published for the overlap;
 *   - Rotate sends the activation delay and the overlap the operator chose,
 *     after a confirmation, and is off while a key is staged;
 *   - Retire is offered only for a key that may be retired (never the only
 *     key that signs);
 *   - the unsigned-card rule says what it does, and is saved as chosen;
 *   - a reader without the rotate permission sees no action.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const getA2ATenantKeys = vi.fn();
const getA2ASettings = vi.fn();
const rotateA2ATenantKey = vi.fn();
const retireA2ATenantKey = vi.fn();
const updateA2ASettings = vi.fn();
const stubClient = { getA2ATenantKeys, getA2ASettings, rotateA2ATenantKey, retireA2ATenantKey, updateA2ASettings };
let permissions = new Set(['a2a:tenant_key:rotate', 'a2a:settings:update']);
const confirm = vi.fn<(o: { title: string; message: string }) => Promise<boolean>>();

vi.mock('../../../hooks/useAuth', () => ({
    useAuth: () => ({ gatewayClient: stubClient, hasPermission: (p: string) => permissions.has(p) }),
}));
vi.mock('../../common/ConfirmationDialog', () => ({ useConfirm: () => confirm }));

import A2ATenantKeyTab from '../A2ATenantKeyTab';

function key(kid: string, status: string, extra: Record<string, unknown> = {}) {
    return {
        kid, algorithm: 'ES256', status, recorded_status: status, published: status !== 'retired',
        public_jwk: {}, created_at: '2026-03-04T09:00:00Z', ...extra,
    };
}

function keys(list: ReturnType<typeof key>[]) {
    return {
        tenant_id: 'acme',
        jwks_path: '/.well-known/a2a-jwks/acme',
        jwks: { keys: list.filter(k => k.published).map(k => ({ kid: k.kid })) },
        keys: list,
        default_overlap_secs: 7 * 86400,
        max_overlap_secs: 90 * 86400,
        activation_delay_min_secs: 120,
        activation_delay_max_secs: 7 * 86400,
    };
}

beforeEach(() => {
    vi.clearAllMocks();
    permissions = new Set(['a2a:tenant_key:rotate', 'a2a:settings:update']);
    getA2ATenantKeys.mockResolvedValue(keys([key('kid-a', 'active')]));
    getA2ASettings.mockResolvedValue({ tenant_id: 'acme', require_signed_cards: false });
    confirm.mockResolvedValue(true);
});

describe('A2ATenantKeyTab', () => {
    it('links the JWK Set derived from the tenant id', async () => {
        render(<A2ATenantKeyTab />);
        const link = await screen.findByRole('link', { name: '/.well-known/a2a-jwks/acme' });
        expect(link).toHaveAttribute('href', '/.well-known/a2a-jwks/acme');
        expect(screen.getByText(/never leave the control plane/i)).toBeInTheDocument();
    });

    it('lists every key with its state', async () => {
        getA2ATenantKeys.mockResolvedValue(keys([
            key('kid-new', 'staged', { activate_at: '2026-03-05T09:00:00Z' }),
            key('kid-a', 'active', { retire_after: '2026-03-12T09:00:00Z' }),
            key('kid-old', 'retired', { retired_at: '2026-03-01T09:00:00Z' }),
        ]));
        render(<A2ATenantKeyTab />);
        expect(await screen.findByTestId('key-kid-new')).toHaveTextContent('staged');
        expect(screen.getByTestId('key-kid-a')).toHaveTextContent('active');
        expect(screen.getByTestId('key-kid-old')).toHaveTextContent('retired');
        expect(screen.getByText('(2 key(s) published)')).toBeInTheDocument();
    });

    it('rotates with the chosen delay and overlap after a confirmation', async () => {
        rotateA2ATenantKey.mockResolvedValue({
            staged_kid: 'kid-new', activate_at: '2026-03-04T09:05:00Z', resigned_cards: 3, resigned_catalog_entries: 1,
        });
        render(<A2ATenantKeyTab />);
        await screen.findByTestId('key-kid-a');
        fireEvent.change(screen.getByLabelText('Signs after (minutes)'), { target: { value: '5' } });
        fireEvent.change(screen.getByLabelText('Overlap (days)'), { target: { value: '14' } });
        fireEvent.click(screen.getByRole('button', { name: /Rotate key/ }));
        await waitFor(() => expect(rotateA2ATenantKey).toHaveBeenCalledWith({
            activation_delay_secs: 300, overlap_secs: 14 * 86400,
        }));
        expect(confirm.mock.calls[0][0].message).toMatch(/re-signed automatically/);
        expect(await screen.findByText(/3 card\(s\) and 1 catalog entr\(ies\) re-signed/)).toBeInTheDocument();
    });

    it('does not rotate when the confirmation is declined', async () => {
        confirm.mockResolvedValue(false);
        render(<A2ATenantKeyTab />);
        await screen.findByTestId('key-kid-a');
        fireEvent.click(screen.getByRole('button', { name: /Rotate key/ }));
        await waitFor(() => expect(confirm).toHaveBeenCalled());
        expect(rotateA2ATenantKey).not.toHaveBeenCalled();
    });

    it('turns Rotate off while a key is staged and offers Retire only where it is allowed', async () => {
        getA2ATenantKeys.mockResolvedValue(keys([key('kid-new', 'staged'), key('kid-a', 'active')]));
        retireA2ATenantKey.mockResolvedValue({ kid: 'kid-new', status: 'retired', resigned_cards: 0 });
        render(<A2ATenantKeyTab />);
        await screen.findByTestId('key-kid-a');
        expect(screen.getByRole('button', { name: /Rotate key/ })).toBeDisabled();
        expect(screen.getAllByRole('button', { name: /Retire now/ })).toHaveLength(2);
        fireEvent.click(screen.getAllByRole('button', { name: /Retire now/ })[0]);
        await waitFor(() => expect(retireA2ATenantKey).toHaveBeenCalledWith('kid-new'));
    });

    it('never offers to retire the only key that signs', async () => {
        render(<A2ATenantKeyTab />);
        await screen.findByTestId('key-kid-a');
        expect(screen.queryByRole('button', { name: /Retire now/ })).not.toBeInTheDocument();
    });

    it('saves the unsigned-card rule and says what it does', async () => {
        updateA2ASettings.mockResolvedValue({ tenant_id: 'acme', require_signed_cards: true });
        render(<A2ATenantKeyTab />);
        const rule = await screen.findByTestId('trust-rule');
        expect(rule).toHaveTextContent('Off: the gateway publishes and routes to an unsigned card like a signed one');
        fireEvent.click(screen.getByLabelText('Require a verified signature on every card'));
        await waitFor(() => expect(updateA2ASettings).toHaveBeenCalledWith(true));
    });

    it('shows a reader no action', async () => {
        permissions = new Set();
        getA2ATenantKeys.mockResolvedValue(keys([key('kid-new', 'staged'), key('kid-a', 'active')]));
        render(<A2ATenantKeyTab />);
        await screen.findByTestId('key-kid-a');
        expect(screen.queryByRole('button', { name: /Rotate key/ })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Retire now/ })).not.toBeInTheDocument();
        expect(screen.getByLabelText('Require a verified signature on every card')).toBeDisabled();
    });

    it('shows the failure instead of an empty panel', async () => {
        getA2ATenantKeys.mockRejectedValue(new Error('backend down'));
        render(<A2ATenantKeyTab />);
        expect(await screen.findByText('backend down')).toBeInTheDocument();
    });
});

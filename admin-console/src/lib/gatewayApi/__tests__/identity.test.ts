/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity client module: which request each method makes, and that
 * each answer is read (a malformed one is refused, not passed on).
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { IdentityApi } from '../identity';
import { POLICY_FIELDS, type IdentityPolicy } from '../../identityPolicy';

class Client extends IdentityApi {}

function client(response: unknown) {
    const c = Object.create(Client.prototype) as Client;
    const request = vi.fn().mockResolvedValue(response);
    (c as unknown as { request: typeof request }).request = request;
    return { c, request };
}

const POLICY: IdentityPolicy = {
    mode: 'enforce',
    min_assurance: 'workload',
    allow_user_keys: false,
    allowed_issuers: null,
    max_token_lifetime_s: 900,
    max_key_ttl_days: 30,
    network_findings_include_workload: true,
    key_refused_network_classes: ['cloud', 'other'],
};

const ANSWER = {
    group_id: 'rg/1',
    group_name: 'Loans',
    is_ai_system: true,
    lifecycle_stage: 'approved',
    eu_ai_act_risk_tier: null,
    attributed_to_ai_system: true,
    policy: POLICY,
    effective: POLICY,
    inherited_floor: { ...POLICY, mode: 'audit', min_assurance: 'key', allow_user_keys: true, max_token_lifetime_s: 3600, max_key_ttl_days: null },
    sources: Object.fromEntries(POLICY_FIELDS.map((field) => [field, { kind: 'explicit', group_id: 'rg/1', group_name: 'Loans' }])),
    max_user_key_ttl_days: 90,
};

describe('IdentityApi', () => {
    beforeEach(() => vi.clearAllMocks());

    it('reads a group\'s identity policy, with its id escaped', async () => {
        const { c, request } = client(ANSWER);
        const read = await c.fetchIdentityPolicy('rg/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/resource-groups/rg%2F1/identity-policy');
        expect(read.policy).toEqual(POLICY);
        expect(read.sources.mode.kind).toBe('explicit');
    });

    it('refuses an answer it cannot read', async () => {
        const { c } = client({ group_id: 'rg-1' });
        await expect(c.fetchIdentityPolicy('rg-1')).rejects.toThrow(/identity policy/i);
    });

    it('writes the policy wrapped, so null can be said', async () => {
        const { c, request } = client(ANSWER);
        await c.putIdentityPolicy('rg/1', POLICY);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/resource-groups/rg%2F1/identity-policy', {
            method: 'PUT',
            body: JSON.stringify({ policy: POLICY }),
        });
        await c.putIdentityPolicy('rg/1', null);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/resource-groups/rg%2F1/identity-policy', {
            method: 'PUT',
            body: JSON.stringify({ policy: null }),
        });
    });

    it('lists an AI System\'s credentials over a window, newest first as the server orders them', async () => {
        const { c, request } = client({ items: [], total: 0 });
        await expect(c.fetchIdentityCredentials('sys/1')).resolves.toEqual({ items: [], total: 0 });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/ai-systems/sys%2F1/identity/credentials?days=30&limit=100&offset=0');
        await c.fetchIdentityCredentials('sys-1', { days: 7, limit: 20, offset: 40 });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/ai-systems/sys-1/identity/credentials?days=7&limit=20&offset=40');
    });

    it('sets the tenant identity default alone, and clears it with null', async () => {
        const { c, request } = client({ id: 't-1', identity_policy_default: null });
        const value = { ...POLICY, max_user_key_ttl_days: 30 };
        await c.updateTenantIdentityPolicyDefault(value);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/tenants/current', {
            method: 'PATCH',
            body: JSON.stringify({ identity_policy_default: value }),
        });
        await expect(c.updateTenantIdentityPolicyDefault(null)).resolves.toBeNull();
        expect(request).toHaveBeenLastCalledWith('/v1/admin/tenants/current', {
            method: 'PATCH',
            body: JSON.stringify({ identity_policy_default: null }),
        });
    });
});

describe('IdentityApi: bound keys, gate exceptions and the tenant setting', () => {
    beforeEach(() => vi.clearAllMocks());

    const EXCEPTION = {
        id: 'gx/1',
        ai_system_id: 'sys/1',
        requirement: 'workload_identity_enforced',
        granted_level: 'bound_key',
        justification: 'The vendor appliance cannot run a SPIFFE agent yet.',
        granted_by: 'admin',
        granted_at: '2026-11-19T10:00:00Z',
        expires_at: '2027-01-19T00:00:00Z',
        active: true,
        revoked_at: null,
        revoked_by: null,
    };

    it('binds a key to networks, and unbinds it with null', async () => {
        const { c, request } = client({ id: 'k/1' });
        await c.updateGroupAPIKeyNetworks('k/1', ['10.1.2.16/28']);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/resource-groups/api-keys/k%2F1', {
            method: 'PATCH',
            body: JSON.stringify({ allowed_cidrs: ['10.1.2.16/28'] }),
        });
        await c.updateGroupAPIKeyNetworks('k/1', null);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/resource-groups/api-keys/k%2F1', {
            method: 'PATCH',
            body: JSON.stringify({ allowed_cidrs: null }),
        });
    });

    it('rotates a key with an overlap and reads the successor and the predecessor', async () => {
        const { c, request } = client({
            id: 'k2',
            name: 'Screener',
            key_prefix: 'bk_x',
            key_value: 'bk_x.secret',
            expires_at: null,
            predecessor: { id: 'k/1', expires_at: '2026-11-20T10:00:00Z', rotation_overlap_until: '2026-11-20T10:00:00Z' },
        });
        const rotated = await c.rotateGroupAPIKey('k/1', { overlap_hours: 24, expires_at: null });
        expect(request).toHaveBeenCalledWith('/v1/admin/resource-groups/api-keys/k%2F1/rotate', {
            method: 'POST',
            body: JSON.stringify({ overlap_hours: 24, expires_at: null }),
        });
        expect(rotated.secret).toBe('bk_x.secret');
        expect(rotated.predecessor.id).toBe('k/1');
    });

    it('lists, grants and revokes the gate exceptions of an AI System', async () => {
        const list = client({ items: [EXCEPTION], total: 1 });
        await expect(list.c.fetchGateExceptions('sys/1')).resolves.toEqual({ items: [EXCEPTION], total: 1 });
        expect(list.request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/gate-exceptions');

        const grant = client(EXCEPTION);
        await expect(grant.c.grantGateException('sys/1', { justification: EXCEPTION.justification, expires_at: EXCEPTION.expires_at })).resolves.toEqual(EXCEPTION);
        expect(grant.request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/gate-exceptions', {
            method: 'POST',
            body: JSON.stringify({
                requirement: 'workload_identity_enforced',
                granted_level: 'bound_key',
                justification: EXCEPTION.justification,
                expires_at: EXCEPTION.expires_at,
            }),
        });

        const revoke = client(undefined);
        await revoke.c.revokeGateException('sys/1', 'gx/1');
        expect(revoke.request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/gate-exceptions/gx%2F1', { method: 'DELETE' });
    });

    it('refuses a granted exception it cannot read', async () => {
        const { c } = client({ id: 'gx-1' });
        await expect(c.grantGateException('sys-1', { justification: 'x'.repeat(20), expires_at: '2027-01-01T00:00:00Z' })).rejects.toThrow(/could not be read/);
    });

    it('reads the identity summary over a window', async () => {
        const { c, request } = client({ ai_system_id: 'sys/1', window_days: 30, calls_by_level: { bound_key: 3, workload: 1 }, network_attributed_share: 0.75, lowered_by: ['gate_exception'],
            networks: { distinct: 1, by_class: { private: 1 } }, open_findings: { first_seen_network: 0, concurrent_networks: 1, first_seen_client: 0 }, network_findings_guarded: true });
        const summary = await c.fetchIdentitySummary('sys/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/identity/summary?days=30');
        expect(summary.network_attributed_share).toBe(0.75);
        expect(summary.lowered_by).toEqual(['gate_exception']);
        expect(summary.open_findings.concurrent_networks).toBe(1);
        expect(summary.network_findings_guarded).toBe(true);
    });

    it('reads where the keys of an AI System were used from', async () => {
        const { c, request } = client({
            items: [{ credential_ref: 'api_key:k1', credential_class: 'key', api_key_id: 'k1', api_key_name: 'scorer', bound: true,
                networks: [{ source_network: '10.0.0.0/24', network_class: 'private', network_label: null, first_seen: '2027-01-05T10:00:00+00:00', last_seen: '2027-01-05T10:09:00+00:00', calls: 3, expected: false }],
                client_labels: [{ client_label: 'curl/8', first_seen: null, last_seen: null, calls: 3 }], networks_total: 1, client_labels_total: 1 }],
            total: 1,
        });
        const list = await c.fetchIdentityNetworks('sys/1', { days: 7 });
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/identity/networks?days=7&limit=100&offset=0');
        expect(list.items[0].networks[0].source_network).toBe('10.0.0.0/24');
        expect(list.items[0].client_labels[0].client_label).toBe('curl/8');
    });

    it('an unreadable network answer is refused, never read as none', async () => {
        const { c } = client({ items: [{ credential_ref: 'api_key:k1', api_key_id: 'k1', networks: [{ network_class: 'private' }] }] });
        await expect(c.fetchIdentityNetworks('sys/1')).rejects.toThrow(/could not be read/);
    });

    it('sets the tenant setting alone, and turns it off with null', async () => {
        const stored = { min_ipv4_prefix_length: 29, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' };
        const on = client({ id: 'default', network_bound_keys_in_production: stored });
        await expect(on.c.updateTenantNetworkBoundKeys({ min_ipv4_prefix_length: 29, min_ipv6_prefix_length: 64 })).resolves.toEqual(stored);
        expect(on.request).toHaveBeenCalledWith('/v1/admin/tenants/current', {
            method: 'PATCH',
            body: JSON.stringify({ network_bound_keys_in_production: { min_ipv4_prefix_length: 29, min_ipv6_prefix_length: 64 } }),
        });
        const off = client({ id: 'default', network_bound_keys_in_production: null });
        await expect(off.c.updateTenantNetworkBoundKeys(null)).resolves.toBeNull();
        expect(off.request).toHaveBeenCalledWith('/v1/admin/tenants/current', {
            method: 'PATCH',
            body: JSON.stringify({ network_bound_keys_in_production: null }),
        });
    });
});

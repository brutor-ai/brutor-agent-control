/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Bound API keys: the networks a key is bound to, the level it can reach,
 * its rotation, and the tenant setting that accepts network-bound keys in
 * production.
 *
 * The CIDR rules, the reachable level and the tenant setting are checked
 * against the shared cases both planes run
 * (`core-gateway/tests/fixtures/identity_policy_resolver.json`), read from
 * the core beside the console; without it those cases are skipped.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';
import { GatewayAPIError } from '../gatewayApi/base';
import {
    NETWORK_BOUND_GUARDRAILS,
    NETWORK_BOUND_RISK,
    ROTATION_OVERLAP_HOURS,
    keyMintRefusal,
    keyNetworkOf,
    keyStanding,
    networkBoundSettingOf,
    parseAllowedCidrsInput,
    parseRotation,
    reachableLevel,
    rotationRefusal,
    validateAllowedCidrs,
    validateNetworkBoundSetting,
    type IdentityPolicy,
    type IdentityPolicyResponse,
} from '../identityPolicy';

const CORE = siblingForTest('core-gateway', 'bound keys follow the shared identity policy cases');

interface Fixture {
    key_level_cases: {
        name: string;
        key: { allowed_cidrs: string[] | null; expires_in_days: number | null; personal: boolean };
        effective: IdentityPolicy;
        lowered: boolean;
        min_prefix: { ipv4: number; ipv6: number };
        expect: { reachable_level: string };
    }[];
    allowed_cidrs_cases: { name: string; allowed_cidrs: string[]; expect: { valid: boolean; problems: { index: number | null; value: string | null; problem: string }[] } }[];
    tenant_setting_cases: { name: string; value: unknown; expect: { valid: true; effective_min_prefix: { ipv4: number; ipv6: number } | null } | { valid: false; code: string } }[];
}

const fixture = (): Fixture => JSON.parse(readFileSync(resolve(CORE ?? '', 'tests/fixtures/identity_policy_resolver.json'), 'utf8')) as Fixture;

const refusal = (detail: Record<string, unknown>, status = 422): GatewayAPIError => new GatewayAPIError('refused', status, undefined, { detail });

describe('the shared cases', () => {
    it.skipIf(CORE === null)('every allowed_cidrs case: the same problems at the same entries', () => {
        const cases = fixture().allowed_cidrs_cases;
        expect(cases.length).toBeGreaterThanOrEqual(16);
        for (const c of cases) {
            expect({ name: c.name, problems: validateAllowedCidrs(c.allowed_cidrs) }).toEqual({ name: c.name, problems: c.expect.problems });
        }
    });

    it.skipIf(CORE === null)('every key level case: the level the key can reach', () => {
        const cases = fixture().key_level_cases;
        expect(cases.length).toBeGreaterThanOrEqual(14);
        for (const c of cases) {
            const level = reachableLevel({ allowed_cidrs: c.key.allowed_cidrs, expires_in_days: c.key.expires_in_days }, c.effective, c.lowered, c.min_prefix);
            expect({ name: c.name, level }).toEqual({ name: c.name, level: c.expect.reachable_level });
        }
    });

    it.skipIf(CORE === null)('every tenant setting case', () => {
        const cases = fixture().tenant_setting_cases;
        expect(cases.length).toBeGreaterThanOrEqual(14);
        for (const c of cases) {
            const got = validateNetworkBoundSetting(c.value);
            expect({ name: c.name, got }).toEqual({ name: c.name, got: c.expect });
        }
    });
});

describe('allowed CIDRs as an administrator types them', () => {
    it('one network per line or comma, blanks dropped; nothing typed is null (not bound)', () => {
        expect(parseAllowedCidrsInput(' 10.1.2.0/24,\n\n2001:db8::/48 ')).toEqual(['10.1.2.0/24', '2001:db8::/48']);
        expect(parseAllowedCidrsInput('  \n ')).toBeNull();
    });

    it('names each problem in words', () => {
        expect(validateAllowedCidrs(['10.1.2.7/24'])).toEqual([{ index: 0, value: '10.1.2.7/24', problem: 'host_bits_set' }]);
        expect(validateAllowedCidrs([])).toEqual([{ index: null, value: null, problem: 'empty' }]);
    });
});

describe('a key in the list', () => {
    it('reads its binding, rotation, last network and reachable level', () => {
        expect(
            keyNetworkOf({
                id: 'k1',
                allowed_cidrs: ['10.1.2.16/28'],
                rotated_from_id: 'k0',
                rotation_overlap_until: null,
                last_used_ip: '10.1.2.17',
                last_used_network: '10.1.2.0/24',
                last_used_network_class: 'private',
                reachable_level: 'bound_key',
            }),
        ).toEqual({
            allowed_cidrs: ['10.1.2.16/28'],
            rotated_from_id: 'k0',
            rotation_overlap_until: null,
            last_used_ip: '10.1.2.17',
            last_used_network: '10.1.2.0/24',
            last_used_network_class: 'private',
            reachable_level: 'bound_key',
        });
    });

    it('a key the answer says nothing about is unbound, at level key', () => {
        expect(keyNetworkOf({ id: 'k1' })).toEqual({
            allowed_cidrs: null,
            rotated_from_id: null,
            rotation_overlap_until: null,
            last_used_ip: null,
            last_used_network: null,
            last_used_network_class: null,
            reachable_level: 'key',
        });
    });

    it('a level outside the two a key can reach is read as key', () => {
        expect(keyNetworkOf({ reachable_level: 'workload' }).reachable_level).toBe('key');
    });
});

describe('keyStanding of a bound key', () => {
    const at = (effective: Partial<IdentityPolicy>, attributed = true): IdentityPolicyResponse =>
        ({
            group_id: 'rg-1',
            group_name: 'Lending',
            is_ai_system: true,
            lifecycle_stage: 'active',
            eu_ai_act_risk_tier: null,
            compliance_frameworks: {},
            attributed_to_ai_system: attributed,
            policy: null,
            effective: { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90, network_findings_include_workload: false, key_refused_network_classes: [], ...effective },
            inherited_floor: { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90, network_findings_include_workload: false, key_refused_network_classes: [] },
            sources: {} as IdentityPolicyResponse['sources'],
            max_user_key_ttl_days: 90,
        });

    it('meets a lowered production floor', () => {
        expect(keyStanding(at({}), 'shared', 'bound_key')).toEqual({ level: 'bound_key', standing: 'met' });
    });

    it('a plain key under the same floor is refused', () => {
        expect(keyStanding(at({}), 'shared', 'key')).toEqual({ level: 'key', standing: 'refused', required: 'bound_key' });
    });

    it('a bound key under a workload floor is refused', () => {
        expect(keyStanding(at({ min_assurance: 'workload' }), 'shared', 'bound_key')).toEqual({ level: 'bound_key', standing: 'refused', required: 'workload' });
    });

    it('a bound key in a development system the gate will judge', () => {
        expect(keyStanding(at({ mode: 'audit', min_assurance: 'key', allow_user_keys: true, max_key_ttl_days: null }), 'shared', 'bound_key')).toEqual({
            level: 'bound_key',
            standing: 'refused_after_promotion',
        });
    });
});

describe('rotation', () => {
    it('an overlap of 1 to 168 hours, 24 by default', () => {
        expect(ROTATION_OVERLAP_HOURS).toEqual({ min: 1, max: 168, default: 24 });
    });

    it('reads the successor, its secret, and the predecessor', () => {
        const answer = parseRotation({
            id: 'k2',
            name: 'Screener',
            key_prefix: 'bk_abc',
            key_value: 'bk_abc.secret',
            expires_at: '2027-02-01T00:00:00Z',
            predecessor: { id: 'k1', expires_at: '2026-11-20T12:00:00Z', rotation_overlap_until: '2026-11-20T12:00:00Z' },
        });
        expect(answer.successor.id).toBe('k2');
        expect(answer.secret).toBe('bk_abc.secret');
        expect(answer.predecessor).toEqual({ id: 'k1', expires_at: '2026-11-20T12:00:00Z', rotation_overlap_until: '2026-11-20T12:00:00Z' });
    });

    it('an answer without the secret or the predecessor is refused', () => {
        expect(() => parseRotation({ id: 'k2', predecessor: { id: 'k1' } })).toThrow(/could not be read/);
        expect(() => parseRotation({ id: 'k2', key_value: 'x' })).toThrow(/could not be read/);
    });

    it('says why a key cannot be rotated', () => {
        expect(rotationRefusal(refusal({ code: 'key_already_rotated', message: 'm' }, 409))).toMatch(/already being rotated/);
        expect(rotationRefusal(refusal({ code: 'key_not_rotatable', message: 'm' }, 409))).toMatch(/revoked, expired or disabled/);
        expect(rotationRefusal(new Error('network'))).toBeNull();
    });
});

describe('mint and edit refusals of a bound key', () => {
    it('a network binding required by the policy', () => {
        expect(keyMintRefusal(refusal({ code: 'key_network_binding_required', message: 'm' }))?.text).toMatch(/needs allowed networks and an expiry date/);
    });

    it('a CIDR too wide for a lowered production floor names the entries and the minimum prefixes', () => {
        const text = keyMintRefusal(
            refusal({ code: 'allowed_cidrs_too_wide', message: 'm', entries: ['10.1.0.0/16'], min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64 }),
        )?.text;
        expect(text).toContain('10.1.0.0/16');
        expect(text).toContain('/28');
        expect(text).toContain('/64');
    });

    it('an invalid list names each entry and its problem', () => {
        const text = keyMintRefusal(refusal({ code: 'allowed_cidrs_invalid', message: 'm', entries: [{ value: '10.1.2.7/24', problem: 'host_bits_set' }] }))?.text;
        expect(text).toContain('10.1.2.7/24');
        expect(text).toMatch(/host bits/);
    });
});

describe('the tenant setting: network-bound keys accepted in production', () => {
    it('reads the stored setting with who turned it on and when', () => {
        expect(
            networkBoundSettingOf({
                network_bound_keys_in_production: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' },
            }),
        ).toEqual({ min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' });
    });

    it('off is null; the defaults fill a stored object that leaves a length out', () => {
        expect(networkBoundSettingOf({ network_bound_keys_in_production: null })).toBeNull();
        expect(networkBoundSettingOf({})).toBeNull();
        expect(networkBoundSettingOf({ network_bound_keys_in_production: { enabled_at: null, enabled_by: null } })).toEqual({
            min_ipv4_prefix_length: 28,
            min_ipv6_prefix_length: 64,
            enabled_at: null,
            enabled_by: null,
        });
    });

    it('a stored value that is not an object is unreadable, never read as off', () => {
        expect(() => networkBoundSettingOf({ network_bound_keys_in_production: true })).toThrow(/could not be read/);
    });

    it('states plainly what it weakens: other systems on the network are attributed to this agent', () => {
        expect(NETWORK_BOUND_RISK).toMatch(/other system/i);
        expect(NETWORK_BOUND_RISK).toMatch(/same network/);
        expect(NETWORK_BOUND_RISK).toMatch(/attributed to this agent/);
    });

    it('lists the six guardrails', () => {
        expect(NETWORK_BOUND_GUARDRAILS).toHaveLength(6);
        const all = NETWORK_BOUND_GUARDRAILS.join(' ');
        for (const needle of [/plain API key/, /\/28/, /\/64/, /network findings/, /cannot be switched off/, /90 days/, /rotation/i, /network-attributed/, /high-risk/, /personal/]) {
            expect(all).toMatch(needle);
        }
    });

    it('says what the network findings are, where they appear and that nothing switches them off', () => {
        const findings = NETWORK_BOUND_GUARDRAILS[2];
        for (const needle of [/first seen network/, /concurrent networks/, /within 10 minutes/, /first seen client/, /Assurance Inbox/, /every API key/, /cannot be switched off/]) {
            expect(findings).toMatch(needle);
        }
    });
});

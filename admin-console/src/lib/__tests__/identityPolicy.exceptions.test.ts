/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Lowered production floors: the gate exceptions of an AI System, the tenant
 * setting as a source of the effective policy, the gate's evidence, the
 * network-attributed share, and how a run names its attribution.
 */

import { describe, expect, it } from 'vitest';

import { GatewayAPIError } from '../gatewayApi/base';
import {
    ATTRIBUTION_LABELS,
    EXCEPTION_JUSTIFICATION_LENGTH,
    EXCEPTION_MAX_DAYS,
    IDENTITY_ASSURANCE_STATEMENT,
    credentialAttributionOf,
    exceptionRefusal,
    floorEvidenceOf,
    identityAssuranceSectionOf,
    levelBadgeText,
    parseGateException,
    parseGateExceptions,
    parseIdentityPolicyResponse,
    parseIdentitySummary,
    POLICY_FIELDS,
    sourceText,
    validateExceptionDraft,
} from '../identityPolicy';

const refusal = (detail: Record<string, unknown>, status: number): GatewayAPIError => new GatewayAPIError('refused', status, undefined, { detail });

const EXCEPTION = {
    id: 'gx-1',
    ai_system_id: 'rg-1',
    requirement: 'workload_identity_enforced',
    granted_level: 'bound_key',
    justification: 'The vendor appliance cannot run a SPIFFE agent before March.',
    granted_by: 'admin',
    granted_at: '2026-11-19T10:00:00Z',
    expires_at: '2027-01-19T10:00:00Z',
    active: true,
    revoked_at: null,
    revoked_by: null,
};

describe('gate exceptions', () => {
    it('reads one, revoked members included', () => {
        expect(parseGateException(EXCEPTION)).toEqual(EXCEPTION);
        expect(parseGateException({ ...EXCEPTION, active: false, revoked_at: '2026-11-20T00:00:00Z', revoked_by: 'admin' })).toMatchObject({
            active: false,
            revoked_by: 'admin',
        });
    });

    it('reads one whose grant time the Control Plane does not state (its schema has granted_at nullable)', () => {
        expect(parseGateException({ ...EXCEPTION, granted_at: null })).toEqual({ ...EXCEPTION, granted_at: null });
    });

    it('reads the list, and refuses a list with an entry it cannot read', () => {
        expect(parseGateExceptions({ items: [EXCEPTION], total: 1 })).toEqual({ items: [EXCEPTION], total: 1 });
        expect(() => parseGateExceptions({ items: [{ ...EXCEPTION, active: 'yes' }], total: 1 })).toThrow(/could not be read/);
    });

    it('checks a grant before it is sent: 20 to 4000 characters, an expiry within 180 days', () => {
        expect(EXCEPTION_JUSTIFICATION_LENGTH).toEqual({ min: 20, max: 4000 });
        expect(EXCEPTION_MAX_DAYS).toBe(180);
        const now = new Date('2026-11-19T10:00:00Z');
        expect(validateExceptionDraft({ justification: 'too short', expiresAt: '2026-12-01' }, now).justification).toMatch(/20/);
        expect(validateExceptionDraft({ justification: 'x'.repeat(4001), expiresAt: '2026-12-01' }, now).justification).toMatch(/4000/);
        expect(validateExceptionDraft({ justification: 'x'.repeat(20), expiresAt: '2026-11-18' }, now).expiresAt).toMatch(/future/);
        expect(validateExceptionDraft({ justification: 'x'.repeat(20), expiresAt: '2027-06-01' }, now).expiresAt).toMatch(/180 days/);
        expect(validateExceptionDraft({ justification: 'x'.repeat(20), expiresAt: '' }, now).expiresAt).toBeTruthy();
        expect(validateExceptionDraft({ justification: 'x'.repeat(20), expiresAt: '2027-01-19' }, now)).toEqual({});
    });

    it('says each refusal of a grant or a revoke', () => {
        expect(exceptionRefusal(refusal({ code: 'exception_not_allowed_for_high_risk', message: 'm' }, 422))).toMatch(/high-risk/);
        expect(exceptionRefusal(refusal({ code: 'exception_exists', message: 'm' }, 409))).toMatch(/already has an active exception/);
        expect(exceptionRefusal(refusal({ code: 'exception_window_invalid', message: 'm' }, 422))).toMatch(/180 days/);
        expect(exceptionRefusal(refusal({ code: 'exception_not_active', message: 'm' }, 409))).toMatch(/no longer active/);
        expect(exceptionRefusal(new Error('network'))).toBeNull();
    });
});

describe('a lowered source', () => {
    const response = { group_id: 'rg-1' };

    it('names the tenant setting', () => {
        expect(sourceText({ kind: 'lifecycle', group_id: 'rg-1', stage: 'active', lowered_by_tenant_setting: true }, response)).toBe(
            'this group (lifecycle: active), network-bound keys accepted (tenant setting)',
        );
    });

    it('names both when both apply', () => {
        expect(sourceText({ kind: 'lifecycle', group_id: 'rg-1', stage: 'active', lowered_by_exception: true, lowered_by_tenant_setting: true }, response)).toBe(
            'this group (lifecycle: active), lowered by a gate exception, network-bound keys accepted (tenant setting)',
        );
    });

    it('is read from the policy answer', () => {
        const sources = Object.fromEntries(POLICY_FIELDS.map((field) => [field, { kind: 'default' }]));
        sources.min_assurance = { kind: 'lifecycle', group_id: 'rg-1', stage: 'active', lowered_by_tenant_setting: true } as unknown as { kind: string };
        const policy = { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90, network_findings_include_workload: false, key_refused_network_classes: [] };
        const read = parseIdentityPolicyResponse({ group_id: 'rg-1', effective: policy, inherited_floor: policy, policy: null, sources });
        expect(read.sources.min_assurance.lowered_by_tenant_setting).toBe(true);
    });
});

describe('the gate evidence of a lowered floor', () => {
    it('reads the tenant setting and the exception that satisfied the requirement', () => {
        expect(
            floorEvidenceOf({
                key: 'workload_identity_enforced',
                satisfied: true,
                evidence: {
                    lowered_by: ['tenant_setting', 'gate_exception'],
                    tenant_setting: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' },
                    gate_exception: EXCEPTION,
                },
            }),
        ).toEqual({
            lowered_by: ['tenant_setting', 'gate_exception'],
            tenant_setting: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-19T10:00:00Z', enabled_by: 'admin' },
            gate_exception: EXCEPTION,
        });
    });

    it('none when the requirement carries no evidence', () => {
        expect(floorEvidenceOf({ key: 'workload_identity_enforced', satisfied: true })).toBeNull();
        expect(floorEvidenceOf({ evidence: { lowered_by: [] } })).toBeNull();
    });
});

describe('the identity summary', () => {
    it('reads the network-attributed share and what lowered the floor', () => {
        const summary = parseIdentitySummary({
            ai_system_id: 'rg-1',
            window_days: 30,
            calls_by_level: { key: 2, bound_key: 6, workload: 2, workload_pop: 0, outside_ladder: 1 },
            network_attributed_share: 0.6,
            lowered_by: ['tenant_setting'],
            networks: { distinct: 3, by_class: { private: 1, other: 2 } },
            open_findings: { first_seen_network: 1, concurrent_networks: 2, first_seen_client: 0 },
            network_findings_guarded: true,
        });
        expect(summary.network_attributed_share).toBe(0.6);
        expect(summary.lowered_by).toEqual(['tenant_setting']);
        expect(summary.calls_by_level.bound_key).toBe(6);
        expect(summary.networks).toEqual({ distinct: 3, by_class: { private: 1, other: 2 } });
        expect(summary.open_findings.concurrent_networks).toBe(2);
        expect(summary.network_findings_guarded).toBe(true);
    });

    it('a summary without its network findings is unreadable, never read as none', () => {
        const base = {
            calls_by_level: {},
            network_attributed_share: null,
            lowered_by: [],
            networks: { distinct: 0, by_class: {} },
            open_findings: { first_seen_network: 0, concurrent_networks: 0, first_seen_client: 0 },
            network_findings_guarded: false,
        };
        expect(parseIdentitySummary(base).network_findings_guarded).toBe(false);
        for (const field of ['networks', 'open_findings', 'network_findings_guarded'] as const) {
            const { [field]: _dropped, ...rest } = base;
            expect(() => parseIdentitySummary(rest)).toThrow(/could not be read/);
        }
    });

    it('a share outside 0 to 1, or an unknown lowering, is unreadable', () => {
        expect(() => parseIdentitySummary({ calls_by_level: {}, network_attributed_share: 2, lowered_by: [] })).toThrow(/could not be read/);
        expect(() => parseIdentitySummary({ calls_by_level: {}, network_attributed_share: null, lowered_by: ['magic'] })).toThrow(/could not be read/);
    });
});

describe('how a run names its attribution', () => {
    it('bound_key is network-attributed', () => {
        expect(ATTRIBUTION_LABELS.network).toBe('Network-attributed');
        expect(credentialAttributionOf({ credential_attribution: 'network' })).toBe('network');
        expect(credentialAttributionOf({ credential_attribution: 'possession' })).toBe('possession');
        expect(credentialAttributionOf({ credential_attribution: 'workload' })).toBe('workload');
        expect(credentialAttributionOf({ credential_attribution: null })).toBeNull();
        expect(credentialAttributionOf({ credential_attribution: 'telepathy' })).toBeNull();
        expect(credentialAttributionOf({})).toBeNull();
    });

    it('a key level badge says network-attributed for bound_key', () => {
        expect(levelBadgeText('bound_key')).toBe('bound_key · network-attributed');
        expect(levelBadgeText('key')).toBe('key');
    });
});

describe('the identity assurance section of the report', () => {
    it('is absent from a report that does not carry it', () => {
        expect(identityAssuranceSectionOf({})).toBeNull();
    });

    it('reads the calls by level, the share, the exceptions and the setting, and keeps the statement', () => {
        const section = identityAssuranceSectionOf({
            identity_assurance: {
                effective: { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90, network_findings_include_workload: false, key_refused_network_classes: [] },
                sources: { min_assurance: { kind: 'lifecycle', stage: 'active', lowered_by_tenant_setting: true } },
                calls_by_level: { key: 0, bound_key: 9, workload: 1, workload_pop: 0 },
                network_attributed_share: 0.9,
                exceptions: [EXCEPTION],
                network_bound_keys_in_production: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-01T00:00:00Z', enabled_by: 'admin' },
                statement: IDENTITY_ASSURANCE_STATEMENT,
            },
        });
        expect(section?.network_attributed_share).toBe(0.9);
        expect(section?.exceptions).toEqual([EXCEPTION]);
        expect(section?.network_bound_keys_in_production?.enabled_by).toBe('admin');
        expect(section?.sources.min_assurance?.lowered_by_tenant_setting).toBe(true);
        expect(section?.statement).toBe(IDENTITY_ASSURANCE_STATEMENT);
    });

    it('states what bound_key traffic means even when the report leaves the sentence out', () => {
        expect(identityAssuranceSectionOf({ identity_assurance: { calls_by_level: {} } })?.statement).toBe(IDENTITY_ASSURANCE_STATEMENT);
        expect(IDENTITY_ASSURANCE_STATEMENT).toBe(
            'Traffic at bound_key is attributed by network and key, not by workload: any process inside the allowed ranges holding a copy of the key is counted as this AI System.',
        );
    });
});

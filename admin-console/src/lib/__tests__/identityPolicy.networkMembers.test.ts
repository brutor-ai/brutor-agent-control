/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The two network members of the identity policy (seventh
 * `network_findings_include_workload`, eighth `key_refused_network_classes`),
 * the network classification status with the age of the cloud IP ranges,
 * the credentials' networks, and the report's findings, networks and
 * partners' findings.
 *
 * The eighth member's validation cases are also read from the shared
 * resolver fixture (`core-gateway/tests/fixtures/identity_policy_resolver.json`)
 * once it is at `/4`; at an earlier schema those cases are skipped and say so.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';
import {
    DEVELOPMENT_DEFAULT,
    NETWORK_CLASSES,
    POLICY_FIELDS,
    RANGE_AGE_DAYS,
    classificationText,
    fieldValueText,
    fieldsBelowFloor,
    identityAssuranceSectionOf,
    parseIdentityCredentials,
    parseIdentityNetworks,
    parseIdentityPolicy,
    parseIdentityPolicyResponse,
    parseIdentitySummary,
    parseNetworkClassification,
    rangeAgeDays,
    rangeDaysLeft,
    reportClassificationText,
    reportFindingRows,
    sortedClasses,
    sourceText,
    validatePolicy,
    type IdentityPolicy,
} from '../identityPolicy';

const POLICY: IdentityPolicy = { ...DEVELOPMENT_DEFAULT };

describe('the eight members', () => {
    it('are named in the Control Plane order, the two network members last', () => {
        expect(POLICY_FIELDS).toEqual([
            'mode',
            'min_assurance',
            'allow_user_keys',
            'allowed_issuers',
            'max_token_lifetime_s',
            'max_key_ttl_days',
            'network_findings_include_workload',
            'key_refused_network_classes',
        ]);
        expect(Object.keys(DEVELOPMENT_DEFAULT).sort()).toEqual([...POLICY_FIELDS].sort());
    });

    it('default to no workload network findings and no refused class (off)', () => {
        expect(DEVELOPMENT_DEFAULT.network_findings_include_workload).toBe(false);
        expect(DEVELOPMENT_DEFAULT.key_refused_network_classes).toEqual([]);
    });

    it('are each required: a policy without one is not read as a weaker policy', () => {
        const without = (member: string) => Object.fromEntries(Object.entries(POLICY).filter(([name]) => name !== member));
        expect(['network_findings_include_workload', 'key_refused_network_classes'].map((member) => parseIdentityPolicy(without(member)))).toEqual([null, null]);
        expect(parseIdentityPolicy({ ...POLICY, key_refused_network_classes: null })).toBeNull();
        expect(parseIdentityPolicy({ ...POLICY, key_refused_network_classes: ['vpn'] })).toBeNull();
        expect(parseIdentityPolicy({ ...POLICY, network_findings_include_workload: 'yes' })).toBeNull();
        expect(parseIdentityPolicy({ ...POLICY, key_refused_network_classes: ['cloud', 'cloud'] })).toBeNull();
    });

    it('read the classes in the stored order: distinct, byte order', () => {
        expect(parseIdentityPolicy({ ...POLICY, key_refused_network_classes: ['private', 'cloud', 'other'] })?.key_refused_network_classes).toEqual([
            'cloud',
            'other',
            'private',
        ]);
        expect(sortedClasses([...NETWORK_CLASSES].reverse())).toEqual(['cgnat', 'cloud', 'link_local', 'loopback', 'other', 'private']);
        expect(sortedClasses(['cloud', 'cloud'])).toEqual(['cloud']);
    });

    it('refuse an answer whose effective policy lacks them', () => {
        const six = { mode: 'audit', min_assurance: 'key', allow_user_keys: true, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: null };
        const sources = Object.fromEntries(POLICY_FIELDS.map((f) => [f, { kind: 'default' }]));
        expect(() => parseIdentityPolicyResponse({ group_id: 'g', effective: six, inherited_floor: six, policy: null, sources })).toThrow(/could not be read/);
        expect(parseIdentityPolicyResponse({ group_id: 'g', effective: POLICY, inherited_floor: POLICY, policy: null, sources }).effective).toEqual(POLICY);
    });

    it('say where a union of refused classes comes from', () => {
        const sources = Object.fromEntries(POLICY_FIELDS.map((f) => [f, { kind: 'default' }]));
        sources.key_refused_network_classes = { kind: 'union' };
        const read = parseIdentityPolicyResponse({ group_id: 'g', effective: POLICY, inherited_floor: POLICY, policy: null, sources });
        expect(sourceText(read.sources.key_refused_network_classes)).toBe('the union of the classes several policies of the hierarchy refuse');
    });

    it('are said in words', () => {
        expect(fieldValueText('network_findings_include_workload', true)).toBe('API keys and workload credentials');
        expect(fieldValueText('network_findings_include_workload', false)).toBe('API keys only');
        expect(fieldValueText('key_refused_network_classes', [])).toBe('none (no network class refused)');
        expect(fieldValueText('key_refused_network_classes', ['cloud', 'other'])).toBe('Cloud provider, Other public');
    });

    it('are checked before sending: only the six classes, each once', () => {
        expect(validatePolicy({ ...POLICY, key_refused_network_classes: ['cloud'] })).toEqual({});
        expect(validatePolicy({ ...POLICY, key_refused_network_classes: [...NETWORK_CLASSES] })).toEqual({});
        expect(validatePolicy({ ...POLICY, key_refused_network_classes: ['cloud', 'cloud'] }).key_refused_network_classes).toMatch(/twice/);
        expect(validatePolicy({ ...POLICY, key_refused_network_classes: ['vpn'] as unknown as IdentityPolicy['key_refused_network_classes'] }).key_refused_network_classes).toMatch(
            /Only these classes/,
        );
    });

    it('may tighten the floor, never loosen it: true beats false, a child adds classes and never removes one', () => {
        const floor: IdentityPolicy = { ...POLICY, network_findings_include_workload: true, key_refused_network_classes: ['cloud', 'other'] };
        expect(fieldsBelowFloor({ ...floor, network_findings_include_workload: false }, floor)).toEqual(['network_findings_include_workload']);
        expect(fieldsBelowFloor({ ...floor, key_refused_network_classes: ['cloud'] }, floor)).toEqual(['key_refused_network_classes']);
        expect(fieldsBelowFloor({ ...floor, key_refused_network_classes: ['cloud', 'other', 'private'] }, floor)).toEqual([]);
        expect(fieldsBelowFloor({ ...POLICY, network_findings_include_workload: true }, POLICY)).toEqual([]);
    });
});

describe('the shared resolver fixture, from /4', () => {
    const CORE = siblingForTest('core-gateway', 'the eighth member follows the shared identity policy cases');
    const fixture = CORE
        ? (JSON.parse(readFileSync(resolve(CORE, 'tests/fixtures/identity_policy_resolver.json'), 'utf8')) as {
              schema: string;
              validation_cases: { name: string; policy: Record<string, unknown>; valid: boolean; field?: string; stored?: Record<string, unknown> }[];
          })
        : null;
    const atFour = fixture !== null && Number(fixture.schema.split('/').pop()) >= 4;

    it.skipIf(!atFour)('reads every accepted policy as stored, and refuses each refused one at the member it names', () => {
        const cases = fixture?.validation_cases ?? [];
        // What the console makes of each case, beside what the case says: an accepted policy is read as
        // stored and passes the check; a refused one of a network member is unreadable or refused at it.
        const accepted = cases.filter((c) => c.valid);
        expect(
            accepted.map((c) => {
                const read = parseIdentityPolicy(c.policy);
                return { name: c.name, read: read === null ? null : 'read', stored: c.stored === undefined || JSON.stringify(read) === JSON.stringify(c.stored), problems: read ? validatePolicy(read) : null };
            }),
        ).toEqual(accepted.map((c) => ({ name: c.name, read: 'read', stored: true, problems: {} })));
        const network = cases.filter((c) => !c.valid && (c.field === 'key_refused_network_classes' || c.field === 'network_findings_include_workload'));
        expect(network.length).toBeGreaterThan(0);
        expect(
            network.map((c) => {
                const read = parseIdentityPolicy(c.policy);
                return { name: c.name, refused: read === null || Object.keys(validatePolicy(read)).includes(c.field ?? '') };
            }),
        ).toEqual(network.map((c) => ({ name: c.name, refused: true })));
    });
});

describe('the network classification status', () => {
    const now = new Date('2026-11-24T12:00:00Z');
    const ago = (days: number) => new Date(now.getTime() - days * 86_400_000).toISOString();
    /** The core's level of a file `days` old (each threshold is "older than"). */
    const levelOf = (days: number) => (days > 30 ? 'stale' : days > 25 ? 'critical' : days > 14 ? 'warning' : 'fresh');
    const provider = (p: { provider: string; days: number; loaded?: boolean; level?: unknown }) => ({
        provider: p.provider,
        fetched_at: p.loaded === false ? null : ago(p.days),
        sha256: 'x',
        prefixes: 10,
        loaded: p.loaded ?? true,
        error: p.loaded === false ? 'missing' : null,
        stale: p.loaded !== false && p.days > 30,
        level: 'level' in p ? p.level : p.loaded === false ? null : levelOf(p.days),
    });
    const raw = (providers: Parameters<typeof provider>[0][], usable: boolean, configured = true) => ({
        cloud_ranges: { configured, providers: providers.map(provider), stale: providers.some((p) => p.days > 30), error: null },
        mmdb: { configured: false, files: [] },
        loaded_at: ago(0),
        key_rule: { ranges_usable: usable, stale_after_days: 30 },
    });
    const status = (providers: Parameters<typeof provider>[0][], usable: boolean, configured = true) =>
        parseNetworkClassification(raw(providers, usable, configured));

    it('is refused when it lacks its shape, never read as usable', () => {
        expect(() => parseNetworkClassification({ cloud_ranges: { configured: true }, mmdb: { configured: false } })).toThrow(/could not be read/);
        expect(() => parseNetworkClassification(null)).toThrow();
    });

    it('reads each provider’s age level as the core judged it', () => {
        const read = status([{ provider: 'aws', days: 21 }, { provider: 'gcp', days: 1, loaded: false }], true);
        expect(read.cloud_ranges.providers.map((p) => p.level)).toEqual(['warning', null]);
    });

    it('refuses a level the core never sends, and a loaded file without one', () => {
        for (const level of ['ancient', 'WARNING', 3, undefined]) {
            expect(() => status([{ provider: 'aws', days: 2, level }], true)).toThrow(/could not be read/);
        }
        expect(() => status([{ provider: 'aws', days: 2, level: null }], true)).toThrow(/could not be read/);
        const missing = raw([{ provider: 'aws', days: 2 }], true);
        delete (missing.cloud_ranges.providers[0] as { level?: unknown }).level;
        expect(() => parseNetworkClassification(missing)).toThrow(/could not be read/);
    });

    it('counts the days until a file goes stale, never below zero', () => {
        expect(RANGE_AGE_DAYS).toEqual({ warning: 14, critical: 25, refused_after: 30 });
        expect(rangeAgeDays(ago(14), now)).toBe(14);
        expect(rangeAgeDays('not a date', now)).toBeNull();
        expect(rangeDaysLeft(ago(21), 30, now)).toBe(9);
        expect(rangeDaysLeft(ago(29.5), 30, now)).toBe(0);
        expect(rangeDaysLeft(ago(45), 30, now)).toBe(0);
        expect(rangeDaysLeft(null, 30, now)).toBeNull();
    });

    it('takes the age from the core’s level, not from its own count of days', () => {
        // A file exactly 14 days old by the console's count but already a
        // warning by the core's (it is older than 14 days by a second): the
        // core's word holds.
        const told = classificationText(status([{ provider: 'aws', days: 14, level: 'warning' }], true), now);
        expect(told.worst).toBe('warning');
        expect(told.ranges).toContain('warning, 16 days left');
        // And a level of stale refuses even when the days look fresh (a fetch time ahead of the clock).
        const ahead = classificationText(status([{ provider: 'aws', days: 0, level: 'stale' }], false), now);
        expect(ahead.worst).toBe('refusing');
        expect(ahead.ranges).toContain(': stale');
    });

    it('says the worst age of the providers, the days left, and whether a cloud or other rule is enforced as written', () => {
        const fresh = classificationText(status([{ provider: 'aws', days: 2 }, { provider: 'gcp', days: 3 }], true), now);
        expect(fresh.worst).toBe('fresh');
        expect(fresh.ranges).toContain('AWS ranges of');
        expect(fresh.ranges).toContain('Google Cloud');
        expect(fresh.ranges).not.toContain('left');
        expect(fresh.mmdb).toBe('IP intelligence database: not configured.');
        expect(fresh.keyRule).toMatch(/enforced as written/);

        const warning = classificationText(status([{ provider: 'aws', days: 21 }], true), now);
        expect(warning.worst).toBe('warning');
        expect(warning.ranges).toContain('21 days old: warning, 9 days left (refresh soon)');
        const critical = classificationText(status([{ provider: 'aws', days: 2 }, { provider: 'azure', days: 26 }], true), now);
        expect(critical.worst).toBe('critical');
        expect(critical.ranges).toContain('26 days old: critical, 4 days left (refresh now)');
        const lastDay = classificationText(status([{ provider: 'aws', days: 29.5, level: 'critical' }], true), now);
        expect(lastDay.ranges).toContain('critical, less than a day left (refresh now)');
        const oneDay = classificationText(status([{ provider: 'aws', days: 29 }], true), now);
        expect(oneDay.ranges).toContain('critical, 1 day left');

        const stale = classificationText(status([{ provider: 'aws', days: 31 }], false), now);
        expect(stale.worst).toBe('refusing');
        expect(stale.ranges).toContain('31 days old: stale');
        expect(stale.keyRule).toMatch(/fails closed now/);

        expect(classificationText(status([{ provider: 'aws', days: 1, loaded: false }], false), now).ranges).toContain('not loaded (missing)');
        const none = classificationText(status([], false, false), now);
        expect(none.worst).toBe('refusing');
        expect(none.ranges).toMatch(/not configured/);
    });
});

describe('the credentials and their networks', () => {
    it('reads each credential’s distinct networks and the class of its last one', () => {
        const list = parseIdentityCredentials({
            items: [
                { credential_ref: 'api_key:k', credential_kind: 'api_key', credential_assurance: 'key', calls: 3, below_policy_calls: 0, refused_calls: 0, first_seen: null, last_seen: null, api_key_id: 'k', api_key_name: null, agent_id: null, networks: 2, last_network_class: 'cloud' },
                { credential_ref: null, credential_kind: 'anonymous', credential_assurance: null, calls: 1, below_policy_calls: 0, refused_calls: 0, first_seen: null, last_seen: null, api_key_id: null, api_key_name: null, agent_id: null, networks: 0, last_network_class: 'not-a-class' },
            ],
            total: 2,
        });
        expect(list.items.map((c) => [c.networks, c.last_network_class])).toEqual([
            [2, 'cloud'],
            [0, null],
        ]);
    });

    it('reads API keys and workload credentials, refusing an item whose class and key id disagree', () => {
        const network = { source_network: '203.0.113.0/24', network_class: 'cloud', network_label: 'aws:eu-west-1', first_seen: null, last_seen: null, calls: 1, expected: false };
        const read = parseIdentityNetworks({
            items: [
                { credential_ref: 'api_key:k', credential_class: 'key', api_key_id: 'k', api_key_name: 'k', bound: true, networks: [network], networks_total: 1, client_labels: [], client_labels_total: 0 },
                { credential_ref: 'token:i:s', credential_class: 'workload', api_key_id: null, agent_identity_id: 'agent-1', networks: [network], networks_total: 1, client_labels: [], client_labels_total: 0 },
            ],
            total: 2,
        });
        expect(read.items.map((i) => [i.credential_class, i.api_key_id, i.bound, i.agent_identity_id])).toEqual([
            ['key', 'k', true, null],
            ['workload', null, null, 'agent-1'],
        ]);
        expect(read.items[0].networks[0].network_label).toBe('aws:eu-west-1');
        const totals = { networks_total: 0, client_labels_total: 0 };
        expect(() => parseIdentityNetworks({ items: [{ credential_ref: 'x', credential_class: 'workload', api_key_id: 'k', networks: [], client_labels: [], ...totals }] })).toThrow();
        expect(() => parseIdentityNetworks({ items: [{ credential_ref: 'x', credential_class: 'key', networks: [], client_labels: [], ...totals }] })).toThrow();
        // An item that does not say how many networks its preview is of is not read as whole.
        expect(() => parseIdentityNetworks({ items: [{ credential_ref: 'x', credential_class: 'workload', api_key_id: null, networks: [], client_labels: [] }] })).toThrow();
    });

    it('counts every open identity finding of the summary and the partners’', () => {
        const summary = parseIdentitySummary({
            window_days: 30,
            calls_by_level: {},
            network_attributed_share: null,
            lowered_by: [],
            networks: { distinct: 1, by_class: { private: 1 } },
            open_findings: { below_policy: 1, key_in_production: 2, first_seen_network: 3, concurrent_networks: 4, first_seen_client: 5, external: 6 },
            network_findings_guarded: false,
        });
        expect(summary.open_findings).toEqual({ below_policy: 1, key_in_production: 2, first_seen_network: 3, concurrent_networks: 4, first_seen_client: 5, external: 6 });
    });
});

describe('the report: findings, networks and partners', () => {
    /** When the cloud ranges the report classified by were fetched: the day the text names. */
    const RANGES_FETCHED_AT = '2026-11-20T00:00:00Z';
    const report = {
        identity_assurance: {
            effective: POLICY,
            sources: {},
            calls_by_level: {},
            exceptions: [],
            statement: 's',
            findings: {
                by_finding: {
                    'identity.concurrent_networks': { raised: 3, open: 1, resolved: { true_positive: 1, false_positive: 0, expected: 1, fixed: 0 } },
                    'identity.something_new': { raised: 1, open: 1, resolved: {} },
                },
                open: [{ inbox_item_id: 'i1', finding: 'identity.concurrent_networks', credential_ref: 'api_key:k', severity: 'critical', last_seen_at: null, guarded_key: true }],
            },
            networks: {
                calls_by_class: { private: 5, cloud: 2, unknown: 1 },
                distinct_source_networks: 3,
                top_cloud_labels: [{ label: 'aws:eu-west-1', calls: 2 }],
                runs_source_network_count: { p50: 1, max: 2 },
                classification: { cloud_ranges: [{ provider: 'aws', fetched_at: RANGES_FETCHED_AT, loaded: true, stale: false }], stale: false, mmdb_configured: false },
                classification_error: null,
            },
            network_findings_guardrail: { applies: true, statement: 'Network findings run for every network-bound key of this system in production and cannot be switched off.' },
            external_findings: {
                by_source: { 'external:acme-sec': { raised: 4, open: 2, affects_health: false, max_severity: 'warning', capped: 1 } },
                statement: 'Reported by external sources and not verified by Brutor; they never change enforcement.',
            },
        },
    };

    it('reads every finding of the detector, zero when none was raised, then any other named', () => {
        const section = identityAssuranceSectionOf(report);
        const rows = reportFindingRows(section!.findings!);
        expect(rows.map((r) => r.finding)).toEqual(['below_policy', 'key_in_production', 'first_seen_network', 'concurrent_networks', 'first_seen_client', 'something_new']);
        expect(rows[3].counts).toEqual({ raised: 3, open: 1, resolved: { true_positive: 1, false_positive: 0, expected: 1, fixed: 0 } });
        expect(rows[0].counts.raised).toBe(0);
        expect(section!.findings!.open[0]).toMatchObject({ finding: 'concurrent_networks', guarded_key: true });
    });

    it('reads the networks, the guardrail and the partners, and the ranges at report time', () => {
        const section = identityAssuranceSectionOf(report)!;
        expect(section.networks!.calls_by_class).toEqual({ loopback: 0, private: 5, cgnat: 0, link_local: 0, cloud: 2, other: 0, unknown: 1 });
        expect(section.network_findings_guardrail).toEqual({ applies: true, statement: report.identity_assurance.network_findings_guardrail.statement });
        expect(section.external_findings!.by_source['external:acme-sec']).toEqual({ raised: 4, open: 2, affects_health: false, max_severity: 'warning', capped: 1 });
        expect(reportClassificationText(section.networks!)).toBe(
            `Network classification at report time: cloud IP ranges AWS of ${RANGES_FETCHED_AT.slice(0, 10)}; IP intelligence database not configured.`,
        );
        expect(reportClassificationText({ ...section.networks!, classification: null, classification_error: 'network_classification_core_unavailable' })).toBe(
            'Network classification at report time: not known (network_classification_core_unavailable).',
        );
    });

    it('reads a report without them as without them', () => {
        const section = identityAssuranceSectionOf({ identity_assurance: { effective: POLICY, statement: 's' } })!;
        expect([section.findings, section.networks, section.network_findings_guardrail, section.external_findings]).toEqual([null, null, null, null]);
    });
});

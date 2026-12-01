/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which version a name reaches and why: a group's pin, then the tenant's
 * active version, then the highest published semantic version. A pin or a
 * selection on a version that is not servable leaves the name unavailable
 * and never falls through. Revoked state and the refusal words.
 */

import { describe, expect, it } from 'vitest';

import {
    compareSemver,
    groupPin,
    lifecycleRefusalWords,
    pinnedGroups,
    resolveName,
    revocationSentence,
    versionInUse,
    type SkillVersionRow,
    type SkillVersionsView,
} from '../skillLifecycle';

const row = (version: string, over: Partial<SkillVersionRow> = {}): SkillVersionRow => ({
    skill_id: `s-${version}`, version, status: 'published', enabled: true, content_hash: 'h'.repeat(64),
    published_at: null, deprecated_at: null, deprecation_reason: null, revoked_at: null, revoked_by: null, revocation_reason: null,
    assignments: [{ group_id: 'g1', version_pinned: false }], ...over,
});

const view = (over: Partial<SkillVersionsView> = {}): SkillVersionsView => ({
    name: 'refund-check', versions: [row('1.10.0'), row('1.2.0'), row('1.1.0')], active: null, pins: [], ...over,
});

describe('compareSemver', () => {
    it('orders numerically, not as text', () => {
        expect(compareSemver('1.10.0', '1.2.0')).toBe(1);
        expect(compareSemver('1.2.0', '1.10.0')).toBe(-1);
        expect(compareSemver('2.0.0', '2.0.0')).toBe(0);
    });

    it('puts a pre-release below its release, and orders pre-release identifiers', () => {
        expect(compareSemver('1.0.0-rc.1', '1.0.0')).toBe(-1);
        expect(compareSemver('1.0.0-rc.2', '1.0.0-rc.10')).toBe(-1);
        expect(compareSemver('1.0.0-alpha', '1.0.0-alpha.1')).toBe(-1);
        expect(compareSemver('1.0.0-1', '1.0.0-a')).toBe(-1);
    });

    it('ignores build metadata and sorts a non-semver string below every semver', () => {
        expect(compareSemver('1.0.0+b1', '1.0.0+b2')).toBe(0);
        expect(compareSemver('latest', '0.0.1')).toBe(-1);
        expect(compareSemver('0.0.1', 'latest')).toBe(1);
    });
});

describe('resolveName', () => {
    it('reaches the highest published semver when nothing pins or selects', () => {
        const r = resolveName(view(), null);
        expect(r.reason).toBe('highest_semver');
        expect(r.version?.version).toBe('1.10.0');
        expect(r.why).toMatch(/highest published version/);
    });

    it('skips versions that are not published and enabled', () => {
        const v = view({ versions: [row('2.0.0', { status: 'deprecated' }), row('1.5.0', { enabled: false }), row('1.1.0'), row('3.0.0', { status: 'revoked' })] });
        expect(resolveName(v, null).version?.version).toBe('1.1.0');
    });

    it('prefers the active version to the highest semver (a rollback)', () => {
        const v = view({ active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: 'alice', selected_at: null, reason: 'regression', version: '1.1.0', status: 'published', servable: true } });
        const r = resolveName(v, null);
        expect(r.reason).toBe('active_version');
        expect(r.version?.version).toBe('1.1.0');
    });

    it('prefers a group pin to the active version', () => {
        const both = [{ group_id: 'g1', version_pinned: false }, { group_id: 'g2', version_pinned: false }];
        const v = view({
            versions: [row('1.10.0', { assignments: both }), row('1.2.0', { assignments: both }), row('1.1.0', { assignments: both })],
            active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: null, selected_at: null, reason: null, version: '1.1.0', status: 'published', servable: true },
            pins: [{ group_id: 'g1', skill_id: 's-1.2.0', version: '1.2.0', status: 'published', servable: true }],
        });
        const r = resolveName(v, 'g1');
        expect(r.reason).toBe('group_pin');
        expect(r.version?.version).toBe('1.2.0');
        // Another group has no pin: the selection applies to it.
        expect(resolveName(v, 'g2').reason).toBe('active_version');
    });

    it('leaves the name unavailable when the pin names a version that is not servable, and does not fall through', () => {
        const v = view({
            versions: [row('1.2.0', { status: 'revoked' }), row('1.1.0')],
            pins: [{ group_id: 'g1', skill_id: 's-1.2.0', version: '1.2.0', status: 'revoked', servable: false }],
        });
        const r = resolveName(v, 'g1');
        expect(r.reason).toBe('unavailable');
        expect(r.why).toMatch(/revoked.*unavailable to the group/);
    });

    it('leaves the name unavailable when the active version is not servable', () => {
        const v = view({ active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: null, selected_at: null, reason: null, version: '1.1.0', status: 'deprecated', servable: false } });
        const r = resolveName(v, null);
        expect(r.reason).toBe('unavailable');
        expect(r.why).toMatch(/active version v1.1.0 is deprecated/);
    });

    it('only counts the versions assigned to the group', () => {
        const v = view({ versions: [row('2.0.0', { assignments: [{ group_id: 'g2', version_pinned: false }] }), row('1.0.0')] });
        expect(resolveName(v, 'g1').version?.version).toBe('1.0.0');
        expect(resolveName(v, 'g3').reason).toBe('unavailable');
    });
});

describe('pins and use', () => {
    it('finds the group\'s own pin and the groups that pin a version', () => {
        const v = view({
            versions: [row('1.2.0', { assignments: [{ group_id: 'g1', version_pinned: true }, { group_id: 'g2', version_pinned: false }] })],
            pins: [{ group_id: 'g1', skill_id: 's-1.2.0', version: '1.2.0', status: 'published', servable: true }],
        });
        expect(groupPin(v, 'g1')?.version).toBe('1.2.0');
        expect(groupPin(v, 'g2')).toBeNull();
        expect(pinnedGroups(v.versions[0])).toEqual(['g1']);
    });

    it('calls a pinned or selected version in use', () => {
        const v = view({ pins: [{ group_id: 'g1', skill_id: 's-1.2.0', version: '1.2.0', status: 'published', servable: true }] });
        expect(versionInUse(v, 's-1.2.0')).toBe(true);
        expect(versionInUse(v, 's-1.1.0')).toBe(false);
    });
});

describe('words', () => {
    it('states a revocation with when, who and why', () => {
        const s = revocationSentence({ revoked_at: '2026-11-25T10:00:00Z', revoked_by: 'alice', revocation_reason: 'leaks tokens' }, 'en-GB');
        expect(s).toMatch(/^Revoked .*2026.* by alice: leaks tokens$/);
    });

    it('never shows an empty revocation', () => {
        expect(revocationSentence({})).toBe('Revoked at an unknown time by an unknown administrator: no reason recorded');
    });

    it('explains skill_version_in_use, and falls back to the server\'s sentence for another code', () => {
        expect(lifecycleRefusalWords('skill_version_in_use', 'raw', 'x')).toMatch(/pinned by a group or is the active version.*cannot be deprecated or archived/);
        expect(lifecycleRefusalWords('other', 'the server said', 'x')).toBe('the server said');
        expect(lifecycleRefusalWords(undefined, undefined, 'fallback')).toBe('fallback');
    });
});

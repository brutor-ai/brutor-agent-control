/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Standard distribution in words: the clearance summary, the reasons and the help texts. */

import { describe, expect, it } from 'vitest';

import {
    blockWords,
    CLEARANCE_RECOVERY_HELP,
    clearanceSummary,
    deciderWords,
    DISTRIBUTION_HELP,
    MCP_EXTENSION_HELP,
    refusalWords,
    sizeWords,
    SWEEP_DECIDER,
    type DistributionClearance,
    type DistributionState,
} from '../skillDistribution';

const clearance = (over: Partial<DistributionClearance> = {}): DistributionClearance => ({
    skill_id: 's1', content_hash: 'a'.repeat(64), admitted: true, policy_version: 0,
    scanner_versions: { 'cisco-skill-scanner': '2.3.2' }, refused: [], decided_at: '2026-11-25T10:00:00Z',
    valid_until: null, decided_by: 'admin', ...over,
});

const state = (over: Partial<DistributionState> = {}): DistributionState => ({
    skill_id: 's1', name: 'refund-check', version: '1.0.0', content_hash: 'a'.repeat(64), bundle_digest: null,
    distribution_enabled: true, clearance: clearance(), distributable: true, blocked_by: [], mcp_limits: null, ...over,
});

const NOW = new Date('2026-11-25T12:00:00Z');

describe('clearanceSummary', () => {
    it('is neutral while distribution is off', () => {
        expect(clearanceSummary(state({ distribution_enabled: false, clearance: null }), NOW)).toEqual({
            tone: 'neutral', headline: 'Not decided: standard distribution is off.',
        });
    });

    it('reads cleared only for an admitted clearance', () => {
        expect(clearanceSummary(state(), NOW)).toEqual({ tone: 'ok', headline: 'Cleared, with no time bound.' });
        expect(clearanceSummary(state({ clearance: clearance({ valid_until: '2026-12-01T00:00:00Z' }) }), NOW).tone).toBe('ok');
    });

    it('says a refused clearance is refused', () => {
        const s = clearanceSummary(state({ clearance: clearance({ admitted: false }), distributable: false }), NOW);
        expect(s.tone).toBe('bad');
        expect(s.headline).toMatch(/^Refused/);
    });

    it('says a lapsed clearance is not in force', () => {
        const s = clearanceSummary(state({ clearance: clearance({ valid_until: '2026-11-25T11:00:00Z' }) }), NOW);
        expect(s.tone).toBe('warn');
        expect(s.headline).toMatch(/^Lapsed/);
    });

    it('says a forgotten clearance distributes nothing until it is decided, within the sweep bound', () => {
        const s = clearanceSummary(state({ clearance: null, distributable: false, blocked_by: ['admission_blocks'] }), NOW);
        expect(s.tone).toBe('warn');
        expect(s.headline).toContain('not distributed until admission decides');
        expect(s.headline).toContain('15 seconds');
    });

    it('says a version that is not published is never decided', () => {
        expect(clearanceSummary(state({ clearance: null, blocked_by: ['not_published'] }), NOW).headline).toContain('only a published version');
    });
});

describe('words', () => {
    it('names each reason the gateway does not distribute a version', () => {
        expect(blockWords('distribution_off')).toContain('off');
        expect(blockWords('not_published')).toContain('published');
        expect(blockWords('disabled')).toContain('disabled');
        expect(blockWords('admission_blocks')).toContain('Admission');
        expect(blockWords('something_new')).toBe('something_new');
    });

    it('says a refused requirement with its scan state and detail', () => {
        expect(refusalWords({ requirement: 'scanner:cisco-skill-scanner', state: 'findings', detail: 'high' }))
            .toBe('Scanner cisco-skill-scanner: Findings (high)');
        expect(refusalWords({ requirement: 'trusted_origin', state: 'untrusted' })).toBe('Trusted origin: untrusted');
    });

    it('names the sweep as the Control Plane', () => {
        expect(deciderWords(SWEEP_DECIDER)).toContain('Control Plane');
        expect(deciderWords('alice')).toBe('alice');
        expect(deciderWords(null)).toBe('unknown');
    });

    it('sizes in words', () => {
        expect(sizeWords(10)).toBe('10 B');
        expect(sizeWords(2048)).toBe('2.0 KiB');
        expect(sizeWords(16 * 1024 * 1024)).toBe('16.0 MiB');
    });

    it('says what distribution and the extension mean', () => {
        expect(DISTRIBUTION_HELP).toContain('Off by default');
        expect(DISTRIBUTION_HELP).toContain('outside Brutor');
        expect(DISTRIBUTION_HELP).toContain('unobserved');
        expect(CLEARANCE_RECOVERY_HELP).toContain('within 15 seconds');
        expect(MCP_EXTENSION_HELP).toContain('Beta');
        expect(MCP_EXTENSION_HELP).toContain('ext-skills v0.1.0');
        expect(MCP_EXTENSION_HELP).toContain('read-only');
        expect(MCP_EXTENSION_HELP).toContain('standard distribution is on and that admission clears');
    });
});

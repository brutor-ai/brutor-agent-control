/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import { parseAiSystemRoute, runPoliciesRoute, runTimelineRoute } from '../aiSystemRoutes';

describe('AI System deep links', () => {
    it('builds the Run policies route, with or without a policy', () => {
        expect(runPoliciesRoute('s1')).toBe('ai-systems:s1:contract:run-policies');
        expect(runPoliciesRoute('s1', 'no-refund-after-payout')).toBe('ai-systems:s1:contract:run-policies:no-refund-after-payout');
    });
    it('builds the run timeline route', () => {
        expect(runTimelineRoute('s1', 'r-1')).toBe('ai-systems:s1:runs:r-1');
    });
    it('round-trips ids holding a colon', () => {
        const p = parseAiSystemRoute(runPoliciesRoute('s1', 'a:b'));
        expect(p).toMatchObject({ systemId: 's1', section: 'contract', contractSub: 'run-policies', policyId: 'a:b' });
        expect(parseAiSystemRoute(runTimelineRoute('s1', 'x:y'))).toMatchObject({ section: 'runs', runId: 'x:y', policyId: null });
    });
    it('keeps the composition run route working', () => {
        expect(parseAiSystemRoute('ai-systems:s1:composition:r9')).toMatchObject({ section: 'composition', runId: 'r9' });
    });
    it('parses a bare system, and rejects other routes', () => {
        expect(parseAiSystemRoute('ai-systems:s1')).toMatchObject({ systemId: 's1', section: undefined, runId: null });
        expect(parseAiSystemRoute('groups:s1')).toBeNull();
    });
    it('survives a malformed escape', () => {
        expect(parseAiSystemRoute('ai-systems:s1:runs:%zz')?.runId).toBe('%zz');
    });
    it('survives an escape cut off inside a multibyte character', () => {
        // The UTF-8 escape of a three-byte character (U+0915) with its last hex digit cut off:
        // every escape but the last is well formed, and the decoder refuses the whole.
        const cut = encodeURIComponent('\u0915').slice(0, -1);
        expect(cut).toMatch(/^(%[0-9A-F]{2}){2}%[0-9A-F]$/);
        expect(() => decodeURIComponent(cut)).toThrow(URIError);
        expect(parseAiSystemRoute(`ai-systems:s1:runs:${cut}`)?.runId).toBe(cut);
    });
});

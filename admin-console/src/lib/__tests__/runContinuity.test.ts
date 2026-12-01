/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Reading run continuity facts from the Control Plane's answers: a field of
 * the wrong type is not shown as if it were right.
 */

import { describe, expect, it } from 'vitest';

import {
    continuityCountsOf,
    handleFailureText,
    isRunOpening,
    openerLabel,
    principalHoldOf,
    principalHoldRefusal,
    runContinuityRefusal,
} from '../runContinuity';

const refusal = (code: string) => Object.assign(new Error('refused'), { details: { detail: { code } } });

describe('run continuity facts', () => {
    it('reads the continuity counts of a run, all four or none', () => {
        expect(continuityCountsOf({ continuity: { handle: 3, chain: 1, asserted: 0, minted: 2 } })).toEqual({ handle: 3, chain: 1, asserted: 0, minted: 2 });
        expect(continuityCountsOf({ continuity: { handle: 3, chain: '1', asserted: 0, minted: 2 } })).toBeNull();
        expect(continuityCountsOf({})).toBeNull();
    });

    it('knows the opening row of a run, and who opened it', () => {
        expect(isRunOpening({ proxy_type: 'run', proxy_subtype: 'run_open' })).toBe(true);
        expect(isRunOpening({ proxy_type: 'run', proxy_subtype: 'rate_limit_credential' })).toBe(false);
        expect(isRunOpening({ proxy_type: 'llm', proxy_subtype: 'run_open' })).toBe(false);
        expect(openerLabel('api')).toBe('the run API');
        expect(openerLabel('some_extension')).toBe('some_extension');
        expect(openerLabel(null)).toBeNull();
    });

    it('reads the principal a stop held, and nothing for a stop that held nobody', () => {
        expect(principalHoldOf({ hold_principal: true, held_principal_ref: 'api_key:k1', principal_restored_at: null })).toEqual({
            principalRef: 'api_key:k1',
            restoredAt: null,
            restoredBy: null,
        });
        expect(principalHoldOf({ hold_principal: false, held_principal_ref: null })).toBeNull();
        expect(principalHoldOf({})).toBeNull();
    });

    it('says each refusal in words', () => {
        expect(principalHoldRefusal(refusal('hold_principal_unavailable'))).toContain('no principal that can be held');
        expect(principalHoldRefusal(refusal('principal_not_held'))).toContain('did not hold');
        expect(principalHoldRefusal(refusal('principal_already_restored'))).toContain('already been restored');
        expect(principalHoldRefusal(new Error('network'))).toBeNull();
        expect(runContinuityRefusal(refusal('run_continuity_invalid'))).toContain('Required for protected actions');
    });

    it('says which check a handle failed, never what it holds', () => {
        expect(handleFailureText(1)).toContain('length or its form');
        expect(handleFailureText(2)).toContain('retired');
        expect(handleFailureText(3)).toContain('another tenant');
        expect(handleFailureText(null)).toBe('The handle did not read.');
    });
});

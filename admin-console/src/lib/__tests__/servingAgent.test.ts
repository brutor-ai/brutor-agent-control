/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The serving agent identity of a card: which identities may serve, and a refusal in words. */

import { describe, expect, it } from 'vitest';

import { servingAgentOptions, servingAgentRefusal } from '../servingAgent';

const refusal = (reason: string) =>
    Object.assign(new Error('422'), { details: { detail: { code: 'serving_agent_invalid', message: 'x', reason, serving_agent_id: 'a-9' } } });

describe('serving agent identities', () => {
    it('are the live identities: not deleted, not revoked', () => {
        expect(
            servingAgentOptions([
                { id: 'a', name: 'A', status: 'active', revoked_at: null, deleted_at: null },
                { id: 'b', name: 'B', status: 'suspended', revoked_at: null, deleted_at: null },
                { id: 'c', name: 'C', status: 'deleted', revoked_at: null, deleted_at: 'x' },
                { id: 'd', name: 'D', status: 'active', revoked_at: 'x', deleted_at: null },
            ]),
        ).toEqual([
            { id: 'a', label: 'A' },
            { id: 'b', label: 'B (suspended)' },
        ]);
    });

    it('say each refusal in words', () => {
        expect(servingAgentRefusal(refusal('not_found'))).toBe('There is no agent identity a-9 in this tenant. Pick one of its identities.');
        expect(servingAgentRefusal(refusal('deleted'))).toBe('The agent identity a-9 is deleted. Pick a live identity.');
        expect(servingAgentRefusal(refusal('revoked'))).toBe('The agent identity a-9 is revoked. Pick a live identity.');
        expect(servingAgentRefusal(new Error('network'))).toBeNull();
    });
});

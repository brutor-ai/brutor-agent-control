/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The answer of `GET /v1/admin/config/ownership`, narrowed: a malformed answer
 * or row marks nothing as managed as code, and never throws.
 */

import { describe, expect, it } from 'vitest';

import { managedEditMessage, ownershipIndex, parseConfigOwnership } from '../configOwnership';

const ROW = {
    kind: 'Guardrail', name: 'pii-strict', resource_id: 'g1', stack: 'lending',
    applied_at: '2026-11-26T10:00:00Z', applied_by: 'ci', generated_by: null,
};

describe('parseConfigOwnership', () => {
    it('reads a well-formed answer', () => {
        const list = parseConfigOwnership({ resources: [ROW], total: 1 });
        expect(list.resources).toEqual([{
            kind: 'Guardrail', name: 'pii-strict', resourceId: 'g1', stack: 'lending',
            appliedAt: '2026-11-26T10:00:00Z', appliedBy: 'ci', generatedBy: null,
        }]);
    });

    it.each([null, undefined, 'x', 42, [], {}, { resources: 'no' }, { resources: null }])('reads %j as nothing owned', (answer) => {
        expect(parseConfigOwnership(answer).resources).toEqual([]);
    });

    it('drops a row without a kind, a resource id or a stack, and keeps the others', () => {
        const list = parseConfigOwnership({ resources: [
            ROW, null, 'row', { ...ROW, kind: 3 }, { ...ROW, resource_id: '' }, { ...ROW, stack: undefined },
            { kind: 'Skill', resource_id: 'refund-check', stack: 's', applied_at: 7 },
        ] });
        expect(list.resources.map((r) => r.resourceId)).toEqual(['g1', 'refund-check']);
        // A field of the wrong type is absent, never guessed; the name falls back to the id.
        expect(list.resources[1]).toMatchObject({ name: 'refund-check', appliedAt: null, appliedBy: null });
    });
});

describe('ownershipIndex', () => {
    it('keeps the rows of the kind asked for, by resource id', () => {
        const list = parseConfigOwnership({ resources: [ROW, { ...ROW, kind: 'Model', resource_id: 'g1', stack: 'other' }] });
        const index = ownershipIndex(list, 'Guardrail');
        expect([...index.keys()]).toEqual(['g1']);
        expect(index.get('g1')?.stack).toBe('lending');
    });
});

describe('managedEditMessage', () => {
    it('names the resource and its stack, and what the next apply does', () => {
        const owner = parseConfigOwnership({ resources: [ROW] }).resources[0];
        expect(managedEditMessage(owner, 'edit')).toMatch(/pii-strict is managed as code.*"lending".*changed outside.*revert/);
        expect(managedEditMessage(owner, 'delete')).toMatch(/creates it again/);
    });
});

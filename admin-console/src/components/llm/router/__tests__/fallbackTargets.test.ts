/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect } from 'vitest';
import { fallbackOptions, fallbackRefusalText, FALLBACK_FIELD_LABELS } from '../fallbackTargets';

const groups = [
    { id: 'g-self', name: 'Self' },
    { id: 'g-a', name: 'Group A' },
];
const model = (over: Record<string, unknown> = {}) => ({
    id: 'm-1', name: 'gpt-main', model_name: 'gpt-5', provider: 'openai', mode: 'chat', enabled: true, ...over,
});
const refused = (detail: string, status = 422) => ({ status, details: { detail }, message: detail });

describe('fallbackOptions', () => {
    it('offers other groups and models, each with its type, and never the group itself', () => {
        const options = fallbackOptions(groups, [model()], 'g-self', new Date('2026-11-27T00:00:00Z'));
        expect(options).toEqual([
            { kind: 'RoutingGroup', id: 'g-a', name: 'Group A' },
            { kind: 'Model', id: 'm-1', name: 'gpt-main' },
        ]);
    });

    it('leaves out virtual routing models, disabled models and retired models', () => {
        const options = fallbackOptions(
            [],
            [
                model({ id: 'v', name: 'rg-g-a', mode: 'routing' }),
                model({ id: 'd', name: 'off', enabled: false }),
                model({ id: 'r', name: 'old', retire_date: '2026-11-27' }),
                model({ id: 'f', name: 'future', retire_date: '2027-01-01' }),
            ],
            'g-self',
            new Date('2026-11-27T10:00:00Z'),
        );
        expect(options.map(o => o.id)).toEqual(['f']);
    });

    it('falls back to the id when a model has no name', () => {
        expect(fallbackOptions([], [model({ name: '' })], 'g', new Date())[0].name).toBe('m-1');
    });
});

describe('fallbackRefusalText', () => {
    it('names the list and the entry for the server refusals of a fallback list', () => {
        expect(fallbackRefusalText(refused("fallback_models: a routing group cannot be its own fallback")))
            .toMatch(/General Fallbacks.*cannot be its own fallback/);
        expect(fallbackRefusalText(refused("default_fallbacks: 'x' names Group A, which the list names twice")))
            .toMatch(/Default Fallbacks.*Group A.*twice/);
        expect(fallbackRefusalText(refused("context_window_fallbacks: 'zz' names no routing group and no model of the tenant")))
            .toMatch(/Context Window Fallbacks.*zz.*no routing group and no model/);
        expect(fallbackRefusalText(refused("content_policy_fallbacks: 'rg-g-a' is the virtual model of routing group g-a: name the group")))
            .toMatch(/Content Policy Fallbacks.*virtual model.*g-a/);
    });

    it('says nothing a fallback list did not say', () => {
        expect(fallbackRefusalText(refused('name: already exists'))).toBeUndefined();
        expect(fallbackRefusalText(refused("fallback_models: x", 500))).toBeUndefined();
        expect(fallbackRefusalText(new Error('boom'))).toBeUndefined();
    });

    it('labels every list', () => {
        expect(Object.keys(FALLBACK_FIELD_LABELS).sort()).toEqual([
            'content_policy_fallbacks', 'context_window_fallbacks', 'default_fallbacks', 'fallback_models',
        ]);
    });
});

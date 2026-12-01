/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import { basisOf, buildConsume, consumeAdvice, consumeDraftOf, pickableOutcomes, EMPTY_CONSUME } from '../consumeOutcomeDraft';
import { parseRunPolicy, problemText, warningText, wideningOf } from '../runPolicies';
import { buildRule, draftOf, effectsFor, EMPTY_DRAFT, type PolicyDraft } from '../runPolicyDraft';

const extractors = [
    { id: 'e1', version: 1, action: 'mcp:u/approve', phase: 'response', facts: [{ name: 'decision', path: '/d', type: 'string', sensitive: false }, { name: 'valid_until', path: '/v', type: 'timestamp', sensitive: false }] },
];

function stored(rule: Record<string, unknown>, extra: Record<string, unknown> = {}) {
    return parseRunPolicy({ ai_system_id: 's', version: 1, enabled: true, hits_7d: {}, ...rule, ...extra });
}

describe('sum_at_most', () => {
    const draft: PolicyDraft = {
        ...EMPTY_DRAFT, id: 'transfer-total', kind: 'sum_at_most', appliesTo: 'mcp:payments/transfer_funds', eventPhase: 'request',
        sum: '/amount', max: '25000', within: 'PT24H', mode: 'enforce', message: 'm',
        correlate: [{ source: 'event_input', key: '/account_id', actionArg: '/account_id', sensitive: false }],
    };
    it('builds the contract form: the event is the applies-to action', () => {
        const { rule, problems } = buildRule(draft, []);
        expect(problems).toEqual([]);
        expect(rule).toEqual({
            id: 'transfer-total', kind: 'sum_at_most', applies_to: { action: 'mcp:payments/transfer_funds' },
            event: { action: 'mcp:payments/transfer_funds', phase: 'request' }, effect: 'deny', mode: 'enforce',
            correlate: { event_input: '/account_id', action_arg: '/account_id' }, within: 'PT24H', sum: '/amount', max: '25000', message: 'm',
        });
    });
    it('refuses a total that is not a positive decimal', () => {
        for (const max of ['', '0', '-5', 'abc', '1e9', '1.']) {
            expect(buildRule({ ...draft, max }, []).problems.map((p) => p.path)).toEqual(['/max']);
        }
        expect(buildRule({ ...draft, max: '0.5' }, []).problems).toEqual([]);
    });
    it('round trips through the stored rule', () => {
        const rule = buildRule(draft, []).rule;
        const back = draftOf(stored(rule, { message: 'm' }));
        expect(back).not.toBeNull();
        expect(buildRule(back!, []).rule).toEqual(rule);
    });
    it('reads a numeric max as its text', () => {
        const back = draftOf(stored({ id: 'x', kind: 'sum_at_most', applies_to: { action: 'a' }, event: { action: 'a', phase: 'request' }, sum: '/a', max: 10, effect: 'deny', mode: 'audit' }));
        expect(back?.max).toBe('10');
    });
});

describe('exclusive', () => {
    const draft: PolicyDraft = {
        ...EMPTY_DRAFT, id: 'ad', kind: 'exclusive', eventAction: 'mcp:l/approve_loan', eventPhase: 'request', sideB: { action: 'mcp:l/decline_loan', phase: 'request', condition: '' },
        correlate: [{ source: 'event_input', key: '/application_id', actionArg: '/application_id', sensitive: false }], mode: 'enforce',
    };
    it('has two sides, no applies_to and no within', () => {
        const { rule } = buildRule({ ...draft, within: 'PT1H' }, []);
        expect(rule.sides).toEqual([{ action: 'mcp:l/approve_loan', phase: 'request' }, { action: 'mcp:l/decline_loan', phase: 'request' }]);
        expect(rule).not.toHaveProperty('applies_to');
        expect(rule).not.toHaveProperty('within');
        expect(rule).not.toHaveProperty('event');
    });
    it('round trips and refuses a stored side with a member the form does not offer', () => {
        const rule = buildRule(draft, []).rule;
        expect(buildRule(draftOf(stored(rule))!, []).rule).toEqual(rule);
        const odd = { ...rule, sides: [(rule.sides as unknown[])[0], { action: 'x', phase: 'request', provenance: ['gateway_observed'] }] };
        expect(draftOf(stored(odd))).toBeNull();
        expect(draftOf(stored({ ...rule, sides: [(rule.sides as unknown[])[0]] }))).toBeNull();
    });
});

describe('once_per', () => {
    const draft: PolicyDraft = {
        ...EMPTY_DRAFT, id: 'w', kind: 'once_per', appliesTo: 'mcp:bank/wire_out', eventAction: 'mcp:u/approve', eventPhase: 'response',
        where: [{ fact: 'decision', op: 'eq', value: 'approved' }], within: 'PT1H',
        correlate: [{ source: 'event_fact', key: 'case_id', actionArg: '/case_id', sensitive: false }], mode: 'enforce',
    };
    it('puts the enabling event in per', () => {
        const { rule, problems } = buildRule(draft, extractors);
        expect(problems).toEqual([]);
        expect(rule.per).toEqual({ action: 'mcp:u/approve', phase: 'response', where: { fact: 'decision', eq: 'approved' } });
        expect(rule).not.toHaveProperty('event');
        expect(rule.applies_to).toEqual({ action: 'mcp:bank/wire_out' });
    });
    it('names a bad where operand at the per path', () => {
        const { problems } = buildRule({ ...draft, where: [{ fact: 'valid_until', op: 'eq', value: '' }] }, extractors);
        expect(problems[0].path).toBe('/per/where/0/eq');
    });
    it('round trips', () => {
        const rule = buildRule(draft, extractors).rule;
        expect(buildRule(draftOf(stored(rule))!, extractors).rule).toEqual(rule);
    });
});

describe('freshness', () => {
    const base: PolicyDraft = { ...EMPTY_DRAFT, id: 'r', kind: 'requires', appliesTo: 'a', eventAction: 'mcp:u/approve', eventPhase: 'response' };
    it('adds fresh_until and max_age to the matcher', () => {
        const { rule, problems } = buildRule({ ...base, freshUntil: 'valid_until', maxAgeFact: 'valid_until', maxAgeSeconds: '300' }, extractors);
        expect(problems).toEqual([]);
        expect(rule.event).toMatchObject({ fresh_until: { fact: 'valid_until' }, max_age: { from_fact: 'valid_until', seconds: 300 } });
    });
    it('refuses seconds outside 1 to 86400, at the matcher path', () => {
        for (const seconds of ['0', '86401', '1.5', '', 'x']) {
            expect(buildRule({ ...base, maxAgeFact: 'valid_until', maxAgeSeconds: seconds }, extractors).problems[0].path).toBe('/event/max_age/seconds');
        }
        expect(buildRule({ ...base, kind: 'once_per', maxAgeFact: 'valid_until', maxAgeSeconds: '0' }, extractors).problems[0].path).toBe('/per/max_age/seconds');
    });
    it('is read back from a stored rule, and a matcher member the form does not offer sends it to JSON', () => {
        const rule = buildRule({ ...base, freshUntil: 'valid_until' }, extractors).rule;
        expect(draftOf(stored(rule))?.freshUntil).toBe('valid_until');
        expect(draftOf(stored({ ...rule, event: { ...(rule.event as object), glob: 1 } }))).toBeNull();
    });
});

describe('consumes', () => {
    const consume = { ...EMPTY_CONSUME, dependency: 'dep1', outcome: 'screening_completed', recordKind: 'application', actionArg: '/application_id', versionArg: '/application_version', rulesets: 'fc-rules@2026.11.*', maxAge: '600' };
    const draft: PolicyDraft = { ...EMPTY_DRAFT, id: 'recommend', kind: 'consumes', appliesTo: 'mcp:apps/set_recommendation', consume, message: 'Screen again.' };
    const expected = {
        id: 'recommend', kind: 'consumes', applies_to: { action: 'mcp:apps/set_recommendation' },
        outcome: { dependency: 'dep1', id: 'screening_completed' },
        match: { record: { kind: 'application', action_arg: '/application_id', version_arg: '/application_version' }, ruleset: ['fc-rules@2026.11.*'] },
        max_age_seconds: 600, effect: 'deny', mode: 'audit', message: 'Screen again.',
    };
    it('builds the authoring form', () => {
        expect(buildRule(draft, []).rule).toEqual(expected);
    });
    it('omits what is not given', () => {
        const rule = buildRule({ ...draft, consume: { ...consume, versionArg: '', rulesets: '', maxAge: '' } }, []).rule;
        expect(rule.match).toEqual({ record: { kind: 'application', action_arg: '/application_id' } });
        expect(rule).not.toHaveProperty('max_age_seconds');
    });
    it('refuses an age outside 1 to 86400', () => {
        for (const maxAge of ['0', '86401', '1.5', 'x']) expect(buildConsume({ ...consume, maxAge }).problems[0].path).toBe('/max_age_seconds');
    });
    it('round trips and sends an unknown member to JSON', () => {
        expect(buildRule(draftOf(stored(expected, { message: 'Screen again.' }))!, []).rule).toEqual(expected);
        expect(draftOf(stored({ ...expected, match: { ...expected.match, extra: 1 } }))).toBeNull();
        expect(consumeDraftOf({ outcome: {}, match: { record: { kind: 'a', action_arg: '/a', other: 1 } } })).toBeNull();
    });
    it('does not offer warn', () => {
        expect(effectsFor('mcp:a/b', 'consumes')).toEqual(['deny', 'approval_required']);
        expect(effectsFor('model:x', 'consumes')).toEqual(['deny']);
        expect(effectsFor('mcp:a/b')).toContain('warn');
    });
});

describe('the catalogue basis', () => {
    const catalogue = [{ id: 'screening_completed', basis: { require: ['record', 'as_of'], max_validity_seconds: 900 } }, { id: 'plain' }];
    it('reads an outcome by outcome or variant id', () => {
        expect(basisOf(catalogue, 'screening_completed.clear').basis).toEqual({ require: ['record', 'as_of'], maxValiditySeconds: 900 });
        expect(basisOf(catalogue, 'plain')).toEqual({ declared: true, basis: null });
        expect(basisOf(catalogue, 'gone').declared).toBe(false);
    });
    it('offers outcome and variant ids of the expected outcomes', () => {
        expect(pickableOutcomes(['a.x', 'b', 'a.y'])).toEqual(['a', 'a.x', 'a.y', 'b']);
        expect(pickableOutcomes(null)).toEqual([]);
    });
    it('advises on a missing version pointer and on a basis that cannot back the rule', () => {
        const none = consumeAdvice({ ...EMPTY_CONSUME, recordKind: 'k', actionArg: '/a' }, null);
        expect(none.join(' ')).toMatch(/version/);
        const basis = { require: ['record'], maxValiditySeconds: null };
        const text = consumeAdvice({ ...EMPTY_CONSUME, recordKind: 'k', actionArg: '/a', versionArg: '/v', maxAge: '60', rulesets: 'x' }, basis).join(' ');
        expect(text).toMatch(/as-of/);
        expect(text).toMatch(/ruleset/);
        expect(consumeAdvice({ ...EMPTY_CONSUME, recordKind: 'k', actionArg: '/a', versionArg: '/v' }, basis).join(' ')).toMatch(/expiry alone/);
    });
});

describe('warnings and problems', () => {
    it('reads warnings from a save answer and keeps them out of the rule', () => {
        const p = stored({ id: 'x', kind: 'consumes' }, { warnings: [{ path: '/max_age_seconds', warning: 'freshness_from_expires_only' }, { nope: 1 }] });
        expect(p.warnings).toEqual([{ path: '/max_age_seconds', warning: 'freshness_from_expires_only' }]);
        expect(p.rule).not.toHaveProperty('warnings');
        expect(stored({ id: 'y', kind: 'requires' }).warnings).toEqual([]);
    });
    it('says warnings and problems in words and shows an unknown code as sent', () => {
        expect(warningText('freshness_from_expires_only')).toMatch(/expiry/);
        expect(warningText('argument_not_in_schema:/id')).toContain('/id');
        expect(warningText('new_one')).toBe('new_one');
        expect(problemText('sum_sensitive')).toMatch(/sensitive/);
        expect(problemText('basis_not_required:as_of')).toContain('as_of');
        expect(problemText('argument_not_in_schema:/x')).toContain('/x');
        expect(problemText('mystery')).toBe('mystery');
    });
});

describe('what a change loosens', () => {
    const was = (rule: Record<string, unknown>) => stored({ effect: 'deny', mode: 'enforce', ...rule });
    const after = (rule: Record<string, unknown>) => ({ rule: { effect: 'deny', mode: 'enforce', ...rule }, enabled: true });
    it('sum_at_most', () => {
        const p = was({ id: 'p', kind: 'sum_at_most', event: { action: 'a', phase: 'request' }, sum: '/a', max: '100', within: 'PT1H' });
        const rule = { id: 'p', kind: 'sum_at_most', event: { action: 'a', phase: 'request' }, sum: '/a', max: '100', within: 'PT1H' };
        expect(wideningOf(p, after({ ...rule, max: '200' })).join(' ')).toMatch(/total is raised/);
        expect(wideningOf(p, after({ ...rule, within: 'PT30M' })).join(' ')).toMatch(/shortened/);
        expect(wideningOf(p, after({ ...rule, event: { action: 'a', phase: 'response' } })).join(' ')).toMatch(/completed/);
        expect(wideningOf(p, after({ ...rule, sum: '/b' })).join(' ')).toMatch(/summed argument/);
        expect(wideningOf(p, after({ ...rule, correlate: { event_input: '/x', action_arg: '/x' } })).join(' ')).toMatch(/correlation/);
        expect(wideningOf(p, after({ ...rule, max: '50' }))).toEqual([]);
        expect(wideningOf(p, after({ ...rule, within: 'PT2H' }))).toEqual([]);
    });
    it('exclusive and once_per', () => {
        const ex = { id: 'e', kind: 'exclusive', sides: [{ action: 'a', phase: 'request' }, { action: 'b', phase: 'request' }] };
        expect(wideningOf(was(ex), after({ ...ex, sides: [{ action: 'a', phase: 'request' }, { action: 'c', phase: 'request' }] })).join(' ')).toMatch(/replaced/);
        expect(wideningOf(was(ex), after(ex))).toEqual([]);
        const once = { id: 'o', kind: 'once_per', applies_to: { action: 'w' }, per: { action: 'p', phase: 'response', where: { fact: 'd', eq: 'x' } }, within: 'PT1H' };
        expect(wideningOf(was(once), after({ ...once, within: undefined })).join(' ')).toMatch(/raised or removed/);
        expect(wideningOf(was(once), after({ ...once, per: { action: 'q', phase: 'response', where: { fact: 'd', eq: 'x' } } })).join(' ')).toMatch(/enabling action/);
        expect(wideningOf(was(once), after({ ...once, per: { action: 'p', phase: 'response' } })).join(' ')).toMatch(/condition/);
    });
    it('consumes', () => {
        const c = { id: 'c', kind: 'consumes', applies_to: { action: 'a' }, outcome: { dependency: 'd', id: 'o.v' }, match: { record: { kind: 'k', action_arg: '/a', version_arg: '/v' }, ruleset: ['r@1'] }, max_age_seconds: 60 };
        const p = was(c);
        expect(wideningOf(p, after({ ...c, max_age_seconds: 120 })).join(' ')).toMatch(/age limit/);
        expect(wideningOf(p, after({ ...c, max_age_seconds: undefined })).join(' ')).toMatch(/age limit/);
        expect(wideningOf(p, after({ ...c, match: { record: c.match.record } })).join(' ')).toMatch(/ruleset restriction/);
        expect(wideningOf(p, after({ ...c, match: { ...c.match, ruleset: ['r@1', 'r@2'] } })).join(' ')).toMatch(/pattern/);
        expect(wideningOf(p, after({ ...c, match: { ...c.match, record: { kind: 'k', action_arg: '/a' } } })).join(' ')).toMatch(/version check/);
        expect(wideningOf(p, after({ ...c, outcome: { dependency: 'd', id: 'o' } })).join(' ')).toMatch(/every variant/);
        expect(wideningOf(p, after({ ...c, outcome: { dependency: 'd2', id: 'o.v' } })).join(' ')).toMatch(/dependency/);
        expect(wideningOf(p, after({ ...c, max_age_seconds: 30 }))).toEqual([]);
    });
    it('freshness on any matcher', () => {
        const r = { id: 'r', kind: 'requires', applies_to: { action: 'a' }, event: { action: 'e', phase: 'response', fresh_until: { fact: 't' }, max_age: { from_fact: 't', seconds: 60 } } };
        expect(wideningOf(was(r), after({ ...r, event: { action: 'e', phase: 'response', max_age: r.event.max_age } })).join(' ')).toMatch(/fresh until/);
        expect(wideningOf(was(r), after({ ...r, event: { action: 'e', phase: 'response', fresh_until: r.event.fresh_until } })).join(' ')).toMatch(/no older than/);
        expect(wideningOf(was(r), after({ ...r, event: { ...r.event, max_age: { from_fact: 't', seconds: 90 } } })).join(' ')).toMatch(/raised/);
        expect(wideningOf(was(r), after({ ...r, event: { ...r.event, max_age: { from_fact: 't', seconds: 30 } } }))).toEqual([]);
    });
});

describe('conditions in the draft', () => {
    const base = { ...EMPTY_DRAFT, id: 'c', appliesTo: 'mcp:b/pay', eventAction: 'mcp:v/verify', eventPhase: 'response' };

    it('builds a condition only when it holds more than blanks, sent as typed', () => {
        const { rule } = buildRule({ ...base, condition: ' a > 1 ', matcherCondition: '\n  ' }, []);
        expect(rule.condition).toBe(' a > 1 ');
        expect(rule.event).not.toHaveProperty('condition');
    });

    it('puts the matcher condition on the event, per, a side or the invalidating event', () => {
        expect(buildRule({ ...base, matcherCondition: 'm' }, []).rule.event).toMatchObject({ condition: 'm' });
        expect(buildRule({ ...base, kind: 'once_per', matcherCondition: 'm' }, []).rule.per).toMatchObject({ condition: 'm' });
        const ex = buildRule({ ...base, kind: 'exclusive', matcherCondition: 'a', sideB: { action: 'x', phase: 'request', condition: 'b' } }, []).rule;
        expect(ex.sides).toEqual([{ action: 'mcp:v/verify', phase: 'response', condition: 'a' }, { action: 'x', phase: 'request', condition: 'b' }]);
        const inv = buildRule({ ...base, invalidated: { on: true, action: 'r', phase: 'response', condition: 'i' } }, []).rule;
        expect(inv.invalidated_by).toEqual({ action: 'r', phase: 'response', condition: 'i' });
    });

    it('puts the rule condition on a consumed outcome too, and no matcher condition', () => {
        const { rule } = buildRule({ ...base, kind: 'consumes', condition: 'c', matcherCondition: 'ignored' }, []);
        expect(rule.condition).toBe('c');
        expect(JSON.stringify(rule)).not.toContain('ignored');
    });

    it('round trips every condition of a stored rule', () => {
        const rule = {
            id: 'c', kind: 'requires', applies_to: { action: 'mcp:b/pay' }, condition: 'r',
            event: { action: 'mcp:v/verify', phase: 'response', condition: 'e' },
            invalidated_by: { action: 'mcp:v/revoke', phase: 'response', condition: 'i' }, effect: 'deny', mode: 'audit',
        };
        const draft = draftOf(stored(rule));
        expect(draft).toMatchObject({ condition: 'r', matcherCondition: 'e', invalidated: { on: true, condition: 'i' } });
        expect(buildRule(draft!, []).rule).toEqual(rule);
    });

    it('round trips the conditions of an exclusive rule and a once_per rule', () => {
        const ex = { id: 'x', kind: 'exclusive', sides: [{ action: 'a', phase: 'request', condition: '1' }, { action: 'b', phase: 'request', condition: '2' }], effect: 'deny', mode: 'audit' };
        expect(buildRule(draftOf(stored(ex))!, []).rule).toEqual(ex);
        const per = { id: 'p', kind: 'once_per', applies_to: { action: 'a' }, per: { action: 'b', phase: 'response', condition: '3' }, effect: 'deny', mode: 'audit' };
        expect(buildRule(draftOf(stored(per))!, []).rule).toEqual(per);
    });

    it('still refuses a side with a member the form does not offer', () => {
        const odd = { id: 'x', kind: 'exclusive', sides: [{ action: 'a', phase: 'request' }, { action: 'b', phase: 'request', provenance: ['gateway_observed'], condition: '2' }], effect: 'deny', mode: 'audit' };
        expect(draftOf(stored(odd))).toBeNull();
    });
});

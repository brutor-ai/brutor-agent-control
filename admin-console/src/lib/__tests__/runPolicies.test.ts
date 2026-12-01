/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
    a2aPendingFromMinutes, globMatches, historyStanding, parseRunEventsPage, parseRunPolicy, parseRunPolicyList,
    refusalProblems, secondsText, wideningOf,
} from '../runPolicies';
import { buildRule, draftOf, effectsFor, EMPTY_DRAFT, scalarOf } from '../runPolicyDraft';

const POLICY = parseRunPolicy({
    id: 'kyc-before-loan', ai_system_id: 's', kind: 'requires', applies_to: { action: 'mcp:bank/approve_*' },
    event: { action: 'mcp:bureau/verify', phase: 'response', where: { fact: 'verified', eq: true } },
    within: 'PT1H', effect: 'deny', mode: 'enforce', enabled: true, version: 3,
    hits_7d: { deny: 2, approval_required: 0, warn: 1, audit: 4 }, created_by: 'x',
});

describe('parsing', () => {
    it('keeps the rule without the bookkeeping and reads hits', () => {
        expect(POLICY.rule).not.toHaveProperty('version');
        expect(POLICY.rule).not.toHaveProperty('hits_7d');
        expect(POLICY.hits).toEqual({ deny: 2, approval_required: 0, warn: 1, audit: 4 });
        expect(POLICY.version).toBe(3);
    });
    it('refuses an answer that is not an object or has no id', () => {
        expect(() => parseRunPolicy('x')).toThrow();
        expect(() => parseRunPolicy({ kind: 'requires' })).toThrow();
    });
    it('reads named actions and the limit', () => {
        const l = parseRunPolicyList({ policies: [], named_actions: [{ pattern: 'mcp:a/*' }, {}], max_policies: 50 });
        expect(l.namedActions).toEqual(['mcp:a/*']);
    });
    it('reads a page of events and the history', () => {
        const p = parseRunEventsPage({
            events: [{ seq: 1, action: 'mcp:a/b', decision: 'allowed', facts: { x: '(sensitive)' } }, { nope: 1 }],
            next_after_seq: 500, history: { events: 90000, level: 80, incomplete: false, total_bytes: 12 },
        });
        expect(p.events).toHaveLength(1);
        expect(p.nextAfterSeq).toBe(500);
        expect(p.history.maxEvents).toBe(100000);
    });
});

describe('problems', () => {
    it('reads problems[] of a refusal at their paths', () => {
        const err = { details: { detail: { code: 'run_policy_invalid', message: 'm', problems: [{ path: '/event/within', problem: 'too long' }, { problem: 'x' }] } } };
        expect(refusalProblems(err)).toEqual([{ path: '/event/within', problem: 'too long' }, { path: '', problem: 'x' }]);
        expect(refusalProblems(new Error('x'))).toEqual([]);
    });
});

describe('widening before save', () => {
    const after = (rule: Record<string, unknown>, enabled = true) => ({ rule: { ...POLICY.rule, ...rule }, enabled });
    it('names nothing for a new policy or a narrowing', () => {
        expect(wideningOf(null, after({}))).toEqual([]);
        expect(wideningOf(POLICY, after({ within: 'PT10M' }))).toEqual([]);
    });
    it('names enforce to audit, a relaxed effect, a disabled policy and a raised window', () => {
        const w = wideningOf(POLICY, after({ mode: 'audit', effect: 'warn', within: 'PT2H' }, false));
        expect(w).toHaveLength(4);
    });
    it('names a raised n, a removed condition and a removed invalidated_by', () => {
        const atMost = parseRunPolicy({ id: 'cap', kind: 'at_most', applies_to: { action: 'x' }, event: { action: 'y', phase: 'response' }, n: 3, effect: 'deny', mode: 'enforce' });
        expect(wideningOf(atMost, { rule: { ...atMost.rule, n: 4 }, enabled: true })).toHaveLength(1);
        const inv = parseRunPolicy({ ...POLICY.rule, invalidated_by: { action: 'z', phase: 'response' }, id: 'i', version: 1 });
        expect(wideningOf(inv, { rule: { ...inv.rule, invalidated_by: undefined }, enabled: true }).join()).toMatch(/invalidating/);
        const noWhere = { ...POLICY.rule, event: { action: 'mcp:bureau/verify', phase: 'response' } };
        expect(wideningOf(POLICY, { rule: noWhere, enabled: true }).join()).toMatch(/condition/);
    });
});

describe('history standing', () => {
    const h = (o: object) => ({ events: 0, totalBytes: null, level: 0, incomplete: false, maxEvents: 100000, ...o });
    it('is ok below 80 percent, warning from 80, critical at the limit or when rows were lost', () => {
        expect(historyStanding(h({ events: 10 })).level).toBe('ok');
        expect(historyStanding(h({ events: 80000 })).level).toBe('warning');
        expect(historyStanding(h({ events: 100000, level: 100 })).level).toBe('critical');
        expect(historyStanding(h({ incomplete: true })).sentence).toMatch(/lost/);
    });
});

describe('timeouts', () => {
    it('takes minutes from 1 to 1440 and empty for the default', () => {
        expect(a2aPendingFromMinutes('')).toEqual({ seconds: null });
        expect(a2aPendingFromMinutes('60')).toEqual({ seconds: 3600 });
        expect(a2aPendingFromMinutes('1440')).toEqual({ seconds: 86400 });
        for (const bad of ['0', '1441', 'x', '0.5', '1.001']) expect(a2aPendingFromMinutes(bad)).toHaveProperty('problem');
    });
    it('says seconds readably', () => {
        expect(secondsText(3600)).toBe('1 h');
        expect(secondsText(90)).toBe('90 s');
        expect(secondsText(120)).toBe('2 min');
    });
});

describe('globs', () => {
    it('star spans a slash, question mark does not', () => {
        expect(globMatches('mcp:a/*', 'mcp:a/b/c')).toBe(true);
        expect(globMatches('mcp:a/?', 'mcp:a//')).toBe(false);
        expect(globMatches('mcp:a.b/*', 'mcp:axb/c')).toBe(false);
    });
});

describe('the draft', () => {
    const extractors = [{ id: 'e', action: 'mcp:bureau/verify', phase: 'response', version: 1, facts: [{ name: 'verified', path: '/v', type: 'boolean', sensitive: false }, { name: 'score', path: '/s', type: 'integer', sensitive: false }] }];
    it('builds a requires rule with typed operands', () => {
        const { rule, problems } = buildRule({
            ...EMPTY_DRAFT, id: 'kyc', appliesTo: 'mcp:bank/*', eventAction: 'mcp:bureau/verify',
            where: [{ fact: 'verified', op: 'eq', value: 'true' }, { fact: 'score', op: 'in', value: '1, 2' }],
            correlate: [{ source: 'event_fact', key: 'verified', actionArg: '/id', sensitive: false }], within: 'PT1H',
        }, extractors);
        expect(problems).toEqual([]);
        expect(rule).toMatchObject({ kind: 'requires', mode: 'audit', within: 'PT1H', correlate: { event_fact: 'verified', action_arg: '/id' } });
        expect((rule.event as { where: unknown[] }).where).toEqual([{ fact: 'verified', eq: true }, { fact: 'score', in: [1, 2] }]);
    });
    it('defaults to audit and offers invalidated_by on requires only', () => {
        expect(EMPTY_DRAFT.mode).toBe('audit');
        const base = { ...EMPTY_DRAFT, id: 'x', appliesTo: 'a', eventAction: 'b', invalidated: { on: true, action: 'c', phase: 'response', condition: '' } };
        expect(buildRule(base, []).rule).toHaveProperty('invalidated_by');
        expect(buildRule({ ...base, kind: 'forbids_after' }, []).rule).not.toHaveProperty('invalidated_by');
    });
    it('states a value that is not of its fact type', () => {
        expect(scalarOf('abc', 'integer')).toHaveProperty('problem');
        expect(scalarOf('yes', 'boolean')).toHaveProperty('problem');
        const built = buildRule({ ...EMPTY_DRAFT, id: 'x', appliesTo: 'a', eventAction: 'mcp:bureau/verify', where: [{ fact: 'score', op: 'eq', value: 'q' }] }, extractors);
        expect(built.problems[0].path).toBe('/event/where/0/eq');
    });
    it('at_most carries n', () => {
        expect(buildRule({ ...EMPTY_DRAFT, kind: 'at_most', n: '5', id: 'x', appliesTo: 'a', eventAction: 'b' }, []).rule.n).toBe(5);
    });
    it('round trips a stored policy, and refuses one with a member the form lacks', () => {
        const d = draftOf(POLICY);
        expect(d?.where).toEqual([{ fact: 'verified', op: 'eq', value: 'true' }]);
        expect(buildRule(d!, extractors).rule).toEqual(POLICY.rule);
        expect(draftOf({ ...POLICY, rule: { ...POLICY.rule, sum_at_most: 1 } })).toBeNull();
    });
    it('offers no approval_required for a model: action', () => {
        expect(effectsFor('model:gpt*')).toEqual(['deny', 'warn']);
        expect(effectsFor('mcp:a/b')).toContain('approval_required');
    });
});

describe('the actions of a group', () => {
    it('reads mcp actions, argument pointers and tools from the capability snapshots', async () => {
        const { actionsOfGroup } = await import('../runPolicies');
        const g = actionsOfGroup({ server_configs: [
            { name: 'cfg', mcp_server: { name: 'bank', capabilities: { tools: [{ name: 'approve', inputSchema: { properties: { 'a/b': {}, id: {} } } }, 'plain'] } } },
            { name: 'bare' },
        ] });
        expect(g.actions).toEqual(['mcp:bank/approve', 'mcp:bank/plain']);
        expect(g.argPointers['mcp:bank/approve']).toEqual(['/a~1b', '/id']);
        expect(g.toolsByServer.bank).toEqual(['approve', 'plain']);
    });
});

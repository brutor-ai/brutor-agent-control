/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
    blockingChecks,
    blocksEnforce,
    goLiveBlockers,
    isEvaluatorUnavailable,
    offendingRunPoliciesOf,
    parseCheckOutcome,
    parseConditionSchema,
    parseReferences,
    readChips,
    parseRunPolicyChecks,
    refusalChecks,
    warningChecks,
} from '../runPolicyChecks';

const CHECK = {
    code: 'unreachable_prerequisite',
    severity: 'blocking_in_enforce',
    reason: 'action_not_bound',
    message: 'The AI System cannot call mcp:bureau/verify.',
    field: '/event/action',
    related_policy_ids: ['other'],
    docs_url: 'https://docs.brutor.ai/governance/run-policies/#unreachable_prerequisite',
};

describe('the checks of a rule', () => {
    it('reads every member', () => {
        expect(parseRunPolicyChecks([CHECK])).toEqual([
            {
                code: 'unreachable_prerequisite',
                severity: 'blocking_in_enforce',
                reason: 'action_not_bound',
                message: 'The AI System cannot call mcp:bureau/verify.',
                field: '/event/action',
                relatedPolicyIds: ['other'],
                docsUrl: 'https://docs.brutor.ai/governance/run-policies/#unreachable_prerequisite',
            },
        ]);
    });

    it('keeps a check it cannot read, as a warning that says so', () => {
        const [only] = parseRunPolicyChecks([{ severity: 'blocking_in_enforce' }]);
        expect(only.code).toBe('check_unreadable');
        expect(blocksEnforce(only)).toBe(false);
        expect(parseRunPolicyChecks([null, 4, 'x'])).toHaveLength(3);
    });

    it('treats a severity it does not know as advice, never as a block', () => {
        const [c] = parseRunPolicyChecks([{ ...CHECK, severity: 'fatal' }]);
        expect(blocksEnforce(c)).toBe(false);
    });

    it('answers nothing for a missing or malformed list', () => {
        expect(parseRunPolicyChecks(undefined)).toEqual([]);
        expect(parseRunPolicyChecks({ code: 'x' })).toEqual([]);
    });

    it('splits blocking from advice', () => {
        const checks = parseRunPolicyChecks([CHECK, { ...CHECK, code: 'never_applies', severity: 'warning' }]);
        expect(blockingChecks(checks).map((c) => c.code)).toEqual(['unreachable_prerequisite']);
        expect(warningChecks(checks).map((c) => c.code)).toEqual(['never_applies']);
    });
});

describe('the dry-run answer', () => {
    it('reads problems, checks and what a save would do', () => {
        const out = parseCheckOutcome({
            problems: [{ path: '/event/condition', problem: "no such key: 'x'", code: 'condition_unknown_member', field: 'event.condition' }, { path: '/x' }],
            checks: [CHECK],
            save: 'run_policy_check_failed',
        });
        expect(out.problems).toEqual([{ path: '/event/condition', problem: "no such key: 'x'" }]);
        expect(out.checks).toHaveLength(1);
        expect(out.save).toBe('run_policy_check_failed');
    });

    it('refuses an answer that is not an object', () => {
        expect(() => parseCheckOutcome('no')).toThrow();
        expect(() => parseCheckOutcome(null)).toThrow();
    });
});

describe('refusals', () => {
    it('reads the checks of a check failure and of nothing else', () => {
        const failed = { details: { detail: { code: 'run_policy_check_failed', message: 'm', checks: [CHECK] } } };
        expect(refusalChecks(failed)?.map((c) => c.code)).toEqual(['unreachable_prerequisite']);
        expect(refusalChecks({ details: { detail: { code: 'run_policy_invalid', problems: [] } } })).toBeNull();
        expect(refusalChecks(new Error('x'))).toBeNull();
    });

    it('recognises the evaluator being down', () => {
        expect(isEvaluatorUnavailable({ details: { detail: { code: 'condition_evaluator_unavailable' } } })).toBe(true);
        expect(isEvaluatorUnavailable({ details: { detail: { code: 'run_policy_invalid' } } })).toBe(false);
    });
});

describe('the condition schema', () => {
    const SCHEMA = {
        profile_version: 1,
        functions: ['has', 'size'],
        charge_time_variables: ['event'],
        profiles: [
            { name: 'run_policy_rule', profile_version: 1, variables: [{ name: 'action', members: [{ name: 'name', type: 'string' }, { name: 'args', type: 'map' }] }] },
            { name: 'run_policy_event', profile_version: 1, variables: [{ name: 'event', members: [{ name: 'phase', type: 'string' }] }] },
        ],
        limits: { max_expression_bytes: 4096, llm_content_members: ['a', 'b'], nested: { x: 1 } },
        bound_actions: [
            {
                action: 'mcp:bank/approve_loan',
                facts: { response: [{ name: 'approved', type: 'boolean', sensitive: false }, { name: 'ssn', type: 'string', sensitive: true }, { type: 'x' }] },
                arg_schema: { type: 'object', properties: { amount: { type: 'number' }, applicant: {} } },
            },
            { action: 'mcp:bureau/verify', facts: {}, arg_schema: null },
            { facts: {} },
        ],
    };

    it('reads variables, functions, budgets and the actions with their facts', () => {
        const s = parseConditionSchema(SCHEMA);
        expect(s.functions).toEqual(['has', 'size']);
        expect(s.profiles.map((p) => p.name)).toEqual(['run_policy_rule', 'run_policy_event']);
        expect(s.profiles[0].variables[0].members).toEqual([{ name: 'name', type: 'string' }, { name: 'args', type: 'map' }]);
        expect(s.limits).toEqual([
            { name: 'max_expression_bytes', value: '4096' },
            { name: 'llm_content_members', value: 'a, b' },
        ]);
        expect(s.chargeTimeVariables).toEqual(['event']);
        expect(s.boundActions).toHaveLength(2);
        expect(s.boundActions[0].facts.response).toEqual([
            { name: 'approved', type: 'boolean', sensitive: false },
            { name: 'ssn', type: 'string', sensitive: true },
        ]);
        expect(s.boundActions[0].argProperties).toEqual(['amount', 'applicant']);
        expect(s.boundActions[1].argProperties).toEqual([]);
    });

    it('refuses a schema with no profile, so an empty help panel is never shown as the truth', () => {
        expect(() => parseConditionSchema({ profiles: [] })).toThrow();
        expect(() => parseConditionSchema([])).toThrow();
    });
});

describe('the lifecycle gate', () => {
    const REQ = {
        key: 'run_policies_enforceable',
        label: 'No enforce run policy is blocked',
        satisfied: false,
        offending_policies: [
            { policy_id: 'kyc', code: 'unreachable_prerequisite', reason: 'no_common_caller', message: 'No caller can do both.' },
            { policy_id: 7 },
        ],
    };

    it('reads the offending rules and leaves out one it cannot read', () => {
        expect(offendingRunPoliciesOf(REQ)).toEqual([
            { policyId: 'kyc', code: 'unreachable_prerequisite', reason: 'no_common_caller', message: 'No caller can do both.' },
        ]);
        expect(offendingRunPoliciesOf({ key: 'other', satisfied: true })).toEqual([]);
    });

    it('collects the rules any transition would refuse', () => {
        const found = goLiveBlockers({
            transitions: [
                { to_stage: 'active', requirements: [REQ, { key: 'workload_identity_enforced', satisfied: false, offending_policies: [{ policy_id: 'no', code: 'c' }] }] },
                { to_stage: 'active', requirements: [{ ...REQ, satisfied: true }] },
            ],
        });
        expect([...found.keys()]).toEqual(['kyc']);
        expect(goLiveBlockers({})).toEqual(new Map());
    });
});

describe('what a condition reads', () => {
    const REFS = { variables: ['action', 'time'], arg_paths: ['/amount', '/a-b/c', '/x~1y'], event_input_paths: ['/i'], event_facts: ['score'] };

    it('reads the answer by condition path, null where it is not an object', () => {
        expect(parseReferences({ '/condition': REFS, '/event/condition': null, '/p': 'x' })).toEqual({
            '/condition': { variables: ['action', 'time'], argPaths: ['/amount', '/a-b/c', '/x~1y'], eventInputPaths: ['/i'], eventFacts: ['score'] },
            '/event/condition': null,
            '/p': null,
        });
        expect(parseReferences(undefined)).toEqual({});
        expect(parseReferences([1])).toEqual({});
    });

    it('ignores non-string members', () => {
        expect(parseReferences({ '/condition': { variables: [1, 'time'], arg_paths: 'no' } })['/condition']).toEqual({
            variables: ['time'], argPaths: [], eventInputPaths: [], eventFacts: [],
        });
    });

    it('turns them into chips: members first, a variable only when read whole', () => {
        expect(readChips(parseReferences({ c: REFS }).c!)).toEqual(['args.amount', 'args.a-b.c', 'args.x/y', 'inputs.i', 'facts.score', 'time']);
        expect(readChips({ variables: ['action', 'principal'], argPaths: [], eventInputPaths: [], eventFacts: [] })).toEqual(['action', 'principal']);
        expect(readChips({ variables: [], argPaths: [], eventInputPaths: [], eventFacts: [] })).toEqual([]);
    });

    it('rides the dry-run answer', () => {
        expect(parseCheckOutcome({ problems: [], checks: [], save: 'saved', references: { '/condition': REFS } }).references['/condition']?.eventFacts).toEqual(['score']);
        expect(parseCheckOutcome({ problems: [], checks: [], save: 'saved' }).references).toEqual({});
    });
});

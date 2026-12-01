/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';

import RunPolicyConditionHelp from '../RunPolicyConditionHelp';
import { parseConditionSchema } from '../../../lib/runPolicyChecks';

const schemaOf = (rule: unknown[], event: unknown[], extra: object = {}) =>
    parseConditionSchema({
        profile_version: 1,
        functions: ['has', 'size'],
        charge_time_variables: ['event'],
        profiles: [
            { name: 'run_policy_rule', profile_version: 1, variables: rule },
            { name: 'run_policy_event', profile_version: 1, variables: event },
        ],
        limits: { max_expression_bytes: 4096, max_event_condition_rules: 8 },
        bound_actions: [{ action: 'mcp:bank/approve_loan', facts: { response: [{ name: 'approved', type: 'boolean', sensitive: false }, { name: 'ssn', type: 'string', sensitive: true }] }, arg_schema: null }],
        ...extra,
    });

const ACTION = { name: 'action', members: [{ name: 'name', type: 'string' }, { name: 'args', type: 'map' }] };
const EVENT = { name: 'event', members: [{ name: 'phase', type: 'string' }] };

describe('RunPolicyConditionHelp', () => {
    it('renders the variables, members, functions and budgets of the schema', () => {
        render(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_rule" />);
        expect(screen.getByTestId('rp-cond-var-action')).toHaveTextContent('name (string), args (map)');
        expect(screen.queryByTestId('rp-cond-var-event')).toBeNull();
        expect(screen.getByTestId('rp-cond-functions')).toHaveTextContent('has, size');
        expect(screen.getByTestId('rp-cond-limits')).toHaveTextContent('max expression bytes');
        expect(screen.getByTestId('rp-cond-limits')).toHaveTextContent('4096');
        expect(screen.getByTestId('rp-cond-restrictive')).toHaveTextContent(/restrictively/);
    });

    it('lists nothing the schema does not return (no hard-coded variable or function)', () => {
        const schema = schemaOf([{ name: 'zebra', members: [{ name: 'stripes', type: 'int' }] }], [], { functions: ['zfn'], limits: { zlimit: 7 } });
        const { container } = render(<RunPolicyConditionHelp schema={schema} profile="run_policy_rule" />);
        expect(screen.getByTestId('rp-cond-var-zebra')).toHaveTextContent('stripes (int)');
        expect(screen.getByTestId('rp-cond-functions')).toHaveTextContent(/^zfn$/);
        expect(screen.getByTestId('rp-cond-limits')).toHaveTextContent('zlimit');
        const text = container.textContent ?? '';
        for (const hard of ['principal', 'chain', 'weekday', 'matches', 'has,']) expect(text).not.toContain(hard);
        // The examples read action and event, which this schema does not offer.
        expect(screen.queryByTestId('rp-cond-examples')).toBeNull();
    });

    it('shows each example only when the profile offers the variables it uses', () => {
        const { rerender } = render(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_rule" />);
        expect(screen.getByTestId('rp-cond-examples')).toHaveTextContent('action.args.amount > 10000');
        expect(screen.getByTestId('rp-cond-examples')).not.toHaveTextContent('event.facts');
        rerender(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_event" />);
        expect(screen.getByTestId('rp-cond-examples')).toHaveTextContent('event.facts.approved_amount');
        expect(screen.getByTestId('rp-cond-examples')).toHaveTextContent('has(action.args.currency)');
    });

    it('lists the facts of the chosen event action and phase, marking a sensitive one', () => {
        render(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_event" action="mcp:bank/approve_loan" phase="response" />);
        expect(screen.getByTestId('rp-cond-fact-approved')).toHaveTextContent('approved: boolean');
        expect(screen.getByTestId('rp-cond-fact-ssn')).toHaveTextContent(/sensitive/);
    });

    it('lists no facts for an action or phase the schema does not know', () => {
        render(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_event" action="mcp:other/x" phase="response" />);
        expect(screen.queryByTestId('rp-cond-facts')).toBeNull();
    });

    it('marks a variable the charge-time matchers cannot read', () => {
        render(<RunPolicyConditionHelp schema={schemaOf([ACTION], [ACTION, EVENT])} profile="run_policy_event" />);
        expect(screen.getByTestId('rp-cond-var-action')).toHaveTextContent(/not available/);
        expect(screen.getByTestId('rp-cond-var-event')).not.toHaveTextContent(/not available/);
    });

    it('says why there is no schema instead of an empty list', () => {
        render(<RunPolicyConditionHelp schema={null} unavailable="The evaluator is down." profile="run_policy_rule" />);
        expect(screen.getByTestId('rp-cond-help-unavailable')).toHaveTextContent('The evaluator is down.');
    });
});

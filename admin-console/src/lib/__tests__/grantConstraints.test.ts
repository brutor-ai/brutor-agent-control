/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A grant's constraints: which the Control Plane says each action type
 * takes, the body built from what an administrator entered (only the keys
 * the action type takes), the problems of a refused save per field, and a
 * stored constraint said in words.
 */

import { describe, expect, it } from 'vitest';

import {
    EMPTY_CONSTRAINT_DRAFT,
    constraintFieldProblems,
    constraintsFromDraft,
    describeConstraints,
    grantConstraintVocabularyOf,
} from '../grantConstraints';

const ANSWER = {
    grants: [],
    total: 0,
    grant_constraint_keys: {
        llm_call: ['max_delegation_depth', 'rate', 'time_window'],
        mcp_tool: ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'],
        skill_exec: ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'],
    },
    risk_classes: ['destructive', 'idempotent', 'open_world', 'read_only'],
};

describe('the constraint vocabulary', () => {
    it('reads the keys per action type and the risk classes', () => {
        const vocabulary = grantConstraintVocabularyOf(ANSWER);
        expect(vocabulary?.keys.skill_exec).toContain('deny_tool_risk');
        expect(vocabulary?.keys.llm_call).not.toContain('deny_tool_risk');
        expect(vocabulary?.riskClasses).toEqual(['destructive', 'idempotent', 'open_world', 'read_only']);
    });

    it('is unknown when the answer does not carry it', () => {
        expect(grantConstraintVocabularyOf({ grants: [] })).toBeNull();
        expect(grantConstraintVocabularyOf({ grant_constraint_keys: { mcp_tool: 'rate' }, risk_classes: [] })).toBeNull();
    });
});

describe('the constraints sent', () => {
    const all = ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'];

    it('is null when nothing is entered', () => {
        expect(constraintsFromDraft(EMPTY_CONSTRAINT_DRAFT, all)).toBeNull();
    });

    it('carries each constraint entered, in the shape the Control Plane reads', () => {
        expect(
            constraintsFromDraft(
                {
                    denyToolRisk: ['destructive', 'open_world'],
                    rateMax: '100',
                    rateWindow: 'day',
                    days: [1, 2, 3, 4, 5],
                    start: '09:00',
                    end: '17:30',
                    maxDelegationDepth: '0',
                },
                all,
            ),
        ).toEqual({
            deny_tool_risk: ['destructive', 'open_world'],
            rate: { max: 100, window: 'day' },
            time_window: { days: [1, 2, 3, 4, 5], start: '09:00', end: '17:30' },
            max_delegation_depth: 0,
        });
    });

    it('leaves out a key the action type does not take', () => {
        expect(
            constraintsFromDraft({ ...EMPTY_CONSTRAINT_DRAFT, denyToolRisk: ['destructive'], rateMax: '5' }, ['max_delegation_depth', 'rate', 'time_window']),
        ).toEqual({ rate: { max: 5, window: 'hour' } });
    });

    it('sends what was typed when it is not a whole number, so the Control Plane says what is wrong', () => {
        expect(constraintsFromDraft({ ...EMPTY_CONSTRAINT_DRAFT, rateMax: '2.5', maxDelegationDepth: 'x' }, all)).toEqual({
            rate: { max: '2.5', window: 'hour' },
            max_delegation_depth: 'x',
        });
    });

    it('sends a time window with only the parts entered', () => {
        expect(constraintsFromDraft({ ...EMPTY_CONSTRAINT_DRAFT, start: '22:00' }, all)).toEqual({ time_window: { start: '22:00' } });
    });
});

describe('a refused save', () => {
    const refused = (problems: unknown) =>
        Object.assign(new Error('422'), {
            details: { detail: { code: 'grant_constraints_invalid', message: 'The grant\'s constraints cannot be saved', problems } },
        });

    it('gives each field its problems', () => {
        expect(
            constraintFieldProblems(
                refused([
                    { key: 'rate.max', problem: 'must be a whole number from 1 to 1000000000' },
                    { key: 'time_window.start', problem: 'must be a time HH:MM from 00:00 to 23:59' },
                    { key: 'deny_tool_risk', problem: 'applies to mcp_tool, skill_exec and a2a_call grants only' },
                ]),
            ),
        ).toEqual({
            rate: ['max must be a whole number from 1 to 1000000000'],
            time_window: ['start must be a time HH:MM from 00:00 to 23:59'],
            deny_tool_risk: ['applies to mcp_tool, skill_exec and a2a_call grants only'],
        });
    });

    it('is not a constraint refusal for any other failure', () => {
        expect(constraintFieldProblems(new Error('network'))).toBeNull();
        expect(constraintFieldProblems(Object.assign(new Error('409'), { details: { detail: { code: 'grant_exists' } } }))).toBeNull();
    });
});

describe('a stored constraint in words', () => {
    it('says each constraint', () => {
        expect(
            describeConstraints({
                deny_tool_risk: ['destructive', 'open_world'],
                rate: { max: 100, window: 'day' },
                time_window: { days: [1, 2, 3, 4, 5], start: '09:00', end: '17:30' },
                max_delegation_depth: 2,
            }),
        ).toEqual([
            'Refuses targets that are destructive or open world, and targets whose risk is not known',
            'At most 100 calls a day',
            'Only Mon, Tue, Wed, Thu, Fri, 09:00–17:30',
            'Delegation depth at most 2',
        ]);
    });

    it('says a rate without a window is per hour, and a time window of hours only', () => {
        expect(describeConstraints({ rate: { max: 1 }, time_window: { start: '22:00', end: '06:00' } })).toEqual([
            'At most 1 call an hour',
            'Only 22:00–06:00',
        ]);
    });

    it('shows a constraint it has no words for as it is stored', () => {
        expect(describeConstraints({ future_key: { a: 1 } })).toEqual(['future_key: {"a":1}']);
        expect(describeConstraints(null)).toEqual([]);
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The state of the "Consume a delegate outcome" form, the `consumes` rule it
 * makes and the state a stored `consumes` rule makes. The Control Plane
 * validates the rule against the dependency, the delegate's catalogue and the
 * tool's schema and names each problem by path; this module builds what the
 * form offers and reads what the delegate's catalogue says about the basis.
 */

import { getArray, getNumber, getRecord, getString, isRecord } from './narrow';
import type { RunPolicyRule } from './runPolicies';

export interface ConsumeDraft {
    /** The `shared_service` dependency edge's id. */
    dependency: string;
    /** `<outcome>` (any variant) or `<outcome>.<variant>`. */
    outcome: string;
    recordKind: string;
    /** Pointer into the committing call's arguments naming the record. */
    actionArg: string;
    /** Pointer naming the record's version; the console advises one. */
    versionArg: string;
    /** Comma-separated globs over `<name>@<version>`. */
    rulesets: string;
    /** Seconds, as typed; empty = no age limit. */
    maxAge: string;
}

export const EMPTY_CONSUME: ConsumeDraft = {
    dependency: '',
    outcome: '',
    recordKind: '',
    actionArg: '',
    versionArg: '',
    rulesets: '',
    maxAge: '',
};

/** The effects a consumed outcome may have: it is refused or held, never only warned. */
export const CONSUME_EFFECTS = ['deny', 'approval_required'] as const;

/** The basis fields a delegate's catalogue may require of an outcome. */
export interface OutcomeBasis {
    require: string[];
    maxValiditySeconds: number | null;
}

/** The basis of an outcome in a delegate's catalogue (an outcome-level id finds the outcome; a variant id its outcome), or null when none is declared. */
export function basisOf(catalogue: readonly unknown[], outcomeId: string): { declared: boolean; basis: OutcomeBasis | null } {
    const id = outcomeId.split('.')[0];
    const outcome = catalogue.find((o) => getString(o, 'id') === id);
    if (!outcome) return { declared: false, basis: null };
    const basis = getRecord(outcome, 'basis');
    if (!basis) return { declared: true, basis: null };
    return {
        declared: true,
        basis: {
            require: (getArray(basis, 'require') ?? []).filter((x): x is string => typeof x === 'string'),
            maxValiditySeconds: getNumber(basis, 'max_validity_seconds') ?? null,
        },
    };
}

/** The outcomes a dependency expects, as ids to pick: each `<outcome>` and `<outcome>.<variant>` it names. */
export function pickableOutcomes(expected: readonly string[] | null | undefined): string[] {
    return [...new Set((expected ?? []).flatMap((id) => (id.includes('.') ? [id, id.split('.')[0]] : [id])))].sort();
}

export interface ConsumeBuilt {
    fragment: RunPolicyRule;
    problems: { path: string; problem: string }[];
}

/** The members of a `consumes` rule the form owns (everything but id, applies_to, effect, mode and message). */
export function buildConsume(draft: ConsumeDraft): ConsumeBuilt {
    const problems: { path: string; problem: string }[] = [];
    const record: Record<string, unknown> = { kind: draft.recordKind.trim(), action_arg: draft.actionArg.trim() };
    if (draft.versionArg.trim()) record.version_arg = draft.versionArg.trim();
    const match: Record<string, unknown> = { record };
    const rulesets = draft.rulesets.split(',').map((s) => s.trim()).filter(Boolean);
    if (rulesets.length > 0) match.ruleset = rulesets;
    const fragment: RunPolicyRule = { outcome: { dependency: draft.dependency, id: draft.outcome.trim() }, match };
    if (draft.maxAge.trim()) {
        const n = Number(draft.maxAge);
        if (!Number.isInteger(n) || n < 1 || n > 86_400) problems.push({ path: '/max_age_seconds', problem: 'Enter a whole number of seconds from 1 to 86400.' });
        fragment.max_age_seconds = Number.isInteger(n) ? n : draft.maxAge;
    }
    return { fragment, problems };
}

/** The form's state of a stored `consumes` rule, or null when it holds a member the form does not offer. */
export function consumeDraftOf(rule: RunPolicyRule): ConsumeDraft | null {
    const outcome = getRecord(rule, 'outcome');
    const match = getRecord(rule, 'match');
    const record = getRecord(match, 'record');
    if (!outcome || !record) return null;
    if (match && Object.keys(match).some((k) => k !== 'record' && k !== 'ruleset')) return null;
    if (Object.keys(record).some((k) => !['kind', 'action_arg', 'version_arg'].includes(k))) return null;
    const rulesets = getArray(match, 'ruleset');
    const age = getNumber(rule, 'max_age_seconds');
    return {
        dependency: getString(outcome, 'dependency') ?? '',
        outcome: getString(outcome, 'id') ?? '',
        recordKind: getString(record, 'kind') ?? '',
        actionArg: getString(record, 'action_arg') ?? '',
        versionArg: getString(record, 'version_arg') ?? '',
        rulesets: rulesets ? rulesets.filter((r): r is string => typeof r === 'string').join(', ') : '',
        maxAge: age === undefined ? '' : String(age),
    };
}

/** Whether the rule holds only members the consume form offers. */
export function consumeOffered(rule: RunPolicyRule): boolean {
    const offered = new Set(['id', 'kind', 'applies_to', 'outcome', 'match', 'max_age_seconds', 'effect', 'mode', 'message']);
    return isRecord(rule) && Object.keys(rule).every((k) => offered.has(k)) && consumeDraftOf(rule) !== null;
}

/** What the form advises while it is filled, from what the catalogue requires. Each is advice; the Control Plane refuses the rest at save. */
export function consumeAdvice(draft: ConsumeDraft, basis: OutcomeBasis | null): string[] {
    const advice: string[] = [];
    if (draft.recordKind && draft.actionArg && !draft.versionArg.trim()) {
        advice.push('No version pointer: a commit is accepted for any version of the record the delegate judged. Name the argument that carries the version.');
    }
    if (basis) {
        const missing = (field: string) => !basis.require.includes(field);
        if (missing('record')) advice.push('The delegate does not require a record in this outcome\'s basis, so it cannot be matched to the commit.');
        if (draft.rulesets.trim() && missing('ruleset')) advice.push('The delegate does not require a ruleset in this outcome\'s basis.');
        if (draft.maxAge.trim() && missing('as_of')) advice.push('The delegate does not require an as-of time in this outcome\'s basis, so an age limit cannot be checked.');
        if (!draft.maxAge.trim() && missing('as_of') && basis.maxValiditySeconds === null) {
            advice.push('No age limit applies: freshness rests on the outcome\'s expiry alone.');
        }
    }
    return advice;
}

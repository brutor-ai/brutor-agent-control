/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The save-time checks of a run policy and the schema of its conditions, as
 * the console reads them.
 *
 * Every answer is read from `unknown`. A check the console cannot read is not
 * dropped: it is shown as a warning that says so, so a finding never
 * disappears because of its shape. The variables, members and functions a
 * condition may use are the Control Plane's (it relays the core's schema);
 * nothing here lists them.
 */

import { getArray, getBoolean, getRecord, getString, isRecord } from './narrow';
import { serverRefusal } from './serverRefusal';
import type { PolicyProblem } from './runPolicies';

export const BLOCKING_IN_ENFORCE = 'blocking_in_enforce';

export interface RunPolicyCheck {
    code: string;
    /** `blocking_in_enforce` refuses an enabled enforce rule; anything else is advice. */
    severity: string;
    reason: string | null;
    message: string;
    /** The JSON path in the rule the check is about; empty for the whole rule. */
    field: string;
    relatedPolicyIds: string[];
    docsUrl: string;
}

/** What one condition reads, as the core's compile answered it. */
export interface ConditionReferences {
    variables: string[];
    argPaths: string[];
    eventInputPaths: string[];
    eventFacts: string[];
}

/** What each condition of a rule reads, by condition path (`/condition`, `/event/condition`, ...). */
export type RuleReferences = Record<string, ConditionReferences | null>;

function stringsAt(value: unknown, key: string): string[] {
    return (getArray(value, key) ?? []).filter((x): x is string => typeof x === 'string');
}

/** The `references` of a check answer or a rule read; a malformed member is null (unknown), never invented. */
export function parseReferences(value: unknown): RuleReferences {
    if (!isRecord(value)) return {};
    const out: RuleReferences = {};
    for (const [path, refs] of Object.entries(value)) {
        out[path] = isRecord(refs)
            ? {
                  variables: stringsAt(refs, 'variables'),
                  argPaths: stringsAt(refs, 'arg_paths'),
                  eventInputPaths: stringsAt(refs, 'event_input_paths'),
                  eventFacts: stringsAt(refs, 'event_facts'),
              }
            : null;
    }
    return out;
}

function dotted(prefix: string, pointer: string): string {
    return `${prefix}${pointer.split('/').filter((x) => x !== '').map((x) => `.${x.replace(/~1/g, '/').replace(/~0/g, '~')}`).join('')}`;
}

/**
 * The chips of "reads: ...": each argument, event input and event fact the
 * condition reads, then the variables it reads whole (those no member of
 * which it reads, `time`, `principal`, `chain`).
 */
export function readChips(refs: ConditionReferences): string[] {
    const chips = [
        ...refs.argPaths.map((p) => dotted('args', p)),
        ...refs.eventInputPaths.map((p) => dotted('inputs', p)),
        ...refs.eventFacts.map((f) => `facts.${f}`),
    ];
    const covered = new Set<string>();
    if (refs.argPaths.length > 0) covered.add('action');
    if (refs.eventInputPaths.length > 0 || refs.eventFacts.length > 0) covered.add('event');
    return [...chips, ...refs.variables.filter((v) => !covered.has(v))];
}

export interface CheckOutcome {
    problems: PolicyProblem[];
    checks: RunPolicyCheck[];
    /** What each condition of the draft reads. */
    references: RuleReferences;
    /** What a save would do: `saved`, `run_policy_check_failed` or `run_policy_invalid`. */
    save: string;
}

const UNREADABLE: RunPolicyCheck = {
    code: 'check_unreadable',
    severity: 'warning',
    reason: null,
    message: 'The Control Plane returned a check this console could not read.',
    field: '',
    relatedPolicyIds: [],
    docsUrl: 'https://docs.brutor.ai/governance/run-policies/#save-time-checks',
};

function parseCheck(value: unknown): RunPolicyCheck {
    const code = getString(value, 'code');
    const message = getString(value, 'message');
    if (!code || message === undefined) return UNREADABLE;
    return {
        code,
        severity: getString(value, 'severity') ?? 'warning',
        reason: getString(value, 'reason') ?? null,
        message,
        field: getString(value, 'field') ?? '',
        relatedPolicyIds: (getArray(value, 'related_policy_ids') ?? []).filter((x): x is string => typeof x === 'string'),
        docsUrl: getString(value, 'docs_url') ?? UNREADABLE.docsUrl,
    };
}

/** The checks of a list, in the order sent. */
export function parseRunPolicyChecks(value: unknown): RunPolicyCheck[] {
    return Array.isArray(value) ? value.map(parseCheck) : [];
}

export function blocksEnforce(check: Pick<RunPolicyCheck, 'severity'>): boolean {
    return check.severity === BLOCKING_IN_ENFORCE;
}

export function blockingChecks(checks: readonly RunPolicyCheck[]): RunPolicyCheck[] {
    return checks.filter(blocksEnforce);
}

export function warningChecks(checks: readonly RunPolicyCheck[]): RunPolicyCheck[] {
    return checks.filter((c) => !blocksEnforce(c));
}

/** The answer of `POST .../run-policies/check`; throws when it is not an object. */
export function parseCheckOutcome(value: unknown): CheckOutcome {
    if (!isRecord(value)) throw new Error("The Control Plane's answer for the check was not an object");
    return {
        problems: (getArray(value, 'problems') ?? []).flatMap((p) => {
            const problem = getString(p, 'problem');
            return problem ? [{ path: getString(p, 'path') ?? '', problem }] : [];
        }),
        checks: parseRunPolicyChecks(value.checks),
        references: parseReferences(value.references),
        save: getString(value, 'save') ?? 'saved',
    };
}

/** The checks a `422 run_policy_check_failed` carries, or null for any other refusal. */
export function refusalChecks(error: unknown): RunPolicyCheck[] | null {
    const refusal = serverRefusal(error);
    if (refusal?.code !== 'run_policy_check_failed') return null;
    return parseRunPolicyChecks(refusal.context.checks);
}

/** True for the `503` a rule with a condition gets while the evaluator is unreachable. */
export function isEvaluatorUnavailable(error: unknown): boolean {
    return serverRefusal(error)?.code === 'condition_evaluator_unavailable';
}

export interface ConditionMember {
    name: string;
    type: string;
}

export interface ConditionVariable {
    name: string;
    members: ConditionMember[];
}

export interface ConditionProfile {
    name: string;
    version: number | null;
    variables: ConditionVariable[];
}

export interface ConditionFact {
    name: string;
    type: string | null;
    sensitive: boolean;
}

export interface BoundAction {
    action: string;
    /** Facts by phase. */
    facts: Record<string, ConditionFact[]>;
    argProperties: string[];
}

export interface ConditionLimit {
    name: string;
    value: string;
}

export interface ConditionSchema {
    profileVersion: number | null;
    profiles: ConditionProfile[];
    functions: string[];
    limits: ConditionLimit[];
    chargeTimeVariables: string[];
    boundActions: BoundAction[];
}

function strings(value: unknown): string[] {
    return Array.isArray(value) ? value.filter((x): x is string => typeof x === 'string') : [];
}

function parseVariable(value: unknown): ConditionVariable[] {
    const name = getString(value, 'name');
    if (!name) return [];
    const members = (getArray(value, 'members') ?? []).flatMap((m): ConditionMember[] => {
        const n = getString(m, 'name');
        return n ? [{ name: n, type: getString(m, 'type') ?? '' }] : [];
    });
    return [{ name, members }];
}

function parseProfile(value: unknown): ConditionProfile[] {
    const name = getString(value, 'name');
    if (!name) return [];
    const version = isRecord(value) && typeof value.profile_version === 'number' ? value.profile_version : null;
    return [{ name, version, variables: (getArray(value, 'variables') ?? []).flatMap(parseVariable) }];
}

function parseBoundAction(value: unknown): BoundAction[] {
    const action = getString(value, 'action');
    if (!action) return [];
    const facts: Record<string, ConditionFact[]> = {};
    for (const [phase, list] of Object.entries(getRecord(value, 'facts') ?? {})) {
        facts[phase] = (Array.isArray(list) ? list : []).flatMap((f): ConditionFact[] => {
            const name = getString(f, 'name');
            return name ? [{ name, type: getString(f, 'type') ?? null, sensitive: getBoolean(f, 'sensitive') ?? false }] : [];
        });
    }
    const properties = getRecord(getRecord(value, 'arg_schema'), 'properties');
    return [{ action, facts, argProperties: properties ? Object.keys(properties).sort() : [] }];
}

/** A limit of the schema in words: numbers as counts, lists joined, anything else as text. */
function limitValue(value: unknown): string | null {
    if (typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean') return String(value);
    if (Array.isArray(value)) return value.map(String).join(', ');
    return null;
}

/** The answer of `GET .../run-policies/condition-schema`; throws when it is not an object or has no profile. */
export function parseConditionSchema(value: unknown): ConditionSchema {
    if (!isRecord(value)) throw new Error("The Control Plane's condition schema was not an object");
    const profiles = (getArray(value, 'profiles') ?? []).flatMap(parseProfile);
    if (profiles.length === 0) throw new Error("The Control Plane's condition schema named no profile");
    return {
        profileVersion: typeof value.profile_version === 'number' ? value.profile_version : null,
        profiles,
        functions: strings(value.functions),
        limits: Object.entries(getRecord(value, 'limits') ?? {}).flatMap(([name, v]) => {
            const text = limitValue(v);
            return text === null ? [] : [{ name, value: text }];
        }),
        chargeTimeVariables: strings(value.charge_time_variables),
        boundActions: (getArray(value, 'bound_actions') ?? []).flatMap(parseBoundAction),
    };
}

export interface OffendingRunPolicy {
    policyId: string;
    code: string;
    reason: string | null;
    message: string;
}

/**
 * The rules the lifecycle gate's `run_policies_enforceable` requirement names
 * (the requirement's `offending_policies`, when unmet); empty for any other
 * requirement. An entry that cannot be read is left out.
 */
export function offendingRunPoliciesOf(requirement: unknown): OffendingRunPolicy[] {
    return (getArray(requirement, 'offending_policies') ?? []).flatMap((p): OffendingRunPolicy[] => {
        const policyId = getString(p, 'policy_id');
        const code = getString(p, 'code');
        if (!policyId || !code) return [];
        return [{ policyId, code, reason: getString(p, 'reason') ?? null, message: getString(p, 'message') ?? '' }];
    });
}

export const RUN_POLICIES_ENFORCEABLE = 'run_policies_enforceable';

/** Words for a variable's type or a limit's name: `max_expression_bytes` reads "max expression bytes". */
export function limitLabel(name: string): string {
    return name.replace(/_/g, ' ');
}

/** The rule ids a lifecycle answer says would be refused at go-live (any transition's unmet `run_policies_enforceable`). */
export function goLiveBlockers(lifecycle: unknown): Map<string, OffendingRunPolicy> {
    const found = new Map<string, OffendingRunPolicy>();
    for (const option of getArray(lifecycle, 'transitions') ?? []) {
        for (const r of getArray(option, 'requirements') ?? []) {
            if (getString(r, 'key') !== RUN_POLICIES_ENFORCEABLE || getBoolean(r, 'satisfied') === true) continue;
            for (const p of offendingRunPoliciesOf(r)) if (!found.has(p.policyId)) found.set(p.policyId, p);
        }
    }
    return found;
}

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run policies, fact extractors and a run's history, as the console reads
 * and writes them.
 *
 * Every answer of the Control Plane is read here from `unknown`: a member of
 * the wrong type is not shown as if it were right. The rule a policy holds
 * stays a plain record (`RunPolicyRule`) because the Control Plane validates
 * it and names each problem by path; the editor builds and reads the members
 * it offers, and "Edit as JSON" reaches the rest.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { parseReferences, parseRunPolicyChecks, type RuleReferences, type RunPolicyCheck } from './runPolicyChecks';
import { serverRefusal } from './serverRefusal';

export const RUN_POLICY_READ = 'run_policy:read';
export const RUN_POLICY_MANAGE = 'run_policy:manage';

export const RUN_POLICY_KINDS = ['requires', 'forbids_after', 'at_most', 'sum_at_most', 'exclusive', 'once_per', 'consumes'] as const;
export type RunPolicyKind = (typeof RUN_POLICY_KINDS)[number];

export const RUN_POLICY_KIND_LABELS: Record<RunPolicyKind, string> = {
    requires: 'Requires an earlier event',
    forbids_after: 'Forbidden after an event',
    at_most: 'At most n times',
    sum_at_most: 'Amounts add up to at most a total',
    exclusive: 'Only one of two actions',
    once_per: 'Once per enabling event',
    consumes: 'Consume a delegate outcome',
};

export const RUN_POLICY_KIND_HELP: Record<RunPolicyKind, string> = {
    requires: 'The step is refused unless an earlier step of this run matches the event (and no later event undoes it).',
    forbids_after: 'The step is refused when an earlier step of this run matches the event.',
    at_most: 'The step is refused once n earlier steps of this run match the event.',
    sum_at_most: 'The step is refused when the amounts of the earlier matching steps of this run, plus its own, pass a total.',
    exclusive: 'A run may take one of two actions, not both: a step is refused when the other action is already in the run.',
    once_per: 'The action is refused unless an enabling event is in the run, and once the action has used it.',
    consumes: 'A commit is refused unless a delegate reported a conforming outcome for the same record, version, ruleset and age.',
};

/** The kinds that read a matcher named `event`; `once_per` reads `per`, `exclusive` reads `sides`, `consumes` reads `outcome`. */
export const EVENT_KINDS: readonly string[] = ['requires', 'forbids_after', 'at_most', 'sum_at_most'];

export const RUN_POLICY_EFFECTS = ['deny', 'approval_required', 'warn'] as const;
export type RunPolicyEffect = (typeof RUN_POLICY_EFFECTS)[number];
export const RUN_POLICY_MODES = ['audit', 'enforce'] as const;
export type RunPolicyMode = (typeof RUN_POLICY_MODES)[number];

export const RUN_POLICY_EFFECT_LABELS: Record<RunPolicyEffect, string> = {
    deny: 'Deny',
    approval_required: 'Hold for approval',
    warn: 'Warn',
};

export const RUN_POLICY_MODE_HELP: Record<RunPolicyMode, string> = {
    audit: 'Audit: the verdict is recorded and counted, and the step proceeds. Start here, then enforce.',
    enforce: 'Enforce: the verdict takes effect on the step.',
};

export const FACT_TYPES = ['string', 'integer', 'number', 'boolean', 'timestamp'] as const;
export type FactType = (typeof FACT_TYPES)[number];
export const EVENT_PHASES = ['request', 'response', 'error'] as const;
export const OPERATORS = ['eq', 'ne', 'in', 'glob'] as const;
export type Operator = (typeof OPERATORS)[number];
export const HISTORY_EVENT_LIMIT = 100_000;
export const A2A_PENDING_DEFAULT_SECONDS = 3600;
export const A2A_PENDING_MIN_SECONDS = 60;
export const A2A_PENDING_MAX_SECONDS = 86_400;
export const IDLE_DEFAULT_TEXT = 'A run with no step for 24 hours is closed as abandoned.';
export const SENSITIVE_MASK = '(sensitive)';

export type RunPolicyRule = Record<string, unknown>;

export interface RunPolicyHits {
    deny: number;
    approval_required: number;
    warn: number;
    audit: number;
}

export interface RunPolicy {
    id: string;
    kind: string;
    effect: string;
    mode: string;
    enabled: boolean;
    version: number;
    message: string | null;
    hits: RunPolicyHits;
    /** What the save advised without refusing: set on the answer of a create or an update. */
    warnings: PolicyWarning[];
    /** The save-time checks of the rule as of this read (a grant or extractor removed since the save shows here). */
    checks: RunPolicyCheck[];
    /** What each of its conditions reads, by condition path, as of this read. */
    references: RuleReferences;
    /** The rule as the Control Plane stored it, without the bookkeeping. */
    rule: RunPolicyRule;
}

export interface RunPolicyList {
    policies: RunPolicy[];
    namedActions: string[];
    maxPolicies: number;
}

export interface FactDeclaration {
    name: string;
    path: string;
    type: string;
    sensitive: boolean;
}

export interface FactExtractor {
    id: string;
    action: string;
    phase: string;
    facts: FactDeclaration[];
    version: number;
}

export interface FactExtractorList {
    extractors: FactExtractor[];
    maxExtractors: number;
}

export interface ExtractorTestResult {
    facts: Record<string, unknown> | null;
    absent: { name: string; why: string }[];
    factsState: string;
    sourceTrusted: boolean;
}

export interface ToolFactTrustRow {
    toolName: string;
    trusted: boolean;
}

export interface ToolFactTrust {
    serverTrusted: boolean;
    overrides: ToolFactTrustRow[];
}

export interface RunEvent {
    seq: number;
    action: string;
    decision: string;
    phase: string;
    provenance: string;
    durability: string;
    facts: Record<string, unknown> | null;
    factsState: string;
    sourceTrusted: boolean | null;
    finalReason: string | null;
    /** From the stored event: dispatched (or a delegate placeholder) and its outcome not yet written. */
    pending: boolean;
    statusCode: number | null;
    success: boolean | null;
    durationMs: number | null;
    occurredAt: string | null;
}

export interface RunHistoryState {
    events: number;
    totalBytes: number | null;
    level: number;
    incomplete: boolean;
    maxEvents: number;
}

export interface RunEventsPage {
    events: RunEvent[];
    nextAfterSeq: number | null;
    history: RunHistoryState;
}

export interface RunPolicyDecision {
    seq: number;
    policyId: string;
    policyVersion: number;
    kind: string;
    verdict: string;
    mode: string;
    reason: string | null;
    reliedOnSeqs: number[];
}

const BOOKKEEPING = new Set([
    'ai_system_id', 'version', 'created_by', 'created_at', 'updated_by', 'updated_at',
    'hits_7d', 'applies_within_seconds', 'enabled', 'warnings', 'checks', 'references',
]);

export interface PolicyWarning {
    path: string;
    warning: string;
}

function parseWarnings(body: Record<string, unknown>): PolicyWarning[] {
    return (getArray(body, 'warnings') ?? []).flatMap((w) => {
        const warning = getString(w, 'warning');
        return warning ? [{ path: getString(w, 'path') ?? '', warning }] : [];
    });
}

/** A warning in words; one this table does not hold is shown as sent. */
export function warningText(warning: string): string {
    if (warning === 'freshness_from_expires_only') {
        return 'No age limit applies and the delegate\'s catalogue does not require an as-of time, so freshness rests on the outcome\'s expiry alone, counted from receipt.';
    }
    const pointer = /^argument_not_in_schema:(.+)$/.exec(warning);
    if (pointer) return `No input schema is known for this action, so ${pointer[1]} could not be checked against it.`;
    return warning;
}

const PROBLEM_SENTENCES: Record<string, string> = {
    sum_action_mismatch: 'The summed event must be the action this policy applies to.',
    sum_sensitive: 'The summed argument is sensitive: a hashed value cannot be added.',
    max_invalid: 'Enter a total above 0 and up to 10^12.',
    sides_count: 'Name exactly two actions.',
    sides_same_action: 'The two actions must differ.',
    applies_to_not_allowed: 'This kind applies to its own actions: leave "applies to" out.',
    per_same_action: 'The enabling event must be another action.',
    fresh_until_not_timestamp: 'The fact must be a timestamp.',
    max_age_not_timestamp: 'The fact must be a timestamp.',
    max_age_invalid: 'Enter a whole number of seconds from 1 to 86400.',
    operator_invalid: 'This operator is produced by a consumed outcome; it cannot be authored.',
    warn_not_allowed: 'A consumed outcome is refused or held: warn is not offered.',
    self_consumption: 'A system cannot consume the outcome of its own delegation card.',
    dependency_not_shared_service: 'Pick a dependency on a shared service.',
    outcome_not_expected: 'The dependency does not declare this outcome as expected.',
    outcome_not_declared: 'The delegate\'s active catalogue does not declare this outcome.',
    record_kind_invalid: 'A record kind is 1 to 64 letters, digits, dots, underscores or hyphens.',
    pointer_invalid: 'Enter a JSON Pointer (for example /application_id), at most 256 characters.',
};

/** A save-time problem in words; a code this table does not hold is shown as sent. */
export function problemText(problem: string): string {
    const known = PROBLEM_SENTENCES[problem];
    if (known) return known;
    const basis = /^basis_not_required:(.+)$/.exec(problem);
    if (basis) return `The delegate's outcome does not require "${basis[1]}" in its basis, so it cannot be checked here.`;
    const argument = /^argument_not_in_schema:(.+)$/.exec(problem);
    if (argument) return `${argument[1]} is not a property of the tool's input schema.`;
    return problem;
}

function need(value: unknown, what: string): Record<string, unknown> {
    if (!isRecord(value)) throw new Error(`The Control Plane's answer for ${what} was not an object`);
    return value;
}

function numberOr(value: unknown, key: string, fallback: number): number {
    return getNumber(value, key) ?? fallback;
}

export function parseRunPolicy(value: unknown): RunPolicy {
    const body = need(value, 'a run policy');
    const id = getString(body, 'id');
    if (!id) throw new Error('A run policy came back without an id');
    const hits = getRecord(body, 'hits_7d');
    return {
        id,
        kind: getString(body, 'kind') ?? '',
        effect: getString(body, 'effect') ?? '',
        mode: getString(body, 'mode') ?? 'audit',
        enabled: getBoolean(body, 'enabled') ?? true,
        version: numberOr(body, 'version', 1),
        message: getString(body, 'message') ?? null,
        hits: {
            deny: numberOr(hits, 'deny', 0),
            approval_required: numberOr(hits, 'approval_required', 0),
            warn: numberOr(hits, 'warn', 0),
            audit: numberOr(hits, 'audit', 0),
        },
        warnings: parseWarnings(body),
        checks: parseRunPolicyChecks(body.checks),
        references: parseReferences(body.references),
        rule: Object.fromEntries(Object.entries(body).filter(([k, v]) => !BOOKKEEPING.has(k) && v !== null && v !== undefined)),
    };
}

export function parseRunPolicyList(value: unknown): RunPolicyList {
    const body = need(value, 'the run policies');
    return {
        policies: (getArray(body, 'policies') ?? []).map(parseRunPolicy),
        namedActions: (getArray(body, 'named_actions') ?? []).flatMap((n) => {
            const pattern = getString(n, 'pattern');
            return pattern ? [pattern] : [];
        }),
        maxPolicies: numberOr(body, 'max_policies', 50),
    };
}

function parseFact(value: unknown): FactDeclaration[] {
    const name = getString(value, 'name');
    const path = getString(value, 'path');
    const type = getString(value, 'type');
    if (!name || path === undefined || !type) return [];
    return [{ name, path, type, sensitive: getBoolean(value, 'sensitive') ?? false }];
}

export function parseFactExtractor(value: unknown): FactExtractor {
    const body = need(value, 'a fact extractor');
    const id = getString(body, 'id');
    const action = getString(body, 'action');
    if (!id || !action) throw new Error('A fact extractor came back without its id or action');
    return {
        id,
        action,
        phase: getString(body, 'phase') ?? 'response',
        facts: (getArray(body, 'facts') ?? []).flatMap(parseFact),
        version: numberOr(body, 'version', 1),
    };
}

export function parseFactExtractorList(value: unknown): FactExtractorList {
    const body = need(value, 'the fact extractors');
    return {
        extractors: (getArray(body, 'extractors') ?? []).map(parseFactExtractor),
        maxExtractors: numberOr(body, 'max_extractors', 32),
    };
}

export function parseExtractorTest(value: unknown): ExtractorTestResult {
    const body = need(value, 'the extractor test');
    return {
        facts: getRecord(body, 'facts') ?? null,
        absent: (getArray(body, 'absent') ?? []).flatMap((a) => {
            const name = getString(a, 'name');
            return name ? [{ name, why: getString(a, 'why') ?? '' }] : [];
        }),
        factsState: getString(body, 'facts_state') ?? 'none',
        sourceTrusted: getBoolean(body, 'source_trusted') ?? false,
    };
}

export function parseToolFactTrust(value: unknown): ToolFactTrust {
    const body = need(value, 'the tool trust');
    return {
        serverTrusted: getBoolean(body, 'trusted_fact_source') ?? false,
        overrides: (getArray(body, 'overrides') ?? []).flatMap((o) => {
            const toolName = getString(o, 'tool_name');
            const trusted = getBoolean(o, 'trusted');
            return toolName !== undefined && trusted !== undefined ? [{ toolName, trusted }] : [];
        }),
    };
}

function parseEvent(value: unknown): RunEvent[] {
    const seq = getNumber(value, 'seq');
    const action = getString(value, 'action');
    if (seq === undefined || !action) return [];
    return [
        {
            seq,
            action,
            decision: getString(value, 'decision') ?? '',
            phase: getString(value, 'phase') ?? '',
            provenance: getString(value, 'provenance') ?? '',
            durability: getString(value, 'durability') ?? '',
            facts: getRecord(value, 'facts') ?? null,
            factsState: getString(value, 'facts_state') ?? 'none',
            sourceTrusted: getBoolean(value, 'source_trusted') ?? null,
            finalReason: getString(value, 'final_reason') ?? null,
            pending: getBoolean(value, 'pending') ?? false,
            statusCode: getNumber(value, 'status_code') ?? null,
            success: getBoolean(value, 'success') ?? null,
            durationMs: getNumber(value, 'duration_ms') ?? null,
            occurredAt: getString(value, 'occurred_at') ?? null,
        },
    ];
}

export function parseRunEventsPage(value: unknown): RunEventsPage {
    const body = need(value, 'the run history');
    const history = getRecord(body, 'history');
    return {
        events: (getArray(body, 'events') ?? []).flatMap(parseEvent),
        nextAfterSeq: getNumber(body, 'next_after_seq') ?? null,
        history: {
            events: numberOr(history, 'events', 0),
            totalBytes: getNumber(history, 'total_bytes') ?? null,
            level: numberOr(history, 'level', 0),
            incomplete: getBoolean(history, 'incomplete') ?? false,
            maxEvents: numberOr(history, 'max_events', HISTORY_EVENT_LIMIT),
        },
    };
}

export function parseRunPolicyDecisions(value: unknown): RunPolicyDecision[] {
    return (getArray(need(value, 'the policy decisions'), 'decisions') ?? []).flatMap((d) => {
        const seq = getNumber(d, 'seq');
        const policyId = getString(d, 'policy_id');
        if (seq === undefined || !policyId) return [];
        return [
            {
                seq,
                policyId,
                policyVersion: numberOr(d, 'policy_version', 1),
                kind: getString(d, 'kind') ?? '',
                verdict: getString(d, 'verdict') ?? '',
                mode: getString(d, 'mode') ?? '',
                reason: getString(d, 'reason') ?? null,
                reliedOnSeqs: (getArray(d, 'relied_on_seqs') ?? []).filter((n): n is number => typeof n === 'number'),
            },
        ];
    });
}

// ---------------------------------------------------------------------------
// Problems, widening, history, timeouts
// ---------------------------------------------------------------------------

export interface PolicyProblem {
    path: string;
    problem: string;
}

/** The `problems[]` of a refusal (`run_policy_invalid`, `fact_extractor_invalid`), each at its field path. */
export function refusalProblems(error: unknown): PolicyProblem[] {
    const refusal = serverRefusal(error);
    if (!refusal) return [];
    return (getArray(refusal.context, 'problems') ?? []).flatMap((p) => {
        const path = getString(p, 'path');
        const problem = getString(p, 'problem');
        return problem ? [{ path: path ?? '', problem }] : [];
    });
}

const EFFECT_RANK: Record<string, number> = { deny: 3, approval_required: 2, warn: 1 };

function durationSeconds(value: unknown): number | null {
    if (typeof value !== 'string') return null;
    const m = /^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$/.exec(value);
    if (!m || (!m[1] && !m[2] && !m[3])) return null;
    return Number(m[1] ?? 0) * 3600 + Number(m[2] ?? 0) * 60 + Number(m[3] ?? 0);
}

/**
 * What a change to a stored policy loosens, in words, for the warning shown
 * before save. `before` is null for a new policy (nothing is widened).
 * The Control Plane's contract diff is the authority; this is the editor's
 * early read of the commonest widenings.
 */
export function wideningOf(before: RunPolicy | null, after: { rule: RunPolicyRule; enabled: boolean }): string[] {
    if (!before) return [];
    const found: string[] = [];
    if (before.enabled && !after.enabled) found.push('The policy is disabled.');
    if (before.mode === 'enforce' && after.rule.mode === 'audit') found.push('Enforce becomes audit: the verdict no longer takes effect.');
    const was = EFFECT_RANK[before.effect] ?? 0;
    const now = EFFECT_RANK[String(after.rule.effect)] ?? 0;
    if (now < was) found.push(`The effect is relaxed from ${before.effect} to ${String(after.rule.effect)}.`);
    const oldWithin = durationSeconds(before.rule.within);
    const newWithin = durationSeconds(after.rule.within);
    if (before.kind === 'requires' && oldWithin !== null && (newWithin === null || newWithin > oldWithin)) {
        found.push('The window of the required event is raised or removed.');
    }
    if (before.kind === 'forbids_after' && oldWithin !== null && newWithin !== null && newWithin < oldWithin) {
        found.push('The window of the forbidden event is shortened.');
    }
    if (before.kind === 'at_most' && typeof before.rule.n === 'number' && typeof after.rule.n === 'number' && after.rule.n > before.rule.n) {
        found.push(`The limit is raised from ${before.rule.n} to ${after.rule.n}.`);
    }
    if (before.kind === 'requires' && isRecord(before.rule.invalidated_by) && !isRecord(after.rule.invalidated_by)) {
        found.push('The invalidating event is removed.');
    }
    const conds = (rule: RunPolicyRule): number => {
        const event = getRecord(rule, 'event');
        const where = event?.where;
        return Array.isArray(where) ? where.length : isRecord(where) ? 1 : 0;
    };
    const pairs = (rule: RunPolicyRule): number => {
        const c = rule.correlate;
        return Array.isArray(c) ? c.length : isRecord(c) ? 1 : 0;
    };
    if (before.kind === 'requires' && (conds(after.rule) < conds(before.rule) || pairs(after.rule) < pairs(before.rule))) {
        found.push('A condition or correlation of the required event is removed.');
    }
    if ((before.kind === 'forbids_after' || before.kind === 'at_most') && (conds(after.rule) > conds(before.rule) || pairs(after.rule) > pairs(before.rule))) {
        found.push('A condition or correlation is added to the matching event, so fewer events match.');
    }
    const prov = (rule: RunPolicyRule): number => {
        const p = getRecord(rule, 'event')?.provenance;
        return Array.isArray(p) ? p.length : 1;
    };
    if (prov(after.rule) > prov(before.rule)) found.push('More provenance values are accepted.');
    found.push(...wideningOfCapped(before, after.rule));
    return found;
}

const asNumber = (v: unknown): number => (typeof v === 'string' || typeof v === 'number' ? Number(v) : Number.NaN);
const whereCount = (m: unknown): number => {
    const where = isRecord(m) ? m.where : undefined;
    return Array.isArray(where) ? where.length : isRecord(where) ? 1 : 0;
};
const pairCount = (rule: RunPolicyRule): number => (Array.isArray(rule.correlate) ? rule.correlate.length : isRecord(rule.correlate) ? 1 : 0);

/** The matchers of a rule, whichever member holds them. */
function matchersOf(rule: RunPolicyRule): Record<string, unknown>[] {
    const own = [rule.event, rule.per].filter(isRecord);
    return Array.isArray(rule.sides) ? [...own, ...rule.sides.filter(isRecord)] : own;
}

/** The widenings of the kinds the capped-kind release adds, and of freshness on any matcher. */
function wideningOfCapped(before: RunPolicy, after: RunPolicyRule): string[] {
    const found: string[] = [];
    const was = before.rule;
    const oldWithin = durationSeconds(was.within);
    const newWithin = durationSeconds(after.within);
    if (before.kind === 'sum_at_most') {
        if (asNumber(after.max) > asNumber(was.max)) found.push(`The total is raised from ${String(was.max)} to ${String(after.max)}.`);
        if (newWithin !== null && (oldWithin === null || newWithin < oldWithin)) found.push('The window is added or shortened, so fewer earlier amounts count.');
        if (getRecord(was, 'event')?.phase === 'request' && getRecord(after, 'event')?.phase === 'response') found.push('The sum counts completed steps instead of attempted ones.');
        if (was.sum !== after.sum) found.push('The summed argument is changed.');
        if (pairCount(after) > pairCount(was)) found.push('A correlation is added, so the total applies per key.');
    }
    if (before.kind === 'exclusive') {
        const key = (side: unknown) => `${getString(side, 'action') ?? ''}|${getString(side, 'phase') ?? ''}`;
        const oldSides = (Array.isArray(was.sides) ? was.sides : []).map(key);
        const newSides = (Array.isArray(after.sides) ? after.sides : []).map(key);
        if (oldSides.some((k) => !newSides.includes(k))) found.push('A side is removed or replaced.');
        const whereOf = (rule: RunPolicyRule) => (Array.isArray(rule.sides) ? rule.sides.reduce<number>((n, side) => n + whereCount(side), 0) : 0);
        if (whereOf(after) > whereOf(was)) found.push('A condition is added to a side, so fewer events match it.');
        if (pairCount(after) > pairCount(was)) found.push('A correlation is added, so the rule applies per key instead of run-wide.');
    }
    if (before.kind === 'once_per') {
        if (oldWithin !== null && (newWithin === null || newWithin > oldWithin)) found.push('The window of the enabling event is raised or removed.');
        if (whereCount(after.per) < whereCount(was.per)) found.push('A condition of the enabling event is removed.');
        if (getString(was.per, 'action') !== getString(after.per, 'action')) found.push('The enabling action is changed.');
    }
    if (before.kind === 'consumes') {
        const oldAge = asNumber(was.max_age_seconds);
        if (Number.isFinite(oldAge) && !(asNumber(after.max_age_seconds) <= oldAge)) found.push('The age limit is raised or removed.');
        const rulesetOf = (rule: RunPolicyRule) => getArray(rule.match, 'ruleset');
        const oldRuleset = rulesetOf(was);
        const newRuleset = rulesetOf(after);
        if (oldRuleset && !newRuleset) found.push('The ruleset restriction is removed.');
        else if (oldRuleset && newRuleset && newRuleset.some((r) => !oldRuleset.includes(r))) found.push('A ruleset pattern is added.');
        if (getString(getRecord(was.match, 'record'), 'version_arg') && !getString(getRecord(after.match, 'record'), 'version_arg')) found.push('The version check is removed.');
        const oldId = getString(was.outcome, 'id') ?? '';
        const newId = getString(after.outcome, 'id') ?? '';
        if (oldId.includes('.') && newId !== '' && !newId.includes('.') && newId === oldId.split('.')[0]) found.push('One variant of the outcome becomes every variant.');
        if (getString(was.outcome, 'dependency') !== getString(after.outcome, 'dependency')) found.push('The dependency is changed.');
    }
    const oldMatchers = matchersOf(was);
    const newMatchers = matchersOf(after);
    oldMatchers.forEach((m, i) => {
        const n = newMatchers[i];
        if (!n) return;
        if (isRecord(m.fresh_until) && !isRecord(n.fresh_until)) found.push('A freshness condition (fresh until) is removed.');
        if (isRecord(m.max_age) && !isRecord(n.max_age)) found.push('A freshness condition (no older than) is removed.');
        if (isRecord(m.max_age) && isRecord(n.max_age) && asNumber(n.max_age.seconds) > asNumber(m.max_age.seconds)) found.push('The age a matching event may have is raised.');
    });
    return found;
}

export type HistoryLevel = 'ok' | 'warning' | 'critical';

/** How full the run's history is, against the published event limit. */
export function historyStanding(h: RunHistoryState): { level: HistoryLevel; percent: number; sentence: string } {
    const percent = h.maxEvents > 0 ? Math.min(100, Math.floor((h.events / h.maxEvents) * 100)) : 0;
    if (h.incomplete) {
        return { level: 'critical', percent, sentence: "Rows of this run's history were lost; steps a run policy applies to are refused for this run." };
    }
    if (h.level >= 100 || percent >= 100) {
        return { level: 'critical', percent, sentence: 'This run reached the history limit; steps a run policy applies to are refused for this run.' };
    }
    if (h.level >= 80 || percent >= 80) {
        return { level: 'warning', percent, sentence: 'This run has used 80 % of the history limit.' };
    }
    return { level: 'ok', percent, sentence: '' };
}

/** A timeout in seconds as the operator reads it. */
export function secondsText(seconds: number): string {
    if (seconds % 3600 === 0) return `${seconds / 3600} h`;
    if (seconds % 60 === 0) return `${seconds / 60} min`;
    return `${seconds} s`;
}

/** The A2A pending timeout as typed (minutes); empty restores the default. Returns seconds, null, or a problem. */
export function a2aPendingFromMinutes(text: string): { seconds: number | null } | { problem: string } {
    const t = text.trim();
    if (t === '') return { seconds: null };
    const minutes = Number(t);
    const seconds = minutes * 60;
    if (!Number.isFinite(minutes) || !Number.isInteger(seconds) || seconds < A2A_PENDING_MIN_SECONDS || seconds > A2A_PENDING_MAX_SECONDS) {
        return { problem: 'Enter between 1 minute and 24 hours (1 to 1440 minutes).' };
    }
    return { seconds };
}

/** Whether an action pattern (glob: `*` any run, `?` one character but `/`) matches an action. */
export function globMatches(pattern: string, action: string): boolean {
    const re = pattern
        .split('')
        .map((c) => (c === '*' ? '.*' : c === '?' ? '[^/]' : c.replace(/[.+^${}()|[\]\\]/g, '\\$&')))
        .join('');
    return new RegExp(`^${re}$`, 's').test(action);
}

export const TRUST_SENTENCES = {
    mcp: 'A trusted server: run policies may rely on facts read from its results. Judged when the call runs; a call already decided keeps the trust it was judged with.',
    skill: 'A trusted skill: run policies may rely on facts read from what it outputs.',
    a2a: 'A trusted agent card: run policies may rely on facts read from the task result of the agent it routes to.',
} as const;

export const DURABLE_SENTENCE =
    'Steps of these actions are written to the database before they act: a dispatched step pays two synchronous commits, a refused or held one pays one.';

export interface GroupActions {
    /** `mcp:<server>/<tool>` for every tool of the system's MCP servers. */
    actions: string[];
    /** The top-level argument pointers of each tool's input schema, by action. */
    argPointers: Record<string, string[]>;
    /** The tools of each server (by server name) for the per-tool trust table. */
    toolsByServer: Record<string, string[]>;
}

/** The actions an AI System can take, read from its resource group's MCP servers and their capability snapshots. */
export function actionsOfGroup(group: unknown): GroupActions {
    const out: GroupActions = { actions: [], argPointers: {}, toolsByServer: {} };
    for (const config of getArray(group, 'server_configs') ?? []) {
        const server = getRecord(config, 'mcp_server');
        const name = getString(server, 'name') ?? getString(config, 'name');
        if (!name) continue;
        const tools = getArray(getRecord(server, 'capabilities'), 'tools') ?? [];
        for (const tool of tools) {
            const toolName = typeof tool === 'string' ? tool : getString(tool, 'name');
            if (!toolName) continue;
            const action = `mcp:${name}/${toolName}`;
            out.actions.push(action);
            (out.toolsByServer[name] ??= []).push(toolName);
            const schema = getRecord(tool, 'inputSchema') ?? getRecord(tool, 'input_schema');
            const props = getRecord(schema, 'properties');
            if (props) out.argPointers[action] = Object.keys(props).map((k) => `/${k.replace(/~/g, '~0').replace(/\//g, '~1')}`);
        }
    }
    out.actions.sort();
    return out;
}

// ---------------------------------------------------------------------------
// Reasons
// ---------------------------------------------------------------------------

/** A verdict's reason in words (the closed list of the gateway); one this table does not hold is shown as sent. */
const REASON_TEXT: Record<string, string> = {
    no_event: 'No earlier event of the run matched',
    outside_window: 'The matching event is older than the window',
    invalidated: 'A later event invalidated the matching one',
    condition_failed: 'The matching event did not meet its conditions',
    forbidden_event: 'A forbidden event is already in the run',
    limit_reached: 'The limit is reached',
    correlation_missing: 'The step has no value to correlate on',
    argument_missing: 'The step has no amount to add',
    argument_unreadable: 'The step\'s amount is not a number',
    argument_negative: 'The step\'s amount is negative',
    other_side_taken: 'The other action is already in the run',
    no_enabling_event: 'No enabling event is in the run',
    already_used: 'The enabling event is already used',
    no_outcome: 'No outcome of the delegate is recorded for it',
    record_mismatch: 'The delegate\'s outcomes are for other records',
    basis_nonconforming: 'The outcome\'s basis does not conform',
    version_mismatch: 'The outcome was for another version of the record',
    ruleset_not_accepted: 'The outcome used a ruleset the policy does not accept',
    expired: 'The outcome has expired or is too old',
    unrecorded_input: 'An input the condition reads was not recorded at the time',
    condition_error: 'The condition could not be evaluated, so the rule applied restrictively',
    condition_budget: 'The conditions of the run ran over their evaluation budget, so the rule applied restrictively',
    history_limit_reached: 'The run\'s history is full',
    history_incomplete: 'The run\'s history is incomplete',
    history_unavailable: 'The run\'s history could not be read',
};

export function reasonText(reason: string): string {
    return REASON_TEXT[reason] ?? reason;
}

/** The reasons of a consumed outcome: they carry a clause naming the delegate's outcome. */
export const CONSUME_REASONS: readonly string[] = ['no_outcome', 'record_mismatch', 'basis_nonconforming', 'version_mismatch', 'ruleset_not_accepted', 'expired'];

/**
 * A `delegate_reported` event in words: the outcome the delegate reported
 * (never a record id: the history holds a keyed hash of it), its record
 * kinds and versions, when its data is as of and when it expires. A
 * placeholder not yet completed is a delegation still in flight.
 */
export interface DelegateOutcome {
    pending: boolean;
    outcome: string | null;
    conformance: string | null;
    basis: string | null;
    records: string[];
    asOf: string | null;
    expires: string | null;
    ruleset: string | null;
    finalWithoutOutcome: boolean;
}

export function delegateOutcomeOf(event: RunEvent): DelegateOutcome {
    const facts = event.facts ?? {};
    const text = (key: string): string | null => {
        const v = facts[key];
        return typeof v === 'string' && v !== '' ? v : null;
    };
    const records = (getArray(facts, 'records') ?? []).flatMap((r) => {
        const kind = getString(r, 'kind');
        if (!kind) return [];
        const version = getString(r, 'version');
        return [version ? `${kind}@${version}` : kind];
    });
    const pending = event.pending;
    return {
        pending,
        outcome: text('outcome_id'),
        conformance: text('outcome_conformance'),
        basis: text('basis_conformance'),
        records,
        asOf: text('as_of'),
        expires: text('expires'),
        ruleset: text('ruleset'),
        finalWithoutOutcome: !pending && text('outcome_id') === null,
    };
}

/**
 * Why a verdict was given, in a sentence: the reason in words and, for a
 * consumed outcome, the clause the refusal carried, drawn from the events the
 * decision relied on (the history holds the delegate's facts, never a clear
 * record id). A pass has no reason; a reason this module does not know is shown
 * as sent.
 */
export function reasonClause(decision: Pick<RunPolicyDecision, 'kind' | 'reason' | 'reliedOnSeqs'>, events: readonly RunEvent[]): string | null {
    const reason = decision.reason;
    if (!reason) return null;
    if (decision.kind !== 'consumes' || !CONSUME_REASONS.includes(reason)) return reasonText(reason);
    const relied = events.filter((e) => decision.reliedOnSeqs.includes(e.seq));
    const latest = [...relied].sort((a, b) => b.seq - a.seq).map(delegateOutcomeOf)[0];
    switch (reason) {
        case 'no_outcome':
            return latest?.outcome
                ? `the latest outcome from the delegate for this record is ${latest.outcome}`
                : 'no outcome from the delegate is recorded in this run for this record yet';
        case 'record_mismatch':
            return 'the outcomes this run recorded from the delegate are for other records';
        case 'basis_nonconforming':
            return `the latest outcome for this record has basis ${latest?.basis ?? 'not judged'}`;
        case 'version_mismatch':
            return `the outcome was for ${latest?.records.join(', ') || 'another version'}; this call commits against another version`;
        case 'ruleset_not_accepted':
            return `the outcome used ruleset ${latest?.ruleset ?? 'none'}, which this policy does not accept`;
        default:
            return latest?.expires ? `the outcome expired at ${latest.expires}` : latest?.asOf ? `the outcome's data, as of ${latest.asOf}, is older than the policy allows` : 'the outcome has expired';
    }
}

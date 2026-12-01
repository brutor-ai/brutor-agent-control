/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The run policy editor's draft: the form's state, the rule it makes, and the
 * state a stored rule makes. The Control Plane validates the rule and names
 * each problem by path; this module only builds what the form offers and
 * refuses what cannot be a rule at all (a value that is not of its fact's
 * type).
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { buildConsume, consumeDraftOf, consumeOffered, EMPTY_CONSUME, type ConsumeDraft } from './consumeOutcomeDraft';
import type { FactExtractor, Operator, RunPolicy, RunPolicyRule } from './runPolicies';

export interface WhereRow {
    fact: string;
    op: Operator;
    /** As typed; `in` takes a comma-separated list. */
    value: string;
}

export interface CorrelateRow {
    source: 'event_fact' | 'event_input';
    /** The event's fact name, or the pointer of the recorded input. */
    key: string;
    /** The pointer into the step's arguments. */
    actionArg: string;
    sensitive: boolean;
}

export interface PolicyDraft {
    id: string;
    kind: string;
    appliesTo: string;
    eventAction: string;
    eventPhase: string;
    provenance: string;
    where: WhereRow[];
    correlate: CorrelateRow[];
    within: string;
    invalidated: { on: boolean; action: string; phase: string; condition: string };
    n: string;
    /** `sum_at_most`: the pointer of the summed argument and the total, as typed. */
    sum: string;
    max: string;
    /** `exclusive`: the second side (the first is the event's action and phase). */
    sideB: { action: string; phase: string; condition: string };
    /** Freshness of the matcher: a timestamp fact it is fresh until, and a fact it may be at most `maxAgeSeconds` old from. Empty = none. */
    freshUntil: string;
    maxAgeFact: string;
    maxAgeSeconds: string;
    /** `consumes`: the delegate outcome consumed. */
    consume: ConsumeDraft;
    /** The advanced conditions, as typed: of the rule, and of its event (the matcher it reads). Empty = none. */
    condition: string;
    matcherCondition: string;
    effect: string;
    mode: string;
    message: string;
    enabled: boolean;
}

export const EMPTY_DRAFT: PolicyDraft = {
    id: '',
    kind: 'requires',
    appliesTo: '',
    eventAction: '',
    eventPhase: 'response',
    provenance: '',
    where: [],
    correlate: [],
    within: '',
    invalidated: { on: false, action: '', phase: 'response', condition: '' },
    n: '1',
    sum: '',
    max: '',
    sideB: { action: '', phase: 'request', condition: '' },
    freshUntil: '',
    maxAgeFact: '',
    maxAgeSeconds: '',
    consume: EMPTY_CONSUME,
    condition: '',
    matcherCondition: '',
    effect: 'deny',
    mode: 'audit',
    message: '',
    enabled: true,
};

type Scalar = string | number | boolean;

/** A typed operand for a fact of `type`, or a problem. */
export function scalarOf(text: string, type: string | undefined): { value: Scalar } | { problem: string } {
    const t = text.trim();
    if (type === 'boolean') {
        if (t === 'true' || t === 'false') return { value: t === 'true' };
        return { problem: 'Enter true or false.' };
    }
    if (type === 'integer') {
        return /^-?\d+$/.test(t) ? { value: Number(t) } : { problem: 'Enter a whole number.' };
    }
    if (type === 'number') {
        return t !== '' && Number.isFinite(Number(t)) ? { value: Number(t) } : { problem: 'Enter a number.' };
    }
    return t === '' ? { problem: 'Enter a value.' } : { value: text };
}

/** The extractor declaring facts for `(action, phase)`, if any. */
export function extractorFor(extractors: readonly FactExtractor[], action: string, phase: string): FactExtractor | undefined {
    return extractors.find((e) => e.action === action && e.phase === phase);
}

export interface BuiltRule {
    rule: RunPolicyRule;
    /** Problems the form can state itself, by field path. */
    problems: { path: string; problem: string }[];
}

/** The member holding the matcher a kind reads its events from. */
export function matcherKeyOf(kind: string): 'event' | 'per' | null {
    if (kind === 'once_per') return 'per';
    return kind === 'exclusive' || kind === 'consumes' ? null : 'event';
}

/** `{condition}` for a condition that holds more than blanks, else nothing; the text is sent as typed. */
function conditionMember(text: string): { condition?: string } {
    return text.trim() ? { condition: text } : {};
}

const DECIMAL = /^\d{1,13}(\.\d{1,18})?$/;

export function buildRule(draft: PolicyDraft, extractors: readonly FactExtractor[]): BuiltRule {
    if (draft.kind === 'consumes') return buildConsumesRule(draft);
    const problems: { path: string; problem: string }[] = [];
    const key = matcherKeyOf(draft.kind) ?? 'event';
    // A summed event is the action the policy applies to.
    const eventAction = draft.kind === 'sum_at_most' ? draft.appliesTo : draft.eventAction;
    const facts = extractorFor(extractors, eventAction, draft.eventPhase)?.facts ?? [];
    const event: Record<string, unknown> = { action: eventAction, phase: draft.eventPhase };
    const provenance = draft.provenance.split(',').map((s) => s.trim()).filter(Boolean);
    if (provenance.length > 0) event.provenance = provenance;
    const where = draft.where.map((row, i) => {
        const type = facts.find((f) => f.name === row.fact)?.type;
        const at = draft.kind === 'exclusive' ? `/sides/0/where/${i}` : `/${key}/where/${i}`;
        if (row.op === 'in') {
            const items = row.value.split(',').map((s) => scalarOf(s, type));
            const bad = items.find((x) => 'problem' in x);
            if (bad && 'problem' in bad) problems.push({ path: `${at}/in`, problem: bad.problem });
            return { fact: row.fact, in: items.flatMap((x) => ('value' in x ? [x.value] : [])) };
        }
        if (row.op === 'glob') return { fact: row.fact, glob: row.value };
        const one = scalarOf(row.value, type);
        if ('problem' in one) problems.push({ path: `${at}/${row.op}`, problem: one.problem });
        return { fact: row.fact, [row.op]: 'value' in one ? one.value : row.value };
    });
    if (where.length > 0) event.where = where.length === 1 ? where[0] : where;
    if (draft.matcherCondition.trim()) event.condition = draft.matcherCondition;
    if (draft.kind !== 'exclusive') {
        if (draft.freshUntil) event.fresh_until = { fact: draft.freshUntil };
        if (draft.maxAgeFact) {
            const seconds = Number(draft.maxAgeSeconds);
            if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86_400) {
                problems.push({ path: `/${key}/max_age/seconds`, problem: 'Enter a whole number of seconds from 1 to 86400.' });
            }
            event.max_age = { from_fact: draft.maxAgeFact, seconds: Number.isInteger(seconds) ? seconds : draft.maxAgeSeconds };
        }
    }
    const rule: RunPolicyRule = { id: draft.id, kind: draft.kind };
    if (draft.kind === 'exclusive') {
        rule.sides = [event, { action: draft.sideB.action, phase: draft.sideB.phase, ...conditionMember(draft.sideB.condition) }];
    } else {
        rule.applies_to = { action: draft.appliesTo };
        rule[key] = event;
    }
    if (draft.condition.trim()) rule.condition = draft.condition;
    rule.effect = draft.effect;
    rule.mode = draft.mode;
    const pairs = draft.correlate.map((c) => {
        const pair: Record<string, unknown> = { [c.source]: c.key, action_arg: c.actionArg };
        if (c.sensitive) pair.sensitive = true;
        return pair;
    });
    if (pairs.length > 0) rule.correlate = pairs.length === 1 ? pairs[0] : pairs;
    if (draft.within.trim() && draft.kind !== 'exclusive') rule.within = draft.within.trim();
    if (draft.kind === 'requires' && draft.invalidated.on) {
        rule.invalidated_by = { action: draft.invalidated.action, phase: draft.invalidated.phase, ...conditionMember(draft.invalidated.condition) };
    }
    if (draft.kind === 'at_most') {
        const n = Number(draft.n);
        if (!Number.isInteger(n)) problems.push({ path: '/n', problem: 'Enter a whole number.' });
        rule.n = Number.isInteger(n) ? n : draft.n;
    }
    if (draft.kind === 'sum_at_most') {
        rule.sum = draft.sum.trim();
        const max = draft.max.trim();
        if (!DECIMAL.test(max) || Number(max) <= 0) problems.push({ path: '/max', problem: 'Enter a total above 0, as a decimal number.' });
        rule.max = max;
    }
    if (draft.message.trim()) rule.message = draft.message.trim();
    return { rule, problems };
}

function buildConsumesRule(draft: PolicyDraft): BuiltRule {
    const built = buildConsume(draft.consume);
    const rule: RunPolicyRule = {
        id: draft.id,
        kind: 'consumes',
        applies_to: { action: draft.appliesTo },
        ...built.fragment,
        effect: draft.effect,
        mode: draft.mode,
        ...conditionMember(draft.condition),
    };
    if (draft.message.trim()) rule.message = draft.message.trim();
    return { rule, problems: built.problems };
}

const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : isRecord(v) ? [v] : []);

/** The members a kind's form offers, beyond the ones every kind has. */
const OFFERED: Record<string, readonly string[]> = {
    requires: ['event', 'correlate', 'within', 'invalidated_by'],
    forbids_after: ['event', 'correlate', 'within'],
    at_most: ['event', 'n', 'correlate', 'within'],
    sum_at_most: ['event', 'sum', 'max', 'correlate', 'within'],
    exclusive: ['sides', 'correlate'],
    once_per: ['per', 'correlate', 'within'],
    consumes: ['outcome', 'match', 'max_age_seconds'],
};
const COMMON = ['id', 'kind', 'applies_to', 'effect', 'mode', 'message', 'condition'];

function whereRows(matcher: Record<string, unknown>): WhereRow[] | null {
    const rows: WhereRow[] = [];
    for (const w of list(matcher.where)) {
        const fact = getString(w, 'fact');
        const op = OPS.find((o) => isRecord(w) && o in w);
        if (!fact || !op || !isRecord(w)) return null;
        const operand = w[op];
        rows.push({ fact, op, value: Array.isArray(operand) ? operand.join(', ') : String(operand) });
    }
    return rows;
}

/** The form's state for a stored policy; null when it holds a member the form does not offer (edit it as JSON). */
export function draftOf(policy: RunPolicy): PolicyDraft | null {
    const rule = policy.rule;
    const offered = OFFERED[policy.kind];
    if (!offered) return null;
    const allowed = new Set([...COMMON, ...offered]);
    if (Object.keys(rule).some((k) => !allowed.has(k))) return null;
    const base: PolicyDraft = {
        ...EMPTY_DRAFT,
        id: policy.id,
        kind: policy.kind,
        appliesTo: getString(getRecord(rule, 'applies_to'), 'action') ?? '',
        effect: policy.effect,
        mode: policy.mode,
        message: policy.message ?? '',
        condition: getString(rule, 'condition') ?? '',
        enabled: policy.enabled,
    };
    if (policy.kind === 'consumes') {
        if (!consumeOffered(rule)) return null;
        const consume = consumeDraftOf(rule);
        return consume ? { ...base, consume } : null;
    }
    let matcher: Record<string, unknown> | undefined;
    let sideB = base.sideB;
    if (policy.kind === 'exclusive') {
        const sides = getArray(rule, 'sides');
        if (!sides || sides.length !== 2 || !isRecord(sides[0]) || !isRecord(sides[1])) return null;
        matcher = sides[0];
        if (Object.keys(sides[1]).some((k) => k !== 'action' && k !== 'phase' && k !== 'condition')) return null;
        sideB = { action: getString(sides[1], 'action') ?? '', phase: getString(sides[1], 'phase') ?? 'request', condition: getString(sides[1], 'condition') ?? '' };
    } else {
        matcher = getRecord(rule, matcherKeyOf(policy.kind) ?? 'event');
    }
    if (!matcher) return null;
    const matcherMembers = new Set(['action', 'phase', 'provenance', 'where', 'fresh_until', 'max_age', 'condition']);
    if (Object.keys(matcher).some((k) => !matcherMembers.has(k))) return null;
    if (policy.kind === 'exclusive' && (matcher.fresh_until || matcher.max_age)) return null;
    const where = whereRows(matcher);
    if (!where) return null;
    const correlate: CorrelateRow[] = [];
    for (const c of list(rule.correlate)) {
        const source = isRecord(c) && 'event_fact' in c ? 'event_fact' : 'event_input';
        const key = getString(c, source);
        const actionArg = getString(c, 'action_arg');
        if (key === undefined || actionArg === undefined) return null;
        correlate.push({ source, key, actionArg, sensitive: getBoolean(c, 'sensitive') ?? false });
    }
    const inv = getRecord(rule, 'invalidated_by');
    const prov = getArray(matcher, 'provenance');
    const age = getRecord(matcher, 'max_age');
    const rawMax = rule.max;
    return {
        ...base,
        eventAction: getString(matcher, 'action') ?? '',
        eventPhase: getString(matcher, 'phase') ?? 'response',
        provenance: prov ? prov.join(', ') : '',
        where,
        correlate,
        within: getString(rule, 'within') ?? '',
        invalidated: { on: !!inv, action: getString(inv, 'action') ?? '', phase: getString(inv, 'phase') ?? 'response', condition: getString(inv, 'condition') ?? '' },
        matcherCondition: getString(matcher, 'condition') ?? '',
        n: String(getNumber(rule, 'n') ?? 1),
        sum: getString(rule, 'sum') ?? '',
        max: typeof rawMax === 'string' || typeof rawMax === 'number' ? String(rawMax) : '',
        sideB,
        freshUntil: getString(getRecord(matcher, 'fresh_until'), 'fact') ?? '',
        maxAgeFact: getString(age, 'from_fact') ?? '',
        maxAgeSeconds: age ? String(getNumber(age, 'seconds') ?? '') : '',
    };
}

const OPS: Operator[] = ['eq', 'ne', 'in', 'glob'];

/** The action of a `model:` pattern may only be refused or warned; a consumed outcome is refused or held, never only warned. */
export function effectsFor(appliesTo: string, kind = ''): string[] {
    if (kind === 'consumes') return appliesTo.startsWith('model:') ? ['deny'] : ['deny', 'approval_required'];
    return appliesTo.startsWith('model:') ? ['deny', 'warn'] : ['deny', 'approval_required', 'warn'];
}

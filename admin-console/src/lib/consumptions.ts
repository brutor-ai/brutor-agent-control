/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Commits that relied on a delegate's verdict": the assurance report's
 * `consumptions` section, and the age of the delegate's data a commit relied
 * on, which the composition view shows on each shared-service edge. Pure, so
 * the report panel, the printed report and the composition view say the same
 * thing and the tests pin it.
 *
 * Counts and ages only: the report holds no record id, clear or hashed, and
 * Brutor checks what the delegate reported (record, version, ruleset, age);
 * the system of record keeps its own version check.
 */

import { getArray, getNumber, getRecord, getString, isRecord } from './narrow';
import { reasonText, secondsText } from './runPolicies';

export const CONSUMPTIONS_TITLE = "Commits that relied on a delegate's verdict";
export const CONSUMPTIONS_STATEMENT =
    'Brutor checks the record, version, ruleset and age the delegate reported; the system of record keeps its own version check.';

/** The age of the delegate's data: a count of samples and nearest-rank percentiles (null without a sample). */
export interface AgeFigures {
    count: number;
    p50: number | null;
    p95: number | null;
}

export interface ConsumptionEntry {
    policyId: string;
    action: string | null;
    dependencyId: string | null;
    outcomeId: string | null;
    mode: string | null;
    effect: string | null;
    consumed: number;
    refusedByReason: Record<string, number>;
    heldByReason: Record<string, number>;
    auditWouldRefuseByReason: Record<string, number>;
    consumedAge: AgeFigures;
}

function counts(value: unknown, key: string): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [reason, n] of Object.entries(getRecord(value, key) ?? {})) {
        if (typeof n === 'number' && Number.isInteger(n) && n >= 0) out[reason] = n;
    }
    return out;
}

/** Age figures read from `value`; null when it holds none (an absent member is not "no commit relied on it"). */
export function readAgeFigures(value: unknown): AgeFigures | null {
    if (!isRecord(value)) return null;
    const count = getNumber(value, 'count');
    if (count === undefined || !Number.isInteger(count) || count < 0) return null;
    return { count, p50: getNumber(value, 'p50') ?? null, p95: getNumber(value, 'p95') ?? null };
}

/** The entries of a report's `consumptions`, or null when the report has none (a system without a consumes policy, or a report before the section). */
export function readConsumptions(report: unknown): ConsumptionEntry[] | null {
    const list = getArray(report, 'consumptions');
    if (!list) return null;
    const entries = list.flatMap((e): ConsumptionEntry[] => {
        const policyId = getString(e, 'policy_id');
        const consumed = getNumber(e, 'consumed');
        if (!policyId || consumed === undefined) return [];
        return [
            {
                policyId,
                action: getString(e, 'action') ?? null,
                dependencyId: getString(e, 'dependency_id') ?? null,
                outcomeId: getString(e, 'outcome_id') ?? null,
                mode: getString(e, 'mode') ?? null,
                effect: getString(e, 'effect') ?? null,
                consumed,
                refusedByReason: counts(e, 'refused_by_reason'),
                heldByReason: counts(e, 'held_by_reason'),
                auditWouldRefuseByReason: counts(e, 'audit_would_refuse_by_reason'),
                consumedAge: readAgeFigures(getRecord(e, 'consumed_age_seconds')) ?? { count: 0, p50: null, p95: null },
            },
        ];
    });
    return entries.length > 0 ? entries : null;
}

/** "median 2 min, 95th percentile 14 min (12 commits)", or null without a sample. */
export function ageFiguresText(age: AgeFigures, unit: string): string | null {
    if (age.count === 0 || age.p50 === null) return null;
    const n = `${age.count.toLocaleString()} ${age.count === 1 ? unit : `${unit}s`}`;
    const p95 = age.p95 === null ? '' : `, 95th percentile ${secondsText(age.p95)}`;
    return `median ${secondsText(age.p50)}${p95} (${n})`;
}

/** The reasons of one bucket, "expired 3, version mismatch 1", most first; null when empty. */
export function reasonCountsText(byReason: Record<string, number>): string | null {
    const parts = Object.entries(byReason)
        .filter(([, n]) => n > 0)
        .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
        .map(([reason, n]) => `${reasonText(reason).toLowerCase()} ${n.toLocaleString()}`);
    return parts.length > 0 ? parts.join(', ') : null;
}

const total = (byReason: Record<string, number>): number => Object.values(byReason).reduce((a, b) => a + b, 0);

/**
 * One policy's period in words: the commits that passed on the delegate's
 * outcome, what was refused and held (enforce) and what audit would have
 * refused, and the age of the data at the commit.
 */
export function consumptionLines(e: ConsumptionEntry): string[] {
    const lines = [`${e.consumed.toLocaleString()} ${e.consumed === 1 ? 'commit' : 'commits'} relied on the delegate's outcome.`];
    const refused = reasonCountsText(e.refusedByReason);
    if (refused) lines.push(`Refused: ${total(e.refusedByReason).toLocaleString()} (${refused}).`);
    const held = reasonCountsText(e.heldByReason);
    if (held) lines.push(`Held for approval: ${total(e.heldByReason).toLocaleString()} (${held}).`);
    const audit = reasonCountsText(e.auditWouldRefuseByReason);
    if (audit) lines.push(`In audit mode the policy would have refused or held ${total(e.auditWouldRefuseByReason).toLocaleString()} (${audit}).`);
    const age = ageFiguresText(e.consumedAge, 'commit');
    lines.push(age ? `The delegate's data was ${age} old when a commit relied on it.` : 'No commit relied on the delegate\'s data in the period.');
    return lines;
}

/** The age of the delegate's data when this system's commits relied on it, from a composition dependency's `outcome_basis`; null when none did. */
export function edgeConsumedAgeText(dependency: unknown): string | null {
    const age = readAgeFigures(getRecord(getRecord(dependency, 'outcome_basis'), 'consumed_age_seconds'));
    return age ? ageFiguresText(age, 'commit') : null;
}

/** The age of the delegate's data when this system received it, from the same `outcome_basis`; null without a sample. */
export function edgeRecordedAgeText(dependency: unknown): string | null {
    const age = readAgeFigures(getRecord(getRecord(dependency, 'outcome_basis'), 'recorded_age_seconds'));
    return age ? ageFiguresText(age, 'outcome') : null;
}

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What raising a resource group to high risk does to an AI System already
 * in production: its effective credential floor rises to workload with
 * proof of possession at once (the gateway refuses lower traffic from the
 * next cache invalidation). The change is applied, never refused; the
 * Control Plane's answer to the update (and to its dry run) names, for every
 * AI System whose floor rises, the credentials refused from then on
 * (`identity_floor_change`), so the operator sees the consequence before it
 * and can bind the agents to proof of possession.
 */

import { getArray, getNumber, getString, isRecord } from './narrow';
import { ASSURANCE_LEVELS, type AssuranceLevel } from './identityPolicy';
import { highRiskClassification, type ComplianceFrameworks } from './aiAssetTypes';

export interface RefusedCredential {
    credential_ref: string | null;
    kind: string | null;
    assurance: AssuranceLevel | null;
    calls: number;
    last_seen: string | null;
}

export interface IdentityFloorChange {
    ai_system_id: string;
    min_assurance_before: AssuranceLevel | null;
    min_assurance_after: AssuranceLevel | null;
    credentials_refused_from_now: RefusedCredential[];
    total: number;
}

const level = (value: unknown): AssuranceLevel | null =>
    typeof value === 'string' && (ASSURANCE_LEVELS as readonly string[]).includes(value) ? (value as AssuranceLevel) : null;

function changeOf(entry: unknown): IdentityFloorChange | null {
    const id = getString(entry, 'ai_system_id');
    if (!isRecord(entry) || !id) return null;
    const rows = (getArray(entry, 'credentials_refused_from_now') ?? []).map(
        (row): RefusedCredential => ({
            credential_ref: getString(row, 'credential_ref') ?? null,
            kind: getString(row, 'kind') ?? null,
            assurance: level(isRecord(row) ? row.assurance : undefined),
            calls: getNumber(row, 'calls') ?? 0,
            last_seen: getString(row, 'last_seen') ?? null,
        }),
    );
    return {
        ai_system_id: id,
        min_assurance_before: level(entry.min_assurance_before),
        min_assurance_after: level(entry.min_assurance_after),
        credentials_refused_from_now: rows,
        total: getNumber(entry, 'total') ?? rows.length,
    };
}

/**
 * Every AI System whose floor an update (or its dry run) raises, in the
 * Control Plane's order (the system of the written group first; a high-risk
 * parent raises every production system nested below it); empty when no
 * floor rose. Throws when the answer carries no such list or an entry cannot
 * be read: a preview that cannot be read is not taken to say nothing rises.
 */
export function identityFloorChangesOf(answer: unknown): IdentityFloorChange[] {
    const list = getArray(answer, 'identity_floor_change');
    if (!list) throw new Error('The floor change of this update could not be read.');
    const changes = list.map(changeOf);
    if (changes.some((c) => c === null)) throw new Error('A floor change of this update could not be read.');
    return changes as IdentityFloorChange[];
}

/** Whether changing a group's EU AI Act tier from `before` to `after` makes it high risk (the shared rule). */
export function becomesHighRisk(before: string | null, after: string | null, frameworks: ComplianceFrameworks | null): boolean {
    return highRiskClassification(after, frameworks) !== null && highRiskClassification(before, frameworks) === null;
}

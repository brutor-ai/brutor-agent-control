/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How the live gateway replicas answered an action the System console sent
 * them: a counter reset, a cooldown release, a Redis connection recycle.
 *
 * Every live replica must carry such an action out. The Control Plane
 * counts the replicas, sends the action, and collects their answers until
 * each answered or the deadline passed; the answer says how many applied
 * it, which did not answer in time and which answered without applying it.
 * "I clicked reset" and "every replica reset" are different claims, and the
 * console states which one holds.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';

/** `applied`: every live replica; `partial`: some; `not_applied`: none, or no replica is live. */
export type AcknowledgementOutcome = 'applied' | 'partial' | 'not_applied';

const OUTCOMES: readonly AcknowledgementOutcome[] = ['applied', 'partial', 'not_applied'];

const isOutcome = (value: unknown): value is AcknowledgementOutcome =>
    typeof value === 'string' && (OUTCOMES as readonly string[]).includes(value);

/** One replica's part. */
export interface ReplicaAnswer {
    instanceId: string;
    answered: boolean;
    applied: boolean;
    /** What it did on the shared counters: `applied`, `already_applied`, `unreachable`. */
    shared: string | null;
    /** Why it did not carry the action out. */
    error: string | null;
}

export interface ReplicaAcknowledgement {
    correlationId: string;
    outcome: AcknowledgementOutcome;
    /** Live replicas. */
    replicas: number;
    acknowledged: number;
    applied: number;
    /** Live replicas that did not answer before the deadline. */
    missing: string[];
    /** Replicas that answered without carrying the action out. */
    failed: string[];
    deadlineMs: number;
    answers: ReplicaAnswer[];
}

/** The answer to a counter reset or a cooldown release. */
export interface AcknowledgedAction {
    status: AcknowledgementOutcome;
    acknowledgement: ReplicaAcknowledgement;
}

function unreadable(what: string): Error {
    return new Error(`The Control Plane's answer about ${what} could not be read.`);
}

const strings = (value: unknown, key: string): string[] =>
    (getArray(value, key) ?? []).filter((item): item is string => typeof item === 'string');

/** An acknowledgement document; throws when it does not have its shape. */
export function parseReplicaAcknowledgement(value: unknown, what = 'the gateway instances'): ReplicaAcknowledgement {
    const correlationId = getString(value, 'correlation_id');
    const outcome = isRecord(value) ? value.outcome : undefined;
    const replicas = getNumber(value, 'replicas');
    const acknowledged = getNumber(value, 'acknowledged');
    const applied = getNumber(value, 'applied');
    if (correlationId === undefined || !isOutcome(outcome) || replicas === undefined || acknowledged === undefined || applied === undefined) {
        throw unreadable(what);
    }
    return {
        correlationId,
        outcome,
        replicas,
        acknowledged,
        applied,
        missing: strings(value, 'missing'),
        failed: strings(value, 'failed'),
        deadlineMs: getNumber(value, 'deadline_ms') ?? 0,
        answers: (getArray(value, 'replica_answers') ?? []).flatMap((row): ReplicaAnswer[] => {
            const instanceId = getString(row, 'instance_id');
            if (instanceId === undefined) return [];
            return [
                {
                    instanceId,
                    answered: getBoolean(row, 'answered') ?? false,
                    applied: getBoolean(row, 'applied') ?? false,
                    shared: getString(getRecord(row, 'shared'), 'outcome') ?? null,
                    error: getString(row, 'error') ?? null,
                },
            ];
        }),
    };
}

/** The answer to a reset or a release; throws when it does not have its shape. */
export function parseAcknowledgedAction(value: unknown, what: string): AcknowledgedAction {
    const status = isRecord(value) ? value.status : undefined;
    if (!isOutcome(status)) throw unreadable(what);
    return { status, acknowledgement: parseReplicaAcknowledgement(getRecord(value, 'acknowledgement'), what) };
}

const replicaWord = (n: number): string => (n === 1 ? 'instance' : 'instances');

/** What happened, in one sentence: "2 of 3 gateway instances applied it." */
export function acknowledgementSentence(ack: ReplicaAcknowledgement): string {
    if (ack.replicas === 0) return 'No gateway instance is live, so nothing was applied.';
    if (ack.outcome === 'applied') {
        return ack.replicas === 1 ? 'The one live gateway instance applied it.' : `All ${ack.replicas} live gateway instances applied it.`;
    }
    if (ack.outcome === 'not_applied') return `None of the ${ack.replicas} live gateway ${replicaWord(ack.replicas)} applied it.`;
    return `${ack.applied} of ${ack.replicas} live gateway ${replicaWord(ack.replicas)} applied it; the others did not.`;
}

/** Why a replica did not apply it, in words. */
export function replicaShortfall(ack: ReplicaAcknowledgement): string[] {
    const byId = new Map(ack.answers.map((answer) => [answer.instanceId, answer]));
    const late = ack.missing.map((id) => `${id}: did not answer within ${Math.round(ack.deadlineMs / 100) / 10} s`);
    const refused = ack.failed.map((id) => {
        const answer = byId.get(id);
        if (answer?.error) return `${id}: answered without applying it (${answer.error})`;
        if (answer?.shared === 'unreachable') return `${id}: answered without applying it (Redis could not be reached)`;
        return `${id}: answered without applying it`;
    });
    return [...late, ...refused];
}

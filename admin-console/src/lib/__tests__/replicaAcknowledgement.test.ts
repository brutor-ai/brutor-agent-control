/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How the gateway instances answered an action, read and said in words: how
 * many applied it, and which did not and why.
 */

import { describe, expect, it } from 'vitest';

import {
    acknowledgementSentence,
    parseAcknowledgedAction,
    parseReplicaAcknowledgement,
    replicaShortfall,
} from '../replicaAcknowledgement';

const PARTIAL = {
    correlation_id: 'c-1',
    outcome: 'partial',
    replicas: 3,
    acknowledged: 2,
    applied: 1,
    missing: ['core-b'],
    failed: ['core-c'],
    deadline_ms: 5000,
    replica_answers: [
        { instance_id: 'core-a', answered: true, applied: true, shared: { outcome: 'applied', removed: 4 }, local_removed: 2, recycle: null, error: null },
        { instance_id: 'core-b', answered: false, applied: false, shared: null, local_removed: null, recycle: null, error: null },
        { instance_id: 'core-c', answered: true, applied: false, shared: { outcome: 'unreachable' }, local_removed: null, recycle: null, error: 'redis timeout' },
    ],
};

describe('replica acknowledgements', () => {
    it('reads the answer of a reset', () => {
        const read = parseAcknowledgedAction({ status: 'partial', acknowledgement: PARTIAL }, 'the counter reset');
        expect(read.status).toBe('partial');
        expect(read.acknowledgement).toMatchObject({ correlationId: 'c-1', replicas: 3, acknowledged: 2, applied: 1, missing: ['core-b'], failed: ['core-c'] });
        expect(read.acknowledgement.answers[2]).toEqual({ instanceId: 'core-c', answered: true, applied: false, shared: 'unreachable', error: 'redis timeout' });
    });

    it('refuses an answer it cannot read', () => {
        expect(() => parseAcknowledgedAction({ status: 'done' }, 'the counter reset')).toThrow(
            "The Control Plane's answer about the counter reset could not be read.",
        );
        expect(() => parseAcknowledgedAction({ status: 'applied', acknowledgement: { outcome: 'applied' } }, 'the counter reset')).toThrow();
    });

    it('says how many replicas applied it', () => {
        const ack = (over: object) => parseReplicaAcknowledgement({ ...PARTIAL, ...over });
        expect(acknowledgementSentence(ack({ outcome: 'applied', replicas: 3, applied: 3, acknowledged: 3, missing: [], failed: [] }))).toBe(
            'All 3 live gateway instances applied it.',
        );
        expect(acknowledgementSentence(ack({ outcome: 'applied', replicas: 1, applied: 1 }))).toBe('The one live gateway instance applied it.');
        expect(acknowledgementSentence(ack({}))).toBe('1 of 3 live gateway instances applied it; the others did not.');
        expect(acknowledgementSentence(ack({ outcome: 'not_applied', applied: 0 }))).toBe('None of the 3 live gateway instances applied it.');
        expect(acknowledgementSentence(ack({ outcome: 'not_applied', replicas: 0, applied: 0, acknowledged: 0 }))).toBe(
            'No gateway instance is live, so nothing was applied.',
        );
    });

    it('names the replicas that did not apply it, and why', () => {
        expect(replicaShortfall(parseReplicaAcknowledgement(PARTIAL))).toEqual([
            'core-b: did not answer within 5 s',
            'core-c: answered without applying it (redis timeout)',
        ]);
    });
});

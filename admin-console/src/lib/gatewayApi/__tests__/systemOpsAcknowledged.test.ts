/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The System console's actions every gateway replica carries out: the
 * answer is read, the replicas' acknowledgement with it, and a malformed
 * one is refused.
 */

import { describe, expect, it, vi } from 'vitest';

import { SystemOpsApi } from '../systemOps';

function client(response: unknown) {
    const c = Object.create(SystemOpsApi.prototype) as SystemOpsApi;
    const request = vi.fn().mockResolvedValue(response);
    (c as unknown as { request: typeof request }).request = request;
    return { c, request };
}

const ACK = {
    correlation_id: 'c-1', outcome: 'applied', replicas: 2, acknowledged: 2, applied: 2,
    missing: [], failed: [], deadline_ms: 5000,
    replica_answers: [{ instance_id: 'core-a', answered: true, applied: true, shared: { outcome: 'applied', removed: 3 }, local_removed: 1, recycle: null, error: null }],
};

describe('acknowledged System actions', () => {
    it('reads the replicas\' answer to a reset', async () => {
        const { c, request } = client({ status: 'applied', acknowledgement: ACK });
        const read = await c.resetSystemCounter({ scope: 'group', id: 'g1', limit_types: ['llm_request_rate'] });
        expect(request).toHaveBeenCalledWith('/v1/admin/system/counters/reset', expect.objectContaining({ method: 'POST' }));
        expect(read.status).toBe('applied');
        expect(read.acknowledgement.answers[0]).toMatchObject({ instanceId: 'core-a', shared: 'applied' });
    });

    it('reads the replicas\' answer to a release', async () => {
        const read = await client({ status: 'not_applied', acknowledgement: { ...ACK, outcome: 'not_applied', applied: 0, replicas: 0, acknowledged: 0 } }).c.releaseSystemCooldown({
            scope: 'tenant',
            id: 'default',
        });
        expect(read.acknowledgement.replicas).toBe(0);
    });

    it('refuses an answer without its acknowledgement', async () => {
        await expect(client({ status: 'queued' }).c.resetSystemCounter({ scope: 'tenant', id: 'default' })).rejects.toThrow(
            "The Control Plane's answer about the counter reset could not be read.",
        );
    });

    it('reads a Redis recycle with the replicas\' answer, and a Postgres one without', async () => {
        const redis = await client({ kind: 'redis', status: 'applied', detail: '2 of 2 gateway replicas reopened their Redis connection.', acknowledgement: ACK }).c.recycleSystemPool({ kind: 'redis' });
        expect(redis.acknowledgement?.applied).toBe(2);
        expect(redis.detail).toContain('2 of 2');
        const postgres = await client({ kind: 'postgres', status: 'recycled', detail: 'disposed' }).c.recycleSystemPool({ kind: 'postgres' });
        expect(postgres).toEqual({ kind: 'postgres', status: 'recycled', detail: 'disposed', acknowledgement: null });
    });
});

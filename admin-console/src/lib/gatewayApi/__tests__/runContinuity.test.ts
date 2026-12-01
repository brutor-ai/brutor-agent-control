/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The client's run continuity calls: the request each makes, the body it
 * sends, and that each answer is read (a malformed one is refused, not
 * passed on).
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { LifecycleApi } from '../lifecycle';
import { ResourceGroupsApi } from '../resourceGroups';

function client<T extends object>(proto: T, response: unknown) {
    const c = Object.create(proto) as T;
    const request = vi.fn().mockResolvedValue(response);
    (c as unknown as { request: typeof request }).request = request;
    return { c, request };
}

const lifecycle = (response: unknown) => client(LifecycleApi.prototype, response);
const runs = (response: unknown) => client(ResourceGroupsApi.prototype, response);

const CONTINUITY_ANSWER = {
    ai_system_id: 'sys/1',
    run_continuity: 'optional',
    effective: 'required_for_protected',
    effective_source: { kind: 'production_default', group_id: 'sys/1' },
    protected_actions: [{ action: 'mcp-loans/get_credit_report', source: 'data_scope' }],
    principal_ceilings: {
        max_new_runs_per_window: { value: 200, source: 'default' },
        new_runs_window_seconds: { value: 3600, source: 'default' },
        max_open_runs_per_principal: { value: 50, source: 'default' },
    },
    config_drifted: false,
};

describe('run continuity of an AI System', () => {
    beforeEach(() => vi.clearAllMocks());

    it('reads it, with the id escaped', async () => {
        const { c, request } = lifecycle(CONTINUITY_ANSWER);
        const read = await c.fetchAISystemRunContinuity('sys/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/run-continuity');
        expect(read.declared).toBe('optional');
        expect(read.effective).toBe('required_for_protected');
        expect(read.effectiveSource).toEqual({ kind: 'production_default', groupId: 'sys/1' });
        expect(read.protectedActions).toEqual([{ action: 'mcp-loans/get_credit_report', source: 'data_scope' }]);
        expect(read.ceilings).toEqual([
            { term: 'max_new_runs_per_window', value: 200, source: 'default' },
            { term: 'new_runs_window_seconds', value: 3600, source: 'default' },
            { term: 'max_open_runs_per_principal', value: 50, source: 'default' },
        ]);
    });

    it('declares a value with a full replace', async () => {
        const { c, request } = lifecycle({ ...CONTINUITY_ANSWER, run_continuity: 'required', effective: 'required' });
        const saved = await c.putAISystemRunContinuity('sys/1', 'required');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/run-continuity', {
            method: 'PUT',
            body: JSON.stringify({ run_continuity: 'required' }),
        });
        expect(saved.declared).toBe('required');
    });

    it('refuses an answer it cannot read', async () => {
        await expect(lifecycle({ ai_system_id: 'sys-1', run_continuity: 'sometimes', effective: 'optional' }).c.fetchAISystemRunContinuity('sys-1')).rejects.toThrow(
            "The Control Plane's answer about run continuity could not be read.",
        );
    });
});

describe('stopping a run and holding its principal', () => {
    beforeEach(() => vi.clearAllMocks());

    it('stops without holding unless asked', async () => {
        const { c, request } = runs({ intervention: {}, already_requested: false });
        await c.abortRun('root/1', 'looping');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/runs/root%2F1/abort', {
            method: 'POST',
            body: JSON.stringify({ reason: 'looping', hold_principal: false }),
        });
    });

    it('holds the principal when asked', async () => {
        const { c, request } = runs({ intervention: {}, already_requested: false });
        await c.abortRun('root-1', 'exfiltration', { holdPrincipal: true });
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/runs/root-1/abort', {
            method: 'POST',
            body: JSON.stringify({ reason: 'exfiltration', hold_principal: true }),
        });
    });

    it('restores a held principal', async () => {
        const { c, request } = runs({ intervention: null });
        await c.restoreRunPrincipal('root/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/runs/root%2F1/restore-principal', { method: 'POST' });
    });
});

describe('inspecting a run handle', () => {
    beforeEach(() => vi.clearAllMocks());

    it('sends the handle and reads what it holds', async () => {
        const { c, request } = runs({
            valid: true,
            result: 'valid',
            kid: 'k3',
            key_state: 'decrypt_only',
            root_task_id: '01JD',
            delegation_depth: 0,
            principal_ref: 'agent:a1',
            ai_system_id: 'sys-1',
            opened_by: 'api',
            issued_at: '2026-11-20T12:00:00Z',
            expires_at: '2026-11-21T12:00:00Z',
            expired: false,
            run_url: '/v1/admin/runs/01JD',
        });
        const read = await c.inspectRunHandle('brr_v1.k3.abc');
        expect(request).toHaveBeenCalledWith('/v1/admin/runs/handles/inspect', {
            method: 'POST',
            body: JSON.stringify({ handle: 'brr_v1.k3.abc' }),
        });
        expect(read).toMatchObject({ valid: true, rootTaskId: '01JD', principalRef: 'agent:a1', keyState: 'decrypt_only', openedBy: 'api' });
    });

    it('reads a handle that failed, and nothing else of it', async () => {
        const read = await runs({ valid: false, result: 'sig_failed', failed_step: 3, kid: 'k9' }).c.inspectRunHandle('brr_v1.k9.x');
        expect(read).toEqual({ valid: false, result: 'sig_failed', failedStep: 3, kid: 'k9' });
    });

    it('refuses an answer it cannot read', async () => {
        await expect(runs({ valid: true, result: 'valid' }).c.inspectRunHandle('brr_v1.k.x')).rejects.toThrow(
            "The Control Plane's answer about the run handle could not be read.",
        );
    });
});

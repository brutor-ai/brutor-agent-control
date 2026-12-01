/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';

import { RunPoliciesApi } from '../runPolicies';

function client(response: unknown = {}) {
    const c = Object.create(RunPoliciesApi.prototype) as RunPoliciesApi;
    const request = vi.fn<(path: string, init?: { method?: string; body?: string }) => Promise<unknown>>().mockResolvedValue(response);
    (c as unknown as { request: typeof request }).request = request;
    return { c, request };
}

describe('the run policy calls', () => {
    it('lists, creates with enabled, replaces with the path id', async () => {
        const { c, request } = client({ policies: [] });
        await c.listRunPolicies('sys/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/sys%2F1/run-policies');
        const made = client({ id: 'p1' });
        await made.c.createRunPolicy('s', { id: 'p1', kind: 'requires' });
        expect(JSON.parse(made.request.mock.calls[0][1]?.body ?? '')).toEqual({ id: 'p1', kind: 'requires', enabled: true });
        const put = client({ id: 'p1' });
        await put.c.updateRunPolicy('s', 'p1', { id: 'other', kind: 'requires' }, false);
        expect(put.request.mock.calls[0][0]).toBe('/v1/admin/ai-systems/s/run-policies/p1');
        expect(put.request.mock.calls[0][1]?.method).toBe('PUT');
        expect((JSON.parse(put.request.mock.calls[0][1]?.body ?? '') as { id: string }).id).toBe('p1');
    });
    it('refuses a malformed answer', async () => {
        await expect(client('no').c.listRunPolicies('s')).rejects.toThrow();
    });
    it('reads the explicit pending of an event, and an event without it is not pending', async () => {
        const row = (seq: number, o: object = {}) => ({ seq, action: 'a2a:x', decision: 'allowed', phase: 'request', ...o });
        const { c } = client({ events: [row(1, { pending: true }), row(2, { pending: false }), row(3)], history: {} });
        const page = await c.fetchRunEvents('r1');
        expect(page.events.map((e) => e.pending)).toEqual([true, false, false]);
    });
    it('pages the run events', async () => {
        const { c, request } = client({ events: [], history: {} });
        await c.fetchRunEvents('r1', { afterSeq: 500, limit: 500 });
        expect(request).toHaveBeenCalledWith('/v1/admin/runs/r1/events?after_seq=500&limit=500');
    });
    it('puts tool trust as snake case and PATCHes only the trust field', async () => {
        const { c, request } = client({ trusted_fact_source: false, overrides: [] });
        await c.putToolFactTrust('m1', [{ toolName: 't', trusted: true }]);
        expect(JSON.parse(request.mock.calls[0][1]?.body ?? '')).toEqual({ overrides: [{ tool_name: 't', trusted: true }] });
        const s = client();
        await s.c.setAgentSkillFactTrust('k', true);
        expect(s.request.mock.calls[0]).toEqual(['/v1/admin/agent-skills/k', { method: 'PATCH', body: '{"trusted_fact_source":true}' }]);
        const g = client();
        await g.c.setAISystemRunTimeouts('g', { a2a_pending_timeout_seconds: null });
        expect(g.request.mock.calls[0][1]?.body).toBe('{"a2a_pending_timeout_seconds":null}');
    });
    describe('backtest and propose', () => {
        const result = {
            policy_id: 'p1', window_days: 7, evaluated_runs: 10, evaluated_steps: 50, max_runs: 2000, truncated: false,
            would_refuse: { steps: 2, runs: 1 }, would_hold: { steps: 0, runs: 0 }, would_warn: { steps: 0, runs: 0 },
            newly_refused: { steps: 2, runs: 1 }, by_reason: { expired: 2 }, unreadable_runs: 0, unreadable_steps: 0, samples: [],
        };
        const job = {
            job_id: 'rpbj_1', policy_id: 'p1', window_days: 7, state: 'succeeded', progress: { runs_done: 10, runs_total: 10 },
            result, error: null, created_at: 't', finished_at: 't',
        };
        it('starts a stored policy backtest, with a definition in its place when given', async () => {
            const a = client(job);
            const started = await a.c.startRunPolicyBacktest('s/1', 'p 1', 14);
            expect(a.request.mock.calls[0][0]).toBe('/v1/admin/ai-systems/s%2F1/run-policies/p%201/backtest');
            expect(a.request.mock.calls[0][1]?.method).toBe('POST');
            expect(JSON.parse(a.request.mock.calls[0][1]?.body ?? '')).toEqual({ window_days: 14 });
            expect(started.result?.wouldRefuse).toEqual({ steps: 2, runs: 1 });
            const b = client(job);
            await b.c.startRunPolicyBacktest('s', 'p1', 7, { id: 'p1', kind: 'requires' });
            expect(JSON.parse(b.request.mock.calls[0][1]?.body ?? '')).toEqual({ definition: { id: 'p1', kind: 'requires' }, window_days: 7 });
        });
        it('starts an unsaved draft on the draft route', async () => {
            const a = client(job);
            await a.c.startRunPolicyBacktest('s', null, 30, { id: 'd', kind: 'at_most' });
            expect(a.request.mock.calls[0][0]).toBe('/v1/admin/ai-systems/s/run-policies/backtest');
            expect(JSON.parse(a.request.mock.calls[0][1]?.body ?? '')).toEqual({ definition: { id: 'd', kind: 'at_most' }, window_days: 30 });
        });
        it('polls, pages the samples with the cursor, and cancels', async () => {
            const a = client(job);
            await a.c.fetchRunPolicyBacktest('s', 'rpbj_1');
            expect(a.request).toHaveBeenCalledWith('/v1/admin/ai-systems/s/run-policies/backtest-jobs/rpbj_1');
            const b = client({ samples: [], next: null, total: 0 });
            await b.c.fetchRunPolicyBacktestSamples('s', 'rpbj_1', { after: 'cur', limit: 100 });
            expect(b.request).toHaveBeenCalledWith('/v1/admin/ai-systems/s/run-policies/backtest-jobs/rpbj_1/samples?after=cur&limit=100');
            const d = client({ ...job, state: 'cancelled', result: null });
            const cancelled = await d.c.cancelRunPolicyBacktest('s', 'rpbj_1');
            expect(d.request.mock.calls[0][1]?.method).toBe('DELETE');
            expect(cancelled.state).toBe('cancelled');
        });
        it('proposes from a metric', async () => {
            const a = client({ window_days: 14, runs: 80, drafts: [] });
            const proposal = await a.c.proposeRunPolicies('s', 'tool_call_count');
            expect(a.request.mock.calls[0][0]).toBe('/v1/admin/ai-systems/s/run-policies/propose');
            expect(JSON.parse(a.request.mock.calls[0][1]?.body ?? '')).toEqual({ metric_key: 'tool_call_count', window_days: 14, margin: 0.2 });
            expect(proposal.runs).toBe(80);
        });
        it('refuses a result whose counts are not counts', async () => {
            await expect(client({ ...job, result: { ...result, would_refuse: { steps: 'x', runs: 1 } } }).c.fetchRunPolicyBacktest('s', 'j')).rejects.toThrow();
            await expect(client({ ...job, state: 'weird' }).c.fetchRunPolicyBacktest('s', 'j')).rejects.toThrow();
        });
    });
});

describe('the condition and check calls', () => {
    it('POSTs a draft to the dry-run check and reads what a save would do', async () => {
        const { c, request } = client({ problems: [], checks: [{ code: 'never_applies', severity: 'warning', message: 'm', docs_url: 'u' }], save: 'saved' });
        const out = await c.checkRunPolicy('sys/1', { id: 'p1', kind: 'requires', condition: 'has(action.args.amount)' }, false);
        expect(request.mock.calls[0][0]).toBe('/v1/admin/ai-systems/sys%2F1/run-policies/check');
        expect(request.mock.calls[0][1]?.method).toBe('POST');
        expect(JSON.parse(request.mock.calls[0][1]?.body ?? '')).toEqual({ definition: { id: 'p1', kind: 'requires', condition: 'has(action.args.amount)' }, enabled: false });
        expect(out.checks[0].code).toBe('never_applies');
        expect(out.save).toBe('saved');
    });

    it('GETs the condition schema of the system', async () => {
        const { c, request } = client({ profiles: [{ name: 'run_policy_rule', variables: [] }], functions: ['has'] });
        const schema = await c.getRunPolicyConditionSchema('s');
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/s/run-policies/condition-schema');
        expect(schema.functions).toEqual(['has']);
    });

    it('reads the checks of a stored rule on a list', async () => {
        const { c } = client({ policies: [{ id: 'p1', kind: 'requires', effect: 'deny', mode: 'enforce', enabled: true, checks: [{ code: 'x', severity: 'blocking_in_enforce', message: 'm', docs_url: 'u' }] }] });
        const list = await c.listRunPolicies('s');
        expect(list.policies[0].checks).toHaveLength(1);
        expect(list.policies[0].rule).not.toHaveProperty('checks');
    });
});

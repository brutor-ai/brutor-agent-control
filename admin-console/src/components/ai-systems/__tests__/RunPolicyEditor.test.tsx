/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
    create: vi.fn<(...a: unknown[]) => unknown>(),
    update: vi.fn<(...a: unknown[]) => unknown>(),
    deps: vi.fn<(...a: unknown[]) => unknown>(),
    start: vi.fn<(...a: unknown[]) => unknown>(),
    outcomes: vi.fn<(...a: unknown[]) => unknown>(),
}));
const session = vi.hoisted(() => ({
    hasPermission: () => true,
    gatewayClient: {
        createRunPolicy: (...a: unknown[]): unknown => mocks.create(...a),
        updateRunPolicy: (...a: unknown[]): unknown => mocks.update(...a),
        startRunPolicyBacktest: (...a: unknown[]): unknown => mocks.start(...a),
        fetchAISystemDependencies: (...a: unknown[]): unknown => mocks.deps(...a),
        fetchAISystemOutcomes: (...a: unknown[]): unknown => mocks.outcomes(...a),
    },
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));

import RunPolicyEditor from '../RunPolicyEditor';
import { parseRunPolicy } from '../../../lib/runPolicies';

const EXTRACTORS = [{ id: 'e1', action: 'mcp:bureau/verify', phase: 'response', version: 1, facts: [{ name: 'verified', path: '/v', type: 'boolean', sensitive: false }, { name: 'ssn', path: '/s', type: 'string', sensitive: true }] }];
const ACTIONS = ['mcp:bank/approve_loan', 'mcp:bureau/verify'];
const STORED = parseRunPolicy({ id: 'kyc', kind: 'requires', applies_to: { action: 'mcp:bank/approve_loan' }, event: { action: 'mcp:bureau/verify', phase: 'response' }, effect: 'deny', mode: 'enforce', enabled: true, version: 2 });

function open(policy = null as ReturnType<typeof parseRunPolicy> | null, onSaved = vi.fn()) {
    render(<RunPolicyEditor aiSystemId="sys-1" policy={policy} extractors={EXTRACTORS} actions={ACTIONS} onSaved={onSaved} onClose={vi.fn()} />);
    return onSaved;
}

describe('RunPolicyEditor', () => {
    beforeEach(() => {
        mocks.create.mockReset(); mocks.update.mockReset(); mocks.deps.mockReset(); mocks.outcomes.mockReset(); mocks.start.mockReset();
        mocks.deps.mockResolvedValue({
            total: 2,
            dependencies: [
                { id: 'dep1', role: 'shared_service', depends_on_system_id: 'sys-screen', depends_on_system_name: 'Screener', expected_outcomes: ['screening_completed.clear', 'screening_completed.hit'] },
                { id: 'dep2', role: 'external', depends_on_system_id: null, depends_on_system_name: null, expected_outcomes: null },
            ],
        });
        mocks.outcomes.mockResolvedValue({ outcomes: [{ id: 'screening_completed', basis: { require: ['record', 'as_of'], max_validity_seconds: 900 } }] });
    });

    it('offers every kind and starts in audit', () => {
        open();
        const kinds = Array.from(screen.getByTestId<HTMLSelectElement>('rp-kind').options).map((o) => o.value);
        expect(kinds).toEqual(['requires', 'forbids_after', 'at_most', 'sum_at_most', 'exclusive', 'once_per', 'consumes']);
        expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('audit');
    });

    it('saves a new policy in audit with the rule the form built', async () => {
        mocks.create.mockResolvedValue({ warnings: [], checks: [] });
        const onSaved = open();
        fireEvent.change(screen.getByTestId('rp-id'), { target: { value: 'kyc' } });
        fireEvent.change(screen.getByTestId('rp-applies-to'), { target: { value: 'mcp:bank/*' } });
        fireEvent.change(screen.getByTestId('rp-event-action'), { target: { value: 'mcp:bureau/verify' } });
        fireEvent.click(screen.getByTestId('rp-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        const [, rule] = mocks.create.mock.calls[0];
        expect(rule).toMatchObject({ id: 'kyc', kind: 'requires', mode: 'audit', applies_to: { action: 'mcp:bank/*' }, event: { action: 'mcp:bureau/verify', phase: 'response' } });
    });

    it('shows the server problems at their field path', async () => {
        mocks.create.mockRejectedValue({ details: { detail: { code: 'run_policy_invalid', problems: [{ path: '/event/within', problem: 'longer than 24 h' }] } } });
        open();
        fireEvent.change(screen.getByTestId('rp-id'), { target: { value: 'kyc' } });
        fireEvent.click(screen.getByTestId('rp-save'));
        expect(await screen.findByTestId('rp-problem-/event/within')).toHaveTextContent('longer than 24 h');
    });

    it('warns before a widening save and saves only after it is confirmed', async () => {
        mocks.update.mockResolvedValue({ warnings: [], checks: [] });
        const onSaved = open(STORED);
        fireEvent.change(screen.getByTestId('rp-mode'), { target: { value: 'audit' } });
        fireEvent.click(screen.getByTestId('rp-save'));
        expect(await screen.findByTestId('rp-widening')).toHaveTextContent(/no longer takes effect/);
        expect(mocks.update).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('rp-widening-confirm'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(mocks.update.mock.calls[0][1]).toBe('kyc');
    });

    it('does not offer approval_required for a model: action', () => {
        open();
        fireEvent.change(screen.getByTestId('rp-applies-to'), { target: { value: 'model:gpt*' } });
        const effects = Array.from(screen.getByTestId<HTMLSelectElement>('rp-effect').options).map((o) => o.value);
        expect(effects).not.toContain('approval_required');
    });

    it('offers facts of the event extractor, with glob hidden for a sensitive fact', () => {
        open();
        fireEvent.change(screen.getByTestId('rp-event-action'), { target: { value: 'mcp:bureau/verify' } });
        fireEvent.click(screen.getByTestId('rp-add-where'));
        const facts = Array.from(screen.getByTestId<HTMLSelectElement>('rp-where-fact-0').options).map((o) => o.value);
        expect(facts).toEqual(expect.arrayContaining(['verified', 'ssn']));
        fireEvent.change(screen.getByTestId('rp-where-fact-0'), { target: { value: 'ssn' } });
        const ops = Array.from(screen.getByTestId<HTMLSelectElement>('rp-where-op-0').options).map((o) => o.value);
        expect(ops).not.toContain('glob');
    });

    it('edits as JSON and sends that rule', async () => {
        mocks.create.mockResolvedValue({ warnings: [], checks: [] });
        const onSaved = open();
        fireEvent.click(screen.getByTestId('rp-json-toggle'));
        fireEvent.change(screen.getByTestId('rp-json'), { target: { value: '{"id":"j1","kind":"at_most","n":2}' } });
        fireEvent.click(screen.getByTestId('rp-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(mocks.create.mock.calls[0][1]).toEqual({ id: 'j1', kind: 'at_most', n: 2 });
    });

    it('refuses JSON that does not parse without calling the server', () => {
        open();
        fireEvent.click(screen.getByTestId('rp-json-toggle'));
        fireEvent.change(screen.getByTestId('rp-json'), { target: { value: '{' } });
        fireEvent.click(screen.getByTestId('rp-save'));
        expect(screen.getByTestId('rp-error')).toBeInTheDocument();
        expect(mocks.create).not.toHaveBeenCalled();
    });

    describe('the capped kinds', () => {
        const pick = (kind: string) => fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: kind } });
        const fill = (id: string, v: string) => fireEvent.change(screen.getByTestId(id), { target: { value: v } });

        it('saves a sum_at_most rule whose event is the applies-to action', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const onSaved = open();
            pick('sum_at_most');
            expect(screen.queryByTestId('rp-event-action')).toBeNull();
            fill('rp-id', 'transfer-total');
            fill('rp-applies-to', 'mcp:payments/transfer_funds');
            fill('rp-sum', '/amount');
            fill('rp-max', '25000');
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            expect(mocks.create.mock.calls[0][1]).toMatchObject({
                kind: 'sum_at_most', sum: '/amount', max: '25000', event: { action: 'mcp:payments/transfer_funds', phase: 'response' },
            });
        });

        it('does not save a total that is not a number and shows why at the field', () => {
            open();
            pick('sum_at_most');
            fill('rp-applies-to', 'mcp:a/b');
            fill('rp-max', 'lots');
            fireEvent.click(screen.getByTestId('rp-save'));
            expect(screen.getByTestId('rp-problem-/max')).toHaveTextContent(/above 0/);
            expect(mocks.create).not.toHaveBeenCalled();
        });

        it('offers no error phase for a sum', () => {
            open();
            pick('sum_at_most');
            expect(Array.from(screen.getByTestId<HTMLSelectElement>('rp-event-phase').options).map((o) => o.value)).toEqual(['request', 'response']);
        });

        it('saves an exclusive rule with two sides and no applies-to', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const onSaved = open();
            pick('exclusive');
            expect(screen.queryByTestId('rp-applies-to')).toBeNull();
            fill('rp-id', 'ad');
            fill('rp-event-action', 'mcp:l/approve');
            fill('rp-event-phase', 'request');
            fill('rp-side-b-action', 'mcp:l/decline');
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            const rule = mocks.create.mock.calls[0][1] as Record<string, unknown>;
            expect(rule.sides).toEqual([{ action: 'mcp:l/approve', phase: 'request' }, { action: 'mcp:l/decline', phase: 'request' }]);
            expect(rule).not.toHaveProperty('applies_to');
        });

        it('saves a once_per rule with the enabling event in per', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const onSaved = open();
            pick('once_per');
            fill('rp-id', 'wire');
            fill('rp-applies-to', 'mcp:bank/wire_out');
            fill('rp-event-action', 'mcp:underwriter/approve');
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            expect(mocks.create.mock.calls[0][1]).toMatchObject({ kind: 'once_per', applies_to: { action: 'mcp:bank/wire_out' }, per: { action: 'mcp:underwriter/approve', phase: 'response' } });
        });

        it('offers freshness for timestamp facts only and puts it on the matcher', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const ts = [{ id: 'e2', action: 'mcp:bureau/score', phase: 'response', version: 1, facts: [{ name: 'valid_until', path: '/v', type: 'timestamp', sensitive: false }, { name: 'score', path: '/s', type: 'integer', sensitive: false }] }];
            const onSaved = vi.fn();
            render(<RunPolicyEditor aiSystemId="sys-1" policy={null} extractors={ts} actions={ACTIONS} onSaved={onSaved} onClose={vi.fn()} />);
            fill('rp-id', 'fresh');
            fill('rp-applies-to', 'mcp:bank/approve_loan');
            fill('rp-event-action', 'mcp:bureau/score');
            const options = Array.from(screen.getByTestId<HTMLSelectElement>('rp-fresh-until').options).map((o) => o.value);
            expect(options).toEqual(['', 'valid_until']);
            fill('rp-fresh-until', 'valid_until');
            fill('rp-max-age-fact', 'valid_until');
            fill('rp-max-age-seconds', '300');
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            expect(mocks.create.mock.calls[0][1]).toMatchObject({ event: { fresh_until: { fact: 'valid_until' }, max_age: { from_fact: 'valid_until', seconds: 300 } } });
        });

        it('says why a freshness fact is unavailable when no timestamp fact is declared', () => {
            open();
            fill('rp-event-action', 'mcp:bureau/verify');
            expect(screen.getByTestId('rp-freshness')).toHaveTextContent(/No timestamp fact is declared/);
            expect(screen.queryByTestId('rp-fresh-until')).toBeNull();
        });

        it('has no freshness control on an exclusive side', () => {
            open();
            pick('exclusive');
            expect(screen.queryByTestId('rp-freshness')).toBeNull();
        });
    });

    describe('consuming a delegate outcome', () => {
        const pick = (kind: string) => fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: kind } });
        const fill = (id: string, v: string) => fireEvent.change(screen.getByTestId(id), { target: { value: v } });

        it('offers deny and approval_required, never warn, and opens the consume form', async () => {
            open();
            pick('consumes');
            expect(Array.from(screen.getByTestId<HTMLSelectElement>('rp-effect').options).map((o) => o.value)).toEqual(['deny', 'approval_required']);
            expect(screen.queryByTestId('rp-event-action')).toBeNull();
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            expect(await screen.findByTestId('co-editor')).toBeInTheDocument();
        });

        it('lists only shared-service dependencies and the outcomes the edge expects', async () => {
            open();
            pick('consumes');
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            await screen.findByTestId('co-editor');
            await waitFor(() => expect(Array.from(screen.getByTestId<HTMLSelectElement>('co-dependency').options).map((o) => o.value)).toEqual(['', 'dep1']));
            expect(screen.getByTestId<HTMLSelectElement>('co-outcome')).toBeDisabled();
            fill('co-dependency', 'dep1');
            expect(Array.from(screen.getByTestId<HTMLSelectElement>('co-outcome').options).map((o) => o.value)).toEqual(['', 'screening_completed', 'screening_completed.clear', 'screening_completed.hit']);
        });

        it('shows the delegate catalogue basis read-only and advises on a missing version pointer', async () => {
            open();
            pick('consumes');
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>('co-dependency').options.length).toBe(2));
            fill('co-dependency', 'dep1');
            // The catalogue answers later; its options and the basis text exist only once it did.
            await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>('co-outcome').options.length).toBeGreaterThan(1));
            fill('co-outcome', 'screening_completed.clear');
            await waitFor(() => expect(screen.getByTestId('co-basis')).toHaveTextContent(/record, as_of/));
            expect(screen.getByTestId('co-basis')).toHaveTextContent(/900 s/);
            expect(mocks.outcomes).toHaveBeenCalledWith('sys-screen');
            fill('co-kind', 'application');
            fill('co-record-arg', '/application_id');
            expect(screen.getByTestId('co-advice')).toHaveTextContent(/No version pointer/);
            fill('co-version-arg', '/application_version');
            expect(screen.queryByTestId('co-advice')).toBeNull();
        });

        it('says when there is no shared-service dependency', async () => {
            mocks.deps.mockResolvedValue({ total: 0, dependencies: [] });
            open();
            pick('consumes');
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            expect(await screen.findByTestId('co-no-edges')).toBeInTheDocument();
        });

        it('saves the consumes rule in audit with what the form built', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const onSaved = open();
            pick('consumes');
            fill('rp-id', 'recommend');
            fill('rp-applies-to', 'mcp:apps/set_recommendation');
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>('co-dependency').options.length).toBe(2));
            fill('co-dependency', 'dep1');
            fill('co-outcome', 'screening_completed');
            fill('co-kind', 'application');
            fill('co-record-arg', '/application_id');
            fill('co-version-arg', '/application_version');
            fill('co-rulesets', 'fc-rules@2026.11.*');
            fill('co-max-age', '600');
            fireEvent.click(screen.getByTestId('co-apply'));
            expect(screen.queryByTestId('co-editor')).toBeNull();
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            expect(mocks.create.mock.calls[0][1]).toEqual({
                id: 'recommend', kind: 'consumes', applies_to: { action: 'mcp:apps/set_recommendation' },
                outcome: { dependency: 'dep1', id: 'screening_completed' },
                match: { record: { kind: 'application', action_arg: '/application_id', version_arg: '/application_version' }, ruleset: ['fc-rules@2026.11.*'] },
                max_age_seconds: 600, effect: 'deny', mode: 'audit',
            });
        });

        it('shows a server problem of the outcome inside the consume form', async () => {
            mocks.create.mockRejectedValue({ details: { detail: { code: 'run_policy_invalid', problems: [{ path: '/outcome/id', problem: 'outcome_not_expected' }] } } });
            open();
            pick('consumes');
            fill('rp-id', 'r');
            fireEvent.click(screen.getByTestId('rp-save'));
            expect(await screen.findByTestId('rp-problem-/outcome/id')).toHaveTextContent(/does not declare this outcome as expected/);
            fireEvent.click(screen.getByTestId('rp-consume-open'));
            expect(await screen.findByTestId('co-problem-/outcome/id')).toHaveTextContent(/expected/);
        });

        it('opens a stored consumes policy in the form', () => {
            const stored = parseRunPolicy({ id: 'c', kind: 'consumes', applies_to: { action: 'mcp:a/b' }, outcome: { dependency: 'dep1', id: 'screening_completed' }, match: { record: { kind: 'application', action_arg: '/id' } }, effect: 'deny', mode: 'audit', enabled: true, version: 1 });
            open(stored);
            expect(screen.queryByTestId('rp-json')).toBeNull();
            expect(screen.getByTestId('rp-consume-summary')).toHaveTextContent('screening_completed for application at /id');
        });
    });

    describe('save-time warnings', () => {
        it('shows what the save advised and closes only on Done', async () => {
            mocks.create.mockResolvedValue({ warnings: [{ path: '/max_age_seconds', warning: 'freshness_from_expires_only' }], checks: [] });
            const onSaved = open();
            fireEvent.change(screen.getByTestId('rp-id'), { target: { value: 'kyc' } });
            fireEvent.click(screen.getByTestId('rp-save'));
            expect(await screen.findByTestId('rp-warning-freshness_from_expires_only')).toHaveTextContent(/expiry alone/);
            expect(onSaved).not.toHaveBeenCalled();
            fireEvent.click(screen.getByTestId('rp-warnings-done'));
            expect(onSaved).toHaveBeenCalled();
        });
    });

    describe('the backtest panel in the editor', () => {
        const job = { jobId: 'j1', policyId: 'kyc', windowDays: 7, state: 'queued', runsDone: 0, runsTotal: null, result: null, error: null, createdAt: '', finishedAt: null };

        it('backtests the draft as it stands, as an unsaved draft of a new policy', async () => {
            mocks.start.mockResolvedValue(job);
            open();
            fireEvent.change(screen.getByTestId('rp-id'), { target: { value: 'kyc' } });
            fireEvent.change(screen.getByTestId('rp-applies-to'), { target: { value: 'mcp:bank/*' } });
            fireEvent.change(screen.getByTestId('rp-event-action'), { target: { value: 'mcp:bureau/verify' } });
            fireEvent.click(screen.getByTestId('bt-start'));
            await waitFor(() => expect(mocks.start).toHaveBeenCalled());
            const [system, policyId, window, definition] = mocks.start.mock.calls[0];
            expect([system, policyId, window]).toEqual(['sys-1', null, 7]);
            expect(definition).toMatchObject({ id: 'kyc', kind: 'requires', applies_to: { action: 'mcp:bank/*' } });
            expect(mocks.create).not.toHaveBeenCalled();
        });

        it('backtests a stored policy with the edited definition under its id', async () => {
            mocks.start.mockResolvedValue(job);
            open(STORED);
            fireEvent.change(screen.getByTestId('rp-within'), { target: { value: 'PT30M' } });
            fireEvent.click(screen.getByTestId('bt-start'));
            await waitFor(() => expect(mocks.start).toHaveBeenCalled());
            expect(mocks.start.mock.calls[0][1]).toBe('kyc');
            expect(mocks.start.mock.calls[0][3]).toMatchObject({ within: 'PT30M' });
        });

        it('does not start while the form has problems of its own, and marks them', () => {
            open();
            fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: 'at_most' } });
            fireEvent.change(screen.getByTestId('rp-n'), { target: { value: 'many' } });
            fireEvent.click(screen.getByTestId('bt-start'));
            expect(mocks.start).not.toHaveBeenCalled();
            expect(screen.getByTestId('bt-problem')).toHaveTextContent(/Fix the marked fields/);
            expect(screen.getByTestId('rp-problem-/n')).toBeInTheDocument();
        });

        it('starts from a proposed rule like a stored one and saves it as a new policy', async () => {
            mocks.create.mockResolvedValue({ warnings: [], checks: [] });
            const onSaved = vi.fn();
            render(<RunPolicyEditor aiSystemId="sys-1" policy={null} extractors={EXTRACTORS} actions={ACTIONS} onSaved={onSaved} onClose={vi.fn()}
                initialRule={{ id: 'proposed-tool-call-count-1', kind: 'at_most', applies_to: { action: 'mcp:bureau/verify' }, event: { action: 'mcp:bureau/verify', phase: 'request' }, n: 12, effect: 'deny', mode: 'audit', message: 'Proposed.' }} />);
            expect(screen.getByTestId<HTMLInputElement>('rp-id').value).toBe('proposed-tool-call-count-1');
            expect(screen.getByTestId<HTMLInputElement>('rp-id')).not.toBeDisabled();
            expect(screen.getByTestId<HTMLInputElement>('rp-n').value).toBe('12');
            expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('audit');
            fireEvent.click(screen.getByTestId('rp-save'));
            await waitFor(() => expect(onSaved).toHaveBeenCalled());
            expect(mocks.create.mock.calls[0][1]).toMatchObject({ id: 'proposed-tool-call-count-1', kind: 'at_most', n: 12, mode: 'audit' });
            expect(mocks.update).not.toHaveBeenCalled();
        });
    });
});

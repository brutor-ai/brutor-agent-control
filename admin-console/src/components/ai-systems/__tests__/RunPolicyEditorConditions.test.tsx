/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
    create: vi.fn<(...a: unknown[]) => unknown>(),
    update: vi.fn<(...a: unknown[]) => unknown>(),
    check: vi.fn<(...a: unknown[]) => unknown>(),
    schema: vi.fn<(...a: unknown[]) => unknown>(),
}));
const session = vi.hoisted(() => ({
    hasPermission: () => true,
    gatewayClient: {
        createRunPolicy: (...a: unknown[]): unknown => mocks.create(...a),
        updateRunPolicy: (...a: unknown[]): unknown => mocks.update(...a),
        checkRunPolicy: (...a: unknown[]): unknown => mocks.check(...a),
        getRunPolicyConditionSchema: (...a: unknown[]): unknown => mocks.schema(...a),
        startRunPolicyBacktest: vi.fn(),
    },
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));

import RunPolicyEditor from '../RunPolicyEditor';
import { parseRunPolicy } from '../../../lib/runPolicies';
import { parseCheckOutcome, parseConditionSchema } from '../../../lib/runPolicyChecks';

const EXTRACTORS = [{ id: 'e1', action: 'mcp:bureau/verify', phase: 'response', version: 1, facts: [{ name: 'verified', path: '/v', type: 'boolean', sensitive: false }] }];
const ACTIONS = ['mcp:bank/approve_loan', 'mcp:bureau/verify'];
const SCHEMA = parseConditionSchema({
    functions: ['has', 'size'],
    profiles: [
        { name: 'run_policy_rule', variables: [{ name: 'action', members: [{ name: 'args', type: 'map' }] }] },
        { name: 'run_policy_event', variables: [{ name: 'action', members: [] }, { name: 'event', members: [{ name: 'facts', type: 'map' }] }] },
    ],
    limits: { max_expression_bytes: 4096 },
});
const OK = parseCheckOutcome({ problems: [], checks: [], save: 'saved' });
const BLOCKING = {
    code: 'unreachable_prerequisite', severity: 'blocking_in_enforce', reason: 'action_not_bound',
    message: 'The AI System cannot call mcp:bureau/verify.', field: '/event/action', related_policy_ids: [], docs_url: 'https://docs.brutor.ai/governance/run-policies/#unreachable_prerequisite',
};

const STORED = (extra: object = {}) =>
    parseRunPolicy({
        id: 'kyc', kind: 'requires', applies_to: { action: 'mcp:bank/approve_loan' }, event: { action: 'mcp:bureau/verify', phase: 'response' }, effect: 'deny', mode: 'audit', enabled: true, version: 1, ...extra,
    });

function open(policy = null as ReturnType<typeof parseRunPolicy> | null, onSaved = vi.fn()) {
    render(<RunPolicyEditor aiSystemId="sys-1" policy={policy} extractors={EXTRACTORS} actions={ACTIONS} onSaved={onSaved} onClose={vi.fn()} />);
    return onSaved;
}
const fill = (id: string, value: string) => fireEvent.change(screen.getByTestId(id), { target: { value } });
const fillNew = () => {
    fill('rp-id', 'kyc');
    fill('rp-applies-to', 'mcp:bank/approve_loan');
    fill('rp-event-action', 'mcp:bureau/verify');
};

describe('RunPolicyEditor conditions and checks', () => {
    beforeEach(() => {
        for (const m of Object.values(mocks)) m.mockReset();
        mocks.schema.mockResolvedValue(SCHEMA);
        mocks.check.mockResolvedValue(OK);
        mocks.create.mockResolvedValue({ warnings: [], checks: [] });
        mocks.update.mockResolvedValue({ warnings: [], checks: [] });
    });

    it('sends a rule condition and an event condition as typed, and nothing for a blank one', async () => {
        const onSaved = open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fill('rp-cond-rule-text', 'has(action.args.amount) && action.args.amount > 10000');
        fireEvent.click(screen.getByTestId('rp-cond-event-toggle'));
        fill('rp-cond-event-text', '   ');
        fireEvent.click(screen.getByTestId('rp-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        const rule = mocks.create.mock.calls[0][1] as Record<string, unknown>;
        expect(rule.condition).toBe('has(action.args.amount) && action.args.amount > 10000');
        expect(rule.event).not.toHaveProperty('condition');
    });

    it('puts the event condition on the matcher of the kind', async () => {
        const onSaved = open();
        fillNew();
        fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: 'once_per' } });
        fireEvent.click(screen.getByTestId('rp-cond-event-toggle'));
        fill('rp-cond-event-text', 'event.facts.verified == true');
        fireEvent.click(screen.getByTestId('rp-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        const rule = mocks.create.mock.calls[0][1] as Record<string, unknown>;
        expect(rule.per).toMatchObject({ condition: 'event.facts.verified == true' });
        expect(rule).not.toHaveProperty('event');
    });

    it('offers no matcher condition on a consumed outcome, only the rule condition', () => {
        open();
        fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: 'consumes' } });
        expect(screen.queryByTestId('rp-cond-event')).toBeNull();
        expect(screen.getByTestId('rp-cond-rule')).toBeInTheDocument();
    });

    it('offers a condition on each side of an exclusive rule and on an invalidating event', () => {
        open();
        fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: 'exclusive' } });
        expect(screen.getByTestId('rp-cond-side-a')).toBeInTheDocument();
        expect(screen.getByTestId('rp-cond-side-b')).toBeInTheDocument();
        fireEvent.change(screen.getByTestId('rp-kind'), { target: { value: 'requires' } });
        expect(screen.queryByTestId('rp-cond-invalidated')).toBeNull();
        fireEvent.click(screen.getByTestId('rp-invalidated-on'));
        expect(screen.getByTestId('rp-cond-invalidated')).toBeInTheDocument();
    });

    it('starts from a stored rule with conditions and round-trips them', async () => {
        const onSaved = open(STORED({ condition: 'a > 1', event: { action: 'mcp:bureau/verify', phase: 'response', condition: 'b > 2' }, invalidated_by: { action: 'mcp:bureau/revoke', phase: 'response', condition: 'c > 3' } }));
        expect(screen.getByTestId('rp-cond-rule-text')).toHaveValue('a > 1');
        expect(screen.getByTestId('rp-cond-event-text')).toHaveValue('b > 2');
        expect(screen.getByTestId('rp-cond-invalidated-text')).toHaveValue('c > 3');
        fireEvent.click(screen.getByTestId('rp-save'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(mocks.update.mock.calls[0][1]).toBe('kyc');
        expect(mocks.update.mock.calls[0][2]).toMatchObject({ condition: 'a > 1', event: { condition: 'b > 2' }, invalidated_by: { condition: 'c > 3' } });
    });

    it('checks the draft after a pause, and sends the draft with its id and enabled flag', async () => {
        open();
        fillNew();
        await waitFor(() => expect(mocks.check).toHaveBeenCalled(), { timeout: 2000 });
        const [system, rule, enabled] = mocks.check.mock.calls[0];
        expect(system).toBe('sys-1');
        expect(rule).toMatchObject({ id: 'kyc', kind: 'requires', event: { action: 'mcp:bureau/verify' } });
        expect(enabled).toBe(true);
        expect(mocks.check).toHaveBeenCalledTimes(1);
    });

    it('shows "reads" chips under each condition from the check of the draft, and in the check panel', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({
            problems: [], checks: [], save: 'saved',
            references: {
                '/condition': { variables: ['action'], arg_paths: ['/amount', '/a/b'], event_input_paths: [], event_facts: [] },
                '/event/condition': { variables: ['event', 'time'], arg_paths: [], event_input_paths: [], event_facts: ['score'] },
            },
        }));
        open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fill('rp-cond-rule-text', 'action.args.amount > 1');
        fireEvent.click(screen.getByTestId('rp-cond-event-toggle'));
        fill('rp-cond-event-text', 'event.facts.score > 600');
        await waitFor(() => expect(screen.getByTestId('rp-cond-rule-reads')).toBeInTheDocument(), { timeout: 2000 });
        const chips = (id: string) => within(screen.getByTestId(id)).getAllByTestId(`${id}-chip`).map((c) => c.textContent);
        expect(chips('rp-cond-rule-reads')).toEqual(['args.amount', 'args.a.b']);
        expect(chips('rp-cond-event-reads')).toEqual(['facts.score', 'time']);
        expect(screen.getByTestId('rp-reads')).toBeInTheDocument();
        expect(screen.getByTestId('rp-reads-/condition')).toHaveTextContent('args.amount');
    });

    it('says a condition reads nothing from the call, and shows nothing for one the core has not compiled', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({
            problems: [], checks: [], save: 'saved',
            references: {
                '/condition': { variables: [], arg_paths: [], event_input_paths: [], event_facts: [] },
                '/event/condition': null,
            },
        }));
        open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fill('rp-cond-rule-text', 'true');
        fireEvent.click(screen.getByTestId('rp-cond-event-toggle'));
        fill('rp-cond-event-text', 'x');
        await waitFor(() => expect(screen.getByTestId('rp-cond-rule-reads-none')).toBeInTheDocument(), { timeout: 2000 });
        expect(screen.queryByTestId('rp-cond-event-reads')).toBeNull();
    });

    it('shows the stored rule\'s reads before the first check returns', () => {
        mocks.check.mockReturnValue(new Promise(() => undefined));
        open(STORED({ condition: 'has(action.args.amount)', references: { '/condition': { variables: ['action'], arg_paths: ['/amount'], event_input_paths: [], event_facts: [] } } }));
        expect(screen.getByTestId('rp-cond-rule-reads-chip')).toHaveTextContent('args.amount');
    });

    it('does not check a draft that has no id yet', async () => {
        open();
        fill('rp-applies-to', 'mcp:bank/approve_loan');
        await new Promise((r) => setTimeout(r, 700));
        expect(mocks.check).not.toHaveBeenCalled();
    });

    it('shows the errors the check recorded under the condition field and disables Save', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({
            problems: [{ path: '/condition', problem: "undeclared reference to 'amount'", code: 'condition_unknown_variable', field: 'condition' }],
            checks: [],
            save: 'run_policy_invalid',
        }));
        open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fill('rp-cond-rule-text', 'amount > 1');
        expect(await screen.findByTestId('rp-cond-rule-problem', undefined, { timeout: 2000 })).toHaveTextContent("undeclared reference to 'amount'");
        expect(screen.getByTestId('rp-save')).toBeDisabled();
        // Fixing the text enables Save again once the draft checks clean.
        mocks.check.mockResolvedValue(OK);
        fill('rp-cond-rule-text', 'has(action.args.amount)');
        await waitFor(() => expect(screen.getByTestId('rp-save')).toBeEnabled(), { timeout: 2000 });
        expect(screen.queryByTestId('rp-cond-rule-problem')).toBeNull();
    });

    it('shows an event condition error under the event field, not the rule field', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({ problems: [{ path: '/event/condition', problem: 'bad event condition' }], checks: [], save: 'run_policy_invalid' }));
        open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-cond-event-toggle'));
        fill('rp-cond-event-text', 'x');
        expect(await screen.findByTestId('rp-cond-event-problem', undefined, { timeout: 2000 })).toHaveTextContent('bad event condition');
        expect(screen.queryByTestId('rp-cond-rule-problem')).toBeNull();
    });

    it('shows the warnings and what blocks enforce from the check', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({
            problems: [],
            checks: [BLOCKING, { code: 'never_applies', severity: 'warning', message: 'Applies to nothing.', docs_url: 'https://docs.brutor.ai/governance/run-policies/#never_applies' }],
            save: 'saved',
        }));
        open();
        fillNew();
        expect(await screen.findByTestId('rp-checks-blocking', undefined, { timeout: 2000 })).toHaveTextContent('cannot call mcp:bureau/verify');
        expect(screen.getByTestId('rp-checks-warnings')).toHaveTextContent('Applies to nothing.');
        expect(screen.getByTestId('rp-save')).toBeEnabled();
    });

    it('shows the read-time checks of a stored rule before the first check returns', () => {
        mocks.check.mockReturnValue(new Promise(() => undefined));
        open(STORED({ checks: [BLOCKING] }));
        expect(screen.getByTestId('rp-checks-blocking')).toBeInTheDocument();
    });

    it('keeps audit when switching to enforce is blocked by a check, and shows the checks', async () => {
        mocks.check.mockImplementation((_s, rule) => Promise.resolve(
            (rule as { mode?: string }).mode === 'enforce'
                ? parseCheckOutcome({ problems: [], checks: [BLOCKING], save: 'run_policy_check_failed' })
                : parseCheckOutcome({ problems: [], checks: [BLOCKING], save: 'saved' }),
        ));
        open();
        fillNew();
        fireEvent.change(screen.getByTestId('rp-mode'), { target: { value: 'enforce' } });
        expect(await screen.findByTestId('rp-enforce-kept', undefined, { timeout: 2000 })).toBeInTheDocument();
        expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('audit');
        expect(screen.getByTestId('rp-checks-blocking')).toHaveTextContent('cannot call');
    });

    it('lets a rule be switched to enforce when no check blocks it', async () => {
        open();
        fillNew();
        fireEvent.change(screen.getByTestId('rp-mode'), { target: { value: 'enforce' } });
        await waitFor(() => expect(mocks.check.mock.calls.some((c) => (c[1] as { mode?: string }).mode === 'enforce')).toBe(true), { timeout: 2000 });
        expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('enforce');
        expect(screen.queryByTestId('rp-enforce-kept')).toBeNull();
    });

    it('does not move a stored enforce rule to audit on opening it', async () => {
        mocks.check.mockResolvedValue(parseCheckOutcome({ problems: [], checks: [BLOCKING], save: 'run_policy_check_failed' }));
        open(STORED({ mode: 'enforce' }));
        await waitFor(() => expect(mocks.check).toHaveBeenCalled(), { timeout: 2000 });
        await screen.findByTestId('rp-checks-blocking');
        expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('enforce');
    });

    it('keeps audit when the save itself is refused with run_policy_check_failed', async () => {
        mocks.update.mockRejectedValue({ details: { detail: { code: 'run_policy_check_failed', message: 'It can never pass.', checks: [BLOCKING] } } });
        const onSaved = open(STORED({ mode: 'enforce' }));
        fireEvent.click(screen.getByTestId('rp-save'));
        expect(await screen.findByTestId('rp-enforce-kept')).toBeInTheDocument();
        expect(screen.getByTestId<HTMLSelectElement>('rp-mode').value).toBe('audit');
        expect(screen.getByTestId('rp-checks-blocking')).toHaveTextContent('cannot call');
        expect(onSaved).not.toHaveBeenCalled();
        // Saved again, it goes in as audit.
        mocks.update.mockResolvedValue({ warnings: [], checks: [] });
        fireEvent.click(screen.getByTestId('rp-save'));
        // Leaving enforce loosens a stored rule: it is confirmed first.
        fireEvent.click(await screen.findByTestId('rp-widening-confirm'));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(mocks.update.mock.calls[1][2]).toMatchObject({ mode: 'audit' });
    });

    it('keeps audit in the JSON editor too when the save is refused', async () => {
        mocks.update.mockRejectedValue({ details: { detail: { code: 'run_policy_check_failed', checks: [BLOCKING] } } });
        open(STORED({ mode: 'enforce' }));
        fireEvent.click(screen.getByTestId('rp-json-toggle'));
        fireEvent.click(screen.getByTestId('rp-save'));
        await screen.findByTestId('rp-enforce-kept');
        expect((JSON.parse((screen.getByTestId<HTMLTextAreaElement>('rp-json')).value) as { mode: string }).mode).toBe('audit');
    });

    it('says the evaluator is unreachable and still lets the server decide on save', async () => {
        mocks.check.mockRejectedValue({ details: { detail: { code: 'condition_evaluator_unavailable', message: 'down' } } });
        open();
        fillNew();
        expect(await screen.findByTestId('rp-check-error', undefined, { timeout: 2000 })).toHaveTextContent(/evaluator could not be reached/);
        expect(screen.getByTestId('rp-save')).toBeEnabled();
    });

    it('shows a check that could not run as a sentence', async () => {
        mocks.check.mockRejectedValue(new Error('boom'));
        open();
        fillNew();
        expect(await screen.findByTestId('rp-check-error', undefined, { timeout: 2000 })).toHaveTextContent('boom');
    });

    it('shows the checks a save returned beside the advice, and closes only on Done', async () => {
        mocks.create.mockResolvedValue({ warnings: [], checks: [{ ...BLOCKING, severity: 'blocking_in_enforce' }, { code: 'duplicate_rule', severity: 'warning', message: 'Same as rule other.', field: '', relatedPolicyIds: ['other'], docsUrl: 'https://docs.brutor.ai/governance/run-policies/#duplicate_rule' }] });
        // The real client parses the answer; the editor receives the parsed form.
        mocks.create.mockResolvedValue(parseRunPolicy({ id: 'kyc', kind: 'requires', effect: 'deny', mode: 'audit', checks: [BLOCKING, { code: 'duplicate_rule', severity: 'warning', message: 'Same as rule other.', docs_url: 'https://docs.brutor.ai/governance/run-policies/#duplicate_rule' }] }));
        const onSaved = open();
        fillNew();
        fireEvent.click(screen.getByTestId('rp-save'));
        expect(await screen.findByTestId('rp-saved-checks')).toHaveTextContent('Same as rule other.');
        expect(screen.getByTestId('rp-saved-checks-blocking-badge')).toHaveTextContent('Blocks enforce');
        expect(onSaved).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('rp-warnings-done'));
        expect(onSaved).toHaveBeenCalled();
    });

    it('lists what a condition can read from the schema of the system, and says when it cannot be loaded', async () => {
        const { unmount } = render(<RunPolicyEditor aiSystemId="sys-1" policy={null} extractors={EXTRACTORS} actions={ACTIONS} onSaved={vi.fn()} onClose={vi.fn()} />);
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fireEvent.click(screen.getByTestId('rp-cond-rule-help-toggle'));
        expect(await screen.findByTestId('rp-cond-var-action')).toHaveTextContent('args (map)');
        unmount();
        mocks.schema.mockRejectedValue({ details: { detail: { code: 'condition_evaluator_unavailable' } } });
        render(<RunPolicyEditor aiSystemId="sys-1" policy={null} extractors={EXTRACTORS} actions={ACTIONS} onSaved={vi.fn()} onClose={vi.fn()} />);
        fireEvent.click(screen.getByTestId('rp-cond-rule-toggle'));
        fireEvent.click(screen.getByTestId('rp-cond-rule-help-toggle'));
        // The testid also marks the "Loading what a condition can read." state; the message is the settled one.
        await waitFor(() => expect(screen.getByTestId('rp-cond-help-unavailable')).toHaveTextContent(/evaluator could not be reached/));
    });
});

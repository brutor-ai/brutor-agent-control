/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ events: vi.fn(), decisions: vi.fn() }));
const session = vi.hoisted(() => ({
    gatewayClient: {
        fetchRunEvents: (...a: unknown[]): unknown => mocks.events(...a),
        fetchRunPolicyDecisions: (...a: unknown[]): unknown => mocks.decisions(...a),
    },
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));

import RunEventTimeline from '../RunEventTimeline';

const ev = (seq: number, o: object = {}) => ({
    seq, action: `mcp:bureau/verify`, decision: 'allowed', phase: 'response', provenance: 'gateway_observed', durability: 'sync',
    facts: { verified: true, ssn: '(sensitive)' }, factsState: 'extracted', sourceTrusted: true, finalReason: null, pending: false, statusCode: 200,
    success: true, durationMs: 12, occurredAt: null, ...o,
});
const hist = (o: object = {}) => ({ events: 2, totalBytes: 2048, level: 0, incomplete: false, maxEvents: 100000, ...o });

describe('RunEventTimeline', () => {
    beforeEach(() => {
        mocks.events.mockReset();
        mocks.decisions.mockReset().mockResolvedValue([]);
    });

    it('shows seq, action, decision, phase, facts with sensitive masked, trust and durability', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1)], nextAfterSeq: null, history: hist() });
        render(<RunEventTimeline runId="r1" />);
        const row = await screen.findByTestId('rev-row-1');
        expect(row).toHaveTextContent('mcp:bureau/verify');
        expect(row).toHaveTextContent('allowed');
        expect(row).toHaveTextContent('(sensitive)');
        expect(row).toHaveTextContent(/trusted/i);
        expect(row).toHaveTextContent(/written before/i);
    });

    it('says an untrusted source gave no facts, and names an a2a pending timeout', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1, { facts: null, factsState: 'untrusted', sourceTrusted: false, finalReason: 'a2a_pending_timeout', durability: 'async' })], nextAfterSeq: null, history: hist() });
        render(<RunEventTimeline runId="r1" />);
        const row = await screen.findByTestId('rev-row-1');
        expect(row).toHaveTextContent(/not a trusted fact source/i);
        expect(row).toHaveTextContent(/pending timeout/i);
    });

    it('pages by seq', async () => {
        mocks.events.mockResolvedValueOnce({ events: [ev(1)], nextAfterSeq: 1, history: hist() }).mockResolvedValueOnce({ events: [ev(2)], nextAfterSeq: null, history: hist() });
        render(<RunEventTimeline runId="r1" />);
        fireEvent.click(await screen.findByTestId('rev-more'));
        await screen.findByTestId('rev-row-2');
        expect(mocks.events).toHaveBeenLastCalledWith('r1', { afterSeq: 1, limit: 200 });
        expect(screen.queryByTestId('rev-more')).toBeNull();
    });

    it('highlights the events a decision relied on', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1), ev(2)], nextAfterSeq: null, history: hist() });
        mocks.decisions.mockResolvedValue([{ seq: 3, policyId: 'kyc', policyVersion: 1, kind: 'requires', verdict: 'deny', mode: 'enforce', reason: 'no_event', reliedOnSeqs: [2] }]);
        render(<RunEventTimeline runId="r1" />);
        const d = await screen.findByTestId('rev-decision-kyc-3');
        expect(d).toHaveTextContent('no_event');
        fireEvent.click(d);
        expect(screen.getByTestId('rev-row-2')).toHaveAttribute('data-relied', 'true');
        expect(screen.getByTestId('rev-row-1')).toHaveAttribute('data-relied', 'false');
    });

    it('links a verdict to its policy when the host can open it', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1)], nextAfterSeq: null, history: hist() });
        mocks.decisions.mockResolvedValue([{ seq: 3, policyId: 'kyc', policyVersion: 1, kind: 'requires', verdict: 'deny', mode: 'enforce', reason: null, reliedOnSeqs: [] }]);
        const open = vi.fn();
        const { unmount } = render(<RunEventTimeline runId="r1" onOpenPolicy={open} />);
        fireEvent.click(await screen.findByTestId('rev-policy-link-kyc-3'));
        expect(open).toHaveBeenCalledWith('kyc');
        unmount();
        render(<RunEventTimeline runId="r1" />);
        await screen.findByTestId('rev-decision-kyc-3');
        expect(screen.queryByTestId('rev-policy-link-kyc-3')).toBeNull();
    });

    it('draws the history bar against the 100,000 event limit with the 80 percent mark', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1)], nextAfterSeq: null, history: hist({ events: 85000, level: 80 }) });
        render(<RunEventTimeline runId="r1" />);
        const bar = await screen.findByTestId('rev-history');
        expect(bar).toHaveTextContent('85,000');
        expect(bar).toHaveTextContent('100,000');
        expect(bar).toHaveTextContent(/80 %/);
        expect(screen.getByTestId('rev-history-mark')).toBeInTheDocument();
    });

    it('says rows were lost', async () => {
        mocks.events.mockResolvedValue({ events: [], nextAfterSeq: null, history: hist({ incomplete: true }) });
        render(<RunEventTimeline runId="r1" />);
        expect(await screen.findByTestId('rev-history-incomplete')).toHaveTextContent(/lost/);
    });

    it('is quiet for a run with no history and says why a failed read failed', async () => {
        mocks.events.mockRejectedValue(new Error('nope'));
        render(<RunEventTimeline runId="r1" />);
        await waitFor(() => expect(screen.getByTestId('rev-error')).toHaveTextContent('nope'));
    });

    describe('a delegate\'s reported outcome', () => {
        const delegate = (seq: number, o: object = {}) => ev(seq, {
            action: 'a2a:screener', provenance: 'delegate_reported', sourceTrusted: null, factsState: 'extracted',
            facts: {
                outcome_id: 'screening_completed.clear', outcome_conformance: 'declared', basis_conformance: 'ok',
                records: [{ kind: 'application', id_hmac: 'abcd', version: '7' }], as_of: '2026-11-18T10:00:00Z', expires: '2026-11-18T10:15:00Z',
                ruleset: 'fc-rules@2026.11.2', dependency_id: 'dep1', delegate_system_id: 'sys-screen',
            }, ...o,
        });

        it('shows the outcome, its basis, record kind and version, as of and expiry, and never the record hash', async () => {
            mocks.events.mockResolvedValue({ events: [delegate(2)], nextAfterSeq: null, history: hist() });
            render(<RunEventTimeline runId="r1" />);
            const facts = await screen.findByTestId('rev-delegate-2');
            expect(facts).toHaveTextContent('screening_completed.clear');
            expect(facts).toHaveTextContent('declared');
            expect(facts).toHaveTextContent('application@7');
            expect(facts).toHaveTextContent('2026-11-18T10:00:00Z');
            expect(facts).toHaveTextContent('2026-11-18T10:15:00Z');
            expect(facts).toHaveTextContent('fc-rules@2026.11.2');
            expect(facts).not.toHaveTextContent('abcd');
            expect(screen.getByTestId('rev-row-2')).toHaveTextContent('Reported by the delegate');
            expect(screen.getByTestId('rev-row-2')).not.toHaveTextContent('Trusted source');
        });

        it('says a delegation is in flight while its outcome is pending', async () => {
            mocks.events.mockResolvedValue({ events: [delegate(2, { facts: null, factsState: 'none', phase: 'request', pending: true })], nextAfterSeq: null, history: hist() });
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-delegate-pending-2')).toHaveTextContent(/in flight/);
            expect(screen.getByTestId('rev-delegate-pending-2')).not.toHaveTextContent(/appears|inferred/);
        });

        it('does not call a request-phase event with no facts pending unless the read says so', async () => {
            mocks.events.mockResolvedValue({ events: [delegate(2, { facts: null, factsState: 'none', phase: 'request', pending: false })], nextAfterSeq: null, history: hist() });
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-delegate-none-2')).toBeInTheDocument();
            expect(screen.queryByTestId('rev-delegate-pending-2')).toBeNull();
        });

        it('says a final delegate event without an outcome reported none, and names the pending timeout', async () => {
            mocks.events.mockResolvedValue({
                events: [delegate(2, { facts: { dependency_id: 'dep1', delegate_system_id: 's' } }), delegate(4, { facts: null, phase: 'request', finalReason: 'a2a_pending_timeout' })],
                nextAfterSeq: null, history: hist(),
            });
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-delegate-none-2')).toHaveTextContent(/no outcome/);
            expect(screen.getByTestId('rev-delegate-none-4')).toBeInTheDocument();
            expect(screen.getByTestId('rev-row-4')).toHaveTextContent(/A2A pending timeout/);
            expect(screen.queryByTestId('rev-delegate-pending-4')).toBeNull();
        });
    });

    describe('the reason of a verdict', () => {
        const decision = (o: object) => ({ seq: 9, policyId: 'recommend', policyVersion: 2, kind: 'consumes', verdict: 'deny', mode: 'enforce', reliedOnSeqs: [2], ...o });
        const delegateEvent = (facts: object) => ev(2, { action: 'a2a:screener', provenance: 'delegate_reported', facts });

        it.each([
            ['expired', { expires: '2026-11-18T10:15:00Z' }, 'the outcome expired at 2026-11-18T10:15:00Z'],
            ['expired', { as_of: '2026-11-18T09:00:00Z' }, 'data, as of 2026-11-18T09:00:00Z, is older'],
            ['basis_nonconforming', { basis_conformance: 'invalid' }, 'has basis invalid'],
            ['version_mismatch', { records: [{ kind: 'application', version: '7' }] }, 'the outcome was for application@7'],
            ['ruleset_not_accepted', { ruleset: 'old@1' }, 'used ruleset old@1, which this policy does not accept'],
            ['record_mismatch', {}, 'are for other records'],
            ['no_outcome', { outcome_id: 'screening_completed.hit' }, 'is screening_completed.hit'],
        ])('puts %s in words from the event it relied on', async (reason, facts, text) => {
            mocks.events.mockResolvedValue({ events: [delegateEvent(facts)], nextAfterSeq: null, history: hist() });
            mocks.decisions.mockResolvedValue([decision({ reason })]);
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-clause-recommend-9')).toHaveTextContent(text);
        });

        it('says basis not judged when the relied-on event has none, and no outcome when nothing was relied on', async () => {
            mocks.events.mockResolvedValue({ events: [delegateEvent({ outcome_id: 'x' })], nextAfterSeq: null, history: hist() });
            mocks.decisions.mockResolvedValue([decision({ reason: 'basis_nonconforming' }), decision({ seq: 10, reason: 'no_outcome', reliedOnSeqs: [] })]);
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-clause-recommend-9')).toHaveTextContent('has basis not judged');
            expect(screen.getByTestId('rev-clause-recommend-10')).toHaveTextContent('no outcome from the delegate is recorded');
        });

        it('words the reasons of the other kinds, shows an unknown one as sent and has no clause for a pass', async () => {
            mocks.events.mockResolvedValue({ events: [ev(1)], nextAfterSeq: null, history: hist() });
            mocks.decisions.mockResolvedValue([
                decision({ seq: 3, policyId: 'cap', kind: 'sum_at_most', reason: 'limit_reached' }),
                decision({ seq: 4, policyId: 'xor', kind: 'exclusive', reason: 'other_side_taken' }),
                decision({ seq: 5, policyId: 'once', kind: 'once_per', reason: 'already_used' }),
                decision({ seq: 6, policyId: 'odd', kind: 'requires', reason: 'brand_new_reason' }),
                decision({ seq: 7, policyId: 'ok', kind: 'requires', verdict: 'pass', reason: null }),
            ]);
            render(<RunEventTimeline runId="r1" />);
            expect(await screen.findByTestId('rev-clause-cap-3')).toHaveTextContent('The limit is reached');
            expect(screen.getByTestId('rev-clause-xor-4')).toHaveTextContent('other action is already in the run');
            expect(screen.getByTestId('rev-clause-once-5')).toHaveTextContent('already used');
            expect(screen.getByTestId('rev-clause-odd-6')).toHaveTextContent('brand_new_reason');
            expect(screen.queryByTestId('rev-clause-ok-7')).toBeNull();
        });
    });

    it('says the run policy decisions could not be read, with what the other side said', async () => {
        mocks.events.mockResolvedValue({ events: [ev(1)], nextAfterSeq: null, history: hist() });
        mocks.decisions.mockRejectedValue(new Error('The gateway is not reachable'));
        render(<RunEventTimeline runId="r1" />);
        expect(await screen.findByTestId('read-failed')).toHaveTextContent(/Failed to load the run policy decisions of this run.*not reachable/);
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockStatus = vi.fn();
const mockBuild = vi.fn();
const mockRun = vi.fn();
const mockCases = vi.fn();
const mockUpdateCase = vi.fn();
const mockAccept = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchReplayStatus: mockStatus,
        buildReplaySuite: mockBuild,
        requestReplayRun: mockRun,
        listReplayCases: mockCases,
        updateReplayCase: mockUpdateCase,
        acceptRemovedReplayCases: mockAccept,
    }),
}));

import ReplayPanel from '../ReplayPanel';
import { REPLAY_VERDICTS, verdictHint } from '../../../lib/replayVerdicts';

function noSuite() {
    return {
        bound: false,
        replayable: true,
        enabled: true,
        case_count: 0,
        coverage: {},
        gate_state: 'no_suite' as const,
    };
}

function withSuite(overrides: Record<string, unknown> = {}) {
    return {
        suite_id: 'suite-1',
        suite_name: 'pre-v5-promotion',
        bound: true,
        replayable: true,
        enabled: true,
        pass_threshold: 0.9,
        case_count: 30,
        coverage: { completed: 18, errored: 7, exhausted: 5 },
        last_run: null,
        gate_state: 'never_run' as const,
        ...overrides,
    };
}

function finishedRun(overrides: Record<string, unknown> = {}) {
    return {
        id: 'rr-1',
        suite_id: 'suite-1',
        ai_system_id: 'sys-1',
        status: 'completed',
        started_at: '2026-07-29T12:00:00Z',
        finished_at: '2026-07-29T12:01:00Z',
        total_cases: 30,
        matched: 28,
        policy_changed: 1,
        outcome_changed: 1,
        failed: 0,
        skipped: 0,
        pass_rate: 0.9,
        critical_outcome_changed: 0,
        is_finished: true,
        ...overrides,
    };
}

describe('ReplayPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockStatus.mockResolvedValue(noSuite());
        mockCases.mockResolvedValue({ suite_id: 'suite-1', cases: [], critical_cases: 0 });
    });

    function aCase(id: string, criticality: 'normal' | 'critical', stratum = 'terminal:completed') {
        return {
            id,
            source_run_id: `run-${id}`,
            stratum,
            recorded_terminal_state: 'completed',
            recorded_action_count: 4,
            criticality,
            side_effect_policy: 'mock',
            enabled: true,
        };
    }

    it('lists the suite\u2019s cases with which are critical, and marks one critical', async () => {
        mockStatus.mockResolvedValue(withSuite());
        mockCases.mockResolvedValue({
            suite_id: 'suite-1',
            cases: [aCase('c1', 'critical'), aCase('c2', 'normal')],
            critical_cases: 1,
        });
        mockUpdateCase.mockResolvedValue(aCase('c2', 'critical'));
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('replay-cases')).toBeInTheDocument());
        expect(mockCases).toHaveBeenCalledWith('sys-1', 'suite-1');
        expect(screen.getByTestId('critical-count')).toHaveTextContent('1 of 2 cases critical');
        const c1 = screen.getByTestId('case-critical-c1');
        const c2 = screen.getByTestId('case-critical-c2');
        expect(c1).toBeChecked();
        expect(c2).not.toBeChecked();
        fireEvent.click(c2);
        await waitFor(() => expect(mockUpdateCase).toHaveBeenCalledWith('sys-1', 'suite-1', 'c2', 'critical'));
        await waitFor(() => expect(mockCases).toHaveBeenCalledTimes(2));
    });

    it('explains what replay is when nothing is bound, rather than showing an empty box', async () => {
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() =>
            expect(screen.getByTestId('replay-gate-state')).toBeInTheDocument()
        );
        expect(screen.getByText(/No replay suite bound/)).toBeInTheDocument();
        expect(screen.getByText(/Nothing gates promotion yet/)).toBeInTheDocument();
    });

    it('does not offer to run a replay when no suite exists', async () => {
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(mockStatus).toHaveBeenCalled());
        expect(screen.queryByTestId('run-replay')).not.toBeInTheDocument();
    });

    it('leaves gate binding off by default', async () => {
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(mockStatus).toHaveBeenCalled());
        fireEvent.click(screen.getByTestId('toggle-build'));

        // The API defaults this off so an operator reads the coverage report
        // before a suite starts deciding whether releases ship. The UI must
        // not quietly re-enable it.
        expect(screen.getByTestId('bind-to-gate')).not.toBeChecked();

        fireEvent.click(screen.getByTestId('build-suite'));
        await waitFor(() => expect(mockBuild).toHaveBeenCalled());
        expect(mockBuild.mock.calls[0][1].bind_to_gate).toBe(false);
    });

    it('shows coverage gaps as prominently as coverage', async () => {
        // The finding this guards: a gate that reports a clean pass while
        // silently covering none of the errored runs is worse than no gate,
        // because it converts absent evidence into apparent assurance.
        mockBuild.mockResolvedValue({
            suite_id: 'suite-1',
            name: 's',
            eligible_runs: 200,
            cases_created: 30,
            coverage: { completed: 30 },
            coverage_gaps: ['errored', 'exhausted'],
            bound_to_gate: false,
            warnings: [],
        });
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(mockStatus).toHaveBeenCalled());
        fireEvent.click(screen.getByTestId('toggle-build'));
        fireEvent.click(screen.getByTestId('build-suite'));

        await waitFor(() =>
            expect(screen.getByTestId('coverage-gaps')).toBeInTheDocument()
        );
        expect(screen.getByText(/Not covered: errored, exhausted/)).toBeInTheDocument();
        expect(
            screen.getByText(/A pass from this suite says nothing about them/)
        ).toBeInTheDocument();
    });

    it('reports the verdict breakdown, not just a pass rate', async () => {
        mockStatus.mockResolvedValue(
            withSuite({ gate_state: 'passing', last_run: finishedRun() })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('last-run')).toBeInTheDocument());

        // Outcome-changed is the release-relevant kind and must be visible
        // separately — a single changed authorization outcome matters more
        // than a 90% pass rate.
        expect(screen.getByText('Outcome changed')).toBeInTheDocument();
        expect(screen.getByText('Policy changed')).toBeInTheDocument();
        expect(screen.queryByText('Shape changed')).toBeNull();
        expect(screen.getByText('Skipped')).toBeInTheDocument();
        expect(screen.getByText('90.0%')).toBeInTheDocument();
    });

    it('explains each verdict in the core\u2019s words', async () => {
        mockStatus.mockResolvedValue(
            withSuite({ gate_state: 'passing', last_run: finishedRun() })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('last-run')).toBeInTheDocument());
        for (const d of REPLAY_VERDICTS) {
            const tile = screen.getByTestId(`verdict-${d.verdict}`);
            expect(tile).toHaveAttribute('title', verdictHint(d));
            expect(tile).toHaveTextContent(d.label);
        }
    });

    it('names the contract a run evaluated and the one the gate counts', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'never_run',
                gate_contract_id: 'ctr-2',
                gate_contract_version: 2,
                last_run: finishedRun({ contract_id: 'ctr-1' }),
                last_run_contract_version: 1,
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('last-run')).toBeInTheDocument());
        expect(screen.getByTestId('last-run-contract')).toHaveTextContent('contract v1');
        expect(screen.getByTestId('gate-contract')).toHaveTextContent('contract v2');
        expect(screen.getByTestId('gate-contract')).toHaveTextContent('Only a run of it counts');
    });

    it('says a system with no contract has nothing to replay', async () => {
        mockStatus.mockResolvedValue(withSuite({ gate_state: 'no_contract' }));
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() =>
            expect(screen.getByTestId('replay-gate-state')).toHaveTextContent('No contract to replay')
        );
    });

    it('shows a run still in flight as in progress, not as a failed replay', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'running',
                last_run: finishedRun({
                    status: 'running',
                    finished_at: null,
                    is_finished: false,
                    matched: 0,
                    policy_changed: 0,
                    outcome_changed: 0,
                    pass_rate: null,
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByText('Replay in progress')).toBeInTheDocument());
        expect(screen.queryByText('Last replay did not pass')).toBeNull();
    });

    it('calls out a critical outcome change above the pass rate', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'failing',
                last_run: finishedRun({ critical_outcome_changed: 2, pass_rate: 0.97 }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() =>
            expect(screen.getByTestId('critical-change')).toBeInTheDocument()
        );
        expect(screen.getByText(/outweighs a good pass rate/)).toBeInTheDocument();
        // A count, not a flag: `0 && …` would render a literal 0 on the page.
        expect(screen.getByText('2')).toBeInTheDocument();
    });

    it('names each failed case, its reason and its unreadable steps', async () => {
        const reason = "2 recorded step(s) not judged: the step's row does not record whether its action was protected";
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'failing',
                last_run: finishedRun({
                    failed: 1,
                    case_results: [
                        { case_id: 'c1', verdict: 'matched', is_critical: false, reasons: [], unreadable_steps: [] },
                        { case_id: 'c2', verdict: 'failed', is_critical: true, reasons: [reason], unreadable_steps: [3, 7] },
                    ],
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        const row = await screen.findByTestId('failed-case-c2');
        expect(row).toHaveTextContent(reason);
        expect(row).toHaveTextContent('2 steps not judged');
        // The steps are named by their seq in the recorded run, not just counted.
        expect(screen.getByTestId('unreadable-seqs-c2')).toHaveTextContent('steps 3, 7');
        expect(row).toHaveTextContent(/critical/i);
        expect(screen.queryByTestId('failed-case-c1')).toBeNull();
        expect(screen.getByTestId('unreadable-total')).toHaveTextContent('2 steps could not be judged');
    });

    it('names a single unreadable step by its seq', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'failing',
                last_run: finishedRun({
                    failed: 1,
                    case_results: [{ case_id: 'c9', verdict: 'failed', is_critical: false, reasons: ['x'], unreadable_steps: [12] }],
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        const row = await screen.findByTestId('failed-case-c9');
        expect(row).toHaveTextContent('1 step not judged');
        expect(screen.getByTestId('unreadable-seqs-c9')).toHaveTextContent(/^step 12$/);
        expect(screen.getByTestId('unreadable-total')).toHaveTextContent('1 step could not be judged');
    });

    it('totals unreadable steps across cases by list length and bounds a long list', async () => {
        const many = Array.from({ length: 25 }, (_, i) => i + 1);
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'failing',
                last_run: finishedRun({
                    failed: 2,
                    case_results: [
                        { case_id: 'a', verdict: 'failed', is_critical: false, reasons: [], unreadable_steps: many },
                        { case_id: 'b', verdict: 'failed', is_critical: false, reasons: [], unreadable_steps: [4] },
                    ],
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await screen.findByTestId('failed-case-a');
        expect(screen.getByTestId('unreadable-total')).toHaveTextContent('26 steps could not be judged');
        const seqs = screen.getByTestId('unreadable-seqs-a');
        expect(seqs).toHaveTextContent('steps 1, 2, 3');
        expect(seqs).toHaveTextContent('20 and 5 more');
        expect(seqs).not.toHaveTextContent('21');
        expect(screen.getByTestId('failed-case-a')).toHaveTextContent('25 steps not judged');
    });

    it('reads no unreadable steps from a missing or malformed list', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'failing',
                last_run: finishedRun({
                    failed: 1,
                    case_results: [
                        { case_id: 'm', verdict: 'failed', is_critical: false, reasons: ['r'] },
                        // A count where the list belongs is not a list of steps.
                        { case_id: 'n', verdict: 'matched', is_critical: false, reasons: [], unreadable_steps: 3 as unknown as number[] },
                    ],
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await screen.findByTestId('failed-case-m');
        expect(screen.queryByTestId('unreadable-total')).toBeNull();
        expect(screen.queryByTestId('unreadable-seqs-m')).toBeNull();
        expect(screen.queryByTestId('failed-case-n')).toBeNull();
    });

    it('shows no unreadable line when every step was read', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'passing',
                last_run: finishedRun({
                    case_results: [{ case_id: 'c1', verdict: 'matched', is_critical: false, reasons: [], unreadable_steps: [] }],
                }),
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await screen.findByTestId('last-run');
        expect(screen.queryByTestId('unreadable-total')).toBeNull();
        expect(screen.queryByTestId('failed-cases')).toBeNull();
    });

    it('surfaces why a suite is not replayable instead of just disabling the button', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'not_replayable',
                replayable: false,
                not_replayable_reason: 'Recorded steps predate the current contract schema',
            })
        );
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() =>
            expect(screen.getByTestId('not-replayable-reason')).toBeInTheDocument()
        );
        expect(screen.getByTestId('run-replay')).toBeDisabled();
    });

    it('says a requested run is queued rather than implying a verdict', async () => {
        // The control plane writes the request row; gateway-core executes it.
        // Reporting anything but "queued" on the click would be a lie.
        mockStatus.mockResolvedValue(withSuite());
        mockRun.mockResolvedValue({ replay_run_id: 'rr-9', status: 'running', note: '' });
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('run-replay')).toBeInTheDocument());

        fireEvent.click(screen.getByTestId('run-replay'));
        await waitFor(() => expect(screen.getByTestId('run-queued')).toBeInTheDocument());
        expect(mockRun).toHaveBeenCalledWith('sys-1', 'suite-1');
    });

    it('stops polling once the run reports itself finished', async () => {
        mockStatus.mockResolvedValue(withSuite());
        mockRun.mockResolvedValue({ replay_run_id: 'rr-9', status: 'running', note: '' });
        render(<ReplayPanel aiSystemId="sys-1" pollMs={20} />);
        await waitFor(() => expect(screen.getByTestId('run-replay')).toBeInTheDocument());

        fireEvent.click(screen.getByTestId('run-replay'));
        await waitFor(() => expect(screen.getByTestId('run-queued')).toBeInTheDocument());

        // Terminate on the run's own `is_finished`, not on a status string, so
        // a state this UI has never heard of still ends the poll.
        mockStatus.mockResolvedValue(
            withSuite({ gate_state: 'passing', last_run: finishedRun() })
        );
        await waitFor(() =>
            expect(screen.queryByTestId('run-queued')).not.toBeInTheDocument()
        );

        const callsWhenDone = mockStatus.mock.calls.length;
        await new Promise((r) => setTimeout(r, 120));
        expect(mockStatus.mock.calls.length).toBe(callsWhenDone);
    });

    it('surfaces an API failure instead of rendering an empty panel', async () => {
        mockStatus.mockRejectedValue(new Error('control plane unreachable'));
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() =>
            expect(screen.getByText('control plane unreachable')).toBeInTheDocument()
        );
    });

    it('lets an unbound suite be reviewed and run, and says it is not gating', async () => {
        // The API has no bind endpoint — binding happens only at build time —
        // so an operator who left the box unticked must still be able to read
        // the suite and run it. Without this, "review the coverage before you
        // bind" is a dead end: the run executes and its verdict is invisible.
        mockBuild.mockResolvedValue({
            suite_id: 'suite-new',
            name: 's',
            eligible_runs: 176,
            cases_created: 30,
            coverage: { 'terminal:completed': 12 },
            coverage_gaps: [],
            bound_to_gate: false,
            warnings: [],
        });
        mockRun.mockResolvedValue({ replay_run_id: 'rr-1', status: 'running', note: '' });
        render(<ReplayPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(mockStatus).toHaveBeenCalled());
        fireEvent.click(screen.getByTestId('toggle-build'));

        // After building, the panel inspects the new suite by id — `bound`
        // stays false because the gate still reads nothing.
        mockStatus.mockResolvedValue(
            withSuite({ suite_id: 'suite-new', bound: false, gate_state: 'never_run' })
        );
        fireEvent.click(screen.getByTestId('build-suite'));

        await waitFor(() => expect(screen.getByTestId('not-bound-note')).toBeInTheDocument());
        expect(mockStatus).toHaveBeenLastCalledWith('sys-1', 'suite-new');

        fireEvent.click(screen.getByTestId('run-replay'));
        await waitFor(() => expect(mockRun).toHaveBeenCalledWith('sys-1', 'suite-new'));
    });

    it('a stale suite says why it does not gate, and can be accepted without the removed cases', async () => {
        mockStatus.mockResolvedValue(
            withSuite({
                gate_state: 'stale',
                cases_removed: 2,
                stale_since: '2026-11-22T10:00:00Z',
                stale_reason: '2 case(s) removed since the suite was built (erasure)',
            })
        );
        mockAccept.mockResolvedValue(withSuite({ gate_state: 'never_run', cases_removed: 2 }));
        render(<ReplayPanel aiSystemId="sys-1" />);
        const stale = await screen.findByTestId('stale-suite');
        expect(stale.textContent).toContain('2 case(s) removed');
        fireEvent.click(screen.getByTestId('accept-removed-cases'));
        await waitFor(() => expect(mockAccept).toHaveBeenCalledWith('sys-1', 'suite-1'));
        await waitFor(() => expect(screen.queryByTestId('stale-suite')).toBeNull());
    });

    it('says when the configuration changed after the contract the gate binds to', async () => {
        mockStatus.mockResolvedValue(withSuite({ gate_state: 'config_drifted', gate_contract_version: 3 }));
        render(<ReplayPanel aiSystemId="sys-1" />);
        expect((await screen.findByTestId('config-drifted')).textContent).toContain('replay of v3 is not');
    });
});

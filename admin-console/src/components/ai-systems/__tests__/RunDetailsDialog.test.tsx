/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run details → Evidence record: when the rollup carries a
 * `record_id`, the dialog groups it and offers "View record", which opens
 * the same record dialog the ledger uses.
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

vi.mock('../RunEvidenceSection', () => ({
    default: (p: { rootTaskId: string }) => <div data-testid="run-evidence-stub">{p.rootTaskId}</div>,
}));

vi.mock('../RunEventTimeline', () => ({
    default: (p: { runId: string }) => <div data-testid="run-event-timeline-stub">{p.runId}</div>,
}));

vi.mock('../../compliance/RecordDialog', () => ({
    default: (p: { recordId: string }) => <div data-testid="record-dialog-stub">{p.recordId}</div>,
}));

import RunDetailsDialog from '../RunDetailsDialog';
import type { RunSummary } from '../../../lib/aiSystemTypes';

const RUN = {
    id: 'run-1',
    root_task_id: 'run-1',
    via_system_ids: [],
    terminal_state: 'completed',
    finalized_by: 'client',
} as unknown as RunSummary;

describe('RunDetailsDialog evidence record', () => {
    it('groups record_id and opens the shared record dialog', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, record_id: 'rec-42' });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const group = await screen.findByTestId('run-details-group-evidence-record');
        expect(group).toHaveTextContent('rec-42');
        fireEvent.click(screen.getByTestId('run-details-view-record'));
        expect(screen.getByTestId('record-dialog-stub')).toHaveTextContent('rec-42');
    });

    it('mounts the sealed-steps section for the run root', () => {
        render(<RunDetailsDialog run={RUN} onClose={vi.fn()} />);
        expect(screen.getByTestId('run-evidence-stub')).toHaveTextContent('run-1');
    });

    it('omits the group and the button when the run has no record', () => {
        render(<RunDetailsDialog run={RUN} onClose={vi.fn()} />);
        expect(screen.queryByTestId('run-details-group-evidence-record')).toBeNull();
        expect(screen.queryByTestId('run-details-view-record')).toBeNull();
    });
});

describe('RunDetailsDialog implementation', () => {
    it('shows the run’s release with its trust and the normalised client label', async () => {
        const fetchRun = vi.fn().mockResolvedValue({
            ...RUN,
            agent_impl_name: 'screening-agent',
            agent_impl_version: '1.5.0',
            agent_impl_build: null,
            agent_impl_trust: 'declared',
            implementation_fingerprints: { instructions: [`sha256:${'a'.repeat(64)}`] },
            client_label: 'python-httpx',
        });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const group = await screen.findByTestId('run-details-group-implementation');
        const line = screen.getByTestId('run-details-release');
        expect(line).toHaveTextContent('screening-agent@1.5.0');
        expect(screen.getByTestId('trust-badge')).toHaveAttribute('data-trust', 'declared');
        // A run's own release is not judged here: no approval badge.
        expect(screen.queryByTestId('approval-badge')).toBeNull();
        expect(screen.getByTestId('run-details-client')).toHaveTextContent('via client python-httpx');
        expect(group).toHaveTextContent('implementation_fingerprints');
    });

    it('says so when the run declared no release', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, agent_impl_name: null, agent_impl_version: null });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        await screen.findByTestId('run-details-group-implementation');
        expect(screen.getByTestId('run-details-release')).toHaveTextContent('No release declared on this run.');
    });
});

describe('RunDetailsDialog outcome', () => {
    it('groups the three answers and the run class, with the cause in words', async () => {
        const fetchRun = vi.fn().mockResolvedValue({
            ...RUN,
            terminal_state: 'errored',
            run_class: 'failed',
            outcome_id: null,
            outcome_conformance: 'unreported',
            outcome_counts_toward_baseline: null,
            outcome_contract_version: 7,
            error_cause: 'model_unavailable',
        });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const group = await screen.findByTestId('run-details-group-outcome');
        expect(screen.getByTestId('run-details-class')).toHaveTextContent('Failed');
        expect(screen.getByTestId('run-details-error-cause')).toHaveTextContent('Model unavailable');
        expect(screen.getByTestId('run-field-error_cause')).toHaveTextContent('Model unavailable (model_unavailable)');
        expect(screen.getByTestId('run-field-run_class')).toHaveTextContent('Failed (failed)');
        expect(screen.getByTestId('run-field-outcome_conformance')).toHaveTextContent('unreported');
        expect(screen.getByTestId('run-field-outcome_contract_version')).toHaveTextContent('v7');
        expect(group).toHaveTextContent('Not reported');
    });

    it('marks a declared no-work outcome, never as a success', async () => {
        const fetchRun = vi.fn().mockResolvedValue({
            ...RUN,
            run_class: 'no_work',
            outcome_id: 'no_applications_available',
            outcome_conformance: 'declared',
            outcome_counts_toward_baseline: false,
            outcome_contract_version: 7,
            error_cause: null,
        });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        await screen.findByTestId('run-details-group-outcome');
        const cls = screen.getByTestId('run-details-class');
        expect(cls).toHaveTextContent('No work');
        expect(cls.className).not.toMatch(/emerald|green/);
        expect(screen.getByTestId('outcome-baseline-run-1')).toHaveTextContent('no work');
        expect(screen.getByTestId('outcome-run-1')).toHaveTextContent('no_applications_available');
        expect(screen.queryByTestId('run-details-error-cause')).toBeNull();
        expect(screen.getByTestId('run-field-outcome_counts_toward_baseline')).toHaveTextContent('no');
    });

    it('no longer lists a client-reported outcome', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, run_class: 'success' });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const when = await screen.findByTestId('run-details-group-when');
        expect(when).not.toHaveTextContent('client_outcome');
    });
});

describe('RunDetailsDialog credential attribution', () => {
    it('labels a run at bound_key network-attributed, beside its lowest level', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, credential_assurance_min: 'bound_key', credential_attribution: 'network' });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const label = await screen.findByTestId('run-attribution-run-1');
        expect(label).toHaveTextContent('Network-attributed');
        expect(label).toHaveAttribute('title', expect.stringMatching(/not by workload/));
        expect(screen.getByTestId('run-details-group-credential')).toHaveTextContent('bound_key');
    });

    it('labels nothing for a run with no attribution', () => {
        render(<RunDetailsDialog run={RUN} onClose={vi.fn()} />);
        expect(screen.queryByTestId('run-attribution-run-1')).toBeNull();
    });
});

describe('RunDetailsDialog continuity', () => {
    it('counts the run\'s steps per way they joined it', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, continuity: { handle: 7, chain: 2, asserted: 1, minted: 0 } });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const group = await screen.findByTestId('run-details-group-continuity');
        expect(within(group).getByTestId('run-details-continuity-handle')).toHaveTextContent('7 Run handle');
        expect(within(group).getByTestId('run-details-continuity-chain')).toHaveTextContent('2 Verified delegation chain');
        expect(within(group).getByTestId('run-details-continuity-asserted')).toHaveTextContent('1 Run id asserted by the caller');
        expect(within(group).getByTestId('run-details-continuity-minted')).toHaveTextContent('0 No proof of the run');
    });

    it('has no continuity group for a run that carries no counts', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        await screen.findByTestId('run-details-group-when');
        expect(screen.queryByTestId('run-details-group-continuity')).toBeNull();
    });

    it('names the opening of a run opened before its first step, as no call', async () => {
        const fetchRun = vi.fn().mockResolvedValue({
            ...RUN,
            started_at: '2026-11-20T12:00:00Z',
            actions: [
                { proxy_type: 'run', proxy_subtype: 'run_open', opened_by: 'api', timestamp: '2026-11-20T12:00:00Z' },
                { proxy_type: 'llm', model: 'gpt', timestamp: '2026-11-20T12:00:01Z' },
            ],
        });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        const line = await screen.findByTestId('run-details-opened');
        expect(line).toHaveTextContent('Run opened by the run API');
        expect(line).toHaveTextContent('not a call');
    });

    it('says nothing of an opening for a run that began with its first step', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, started_at: '2026-11-20T12:00:00Z', actions: [{ proxy_type: 'llm' }] });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        await screen.findByTestId('run-details-group-when');
        expect(screen.queryByTestId('run-details-opened')).toBeNull();
    });
});

describe('RunDetailsDialog principal hold', () => {
    const HELD = {
        id: 'iv-1', tenant_id: 'default', root_task_id: 'run-1', action: 'abort', reason: 'x',
        steps_blocked: 0, status: 'requested', took_effect: false,
        hold_principal: true, held_principal_ref: 'agent:a1', principal_restored_at: null, principal_restored_by: null,
    };

    it('shows the principal a stop of this run held, and restores it after a confirmation', async () => {
        const fetchIntervention = vi
            .fn()
            .mockResolvedValueOnce({ intervention: HELD })
            .mockResolvedValueOnce({ intervention: { ...HELD, principal_restored_at: '2026-11-21T09:00:00Z', principal_restored_by: 'alice' } });
        const onRestorePrincipal = vi.fn().mockResolvedValue({});
        render(<RunDetailsDialog run={RUN} fetchIntervention={fetchIntervention} onRestorePrincipal={onRestorePrincipal} onClose={vi.fn()} />);
        expect(await screen.findByTestId('run-details-held-principal')).toHaveTextContent('agent:a1');
        expect(fetchIntervention).toHaveBeenCalledWith('run-1');
        fireEvent.click(screen.getByTestId('run-details-restore-principal'));
        expect(onRestorePrincipal).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('run-details-restore-principal-confirm'));
        await waitFor(() => expect(onRestorePrincipal).toHaveBeenCalledWith('run-1'));
        expect(await screen.findByTestId('run-details-principal-restored')).toHaveTextContent('Restored by alice');
        expect(screen.queryByTestId('run-details-restore-principal')).toBeNull();
    });

    it('offers no restore without the permission to stop runs', async () => {
        render(<RunDetailsDialog run={RUN} fetchIntervention={vi.fn().mockResolvedValue({ intervention: HELD })} onClose={vi.fn()} />);
        await screen.findByTestId('run-details-held-principal');
        expect(screen.queryByTestId('run-details-restore-principal')).toBeNull();
    });

    it('shows nothing for a stop that held nobody', async () => {
        const fetchIntervention = vi.fn().mockResolvedValue({ intervention: { ...HELD, hold_principal: false, held_principal_ref: null } });
        render(<RunDetailsDialog run={RUN} fetchIntervention={fetchIntervention} onRestorePrincipal={vi.fn()} onClose={vi.fn()} />);
        await waitFor(() => expect(fetchIntervention).toHaveBeenCalled());
        expect(screen.queryByTestId('run-details-principal-hold')).toBeNull();
    });

    it('says in words when the principal was already restored', async () => {
        const refusal = Object.assign(new Error('409'), { details: { detail: { code: 'principal_already_restored' } } });
        render(
            <RunDetailsDialog
                run={RUN}
                fetchIntervention={vi.fn().mockResolvedValue({ intervention: HELD })}
                onRestorePrincipal={vi.fn().mockRejectedValue(refusal)}
                onClose={vi.fn()}
            />,
        );
        fireEvent.click(await screen.findByTestId('run-details-restore-principal'));
        fireEvent.click(screen.getByTestId('run-details-restore-principal-confirm'));
        expect(await screen.findByTestId('run-details-restore-error')).toHaveTextContent('already been restored');
    });

    it('passes the hold choice of the stop through, and reads the stop again', async () => {
        const onAbort = vi.fn().mockResolvedValue(undefined);
        const fetchIntervention = vi.fn().mockResolvedValue({ intervention: null });
        const live = { ...RUN, terminal_state: null } as unknown as RunSummary;
        render(<RunDetailsDialog run={live} onAbort={onAbort} fetchIntervention={fetchIntervention} onClose={vi.fn()} />);
        fireEvent.click(screen.getByTestId('run-details-abort'));
        fireEvent.click(screen.getByTestId('abort-hold-principal'));
        fireEvent.change(screen.getByTestId('abort-reason'), { target: { value: 'leak' } });
        fireEvent.click(screen.getByTestId('abort-confirm'));
        await waitFor(() => expect(onAbort).toHaveBeenCalledWith('run-1', 'leak', { holdPrincipal: true }));
        await waitFor(() => expect(fetchIntervention).toHaveBeenCalledTimes(2));
    });
});

describe('RunDetailsDialog stop that cannot be read', () => {
    it('says so rather than showing no hold', async () => {
        render(<RunDetailsDialog run={RUN} fetchIntervention={vi.fn().mockRejectedValue(new Error('timeout'))} onClose={vi.fn()} />);
        expect(await screen.findByTestId('run-details-intervention-error')).toHaveTextContent('timeout: whether it held a principal is not shown');
    });
});

describe('RunDetailsDialog run history', () => {
    it('shows the run policy counts and the history timeline of the run', async () => {
        const fetchRun = vi.fn().mockResolvedValue({ ...RUN, run_policy_denial_count: 2, run_history_events: 9, run_history_level: 0 });
        render(<RunDetailsDialog run={RUN} fetchRun={fetchRun} onClose={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('run-field-run_policy_denial_count')).toHaveTextContent('2'));
        expect(screen.getByTestId('run-details-group-run-policies-and-history')).toBeInTheDocument();
        expect(screen.getByTestId('run-event-timeline-stub')).toHaveTextContent('run-1');
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The run continuity of an AI System, as an operator reads it: what the
 * gateway enforces and where that comes from, what is declared, the stage
 * default, the promotion gate's verdict, the protected actions and the
 * ceilings per principal with their sources.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

import type { RunContinuitySettings } from '../../../lib/runContinuity';
import type { LifecycleResponse } from '../../../lib/aiSystemTypes';

const mocks = vi.hoisted(() => ({
    fetchContinuity: vi.fn(),
    putContinuity: vi.fn(),
    fetchLifecycle: vi.fn(),
    fetchAISystems: vi.fn(),
}));

// One session for the whole file, as the provider gives one: the panel keys its load on the client.
const session = vi.hoisted(() => ({
    gatewayClient: {
        fetchAISystemRunContinuity: (id: string): unknown => mocks.fetchContinuity(id),
        putAISystemRunContinuity: (id: string, value: string): unknown => mocks.putContinuity(id, value),
        fetchAISystemLifecycle: (id: string): unknown => mocks.fetchLifecycle(id),
    },
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({ fetchAISystems: mocks.fetchAISystems }),
}));

import RunContinuityPanel from '../RunContinuityPanel';

const SETTINGS: RunContinuitySettings = {
    aiSystemId: 'sys-1',
    declared: 'optional',
    effective: 'required_for_protected',
    effectiveSource: { kind: 'production_default', groupId: 'sys-1' },
    protectedActions: [{ action: 'get_credit_report', source: 'data_scope' }],
    ceilings: [
        { term: 'max_new_runs_per_window', value: 200, source: 'default' },
        { term: 'new_runs_window_seconds', value: 3600, source: 'default' },
        { term: 'max_open_runs_per_principal', value: 20, source: 'envelope' },
    ],
    configDrifted: false,
};

const LIFECYCLE: LifecycleResponse = {
    ai_system_id: 'sys-1',
    current_stage: 'approved',
    transitions: [
        {
            to_stage: 'active',
            allowed: false,
            requirements: [
                {
                    key: 'run_continuity_enforced',
                    label: 'Protected actions run with gateway run identity',
                    satisfied: false,
                    detail: '1 protected action(s) ran without a run handle or a verified chain in the last 7 days: get_credit_report (3 calls, last yesterday)',
                },
            ],
            unmet: [],
        },
    ],
};

describe('RunContinuityPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mocks.fetchContinuity.mockResolvedValue(SETTINGS);
        mocks.fetchLifecycle.mockResolvedValue(LIFECYCLE);
        mocks.fetchAISystems.mockResolvedValue({ systems: [{ id: 'sys-parent', name: 'lending', display_name: 'Lending' }], total: 1 });
    });

    it('shows what the gateway enforces and that the stage default sets it', async () => {
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('run-continuity-effective-value')).toHaveTextContent('Required for protected actions');
        expect(screen.getByTestId('run-continuity-effective-source')).toHaveTextContent('production default of this AI System');
        expect(mocks.fetchContinuity).toHaveBeenCalledWith('sys-1');
    });

    it('names the AI System a nested system takes its value from', async () => {
        mocks.fetchContinuity.mockResolvedValue({ ...SETTINGS, effective: 'required', effectiveSource: { kind: 'setting', groupId: 'sys-parent' } });
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        const source = await screen.findByTestId('run-continuity-effective-source');
        await waitFor(() => expect(source).toHaveTextContent('declared for Lending, the AI System this one is nested in'));
    });

    it('shows the declared value, the stage default, the protected actions and the stage', async () => {
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        await screen.findByTestId('run-continuity-panel');
        expect(screen.getByTestId('run-continuity-option-optional').querySelector('input')).toBeChecked();
        expect(screen.getByTestId('run-continuity-stage-default')).toHaveTextContent('Active or Deprecated');
        expect(await screen.findByTestId('run-continuity-stage')).toHaveTextContent('This AI System is in Approved.');
        expect(screen.getByTestId('run-continuity-protected')).toHaveTextContent('get_credit_report');
    });

    it('shows the promotion gate\'s verdict on run continuity', async () => {
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        const floor = await screen.findByTestId('run-continuity-floor-active');
        expect(floor).toHaveTextContent('Not met');
        expect(floor).toHaveTextContent('for Active');
        expect(floor).toHaveTextContent('get_credit_report (3 calls');
    });

    it('says when no reachable stage asks for run continuity', async () => {
        mocks.fetchLifecycle.mockResolvedValue({ ...LIFECYCLE, transitions: [] });
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('run-continuity-floor-none')).toBeInTheDocument();
    });

    it('shows the ceilings per principal with where each comes from', async () => {
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        await screen.findByTestId('run-continuity-panel');
        expect(screen.getByTestId('run-continuity-ceiling-max_new_runs_per_window')).toHaveTextContent('200');
        expect(screen.getByTestId('run-continuity-ceiling-max_new_runs_per_window')).toHaveTextContent('Default, whatever the run continuity');
        expect(screen.getByTestId('run-continuity-ceiling-max_open_runs_per_principal')).toHaveTextContent('20');
        expect(screen.getByTestId('run-continuity-ceiling-max_open_runs_per_principal')).toHaveTextContent('Declared in the operating envelope');
    });

    it('says the default ceilings apply whatever the run continuity, an optional one included', async () => {
        mocks.fetchContinuity.mockResolvedValue({
            ...SETTINGS,
            effective: 'optional',
            effectiveSource: null,
            ceilings: SETTINGS.ceilings.map((c) => ({ ...c, source: 'default' })),
        });
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        const ceilings = await screen.findByTestId('run-continuity-ceilings');
        expect(ceilings).toHaveTextContent('apply whatever the run continuity');
        expect(ceilings).not.toHaveTextContent('not optional');
        expect(ceilings).not.toHaveTextContent('is enforced');
        expect(screen.getByTestId('run-continuity-ceiling-max_open_runs_per_principal')).toHaveTextContent('Default, whatever the run continuity');
    });

    it('says a declared value below what the gateway enforces does not lower it', async () => {
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('run-continuity-relax-note')).toHaveTextContent('does not lower it');
    });

    it('saves a declared value and reports that live configuration drifted', async () => {
        const onChanged = vi.fn();
        mocks.putContinuity.mockResolvedValue({ ...SETTINGS, declared: 'required', effective: 'required', effectiveSource: { kind: 'setting', groupId: 'sys-1' }, configDrifted: true });
        render(<RunContinuityPanel aiSystemId="sys-1" onChanged={onChanged} />);
        await screen.findByTestId('run-continuity-panel');
        expect(screen.getByTestId('run-continuity-save')).toBeDisabled();
        fireEvent.click(screen.getByTestId('run-continuity-option-required').querySelector('input') as HTMLInputElement);
        fireEvent.click(screen.getByTestId('run-continuity-save'));
        await waitFor(() => expect(mocks.putContinuity).toHaveBeenCalledWith('sys-1', 'required'));
        expect(await screen.findByTestId('run-continuity-notice')).toHaveTextContent('mint a new version');
        expect(screen.getByTestId('run-continuity-effective-value')).toHaveTextContent('Required');
        expect(onChanged).toHaveBeenCalled();
        await waitFor(() => expect(mocks.fetchLifecycle).toHaveBeenCalledTimes(2));
    });

    it('says in words when a value is refused', async () => {
        mocks.putContinuity.mockRejectedValue(
            Object.assign(new Error('422'), { details: { detail: { code: 'run_continuity_invalid', message: 'x', allowed: [] } } }),
        );
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        await screen.findByTestId('run-continuity-panel');
        fireEvent.click(screen.getByTestId('run-continuity-option-required').querySelector('input') as HTMLInputElement);
        fireEvent.click(screen.getByTestId('run-continuity-save'));
        expect(await screen.findByTestId('run-continuity-save-error')).toHaveTextContent('does not accept that value');
    });

    it('still shows the setting when the gate cannot be read, and says so', async () => {
        mocks.fetchLifecycle.mockRejectedValue(new Error('gate down'));
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('run-continuity-floor-error')).toHaveTextContent('gate down');
        expect(screen.getByTestId('run-continuity-effective-value')).toBeInTheDocument();
    });

    it('says when the setting cannot be read', async () => {
        mocks.fetchContinuity.mockRejectedValue(new Error('nope'));
        render(<RunContinuityPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('run-continuity-error')).toHaveTextContent('nope');
    });

    it('opens the operating envelope to edit the ceilings', async () => {
        const onOpenEnvelope = vi.fn();
        render(<RunContinuityPanel aiSystemId="sys-1" onOpenEnvelope={onOpenEnvelope} />);
        fireEvent.click(await screen.findByTestId('run-continuity-open-envelope'));
        expect(onOpenEnvelope).toHaveBeenCalled();
    });
});

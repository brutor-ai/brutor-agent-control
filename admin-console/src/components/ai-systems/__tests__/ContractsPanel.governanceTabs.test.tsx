/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The governance sub-tabs of an AI System: its own, Run continuity among
 * them, which hands off to the operating envelope where the ceilings per
 * principal are declared; and the sub-tabs an extension contributes to the
 * `ai-system.governance-tabs` slot, of which the Community Edition has none.
 */

import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

const gateway = vi.hoisted(() => ({
    fetchAISystemContracts: vi.fn().mockResolvedValue({ contracts: [], total: 0, active_version: null, config_drifted: false }),
    fetchAISystemLifecycle: vi.fn().mockResolvedValue({ ai_system_id: 'sys-1', current_stage: 'proposed', transitions: [] }),
    mintAISystemContract: vi.fn(),
    approveContract: vi.fn(),
    rejectContract: vi.fn(),
    promoteContract: vi.fn(),
    exportContractDocument: vi.fn(),
}));

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => gateway,
}));
vi.mock('../EnvelopePanel', () => ({ default: () => <div data-testid="envelope-panel-stub" /> }));
vi.mock('../EvidencePanel', () => ({ default: () => <div data-testid="evidence-panel-stub" /> }));
vi.mock('../RunPoliciesPanel', () => ({ default: (p: { aiSystemId: string }) => <div data-testid="run-policies-stub">{p.aiSystemId}</div> }));
vi.mock('../FactExtractorsPanel', () => ({ default: () => <div data-testid="fact-extractors-stub" /> }));
vi.mock('../OutcomesPanel', () => ({ default: () => <div data-testid="outcomes-panel-stub" /> }));
vi.mock('../RunContinuityPanel', () => ({
    default: (p: { aiSystemId: string; onOpenEnvelope?: () => void }) => (
        <div data-testid="run-continuity-stub">
            {p.aiSystemId}
            <button type="button" onClick={p.onOpenEnvelope} data-testid="stub-open-envelope" />
        </div>
    ),
}));
vi.mock('../../../hooks/useAdminUsername', () => ({ useAdminUsername: () => 'admin' }));

import { Shield } from 'lucide-react';

import ContractsPanel from '../ContractsPanel';
import { SlotProvider } from '../../../app/SlotProvider';
import { BUILTIN_SLOTS } from '../../../app/builtinSlots';
import type { SlotRegistry } from '../../../app/slots';

describe('ContractsPanel governance sub-tabs', () => {
    it('lists Run continuity after the operating envelope', async () => {
        render(<ContractsPanel aiSystemId="sys-1" />);
        const tabs = (await screen.findAllByRole('tab')).map((t) => t.textContent);
        expect(tabs).toEqual(['Active', 'Outcomes', 'Operating envelope', 'Run continuity', 'Run policies', 'External evidence']);
    });

    it('opens the run continuity of the system, and hands off to the envelope', async () => {
        render(<ContractsPanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('contract-subtab-run-continuity'));
        expect(screen.getByTestId('run-continuity-stub')).toHaveTextContent('sys-1');
        fireEvent.click(screen.getByTestId('stub-open-envelope'));
        expect(screen.getByTestId('envelope-panel-stub')).toBeInTheDocument();
        expect(screen.getByTestId('contract-subtab-envelope')).toHaveAttribute('aria-selected', 'true');
    });

    it('opens Run policies with the fact extractors beneath', async () => {
        render(<ContractsPanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('contract-subtab-run-policies'));
        expect(screen.getByTestId('run-policies-stub')).toHaveTextContent('sys-1');
        expect(screen.getByTestId('fact-extractors-stub')).toBeInTheDocument();
    });

    it('can be opened on Run continuity', async () => {
        render(<ContractsPanel aiSystemId="sys-1" initialSubTab="run-continuity" />);
        expect(await screen.findByTestId('run-continuity-stub')).toBeInTheDocument();
    });
});

describe('ContractsPanel contributed governance sub-tabs', () => {
    it('has none in the Community Edition', async () => {
        expect(BUILTIN_SLOTS['ai-system.governance-tabs'] ?? []).toEqual([]);
        render(
            <SlotProvider slots={BUILTIN_SLOTS}>
                <ContractsPanel aiSystemId="sys-1" />
            </SlotProvider>,
        );
        expect(await screen.findAllByRole('tab')).toHaveLength(6);
    });

    it('renders a contributed sub-tab after its own, and gives it the AI System', async () => {
        const slots: SlotRegistry = {
            'ai-system.governance-tabs': [
                {
                    id: 'extra',
                    label: 'Extra governance',
                    icon: Shield,
                    render: ({ aiSystemId }) => <div data-testid="extra-governance">for {aiSystemId}</div>,
                },
            ],
        };
        render(
            <SlotProvider slots={slots}>
                <ContractsPanel aiSystemId="sys-7" />
            </SlotProvider>,
        );
        const tabs = (await screen.findAllByRole('tab')).map((t) => t.textContent);
        expect(tabs).toEqual(['Active', 'Outcomes', 'Operating envelope', 'Run continuity', 'Run policies', 'External evidence', 'Extra governance']);
        expect(screen.queryByTestId('extra-governance')).toBeNull();
        fireEvent.click(screen.getByTestId('contract-subtab-extra'));
        expect(screen.getByTestId('extra-governance')).toHaveTextContent('for sys-7');
        expect(screen.queryByTestId('contract-active')).toBeNull();
    });

    it('places a contributed sub-tab after the one it names', async () => {
        const slots: SlotRegistry = {
            'ai-system.governance-tabs': [{ id: 'extra', label: 'Extra', icon: Shield, after: 'envelope', render: () => null }],
        };
        render(
            <SlotProvider slots={slots}>
                <ContractsPanel aiSystemId="sys-1" />
            </SlotProvider>,
        );
        const tabs = (await screen.findAllByRole('tab')).map((t) => t.textContent);
        expect(tabs).toEqual(['Active', 'Outcomes', 'Operating envelope', 'Extra', 'Run continuity', 'Run policies', 'External evidence']);
    });

    it('gives a contributed sub-tab the console navigation of the host', async () => {
        const setActiveTab = vi.fn();
        const slots: SlotRegistry = {
            'ai-system.governance-tabs': [
                {
                    id: 'extra',
                    label: 'Extra',
                    icon: Shield,
                    render: ({ setActiveTab: go }) => (
                        <button type="button" data-testid="extra-go" onClick={() => go?.('inbox')} />
                    ),
                },
            ],
        };
        render(
            <SlotProvider slots={slots}>
                <ContractsPanel aiSystemId="sys-1" setActiveTab={setActiveTab} />
            </SlotProvider>,
        );
        fireEvent.click(await screen.findByTestId('contract-subtab-extra'));
        fireEvent.click(screen.getByTestId('extra-go'));
        expect(setActiveTab).toHaveBeenCalledWith('inbox');
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Classifying a group high risk while an AI System of its chain is in
 * production raises that system's credential floor to workload with proof of
 * possession at once. Before a save that changes the risk tier, the tab asks
 * the Control Plane for a dry run of the same update and, when the floor
 * would rise, shows the credentials the gateway would refuse from then on in
 * a confirmation; nothing is written until the operator confirms. A preview
 * that cannot be made says why, and the operator may still save.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, fireEvent, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../../lib/gatewayApi/base';

const updateResourceGroup = vi.fn();
const previewResourceGroupUpdate = vi.fn();
const getComplianceProfile = vi.fn();
const getAISystemComplianceProfile = vi.fn();
const putAISystemComplianceProfile = vi.fn();
const previewAISystemComplianceProfile = vi.fn();
const stableGateway = {
    updateResourceGroup,
    gatewayClient: { getComplianceProfile, previewResourceGroupUpdate, getAISystemComplianceProfile, putAISystemComplianceProfile, previewAISystemComplianceProfile },
};
vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => stableGateway }));
vi.mock('../../../common/Toast', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }));

import GroupComplianceTab from '../GroupComplianceTab';
import type { ResourceGroup } from '../../../../lib/groupTypes';
import { identityFloorChangesOf } from '../../../../lib/identityFloorChange';

const CHANGE = identityFloorChangesOf({
    identity_floor_change: [
        {
            ai_system_id: 'rg-1',
            min_assurance_before: 'workload',
            min_assurance_after: 'workload_pop',
            credentials_refused_from_now: [
                { credential_ref: 'workload:spiffe://example.org/billing', kind: 'workload_token', assurance: 'workload', calls: 12, last_seen: '2026-11-22T10:00:00Z' },
            ],
            total: 3,
        },
    ],
});

const PROFILE = {
    ai_system_id: 'rg-1',
    core: { jurisdictions: ['KR'] },
    frameworks: { korea: { classification: 'not_high_impact', role: 'developer' }, 'eu-ai-act': { role: 'provider', risk_tier: 'limited' } },
    exists: true,
    sealed: false,
};

beforeEach(() => {
    vi.clearAllMocks();
    getComplianceProfile.mockResolvedValue({ profile: { frameworks: ['eu_ai_act'] } });
    updateResourceGroup.mockResolvedValue({ id: 'rg-1' });
    previewResourceGroupUpdate.mockResolvedValue([]);
    getAISystemComplianceProfile.mockResolvedValue(PROFILE);
    putAISystemComplianceProfile.mockResolvedValue({ ...PROFILE, sealed: true });
    previewAISystemComplianceProfile.mockResolvedValue([]);
});
afterEach(cleanup);

const renderTab = (tier: string | null = 'limited') =>
    render(<GroupComplianceTab group={{ id: 'rg-1', name: 'loans', eu_ai_act_risk_tier: tier, phi_resource: false } as ResourceGroup} onUpdate={vi.fn()} />);

async function saveHigh() {
    renderTab();
    await screen.findByText('eu_ai_act');
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'high' } });
    fireEvent.click(screen.getByRole('button', { name: /save compliance posture/i }));
}

describe('GroupComplianceTab: the identity floor preview', () => {
    it('says before the save what a high-risk tier does to a system in production', async () => {
        renderTab();
        await screen.findByText('eu_ai_act');
        expect(screen.queryByTestId('rg-identity-floor-note')).toBeNull();
        fireEvent.change(screen.getByRole('combobox'), { target: { value: 'high' } });
        expect(screen.getByTestId('rg-identity-floor-note')).toHaveTextContent(/Workload \+ proof of possession at once/);
    });

    it('previews the same update as a dry run, shows what would be refused, and writes nothing until confirmed', async () => {
        previewResourceGroupUpdate.mockResolvedValue(CHANGE);
        await saveHigh();
        await waitFor(() => expect(previewResourceGroupUpdate).toHaveBeenCalledWith('rg-1', { eu_ai_act_risk_tier: 'high', phi_resource: false }));
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        expect(updateResourceGroup).not.toHaveBeenCalled();
        expect(dialog).toHaveTextContent(/Workload → Workload \+ proof of possession/);
        expect(within(dialog).getByTestId('floor-refused')).toHaveTextContent('workload:spiffe://example.org/billing');
        expect(within(dialog).getByTestId('floor-refused')).toHaveTextContent('12');
        expect(dialog).toHaveTextContent(/1 of 3 shown/);
        expect(dialog).toHaveTextContent(/proof of possession only/i);
        expect(dialog).toHaveTextContent(/active → active/);
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save and raise the floor' }));
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalledWith('rg-1', { eu_ai_act_risk_tier: 'high', phi_resource: false }));
        // The save resolves before the dialog is closed and the close is rendered.
        await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    });

    it('sends nothing when the preview is cancelled', async () => {
        previewResourceGroupUpdate.mockResolvedValue(CHANGE);
        await saveHigh();
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
        expect(screen.queryByRole('dialog')).toBeNull();
        expect(updateResourceGroup).not.toHaveBeenCalled();
    });

    it('saves at once when the floor would not rise', async () => {
        await saveHigh();
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalledWith('rg-1', { eu_ai_act_risk_tier: 'high', phi_resource: false }));
        expect(screen.queryByRole('dialog')).toBeNull();
    });

    it('says why a preview could not be made, and lets the operator save without one', async () => {
        previewResourceGroupUpdate.mockRejectedValue(new GatewayAPIError('x', 503, undefined, { detail: 'The database is not reachable.' }));
        await saveHigh();
        const dialog = await screen.findByRole('dialog', { name: /preview could not be made/i });
        expect(dialog).toHaveTextContent('The database is not reachable.');
        expect(updateResourceGroup).not.toHaveBeenCalled();
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save without a preview' }));
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalled());
    });

    it('asks for no preview when the tier is not changed', async () => {
        renderTab();
        await screen.findByText('eu_ai_act');
        fireEvent.click(screen.getByRole('checkbox', { name: /may contain PHI/i }));
        fireEvent.click(screen.getByRole('button', { name: /save compliance posture/i }));
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalled());
        expect(previewResourceGroupUpdate).not.toHaveBeenCalled();
    });
});

describe('GroupComplianceTab: the Korea AI Basic Act classification of an AI System', () => {
    const renderSystem = () =>
        render(<GroupComplianceTab group={{ id: 'rg-1', name: 'loans', group_type: 'ai_system', eu_ai_act_risk_tier: 'limited' } as ResourceGroup} onUpdate={vi.fn()} />);

    it('is shown for an AI System with its declared value, and not for another group', async () => {
        renderSystem();
        const field = await screen.findByLabelText('Korea AI Basic Act classification');
        await waitFor(() => expect(field).toHaveValue('not_high_impact'));
        cleanup();
        renderTab();
        await screen.findByText('eu_ai_act');
        expect(screen.queryByTestId('rg-korea-classification')).toBeNull();
    });

    it('says what high impact does, previews the profile with it, and declares once confirmed, keeping the rest of the profile', async () => {
        previewAISystemComplianceProfile.mockResolvedValue(CHANGE);
        renderSystem();
        const field = await screen.findByLabelText('Korea AI Basic Act classification');
        await waitFor(() => expect(field).toHaveValue('not_high_impact'));
        fireEvent.change(field, { target: { value: 'high_impact' } });
        expect(screen.getByTestId('rg-korea-floor-note')).toHaveTextContent(/Workload \+ proof of possession at once/);
        fireEvent.click(screen.getByRole('button', { name: 'Save classification' }));
        const expected = { core: PROFILE.core, frameworks: { ...PROFILE.frameworks, korea: { classification: 'high_impact', role: 'developer' } } };
        await waitFor(() => expect(previewAISystemComplianceProfile).toHaveBeenCalledWith('rg-1', expected));
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        expect(putAISystemComplianceProfile).not.toHaveBeenCalled();
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save and raise the floor' }));
        await waitFor(() => expect(putAISystemComplianceProfile).toHaveBeenCalledWith('rg-1', expected));
    });
});

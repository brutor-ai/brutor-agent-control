/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The compliance profile holds two of the inputs that make an AI System high
 * risk: the EU AI Act risk tier (written through to the group) and Korea's
 * `high_impact` classification. A declaration that changes either is
 * previewed first with a dry run of the same profile: when the credential
 * floor of a system in production would rise, the credentials the gateway
 * would refuse are shown and nothing is written until the operator confirms.
 * Korea's classification is kept in its block's `classification` field, the
 * field the high-risk rule reads.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const getAISystemComplianceProfile = vi.fn();
const putAISystemComplianceProfile = vi.fn();
const previewAISystemComplianceProfile = vi.fn();
const getComplianceOverview = vi.fn();
const gateway = { gatewayClient: { getAISystemComplianceProfile, putAISystemComplianceProfile, previewAISystemComplianceProfile, getComplianceOverview } };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
const toast = { success: vi.fn(), error: vi.fn() };
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));

import ProfileEditor from '../ProfileEditor';
import { classificationFieldFor } from '../../../lib/complianceEvidenceTypes';
import { identityFloorChangesOf } from '../../../lib/identityFloorChange';
import type { ComplianceFramework } from '../../../lib/complianceEvidenceTypes';

const FRAMEWORKS = [
    { id: 'korea', title: 'Korea AI Basic Act', obligation_count: 4 },
    { id: 'eu-ai-act', title: 'EU AI Act', obligation_count: 9 },
] as unknown as ComplianceFramework[];

const PROFILE = {
    ai_system_id: 'rg-1',
    tenant_id: 't',
    core: { jurisdictions: ['KR'] },
    frameworks: { korea: { classification: 'not_high_impact', role: 'developer' }, 'eu-ai-act': { role: 'provider', risk_tier: 'limited' } },
    declaration_record_id: null,
    sealed: false,
    exists: true,
};

const CHANGE = identityFloorChangesOf({
    identity_floor_change: [
        {
            ai_system_id: 'rg-1',
            min_assurance_before: 'workload',
            min_assurance_after: 'workload_pop',
            credentials_refused_from_now: [{ credential_ref: 'workload:spiffe://example.org/scorer', kind: 'workload_token', assurance: 'workload', calls: 4, last_seen: null }],
            total: 1,
        },
    ],
});

beforeEach(() => {
    vi.clearAllMocks();
    getAISystemComplianceProfile.mockResolvedValue(PROFILE);
    putAISystemComplianceProfile.mockResolvedValue({ ...PROFILE, sealed: true });
    previewAISystemComplianceProfile.mockResolvedValue(CHANGE);
    getComplianceOverview.mockResolvedValue({ framework: { id: 'korea', classifications: ['high_impact', 'not_high_impact'], roles: [] } });
});
afterEach(cleanup);

describe('the profile fields that raise the identity floor', () => {
    it('keeps Korea\'s classification in the field the high-risk rule reads', () => {
        expect(classificationFieldFor('korea')).toBe('classification');
        expect(classificationFieldFor('eu-ai-act')).toBe('risk_tier');
        expect(classificationFieldFor('colorado')).toBe('risk_tier');
    });

    it('previews a change of Korea\'s classification, and declares only once confirmed', async () => {
        render(<ProfileEditor aiSystemId="rg-1" framework="korea" frameworks={FRAMEWORKS} />);
        const select = await screen.findByTestId('profile-fw-classification');
        expect(select).toHaveValue('not_high_impact');
        fireEvent.change(select, { target: { value: 'high_impact' } });
        fireEvent.click(screen.getByTestId('profile-save'));
        await waitFor(() => expect(previewAISystemComplianceProfile).toHaveBeenCalledTimes(1));
        const [id, body] = previewAISystemComplianceProfile.mock.calls[0] as [string, { frameworks: Record<string, Record<string, unknown>> }];
        expect(id).toBe('rg-1');
        expect(body.frameworks.korea.classification).toBe('high_impact');
        // The other frameworks are sent as they are.
        expect(body.frameworks['eu-ai-act']).toEqual(PROFILE.frameworks['eu-ai-act']);
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        expect(putAISystemComplianceProfile).not.toHaveBeenCalled();
        expect(within(dialog).getByTestId('floor-refused')).toHaveTextContent('workload:spiffe://example.org/scorer');
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save and raise the floor' }));
        await waitFor(() => expect(putAISystemComplianceProfile).toHaveBeenCalledWith('rg-1', body));
    });

    it('previews a change of the EU AI Act risk tier', async () => {
        previewAISystemComplianceProfile.mockResolvedValue([]);
        render(<ProfileEditor aiSystemId="rg-1" framework="eu-ai-act" frameworks={FRAMEWORKS} />);
        fireEvent.change(await screen.findByTestId('profile-eu-risk-tier'), { target: { value: 'high' } });
        fireEvent.click(screen.getByTestId('profile-save'));
        await waitFor(() => expect(previewAISystemComplianceProfile).toHaveBeenCalledTimes(1));
        // The floor would not rise: declared at once.
        await waitFor(() => expect(putAISystemComplianceProfile).toHaveBeenCalledTimes(1));
        expect(screen.queryByRole('dialog')).toBeNull();
    });

    it('declares a change that touches no floor input without a preview', async () => {
        render(<ProfileEditor aiSystemId="rg-1" framework="eu-ai-act" frameworks={FRAMEWORKS} />);
        fireEvent.change(await screen.findByTestId('profile-eu-role'), { target: { value: 'deployer' } });
        fireEvent.click(screen.getByTestId('profile-save'));
        await waitFor(() => expect(putAISystemComplianceProfile).toHaveBeenCalledTimes(1));
        expect(previewAISystemComplianceProfile).not.toHaveBeenCalled();
    });
});

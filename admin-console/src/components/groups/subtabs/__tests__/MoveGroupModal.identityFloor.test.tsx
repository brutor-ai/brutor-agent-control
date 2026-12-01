/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Moving a group under another AI System changes which floor applies to it:
 * under a high-risk system in production its callers need workload identity
 * with proof of possession at once. A move is previewed first with a dry run
 * of the same update; when the floor would rise, the credentials the gateway
 * would refuse are shown and nothing moves until the operator confirms.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const fetchGroupHierarchyTree = vi.fn();
const updateResourceGroup = vi.fn();
const previewResourceGroupUpdate = vi.fn();
const gateway = { fetchGroupHierarchyTree, updateResourceGroup, gatewayClient: { previewResourceGroupUpdate } };
vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => gateway }));

import MoveGroupModal from '../MoveGroupModal';
import { GroupType, type ResourceGroup, type GroupHierarchyTree } from '../../../../lib/groupTypes';
import { identityFloorChangesOf } from '../../../../lib/identityFloorChange';

const node = (id: string, name: string, group_type: GroupType, children: GroupHierarchyTree[] = []): GroupHierarchyTree => ({
    id, name, display_name: name, group_type, hierarchy_level: 0, is_active: true, inherit_resources: true, member_count: 0, server_config_count: 0, llm_model_count: 0, api_key_count: 0, children,
});
const TREE = [node('acme', 'ACME', GroupType.ORGANIZATION, [node('bots', 'Bots', GroupType.TEAM), node('scoring', 'Scoring', GroupType.AI_SYSTEM)])];
const GROUP = { id: 'bots', name: 'Bots', display_name: 'Bots', group_type: GroupType.TEAM, parent_group_id: 'acme', ancestors: [{ id: 'acme', name: 'ACME' }] } as unknown as ResourceGroup;

const CHANGE = identityFloorChangesOf({
    identity_floor_change: [
        {
            ai_system_id: 'scoring',
            min_assurance_before: 'workload',
            min_assurance_after: 'workload_pop',
            credentials_refused_from_now: [{ credential_ref: 'api_key:k-1', kind: 'api_key', assurance: 'key', calls: 9, last_seen: null }],
            total: 1,
        },
    ],
});

beforeEach(() => {
    vi.clearAllMocks();
    fetchGroupHierarchyTree.mockResolvedValue({ tree: TREE });
    updateResourceGroup.mockResolvedValue({});
    previewResourceGroupUpdate.mockResolvedValue(CHANGE);
});
afterEach(cleanup);

async function moveUnderScoring() {
    const onMove = vi.fn();
    render(<MoveGroupModal group={GROUP} onMove={onMove} onClose={vi.fn()} />);
    const target = await screen.findByText('Scoring (AI System)', { selector: 'span.truncate' });
    fireEvent.click(target.closest('button') as HTMLButtonElement);
    fireEvent.click(screen.getByRole('button', { name: /move group/i }));
    return onMove;
}

describe('MoveGroupModal: the identity floor preview', () => {
    it('previews the move as a dry run, and moves only once confirmed', async () => {
        const onMove = await moveUnderScoring();
        await waitFor(() => expect(previewResourceGroupUpdate).toHaveBeenCalledWith('bots', { parent_group_id: 'scoring' }));
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        expect(updateResourceGroup).not.toHaveBeenCalled();
        expect(within(dialog).getByTestId('floor-refused')).toHaveTextContent('api_key:k-1');
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save and raise the floor' }));
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalledWith('bots', { parent_group_id: 'scoring' }));
        expect(onMove).toHaveBeenCalled();
    });

    it('does not move when the preview is cancelled', async () => {
        const onMove = await moveUnderScoring();
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise/i });
        fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
        expect(updateResourceGroup).not.toHaveBeenCalled();
        expect(onMove).not.toHaveBeenCalled();
    });

    it('shows every AI System whose floor would rise, each with its own refused credentials', async () => {
        previewResourceGroupUpdate.mockResolvedValue(
            identityFloorChangesOf({
                identity_floor_change: [
                    { ai_system_id: 'scoring', min_assurance_before: 'workload', min_assurance_after: 'workload_pop', credentials_refused_from_now: [{ credential_ref: 'api_key:k-1', kind: 'api_key', assurance: 'key', calls: 9 }], total: 1 },
                    { ai_system_id: 'triage', min_assurance_before: 'bound_key', min_assurance_after: 'workload_pop', credentials_refused_from_now: [{ credential_ref: 'workload:spiffe://example.org/t', kind: 'workload_token', assurance: 'workload', calls: 2 }], total: 4 },
                ],
            }),
        );
        await moveUnderScoring();
        const dialog = await screen.findByRole('dialog', { name: /credential floor would rise for 2 AI Systems/i });
        const scoring = within(dialog).getByTestId('floor-system-scoring');
        const triage = within(dialog).getByTestId('floor-system-triage');
        expect(scoring).toHaveTextContent('api_key:k-1');
        expect(scoring).not.toHaveTextContent('spiffe://example.org/t');
        expect(triage).toHaveTextContent('Bound key → Workload + proof of possession');
        expect(triage).toHaveTextContent('workload:spiffe://example.org/t');
        expect(triage).toHaveTextContent(/1 of 4 shown/);
    });

    it('moves at once when the floor would not rise', async () => {
        previewResourceGroupUpdate.mockResolvedValue([]);
        const onMove = await moveUnderScoring();
        await waitFor(() => expect(updateResourceGroup).toHaveBeenCalledWith('bots', { parent_group_id: 'scoring' }));
        expect(onMove).toHaveBeenCalled();
    });
});

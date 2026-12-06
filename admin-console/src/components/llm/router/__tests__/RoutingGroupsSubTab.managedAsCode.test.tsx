/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The routing-group list wired to "managed as code": the group a
 * configuration stack owns (a `RoutingGroup` document) is badged, and
 * editing or deleting it asks first; the others open at once.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

vi.mock('react-hot-toast', () => ({ default: { success: vi.fn(), error: vi.fn() } }));

const client = {
    listRoutingGroups: vi.fn(),
    listDeploymentsByRoutingGroup: vi.fn(),
    getRoutingGroup: vi.fn(),
    getRoutingGroupTiers: vi.fn(),
    deleteRoutingGroup: vi.fn(),
    fetchConfigOwnership: vi.fn(),
};
const gateway = { gatewayClient: client };
vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../RoutingGroupForm', () => ({
    default: ({ routingGroup }: { routingGroup: { name: string } | null }) => (
        <div data-testid="form">editing {routingGroup?.name}</div>
    ),
}));
vi.mock('../RoutingGroupHelpPanel', () => ({ default: () => null }));
vi.mock('../../config/providerLogos', () => ({ ProviderLogo: () => null }));
vi.mock('../../../common/GenericDeleteConfirmationModal', () => ({
    default: ({ isOpen, itemName }: { isOpen: boolean; itemName: string }) =>
        isOpen ? <div data-testid="delete-modal">delete {itemName}</div> : null,
}));

import RoutingGroupsSubTab from '../RoutingGroupsSubTab';

const GROUP = (id: string, name: string) => ({ id, name, routing_strategy: 'least-busy', enabled: true, num_models: 0 });
const rowOf = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;

describe('RoutingGroupsSubTab, managed as code', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        client.listRoutingGroups.mockResolvedValue({ routing_groups: [GROUP('pool', 'Pool'), GROUP('other', 'Other')] });
        client.listDeploymentsByRoutingGroup.mockResolvedValue({ deployments: [] });
        client.getRoutingGroup.mockImplementation((id: string) => Promise.resolve(GROUP(id, id === 'pool' ? 'Pool' : 'Other')));
        client.getRoutingGroupTiers.mockResolvedValue({ tiers: [] });
        client.fetchConfigOwnership.mockResolvedValue({
            resources: [{ kind: 'RoutingGroup', name: 'pool', resourceId: 'pool', stack: 'platform', appliedAt: null, appliedBy: null, generatedBy: null }],
        });
    });
    afterEach(() => cleanup());

    it('badges the owned group only and asks before editing or deleting it', async () => {
        render(<RoutingGroupsSubTab />);
        await screen.findByText('Pool');
        await waitFor(() => expect(within(rowOf('Pool')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        expect(client.fetchConfigOwnership).toHaveBeenCalledWith('RoutingGroup');
        expect(within(rowOf('Other')).queryByTestId('managed-as-code-badge')).toBeNull();

        fireEvent.click(within(rowOf('Pool')).getByTitle('Delete routing group'));
        expect(screen.queryByTestId('delete-modal')).toBeNull();
        fireEvent.click(screen.getByText('Delete anyway'));
        expect(screen.getByTestId('delete-modal')).toHaveTextContent('delete Pool');
    });

    it('opens the unowned group at once', async () => {
        render(<RoutingGroupsSubTab />);
        await screen.findByText('Other');
        await waitFor(() => expect(within(rowOf('Pool')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        fireEvent.click(within(rowOf('Other')).getByTitle('Edit routing group'));
        expect(await screen.findByTestId('form')).toHaveTextContent('editing Other');
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
    });
});

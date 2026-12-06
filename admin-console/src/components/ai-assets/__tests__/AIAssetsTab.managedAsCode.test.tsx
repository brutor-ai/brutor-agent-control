/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Asset Register wired to "managed as code": the asset whose governance
 * a stack's `AIAsset` document states is badged, and editing or deleting it
 * asks first; the others act at once.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const client = {
    listAIAssets: vi.fn(),
    deleteAIAsset: vi.fn(),
    syncAIAssets: vi.fn(),
    resolveAssetUrl: (u: string) => u,
    fetchConfigOwnership: vi.fn(),
};
const gateway = { gatewayClient: client };
const toast = { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() };
const confirm = vi.fn<() => Promise<boolean>>();

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));
vi.mock('../../common/ConfirmationDialog', async (actual) => ({
    ...(await actual<typeof import('../../common/ConfirmationDialog')>()),
    useConfirm: () => confirm,
}));
vi.mock('../../../app/slots', () => ({ useSlot: () => [] }));
vi.mock('../AIAssetEditDialog', () => ({
    default: ({ initial }: { initial: { display_name?: string } | null }) => (
        <div data-testid="edit-dialog">editing {initial?.display_name}</div>
    ),
}));

import AIAssetsTab from '../AIAssetsTab';

const ASSET = (id: string, name: string) => ({
    id,
    tenant_id: 't1',
    asset_kind: 'llm_model',
    ref_id: `ref-${id}`,
    display_name: name,
    lifecycle_stage: 'production',
    enforcement_mode: 'off',
    tags: [],
    status: 'active',
    source: 'reconciled',
    updated_at: '2026-11-27T00:00:00Z',
});

const rowOf = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;

describe('AIAssetsTab, managed as code', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        confirm.mockResolvedValue(true);
        client.listAIAssets.mockResolvedValue({ assets: [ASSET('a-1', 'Owned'), ASSET('a-2', 'Free')], total: 2 });
        client.deleteAIAsset.mockResolvedValue({});
        client.fetchConfigOwnership.mockResolvedValue({
            resources: [{ kind: 'AIAsset', name: 'Model/owned', resourceId: 'a-1', stack: 'register', appliedAt: null, appliedBy: null, generatedBy: null }],
        });
    });
    afterEach(() => cleanup());

    it('badges the owned asset only and asks before editing it', async () => {
        render(<AIAssetsTab />);
        await screen.findByText('Owned');
        await waitFor(() => expect(within(rowOf('Owned')).getByTestId('managed-as-code-badge')).toHaveTextContent('register'));
        expect(client.fetchConfigOwnership).toHaveBeenCalledWith('AIAsset');
        expect(within(rowOf('Free')).queryByTestId('managed-as-code-badge')).toBeNull();

        fireEvent.click(within(rowOf('Owned')).getByTitle('Edit asset'));
        expect(screen.queryByTestId('edit-dialog')).toBeNull();
        fireEvent.click(screen.getByText('Edit anyway'));
        expect(screen.getByTestId('edit-dialog')).toHaveTextContent('editing Owned');
    });

    it('deletes an owned asset only after "Delete anyway", an unowned one at once', async () => {
        render(<AIAssetsTab />);
        await screen.findByText('Owned');
        await waitFor(() => expect(within(rowOf('Owned')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        fireEvent.click(within(rowOf('Owned')).getByTitle('Delete asset'));
        expect(confirm).not.toHaveBeenCalled();
        fireEvent.click(screen.getByText('Delete anyway'));
        await waitFor(() => expect(client.deleteAIAsset).toHaveBeenCalledWith('a-1'));

        fireEvent.click(within(rowOf('Free')).getByTitle('Delete asset'));
        await waitFor(() => expect(client.deleteAIAsset).toHaveBeenCalledWith('a-2'));
    });
});

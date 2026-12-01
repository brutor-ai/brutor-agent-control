/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Data Retention sub-tab.
 *
 * The behaviours that matter: a save from another sub-tab must not
 * round-trip the policy (touched-gate), a policy the operator sets is sent
 * as the PATCH's `data_retention`, turning it off sends an explicit null,
 * and the one contradiction the server rejects (body window longer than
 * log window) is flagged before the operator hits save.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const request = vi.fn<(path: string, init?: RequestInit) => Promise<unknown>>();
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({ gatewayClient: {
        request,
        // The client's own methods, as the client issues them: through `request`.
        getCurrentTenant: () => request('/v1/admin/tenants/current'),
        getGatePolicyVocabulary: () => request('/v1/admin/ai-systems/gate-policy/vocabulary'),
        listLLMs: () => request('/v1/admin/llms?mode=chat&enabled=true', { method: 'GET' }),
    } }),
}));
vi.mock('../../common/ConfirmationDialog', () => ({
    useConfirm: () => vi.fn().mockResolvedValue(true),
}));
vi.mock('../../common/Toast', () => ({
    useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }),
}));

import TenantSettingsTab from '../TenantSettingsTab';

const tenant = (over: Record<string, unknown> = {}) => ({
    id: 't1',
    name: 't1',
    display_name: 'Tenant One',
    organization_name: 'Org',
    primary_contact_email: 'a@b.c',
    mfa_policy: 'optional',
    data_residency: null,
    data_retention: null,
    ...over,
});

function wireRequests(current: Record<string, unknown>) {
    request.mockImplementation((path: string) => {
        if (path === '/v1/admin/tenants/current') return Promise.resolve(current);
        if (path.startsWith('/v1/admin/llms')) return Promise.resolve({ items: [], models: [], total: 0 });
        if (path.endsWith('/kb-stats')) return Promise.reject(new Error('no kb'));
        return Promise.resolve({});
    });
}

async function openRetention() {
    render(<TenantSettingsTab />);
    await waitFor(() => expect(request).toHaveBeenCalledWith('/v1/admin/tenants/current'));
    fireEvent.click(await screen.findByText('Data Retention'));
    return screen.findByTestId('retention-tab');
}

describe('TenantSettingsTab: erasure paragraph', () => {
    beforeEach(() => {
        request.mockReset();
    });

    it('names erasure by person and by record, API only, with the dry run and what stays', async () => {
        wireRequests(tenant());
        await openRetention();
        const p = screen.getByTestId('erasure-paragraph');
        expect(p).toHaveTextContent('POST /v1/admin/data-erasure');
        expect(p).toHaveTextContent('data:erasure');
        const byRecord = screen.getByTestId('erasure-by-record');
        expect(byRecord).toHaveTextContent('Erasing a business record');
        expect(byRecord).toHaveTextContent('records');
        expect(byRecord).toHaveTextContent('kind and id');
        expect(byRecord).toHaveTextContent('up to 100');
        expect(byRecord).toHaveTextContent('dry run');
        expect(byRecord).toHaveTextContent('sealed keyed hash stays');
        // API only: no erase button on this tab.
        expect(screen.queryByRole('button', { name: /erase/i })).toBeNull();
    });
});

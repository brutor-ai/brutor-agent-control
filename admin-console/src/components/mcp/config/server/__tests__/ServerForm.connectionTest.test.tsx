/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A connection test that the control plane refuses (too many calls, an
 * address nobody may use) is not a fault of the network: the form shows what
 * the control plane said, and nothing about the internet connection.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, fireEvent, waitFor } from '@testing-library/react';

const shared = vi.hoisted(() => () => import('../../../../../test/mcp/serverForm'));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }));
vi.mock('../../../../../hooks/useGateway.ts', async () => (await shared()).useGatewayModule());
vi.mock('../../../../common/Toast.tsx', () => ({ useToast: () => toast }));
vi.mock('../ServerIcon.tsx', async () => (await shared()).blankModule());
vi.mock('../oauth/OAuthDiscoveryDisplay.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPLimitsForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPGovernanceForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../common/AuditInfoTab', async () => (await shared()).blankModule());

import ServerForm from '../ServerForm';
import { GatewayAPIError } from '../../../../../lib/gatewayApi/base';
import { gateway, resetServerForm } from '../../../../../test/mcp/serverForm';

const SAID = 'Your company can call outside addresses at most 30 times a minute and 300 times an hour from here. Try again in 12 seconds.';

const failWith = async (error: Error) => {
    Object.assign(gateway.gatewayClient, { testServerConnection: vi.fn().mockRejectedValue(error) });
    render(<ServerForm server={null} onSave={vi.fn()} onCancel={vi.fn()} />);
    fireEvent.change(screen.getByPlaceholderText('http://localhost:3000'), { target: { value: 'https://mcp.example.com' } });
    fireEvent.click(screen.getByRole('button', { name: /Test Connection/ }));
    await waitFor(() => { expect(toast.error).toHaveBeenCalled(); });
};

beforeEach(() => { resetServerForm(); });
afterEach(cleanup);

describe('ServerForm: a connection test that fails', () => {
    it('shows what the control plane refused, and does not blame the network', async () => {
        await failWith(new GatewayAPIError(SAID, 429, 'tenant_outgoing_limit', {
            detail: { code: 'tenant_outgoing_limit', message: SAID, retry_after_seconds: 12 },
        }));
        expect(toast.error).toHaveBeenCalledWith('Connection Test Failed', SAID);
        expect(screen.getByText(SAID)).toBeInTheDocument();
        expect(screen.queryByText(/internet connection/)).toBeNull();
    });

    it('speaks of the network when nothing was answered', async () => {
        await failWith(new Error('Failed to fetch'));
        expect(toast.error).toHaveBeenCalledWith('Connection Test Failed', 'Network error: Failed to fetch');
        expect(screen.getByText(/Check your internet connection/)).toBeInTheDocument();
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The MCP server form offers no per-server health check switch. A server's
 * health is checked when an administrator asks (the row's Health check, the
 * list's periodic check); there is no per-server setting for it, so a box
 * that said "Enable health check" changed nothing, and the create refuses a
 * field it does not take.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';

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
import { resetServerForm } from '../../../../../test/mcp/serverForm';

beforeEach(() => resetServerForm());
afterEach(cleanup);

describe('ServerForm: no per-server health check switch', () => {
    it('a new server is offered none', () => {
        render(<ServerForm server={null} onSave={vi.fn()} onCancel={vi.fn()} />);
        expect(screen.getByText('Display Name *', { exact: false })).toBeTruthy();
        expect(screen.queryByText(/Enable health check/)).toBeNull();
    });
});

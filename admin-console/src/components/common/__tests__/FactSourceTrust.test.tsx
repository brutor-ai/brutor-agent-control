/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ fetch: vi.fn(), put: vi.fn() }));
const auth = vi.hoisted(() => ({
    permissions: new Set<string>(['run_policy:manage', 'mcp:server:update']),
    gatewayClient: {
        fetchToolFactTrust: (...a: unknown[]): unknown => mocks.fetch(...a),
        putToolFactTrust: (...a: unknown[]): unknown => mocks.put(...a),
    },
    hasPermission: (p: string): boolean => auth.permissions.has(p),
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));

import FactSourceTrustToggle from '../FactSourceTrustToggle';
import ToolFactTrustTable from '../../mcp/config/server/ToolFactTrustTable';

describe('FactSourceTrustToggle', () => {
    beforeEach(() => { auth.permissions = new Set(['run_policy:manage', 'mcp:server:update', 'agent_skill:update']); });

    it('states its consequence and saves the new value', async () => {
        const onSave = vi.fn().mockResolvedValue(undefined);
        render(<FactSourceTrustToggle kind="skill" trusted={false} onSave={onSave} />);
        expect(screen.getByTestId('trust-sentence')).toHaveTextContent(/run policies may rely on facts/);
        fireEvent.click(screen.getByTestId('trust-toggle'));
        await waitFor(() => expect(onSave).toHaveBeenCalledWith(true));
    });

    it('is disabled without run_policy:manage and names the missing permission', () => {
        auth.permissions = new Set(['mcp:server:update']);
        render(<FactSourceTrustToggle kind="mcp" trusted onSave={vi.fn()} />);
        expect(screen.getByTestId('trust-toggle')).toBeDisabled();
        expect(screen.getByTestId('trust-missing')).toHaveTextContent('run_policy:manage');
    });

    it('is disabled without the source update permission', () => {
        render(<FactSourceTrustToggle kind="a2a" trusted={false} onSave={vi.fn()} />);
        expect(screen.getByTestId('trust-toggle')).toBeDisabled();
        expect(screen.getByTestId('trust-missing')).toHaveTextContent('a2a:card:update');
    });

    it('shows the refusal and keeps the old value', async () => {
        const onSave = vi.fn().mockRejectedValue(new Error('403 missing run_policy:manage'));
        render(<FactSourceTrustToggle kind="mcp" trusted={false} onSave={onSave} />);
        fireEvent.click(screen.getByTestId('trust-toggle'));
        expect(await screen.findByTestId('trust-error')).toHaveTextContent('403');
        expect(screen.getByTestId<HTMLInputElement>('trust-toggle').checked).toBe(false);
    });
});

describe('ToolFactTrustTable', () => {
    beforeEach(() => {
        auth.permissions = new Set(['run_policy:manage', 'mcp:server:update']);
        mocks.fetch.mockResolvedValue({ serverTrusted: false, overrides: [{ toolName: 'verify', trusted: true }] });
        mocks.put.mockReset().mockResolvedValue({ serverTrusted: false, overrides: [] });
    });

    it('lists the snapshot tools as Inherit, Trusted or Not trusted', async () => {
        render(<ToolFactTrustTable serverId="m1" tools={['verify', 'lookup']} serverTrusted={false} />);
        await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>('tft-select-verify').value).toBe('trusted'));
        expect(screen.getByTestId<HTMLSelectElement>('tft-select-lookup').value).toBe('inherit');
    });

    it('saves only the overrides, dropping Inherit', async () => {
        render(<ToolFactTrustTable serverId="m1" tools={['verify', 'lookup']} serverTrusted={false} />);
        await waitFor(() => expect(screen.getByTestId<HTMLSelectElement>('tft-select-verify').value).toBe('trusted'));
        fireEvent.change(screen.getByTestId('tft-select-lookup'), { target: { value: 'untrusted' } });
        fireEvent.change(screen.getByTestId('tft-select-verify'), { target: { value: 'inherit' } });
        fireEvent.click(screen.getByTestId('tft-save'));
        await waitFor(() => expect(mocks.put).toHaveBeenCalledWith('m1', [{ toolName: 'lookup', trusted: false }]));
    });

    it('keeps an override of a tool no longer in the snapshot visible', async () => {
        render(<ToolFactTrustTable serverId="m1" tools={['lookup']} serverTrusted={false} />);
        expect(await screen.findByTestId('tft-select-verify')).toBeInTheDocument();
    });

    it('is read only without the permission pair', async () => {
        auth.permissions = new Set(['mcp:server:update']);
        render(<ToolFactTrustTable serverId="m1" tools={['verify']} serverTrusted={false} />);
        expect(await screen.findByTestId('tft-select-verify')).toBeDisabled();
        expect(screen.queryByTestId('tft-save')).toBeNull();
    });
});

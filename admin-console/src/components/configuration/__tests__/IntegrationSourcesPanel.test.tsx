/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Integrations → Sources: one card per partner with its trust
 * policy and the counts of the last 24 hours; only the members changed are
 * sent; each widening (critical findings, findings that affect health) is
 * confirmed with its consequence; read-only without the manage permission.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import type { IntegrationSource } from '../../../lib/integrations';

const mockList = vi.fn();
const mockUpdate = vi.fn();
const granted = new Set<string>();

vi.mock('../../../hooks/useAuth', () => {
    const gatewayClient = {
        listIntegrationSources: (...a: unknown[]): unknown => mockList(...a),
        updateIntegrationSource: (...a: unknown[]): unknown => mockUpdate(...a),
    };
    return { useAuth: () => ({ gatewayClient, hasPermission: (p: string) => granted.has(p) }) };
});

import IntegrationSourcesPanel from '../IntegrationSourcesPanel';
import { sourceChangeOf as changeOf } from '../../../lib/integrations';

const SOURCE: IntegrationSource = {
    source_name: 'acme-sec',
    display_name: null,
    max_severity: 'warning',
    affects_health: false,
    allowed_kinds: ['anomalous_usage', 'credential_leak'],
    max_findings_per_hour_per_credential: 300,
    max_findings_per_hour_per_system: 100,
    burst_per_minute: 60,
    max_open_items: 500,
    suspend_on_abuse: true,
    updated_by: 'admin',
    updated_at: null,
    credentials: 2,
    open_items: 7,
    findings_last_24h: 11,
    rate_limited_last_24h: 3,
};

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('integration_credentials:manage');
    mockList.mockResolvedValue([SOURCE]);
    mockUpdate.mockImplementation((_name: string, change: Partial<IntegrationSource>) => Promise.resolve({ ...SOURCE, ...change }));
});

const card = async () => screen.findByTestId('source-acme-sec');

describe('the sources', () => {
    it('show each partner’s policy and what it did in the last 24 hours', async () => {
        render(<IntegrationSourcesPanel />);
        expect(await screen.findByTestId('source-acme-sec-counts')).toHaveTextContent(
            '2 active credentials · 7 open items · last 24 h: 11 new findings, 3 rate-limited requests',
        );
        expect(screen.getByRole('combobox', { name: 'Highest severity of acme-sec' })).toHaveValue('warning');
        expect(screen.getByRole('checkbox', { name: 'Findings of acme-sec affect health' })).not.toBeChecked();
        expect(screen.getByRole('checkbox', { name: 'Suspend credentials of acme-sec on abuse' })).toBeChecked();
    });

    it('say a source starts with the first credential when there is none', async () => {
        mockList.mockResolvedValue([]);
        render(<IntegrationSourcesPanel />);
        expect(await screen.findByTestId('integration-sources-empty')).toHaveTextContent('created by its first credential');
    });

    it('are read-only without the manage permission', async () => {
        granted.clear();
        render(<IntegrationSourcesPanel />);
        await card();
        expect(screen.queryByRole('button', { name: 'Save policy' })).toBeNull();
        expect(screen.getByRole('combobox', { name: 'Highest severity of acme-sec' })).toBeDisabled();
    });
});

describe('a change', () => {
    it('sends only the members changed', async () => {
        render(<IntegrationSourcesPanel />);
        await card();
        fireEvent.change(screen.getByRole('spinbutton', { name: 'Requests per minute, per credential of acme-sec' }), { target: { value: '30' } });
        fireEvent.click(screen.getByRole('checkbox', { name: 'Suspend credentials of acme-sec on abuse' }));
        fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('acme-sec', { burst_per_minute: 30, suspend_on_abuse: false }));
    });

    it('refuses a limit out of range and an empty list of kinds before sending', async () => {
        render(<IntegrationSourcesPanel />);
        const c = await card();
        fireEvent.change(screen.getByRole('spinbutton', { name: 'Open Inbox items of the source of acme-sec' }), { target: { value: '9000' } });
        expect(within(c).getByText('Between 1 and 5000.')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
        fireEvent.change(screen.getByRole('spinbutton', { name: 'Open Inbox items of the source of acme-sec' }), { target: { value: '500' } });
        const kinds = within(screen.getByRole('group', { name: 'Kinds of finding acme-sec may post' }));
        fireEvent.click(kinds.getByRole('checkbox', { name: 'Anomalous usage' }));
        fireEvent.click(kinds.getByRole('checkbox', { name: 'Credential leak' }));
        expect(within(c).getByText('Allow at least one kind of finding.')).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
        expect(mockUpdate).not.toHaveBeenCalled();
    });

    it('that widens the source is confirmed with its consequence, and not sent when cancelled', async () => {
        render(<IntegrationSourcesPanel />);
        await card();
        fireEvent.change(screen.getByRole('combobox', { name: 'Highest severity of acme-sec' }), { target: { value: 'critical' } });
        fireEvent.click(screen.getByRole('checkbox', { name: 'Findings of acme-sec affect health' }));
        fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
        expect(await screen.findByText(/may then be critical/)).toBeInTheDocument();
        expect(screen.getByText(/lower the health of the AI Systems/)).toBeInTheDocument();
        expect(mockUpdate).not.toHaveBeenCalled();
        fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
        expect(mockUpdate).not.toHaveBeenCalled();
        fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Widen the policy' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('acme-sec', { max_severity: 'critical', affects_health: true }));
    });

    it('that narrows needs no confirmation', async () => {
        mockList.mockResolvedValue([{ ...SOURCE, max_severity: 'critical', affects_health: true }]);
        render(<IntegrationSourcesPanel />);
        await card();
        fireEvent.change(screen.getByRole('combobox', { name: 'Highest severity of acme-sec' }), { target: { value: 'info' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('acme-sec', { max_severity: 'info' }));
    });

    it('is computed member by member', () => {
        const draft = {
            display_name: ' Acme ',
            max_severity: 'warning' as const,
            affects_health: false,
            allowed_kinds: ['credential_leak' as const, 'anomalous_usage' as const],
            suspend_on_abuse: true,
            limits: { max_findings_per_hour_per_credential: '300', max_findings_per_hour_per_system: '100', burst_per_minute: '60', max_open_items: '' },
        };
        expect(changeOf(SOURCE, draft)).toEqual({ display_name: 'Acme', max_open_items: NaN });
    });
});

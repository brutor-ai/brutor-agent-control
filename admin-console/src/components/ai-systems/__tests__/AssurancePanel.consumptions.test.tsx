/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';

const mockHealth = vi.fn();
const mockReport = vi.fn();
const stableGateway = {
    captureAssuranceReport: vi.fn(),
    fetchAssuranceHistory: vi.fn().mockResolvedValue({ reports: [], total: 0 }),
};
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchSystemHealth: mockHealth,
        fetchAssuranceReport: mockReport,
        captureAssuranceReport: stableGateway.captureAssuranceReport,
        fetchAssuranceHistory: stableGateway.fetchAssuranceHistory,
    }),
}));

import AssurancePanel from '../AssurancePanel';
import { cappedRootHealth } from './fixtures/dependencyHealthPayloads';

beforeEach(() => {
    vi.clearAllMocks();
    mockHealth.mockResolvedValue(cappedRootHealth());
});

async function renderEvidence(report: Record<string, unknown>) {
    mockReport.mockResolvedValue(report);
    render(<AssurancePanel aiSystemId="sys-demo" initialSubTab="evidence" />);
    await screen.findByTestId('health-block');
}

const ENTRY = {
    policy_id: 'recommend', action: 'mcp:apps/set_recommendation', dependency_id: 'dep1', outcome_id: 'screening_completed',
    mode: 'enforce', effect: 'deny', consumed: 41, refused_by_reason: { expired: 3 }, held_by_reason: {}, audit_would_refuse_by_reason: {},
    consumed_age_seconds: { count: 41, p50: 120, p95: 840 },
};

describe('report: commits that relied on a delegate\'s verdict', () => {
    it('shows each consumes policy with its counts, refusals and the age of the data', async () => {
        await renderEvidence({ not_covered: [], consumptions: [ENTRY, { ...ENTRY, policy_id: 'gone', mode: null, effect: null, consumed: 0, refused_by_reason: {}, consumed_age_seconds: { count: 0, p50: null, p95: null } }] });
        const section = screen.getByTestId('report-consumptions');
        expect(section).toHaveTextContent("Commits that relied on a delegate's verdict");
        expect(within(section).getByTestId('report-consumptions-statement')).toHaveTextContent('the system of record keeps its own version check');
        const one = within(section).getByTestId('report-consumption-recommend');
        expect(one).toHaveTextContent('41 commits relied on the delegate');
        expect(one).toHaveTextContent('Refused: 3');
        expect(one).toHaveTextContent('median 2 min, 95th percentile 14 min');
        expect(within(section).getByTestId('report-consumption-gone')).toHaveTextContent('deleted since');
        expect(within(section).getByTestId('report-consumption-gone')).toHaveTextContent('No commit relied');
    });

    it('shows nothing for a report without the section', async () => {
        await renderEvidence({ not_covered: [] });
        expect(screen.queryByTestId('report-consumptions')).toBeNull();
    });
});

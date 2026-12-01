/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Report spec 1.13 in the report view: extension sections rendered
 * generically, the level caps shown with their reasons, a section that
 * could not be produced shown as such, and a report without either
 * rendering exactly as before.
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
import { CAPPED_LEVEL, PLACEHOLDER_SECTION, SECTION } from './fixtures/extensionSections';

beforeEach(() => {
    vi.clearAllMocks();
    mockHealth.mockResolvedValue(cappedRootHealth());
});

const summary = (level: Record<string, unknown>) => ({
    status: { code: 'assured', label: 'Assured' },
    conclusion: 'ok',
    dimensions: {},
    level,
});

async function renderEvidence(report: Record<string, unknown>) {
    mockReport.mockResolvedValue(report);
    render(<AssurancePanel aiSystemId="sys-demo" initialSubTab="evidence" />);
    await screen.findByTestId('health-block');
}

describe('report — extension sections and level caps (1.13)', () => {
    it('renders a report without sections or caps as before', async () => {
        await renderEvidence({
            not_covered: ['A gap.'],
            assurance_summary: summary({ level: 2, label: 'Declared', means: 'm', next: { level: 3, label: 'L3', means: 'x' } }),
        });
        expect(screen.queryByTestId(/^report-extension-/)).toBeNull();
        expect(screen.queryByTestId('assurance-level-caps')).toBeNull();
        expect(screen.getByTestId('assurance-next-level')).toBeInTheDocument();
        expect(screen.queryByTestId('assurance-next-step')).toBeNull();
        expect(screen.getByTestId('not-covered')).toHaveTextContent('A gap.');
    });

    it('renders a section with its facts, not-covered lines and the level cap', async () => {
        await renderEvidence({
            not_covered: ['A gap.', ...SECTION.not_covered],
            extension_sections: [SECTION],
            assurance_summary: summary(CAPPED_LEVEL),
        });
        const sec = screen.getByTestId('report-extension-sample_ext');
        expect(sec).toHaveTextContent('Sample extension check');
        expect(sec).toHaveTextContent('Two of three sampled records passed the check.');
        const facts = within(sec).getAllByTestId('report-extension-sample_ext-fact');
        expect(facts).toHaveLength(3);
        expect(facts[1]).toHaveTextContent('Median age');
        expect(facts[1]).toHaveTextContent('12 days');
        expect(facts[2]).toHaveTextContent('no');
        expect(within(sec).getByTestId('report-extension-sample_ext-not-covered')).toHaveTextContent(
            'Records older than 90 days were not sampled.',
        );

        const caps = screen.getByTestId('assurance-level-caps');
        expect(within(caps).getByTestId('assurance-capped-by')).toHaveTextContent(
            'Capped at level 1 (the evidence earned 3) by Sample extension check.',
        );
        expect(caps).toHaveTextContent('One record failed the check.');
        expect(within(caps).getByTestId('assurance-cap-sample_ext')).toHaveTextContent('limits the level to 1 (applied)');
        // `next` with status capped names the cap's reason as its blocker.
        expect(screen.getByTestId('assurance-next-step')).toHaveTextContent('Blocking now: One record failed the check.');
    });

    it('shows a section that could not be produced as such, with no cap', async () => {
        await renderEvidence({
            not_covered: PLACEHOLDER_SECTION.not_covered,
            extension_sections: [PLACEHOLDER_SECTION],
            assurance_summary: summary({ level: 2, label: 'Declared', means: 'm' }),
        });
        const sec = screen.getByTestId('report-extension-broken_ext');
        expect(within(sec).getByTestId('report-extension-broken_ext-unavailable')).toHaveTextContent('could not be produced');
        expect(within(sec).queryByTestId('report-extension-broken_ext-fact')).toBeNull();
        expect(within(sec).getByTestId('report-extension-broken_ext-not-covered')).toHaveTextContent('was not evaluated');
        expect(screen.queryByTestId('assurance-level-caps')).toBeNull();
    });
});

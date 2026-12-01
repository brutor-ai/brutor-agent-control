/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The report's delegate outcome basis block (spec 1.14), the composition
 * edge figures, and the delegate_basis health signal row.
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
import { COMPOSITION_SECTION } from './fixtures/compositionReportSection';
import { cappedRootHealth } from './fixtures/dependencyHealthPayloads';

const BLOCK = {
    title: 'Delegate outcomes missing a required basis',
    statement:
        'Delegate outcomes missing a required basis: 6 of 400 served outcomes whose contract asks for a basis. Brutor records and judges what the delegate asserts; it does not check the system of record. These deviations count in this system\'s health.',
    segments_judged: 412,
    requiring_basis: 400,
    by_conformance: { none: 12, ok: 390, capped: 4, missing: 5, invalid: 1 },
    deviations: 6,
    key_unavailable: 2,
    by_outcome: [{ outcome_id: 'screening_completed.clear', ok: 300, capped: 3, missing: 4, invalid: 1 }],
    health_dimension: { enabled: true, measured_segments: 400, deviation_share: 0.015, score: 0.5 },
    inbox_findings: { open: 2, raised_in_period: 3 },
};

const EDGE_BASIS = {
    window_hours: 168,
    outcomes: 97,
    by_conformance: { none: 0, ok: 95, capped: 1, missing: 1, invalid: 0 },
    recorded_age_seconds: { count: 96, p50: 1, p95: 4 },
};

beforeEach(() => {
    vi.clearAllMocks();
    mockHealth.mockResolvedValue(cappedRootHealth());
});

async function renderEvidence(report: Record<string, unknown>, health: Record<string, unknown> = {}) {
    mockHealth.mockResolvedValue({ ...cappedRootHealth(), ...health });
    mockReport.mockResolvedValue(report);
    render(<AssurancePanel aiSystemId="sys-demo" initialSubTab="evidence" />);
    await screen.findByTestId('health-block');
}

describe('report: delegate outcome basis', () => {
    it('renders the figures, the scope sentence and the findings', async () => {
        await renderEvidence({ not_covered: [], delegate_outcome_basis: BLOCK });
        const block = screen.getByTestId('report-delegate-basis');
        expect(block).toHaveTextContent('Delegate outcomes missing a required basis');
        expect(block).toHaveTextContent('6 of 400');
        expect(block).toHaveTextContent('does not check the system of record');
        expect(block).toHaveTextContent('These deviations count in this system');
        expect(within(block).getByTestId('delegate-basis-conformance')).toHaveTextContent('390 ok');
        expect(within(block).getByTestId('delegate-basis-conformance')).toHaveTextContent('5 missing');
        expect(block).toHaveTextContent('2 open');
        expect(block).toHaveTextContent('3 raised in the period');
        expect(block).toHaveTextContent('2 of the deviations are a gateway key fault');
        expect(within(block).getByTestId('delegate-basis-outcome-screening_completed.clear')).toHaveTextContent('4 missing');
    });

    it('shows nothing when the report carries none', async () => {
        await renderEvidence({ not_covered: [] });
        expect(screen.queryByTestId('report-delegate-basis')).toBeNull();
    });

    it('says the health dimension is off when it is', async () => {
        await renderEvidence({
            not_covered: [],
            delegate_outcome_basis: { ...BLOCK, health_dimension: { enabled: false, measured_segments: null, deviation_share: null, score: null } },
        });
        expect(screen.getByTestId('report-delegate-basis')).toHaveTextContent('Not counted in health');
    });
});

describe('report: composition edge figures', () => {
    it('writes the verdicts of a shared-service edge, none on an edge without', async () => {
        const section = {
            ...COMPOSITION_SECTION,
            edges: COMPOSITION_SECTION.edges.map((e) => (e.edge_id === 'dep-fraud' ? { ...e, outcome_basis: EDGE_BASIS } : { ...e, outcome_basis: null })),
        };
        await renderEvidence({ not_covered: [], composition: section });
        expect(screen.getByTestId('report-edge-basis-dep-fraud')).toHaveTextContent(
            'Delegate verdicts: 95 ok · 1 capped · 1 missing; basis age at receipt p50 1 s, p95 4 s (last 7 days)',
        );
        expect(screen.queryByTestId('report-edge-basis-dep-bureau')).toBeNull();
    });
});

describe('health: the delegate_basis signal row', () => {
    it('reads n/a when off', async () => {
        await renderEvidence({ not_covered: [] }, { delegate_basis: { enabled: false, min_segments: 20, warn_share: 0.01, fail_share: 0.05 } });
        expect(screen.getByTestId('component-delegate_basis_score')).toHaveTextContent('Delegate basis n/a');
    });

    it('reads not measured under the minimum', async () => {
        await renderEvidence(
            { not_covered: [] },
            { delegate_basis: { enabled: true, measured_segments: 7, deviations: 0, deviation_share: null, score: null, min_segments: 20, warn_share: 0.01, fail_share: 0.05 } },
        );
        expect(screen.getByTestId('component-delegate_basis_score')).toHaveTextContent('not measured');
    });

    it('reads the score and the deviations when measured', async () => {
        await renderEvidence(
            { not_covered: [] },
            {
                delegate_basis_score: 0.5,
                delegate_basis: { enabled: true, measured_segments: 400, deviations: 6, deviation_share: 0.015, score: 0.5, min_segments: 20, warn_share: 0.01, fail_share: 0.05 },
            },
        );
        expect(screen.getByTestId('component-delegate_basis_score')).toHaveTextContent('50% · 6 of 400 served outcomes deviated');
    });

    it('has no row on a payload without the signal', async () => {
        await renderEvidence({ not_covered: [] });
        expect(screen.queryByTestId('component-delegate_basis_score')).toBeNull();
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The assurance report's identity assurance section: the effective policy
 * and where its level comes from, calls by level with the network-attributed
 * share, the exceptions in force and the tenant setting during the period,
 * and what traffic at bound_key means, stated every time.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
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
import { IdentityAssuranceSection } from '../IdentityAssuranceSection';
import { IDENTITY_ASSURANCE_STATEMENT, identityAssuranceSectionOf } from '../../../lib/identityPolicy';
import { cappedRootHealth } from './fixtures/dependencyHealthPayloads';

const SECTION = {
    effective: { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90, network_findings_include_workload: false, key_refused_network_classes: [] },
    sources: { min_assurance: { kind: 'lifecycle', group_id: 'sys-demo', group_name: 'Loan Pre-screening', stage: 'active', lowered_by_tenant_setting: true } },
    calls_by_level: { key: 0, bound_key: 90, workload: 10, workload_pop: 0, outside_ladder: 2 },
    network_attributed_share: 0.9,
    exceptions: [
        {
            id: 'gx-1', ai_system_id: 'sys-demo', requirement: 'workload_identity_enforced', granted_level: 'bound_key',
            justification: 'The appliance gets workload identity in March.', granted_by: 'ops', granted_at: '2026-11-01T00:00:00Z',
            expires_at: '2027-01-01T00:00:00Z', active: true, revoked_at: null, revoked_by: null,
        },
    ],
    network_bound_keys_in_production: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-01T00:00:00Z', enabled_by: 'admin' },
};

describe('IdentityAssuranceSection', () => {
    it('shows the level, where it comes from, calls by level and the share', () => {
        const section = identityAssuranceSectionOf({ identity_assurance: SECTION });
        if (!section) throw new Error('no section');
        render(<IdentityAssuranceSection section={section} />);
        const root = screen.getByTestId('report-identity-assurance');
        expect(root).toHaveTextContent('Identity assurance');
        expect(within(root).getByTestId('report-identity-level')).toHaveTextContent('Bound key');
        expect(within(root).getByTestId('report-identity-level')).toHaveTextContent('network-bound keys accepted (tenant setting)');
        expect(within(root).getByTestId('report-identity-calls-bound_key')).toHaveTextContent('90');
        expect(within(root).getByTestId('report-identity-share')).toHaveTextContent('90%');
        expect(within(root).getByTestId('report-identity-statement')).toHaveTextContent(IDENTITY_ASSURANCE_STATEMENT);
    });

    it('names the exceptions in force and the tenant setting with who turned it on', () => {
        const section = identityAssuranceSectionOf({ identity_assurance: SECTION });
        if (!section) throw new Error('no section');
        render(<IdentityAssuranceSection section={section} />);
        expect(screen.getByTestId('report-identity-exceptions')).toHaveTextContent('granted by ops');
        expect(screen.getByTestId('report-identity-setting')).toHaveTextContent(/On, turned on by admin/);
        expect(screen.getByTestId('report-identity-setting')).toHaveTextContent('/28');
    });

    it('says when neither applied during the period', () => {
        const section = identityAssuranceSectionOf({ identity_assurance: { calls_by_level: { workload: 4 }, network_attributed_share: 0 } });
        if (!section) throw new Error('no section');
        render(<IdentityAssuranceSection section={section} />);
        expect(screen.getByTestId('report-identity-exceptions')).toHaveTextContent('No gate exception was in force');
        expect(screen.getByTestId('report-identity-setting')).toHaveTextContent(/Off/);
    });
});

describe('the report shows the section on its Evidence tab', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockHealth.mockResolvedValue(cappedRootHealth());
    });

    it('when the report carries it, and not otherwise', async () => {
        mockReport.mockResolvedValue({ not_covered: [], identity_assurance: SECTION });
        const { unmount } = render(<AssurancePanel aiSystemId="sys-demo" initialSubTab="evidence" />);
        expect(await screen.findByTestId('report-identity-assurance')).toBeInTheDocument();
        unmount();
        mockReport.mockResolvedValue({ not_covered: [] });
        render(<AssurancePanel aiSystemId="sys-demo" initialSubTab="evidence" />);
        await screen.findByTestId('health-block');
        expect(screen.queryByTestId('report-identity-assurance')).toBeNull();
    });
});

describe('IdentityAssuranceSection: findings, networks and partners (report 1.13)', () => {
    const FULL = {
        ...SECTION,
        statement: IDENTITY_ASSURANCE_STATEMENT,
        findings: {
            by_finding: { 'identity.first_seen_network': { raised: 2, open: 1, resolved: { true_positive: 0, false_positive: 0, expected: 1, fixed: 0 } } },
            open: [{ inbox_item_id: 'i1', finding: 'identity.first_seen_network', credential_ref: 'api_key:k1', severity: 'warning', last_seen_at: null, guarded_key: true }],
        },
        networks: {
            calls_by_class: { private: 3, cloud: 4, unknown: 1 },
            distinct_source_networks: 2,
            top_cloud_labels: [{ label: '<b>aws</b>:eu-west-1', calls: 4 }],
            runs_source_network_count: { p50: 1, max: 2 },
            classification: null,
            classification_error: 'network_classification_core_unavailable',
        },
        network_findings_guardrail: { applies: true, statement: 'Network findings run for every network-bound key of this system in production and cannot be switched off.' },
        external_findings: {
            by_source: { 'external:<img src=x onerror=alert(1)>': { raised: 1, open: 1, affects_health: false, max_severity: 'warning', capped: 1 } },
            statement: 'Reported by external sources and not verified by Brutor; they never change enforcement.',
        },
    };

    it('shows every finding with its resolutions, the open ones, the guardrail, the networks and the partners', () => {
        const section = identityAssuranceSectionOf({ identity_assurance: FULL });
        if (!section) throw new Error('no section');
        const { container } = render(<IdentityAssuranceSection section={section} />);
        expect(screen.getByTestId('report-identity-finding-first_seen_network')).toHaveTextContent('First seen network21');
        expect(screen.getByTestId('report-identity-finding-below_policy')).toHaveTextContent('Below policy00');
        expect(screen.getByTestId('report-identity-open')).toHaveTextContent('always on');
        expect(screen.getByTestId('report-identity-guardrail')).toHaveTextContent('cannot be switched off');
        expect(screen.getByTestId('report-identity-networks')).toHaveTextContent('Cloud provider: 4');
        expect(screen.getByTestId('report-identity-networks')).toHaveTextContent('no client address: 1');
        expect(screen.getByTestId('report-identity-classification')).toHaveTextContent('not known (network_classification_core_unavailable)');
        // Partners' names and labels are text.
        expect(screen.getByTestId('report-identity-cloud-labels')).toHaveTextContent('<b>aws</b>:eu-west-1 (4)');
        expect(screen.getByTestId('report-identity-external')).toHaveTextContent('external:<img src=x onerror=alert(1)>: 1 raised, 1 open, 1 capped to warning; does not affect health.');
        expect(screen.getByTestId('report-identity-external')).toHaveTextContent('not verified by Brutor');
        expect(container.querySelectorAll('img, b')).toHaveLength(0);
    });
});

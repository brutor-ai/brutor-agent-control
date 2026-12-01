/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Governance → Identity: what credential a caller of this group must
 * present. The tab shows the effective policy with where each field comes
 * from and the floor the group inherits, explains the lifecycle default and
 * audit against enforce, edits the group's own policy (only for an
 * administrator who may), shows the Control Plane's refusal at the field it
 * names, and lists the credentials an AI System has seen.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../../lib/gatewayApi/base';
import { POLICY_FIELDS, type IdentityPolicy, type IdentityPolicyResponse, type PolicySource } from '../../../../lib/identityPolicy';

const mockFetchPolicy = vi.fn();
const mockPutPolicy = vi.fn();
const mockFetchCredentials = vi.fn();
const mockFetchIdps = vi.fn();
const mockFetchSummary = vi.fn();
const mockFetchExceptions = vi.fn();
const mockFetchNetworks = vi.fn();
const mockFetchClassification = vi.fn();
const mockListInbox = vi.fn();
const mockGetInboxItem = vi.fn();
const mockResolveInbox = vi.fn();
const granted = new Set<string>();

// The Findings panel is the Assurance Inbox's own list.
vi.mock('../../../../hooks/useGateway', () => ({
    useGateway: () => ({
        gatewayClient: {
            listAssuranceInbox: (...a: unknown[]): unknown => mockListInbox(...a),
            getAssuranceInboxCounts: () => Promise.resolve({ open: 0, acknowledged: 0, resolved: 0, open_critical: 0 }),
            getAssuranceInboxItem: (...a: unknown[]): unknown => mockGetInboxItem(...a),
            resolveAssuranceInboxItem: (...a: unknown[]): unknown => mockResolveInbox(...a),
            fetchTenantAdminUsers: () => Promise.resolve({ admins: [] }),
        },
    }),
}));

vi.mock('../../../../hooks/useAuth', () => {
    const gatewayClient = {
        fetchIdentityPolicy: (...a: unknown[]): unknown => mockFetchPolicy(...a),
        putIdentityPolicy: (...a: unknown[]): unknown => mockPutPolicy(...a),
        fetchIdentityCredentials: (...a: unknown[]): unknown => mockFetchCredentials(...a),
        fetchIdPConfigs: (...a: unknown[]): unknown => mockFetchIdps(...a),
        fetchIdentitySummary: (...a: unknown[]): unknown => mockFetchSummary(...a),
        fetchGateExceptions: (...a: unknown[]): unknown => mockFetchExceptions(...a),
        fetchIdentityNetworks: (...a: unknown[]): unknown => mockFetchNetworks(...a),
        fetchNetworkClassification: (...a: unknown[]): unknown => mockFetchClassification(...a),
        // The credential forms panel and the denials of an agent's certificates.
        fetchCredentialForms: (): unknown => Promise.resolve({ required: null, stage: null, forms: [], capabilities: null, agents: [], total: 0 }),
        listCertificateDenials: (): unknown => Promise.resolve({ denials: [], total: 0 }),
    };
    return { useAuth: () => ({ gatewayClient, hasPermission: (permission: string) => granted.has(permission) }) };
});

import GroupIdentityTab from '../GroupIdentityTab';

/** What a summary says beyond the calls: no network finding, no network. */
const NO_FINDINGS = {
    networks: { distinct: 0, by_class: {} },
    open_findings: { below_policy: 0, key_in_production: 0, first_seen_network: 0, concurrent_networks: 0, first_seen_client: 0, external: 0 },
    network_findings_guarded: false,
};
import type { ResourceGroup } from '../../../../lib/groupTypes';

const GROUP = { id: 'rg-1', name: 'Loan Pre-screening', group_type: 'ai_system' } as unknown as ResourceGroup;

const DEVELOPMENT: IdentityPolicy = {
    mode: 'audit',
    min_assurance: 'key',
    allow_user_keys: true,
    allowed_issuers: null,
    max_token_lifetime_s: 3600,
    max_key_ttl_days: null,
    network_findings_include_workload: false,
    key_refused_network_classes: [],
};
const PRODUCTION: IdentityPolicy = { ...DEVELOPMENT, mode: 'enforce', min_assurance: 'workload', allow_user_keys: false };
const LIFECYCLE: PolicySource = { kind: 'lifecycle', group_id: 'rg-0', group_name: 'Lending', stage: 'active' };

function answer(overrides: Partial<IdentityPolicyResponse> = {}): IdentityPolicyResponse {
    return {
        group_id: 'rg-1',
        group_name: 'Loan Pre-screening',
        is_ai_system: true,
        lifecycle_stage: 'approved',
        eu_ai_act_risk_tier: 'limited',
        compliance_frameworks: {},
        attributed_to_ai_system: true,
        policy: null,
        effective: PRODUCTION,
        inherited_floor: PRODUCTION,
        sources: {
            mode: LIFECYCLE,
            min_assurance: LIFECYCLE,
            allow_user_keys: LIFECYCLE,
            allowed_issuers: { kind: 'default' },
            max_token_lifetime_s: { kind: 'default' },
            max_key_ttl_days: { kind: 'default' },
            network_findings_include_workload: { kind: 'default' },
            key_refused_network_classes: { kind: 'default' },
        },
        max_user_key_ttl_days: 90,
        ...overrides,
    };
}

/** The network classification status: ranges of `days` and a half days ago for AWS, with the core's level, usable or not. */
const CLASSIFICATION = (usable: boolean, days = 3) => ({
    cloud_ranges: {
        configured: true,
        providers: [{ provider: 'aws', fetched_at: new Date(Date.now() - (days + 0.5) * 86_400_000).toISOString(), prefixes: 9876, loaded: true, error: null, stale: days > 30, level: days > 30 ? 'stale' : days > 25 ? 'critical' : days > 14 ? 'warning' : 'fresh' }],
        stale: days > 30,
        error: null,
    },
    mmdb: { configured: false, files: [] },
    loaded_at: new Date().toISOString(),
    key_rule: { ranges_usable: usable, stale_after_days: 30 },
});

const CREDENTIALS = {
    items: [
        {
            credential_ref: 'api_key:k-1', credential_kind: 'api_key', credential_assurance: 'key',
            calls: 12, below_policy_calls: 12, refused_calls: 0,
            first_seen: '2026-11-10T08:00:00Z', last_seen: '2026-11-17T08:00:00Z',
            api_key_id: 'k-1', api_key_name: 'dev key', agent_id: null,
        },
        {
            credential_ref: 'token:idp-1:spiffe://acme.com/ns/loans/sa/screener', credential_kind: 'workload_token', credential_assurance: 'workload',
            calls: 300, below_policy_calls: 0, refused_calls: 0,
            first_seen: '2026-11-10T08:00:00Z', last_seen: '2026-11-18T08:00:00Z',
            api_key_id: null, api_key_name: null, agent_id: 'agent-7',
        },
    ],
    total: 2,
};

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    granted.add('identity_policy:read');
    mockFetchPolicy.mockResolvedValue(answer());
    mockPutPolicy.mockImplementation((_id: string, policy: IdentityPolicy | null) => Promise.resolve(answer({ policy, effective: policy ?? PRODUCTION })));
    mockFetchCredentials.mockResolvedValue(CREDENTIALS);
    mockFetchSummary.mockResolvedValue({ window_days: 30, calls_by_level: { key: 0, bound_key: 0, workload: 0, workload_pop: 0, outside_ladder: 0 }, network_attributed_share: null, lowered_by: [], ...NO_FINDINGS });
    mockFetchExceptions.mockResolvedValue({ items: [], total: 0 });
    mockFetchNetworks.mockResolvedValue({ items: [], total: 0 });
    mockFetchClassification.mockResolvedValue(CLASSIFICATION(true));
    mockListInbox.mockResolvedValue({ items: [], total: 0, limit: 100, offset: 0 });
    mockFetchIdps.mockResolvedValue({
        idps: { 'idp-1': { id: 'idp-1', name: 'SPIRE', protocol: 'oidc' }, 'idp-2': { id: 'idp-2', name: 'Okta SAML', protocol: 'saml' } },
        total: 2,
        enabled_count: 2,
        accessed_by: null,
    });
});

describe('GroupIdentityTab: reading', () => {
    it('asks for the read permission instead of reading without it', async () => {
        granted.clear();
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-no-read')).toHaveTextContent('identity_policy:read');
        expect(mockFetchPolicy).not.toHaveBeenCalled();
    });

    it('shows each field of the effective policy with where it comes from and the inherited floor', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        const row = await screen.findByTestId('effective-min_assurance');
        expect(row).toHaveTextContent('Workload');
        expect(row).toHaveTextContent('inherited from Lending (lifecycle: active)');
        expect(screen.getByTestId('floor-min_assurance')).toHaveTextContent('Workload');
        expect(screen.getByTestId('effective-allowed_issuers')).toHaveTextContent('any');
        expect(screen.getByTestId('effective-allowed_issuers')).toHaveTextContent('the development default');
        for (const field of POLICY_FIELDS) expect(screen.getByTestId(`effective-${field}`)).toBeInTheDocument();
    });

    it('explains the lifecycle default and audit against enforce', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        const help = await screen.findByTestId('identity-explained');
        expect(help).toHaveTextContent(/production/i);
        expect(help).toHaveTextContent(/workload/);
        expect(help).toHaveTextContent(/audit/i);
        expect(help).toHaveTextContent(/enforce/i);
        expect(help).toHaveTextContent(/below_policy/);
    });

    it('says when no AI System governs the group', async () => {
        mockFetchPolicy.mockResolvedValue(answer({ is_ai_system: false, attributed_to_ai_system: false, effective: DEVELOPMENT, inherited_floor: DEVELOPMENT }));
        render(<GroupIdentityTab group={{ ...GROUP, group_type: 'standard' } as unknown as ResourceGroup} />);
        expect(await screen.findByTestId('identity-unattributed')).toBeInTheDocument();
        expect(mockFetchCredentials).not.toHaveBeenCalled();
    });

    it('shows a read failure, not an empty policy', async () => {
        mockFetchPolicy.mockRejectedValue(new Error('The Control Plane\'s answer about the identity policy could not be read.'));
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-error')).toHaveTextContent(/could not be read/);
        expect(screen.queryByTestId('effective-mode')).not.toBeInTheDocument();
    });
});

describe('GroupIdentityTab: the credentials list', () => {
    it('lists each credential with its kind, level, reference and last seen', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        const list = await screen.findByTestId('identity-credentials');
        expect(mockFetchCredentials).toHaveBeenCalledWith('rg-1', { days: 30 });
        const key = within(list).getByTestId('credential-api_key:k-1');
        expect(key).toHaveTextContent('API key');
        expect(key).toHaveTextContent('Key');
        expect(key).toHaveTextContent('dev key');
        expect(key).toHaveTextContent('12');
        expect(key.querySelector('time')).toHaveAttribute('datetime', '2026-11-17T08:00:00Z');
        const token = within(list).getByTestId('credential-token:idp-1:spiffe://acme.com/ns/loans/sa/screener');
        expect(token).toHaveTextContent('Workload token');
        expect(token).toHaveTextContent('agent-7');
    });

    it('says so when no credential reached the system', async () => {
        mockFetchCredentials.mockResolvedValue({ items: [], total: 0 });
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-credentials-empty')).toBeInTheDocument();
    });
});

describe('GroupIdentityTab: the editor', () => {
    it('is hidden without the manage permission, and says which one', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-no-manage')).toHaveTextContent('identity_policy:manage');
        expect(screen.queryByTestId('identity-editor')).not.toBeInTheDocument();
    });

    it('starts from the group\'s own policy, or from the floor when it has none, and shows the level trade-offs', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        const level = await screen.findByLabelText(/minimum credential level/i);
        expect(level).toHaveValue('workload');
        expect(screen.getByTestId('trade-offs-levels')).toBeInTheDocument();
        expect(screen.getByTestId('trade-off-workload')).toHaveAttribute('data-selected', 'true');
    });

    it('writes the whole policy', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.change(await screen.findByLabelText(/longest workload token/i), { target: { value: '900' } });
        fireEvent.click(screen.getByRole('button', { name: /save policy/i }));
        await waitFor(() => expect(mockPutPolicy).toHaveBeenCalledWith('rg-1', { ...PRODUCTION, max_token_lifetime_s: 900 }));
        expect(await screen.findByTestId('identity-notice')).toHaveTextContent(/saved/i);
    });

    it('offers no level below the inherited floor the Control Plane answered: under workload, neither key nor bound key', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        const level = await screen.findByLabelText(/minimum credential level/i);
        expect(within(level).getAllByRole('option').map((option) => option.getAttribute('value'))).toEqual(['workload', 'workload_pop']);
    });

    it('warns at the field, before saving, when a value is looser than the inherited floor', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByLabelText(/accept personal api keys/i));
        expect(screen.getByTestId('field-error-allow_user_keys')).toHaveTextContent(/below the inherited floor/);
    });

    it('refuses an out-of-range value before sending it', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.change(await screen.findByLabelText(/longest workload token/i), { target: { value: '30' } });
        expect(screen.getByTestId('field-error-max_token_lifetime_s')).toHaveTextContent('Between 60 and 3600 seconds.');
        expect(screen.getByRole('button', { name: /save policy/i })).toBeDisabled();
    });

    it('shows the floor refusal of the Control Plane at each field it names', async () => {
        granted.add('identity_policy:manage');
        mockPutPolicy.mockRejectedValue(
            new GatewayAPIError('The policy relaxes what this group inherits: allow_user_keys', 422, undefined, {
                detail: {
                    message: 'The policy relaxes what this group inherits: allow_user_keys',
                    code: 'identity_policy_below_floor',
                    problems: [{ field: 'allow_user_keys', requested: true, floor: false, source: LIFECYCLE }],
                },
            }),
        );
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByRole('button', { name: /save policy/i }));
        const at = await screen.findByTestId('field-error-allow_user_keys');
        expect(at).toHaveTextContent('Requested accepted; the floor is refused, inherited from Lending (lifecycle: active).');
        expect(screen.getByTestId('identity-error')).toHaveTextContent('The policy relaxes what this group inherits');
    });

    it('limits the identity providers to the tenant\'s OIDC ones, or any', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByLabelText(/any identity provider/i));
        fireEvent.click(await screen.findByLabelText('SPIRE'));
        expect(screen.queryByLabelText('Okta SAML')).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: /save policy/i }));
        await waitFor(() => expect(mockPutPolicy).toHaveBeenCalledWith('rg-1', { ...PRODUCTION, allowed_issuers: ['idp-1'] }));
    });

    it('says when the identity providers cannot be read, rather than offering none', async () => {
        granted.add('identity_policy:manage');
        mockFetchIdps.mockRejectedValue(new Error('forbidden'));
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByLabelText(/any identity provider/i));
        expect(await screen.findByTestId('issuers-error')).toHaveTextContent('The identity providers of this tenant could not be read: forbidden');
        expect(screen.queryByText(/has no OIDC identity provider/)).not.toBeInTheDocument();
    });

    it('removes the group\'s own policy', async () => {
        granted.add('identity_policy:manage');
        mockFetchPolicy.mockResolvedValue(answer({ policy: PRODUCTION }));
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByRole('button', { name: /remove this group's policy/i }));
        await waitFor(() => expect(mockPutPolicy).toHaveBeenCalledWith('rg-1', null));
    });
});

describe('GroupIdentityTab: lowered floors and network-attributed traffic', () => {
    const LOWERED: IdentityPolicy = { ...PRODUCTION, min_assurance: 'bound_key', max_key_ttl_days: 90 };
    const BY_SETTING: PolicySource = { kind: 'lifecycle', group_id: 'rg-1', group_name: 'Loan Pre-screening', stage: 'active', lowered_by_tenant_setting: true };

    it('names the tenant setting as what lowered the floor, at the field', async () => {
        mockFetchPolicy.mockResolvedValue(answer({ lifecycle_stage: 'active', effective: LOWERED, inherited_floor: LOWERED, sources: { ...answer().sources, min_assurance: BY_SETTING } }));
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('effective-min_assurance')).toHaveTextContent('network-bound keys accepted (tenant setting)');
    });

    it('offers bound key, with what it weakens, where the server lowered the floor to it', async () => {
        granted.add('identity_policy:manage');
        mockFetchPolicy.mockResolvedValue(answer({ lifecycle_stage: 'active', effective: LOWERED, inherited_floor: LOWERED, sources: { ...answer().sources, min_assurance: BY_SETTING } }));
        render(<GroupIdentityTab group={GROUP} />);
        const level = await screen.findByLabelText(/minimum credential level/i);
        expect(within(level).getAllByRole('option').map((option) => option.getAttribute('value'))).toEqual(['bound_key', 'workload', 'workload_pop']);
        expect(level).toHaveValue('bound_key');
        expect(screen.getByTestId('bound-key-trade-off')).toHaveTextContent(/attributed to this agent/);
    });

    it('shows the share of calls that were network-attributed, and what lowered the floor', async () => {
        mockFetchSummary.mockResolvedValue({ window_days: 30, calls_by_level: { key: 0, bound_key: 6, workload: 4, workload_pop: 0, outside_ladder: 0 }, network_attributed_share: 0.6, lowered_by: ['gate_exception', 'tenant_setting'], ...NO_FINDINGS });
        render(<GroupIdentityTab group={GROUP} />);
        const share = await screen.findByTestId('identity-network-share');
        expect(share).toHaveTextContent('60%');
        expect(share).toHaveTextContent(/network-attributed/);
        expect(screen.getByTestId('identity-lowered-by')).toHaveTextContent(/a gate exception/);
        expect(screen.getByTestId('identity-lowered-by')).toHaveTextContent(/tenant setting/);
        expect(mockFetchSummary).toHaveBeenCalledWith('rg-1', 30);
    });

    it('says none was network-attributed when there was no call on the ladder', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-network-share')).toHaveTextContent(/No call on the credential ladder/);
        expect(screen.queryByTestId('identity-lowered-by')).not.toBeInTheDocument();
    });

    it('shows the exceptions of an AI System, and no panel for a group that is not one', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('gate-exceptions')).toBeInTheDocument();
        cleanup();
        mockFetchPolicy.mockResolvedValue(answer({ is_ai_system: false }));
        render(<GroupIdentityTab group={GROUP} />);
        await screen.findByTestId('identity-tab');
        expect(screen.queryByTestId('gate-exceptions')).not.toBeInTheDocument();
        expect(mockFetchSummary).toHaveBeenCalledTimes(1);
    });
});

describe('GroupIdentityTab: where the keys were used from', () => {
    it('lists each key with its networks, their class and times, and its clients', async () => {
        mockFetchNetworks.mockResolvedValue({
            items: [
                {
                    credential_ref: 'api_key:k1',
                    credential_class: 'key',
                    api_key_id: 'k1',
                    api_key_name: 'screening',
                    bound: true,
                    networks: [
                        { source_network: '203.0.113.0/24', network_class: 'other', network_label: null, first_seen: '2027-01-05T10:00:00+00:00', last_seen: '2027-01-05T10:09:00+00:00', calls: 12, expected: false },
                        { source_network: '10.4.4.0/24', network_class: 'private', network_label: null, first_seen: '2027-01-05T10:01:00+00:00', last_seen: '2027-01-05T10:08:00+00:00', calls: 3, expected: true },
                    ],
                    client_labels: [{ client_label: 'python-requests/2', first_seen: '2027-01-05T10:00:00+00:00', last_seen: '2027-01-05T10:09:00+00:00', calls: 15 }],
                    networks_total: 2,
                    client_labels_total: 1,
                },
            ],
            total: 1,
        });
        render(<GroupIdentityTab group={GROUP} />);
        const table = await screen.findByTestId('identity-networks');
        expect(within(table).getByText('screening')).toBeInTheDocument();
        expect(within(table).getByText('203.0.113.0/24')).toBeInTheDocument();
        expect(within(table).getByText(/Private \(RFC 1918, ULA\)/)).toBeInTheDocument();
        expect(within(table).getByText(/expected/)).toBeInTheDocument();
        expect(within(table).getByText('python-requests/2')).toBeInTheDocument();
        expect(mockFetchNetworks).toHaveBeenCalledWith('rg-1', { days: 30 });
    });

    it('says how many networks and clients the newest twenty are of', async () => {
        const net = (i: number) => ({ source_network: `198.51.${i}.0/24`, network_class: 'other', network_label: null, first_seen: null, last_seen: null, calls: 1, expected: false });
        mockFetchNetworks.mockResolvedValue({
            items: [{
                credential_ref: 'api_key:k1', credential_class: 'key', api_key_id: 'k1', api_key_name: 'screening', bound: false, agent_identity_id: null,
                networks: Array.from({ length: 20 }, (_, i) => net(i)), networks_total: 27,
                client_labels: [{ client_label: 'curl/8', first_seen: null, last_seen: null, calls: 1 }], client_labels_total: 3,
            }],
            total: 1,
        });
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-networks-more-api_key:k1')).toHaveTextContent('the newest 20 of 27 networks, 1 of 3 clients');
    });

    it('says so when no key of the system was used', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-networks-empty')).toHaveTextContent(/No credential of this AI System was used/);
    });

    it('counts the open network findings, and states they are always on when the floor is lowered', async () => {
        mockFetchSummary.mockResolvedValue({
            window_days: 30,
            calls_by_level: { key: 0, bound_key: 6, workload: 0, workload_pop: 0, outside_ladder: 0 },
            network_attributed_share: 1,
            lowered_by: ['tenant_setting'],
            networks: { distinct: 2, by_class: { other: 1, private: 1 } },
            open_findings: { below_policy: 0, key_in_production: 0, first_seen_network: 1, concurrent_networks: 2, first_seen_client: 0, external: 0 },
            network_findings_guarded: true,
        });
        render(<GroupIdentityTab group={GROUP} />);
        const findings = await screen.findByTestId('identity-network-findings');
        expect(findings).toHaveTextContent('Concurrent networks: 2');
        expect(findings).toHaveTextContent('First seen network: 1');
        expect(findings).toHaveTextContent('First seen client: 0');
        expect(screen.getByTestId('identity-network-findings-always-on')).toHaveTextContent(
            'Network findings run for every network-bound key of this system in production and cannot be switched off.',
        );
    });

    it('does not claim always-on where the floor is not lowered', async () => {
        render(<GroupIdentityTab group={GROUP} />);
        await screen.findByTestId('identity-network-findings');
        expect(screen.queryByTestId('identity-network-findings-always-on')).not.toBeInTheDocument();
    });
});

describe('GroupIdentityTab: the network members of the policy', () => {
    it('writes all eight members, the two network members included', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(await screen.findByLabelText('Include workload credentials'));
        const classes = within(screen.getByRole('group', { name: 'Network classes API keys are refused from' }));
        fireEvent.click(classes.getByRole('checkbox', { name: 'Private (RFC 1918, ULA)' }));
        fireEvent.click(classes.getByRole('checkbox', { name: 'Carrier-grade NAT' }));
        fireEvent.click(screen.getByRole('button', { name: /Save policy/ }));
        await waitFor(() =>
            expect(mockPutPolicy).toHaveBeenCalledWith('rg-1', {
                ...PRODUCTION,
                network_findings_include_workload: true,
                // Sent sorted, as stored.
                key_refused_network_classes: ['cgnat', 'private'],
            }),
        );
        const sent = mockPutPolicy.mock.calls[0][1] as Record<string, unknown>;
        expect(Object.keys(sent).sort()).toEqual([...POLICY_FIELDS].sort());
    });

    it('refuses no class by default, and says what each member means', async () => {
        granted.add('identity_policy:manage');
        render(<GroupIdentityTab group={GROUP} />);
        const classes = within(await screen.findByRole('group', { name: 'Network classes API keys are refused from' }));
        expect(classes.getAllByRole('checkbox').filter((c) => (c as HTMLInputElement).checked)).toEqual([]);
        expect(classes.getAllByRole('checkbox')).toHaveLength(6);
        expect(screen.getByTestId('include-workload-meaning')).toHaveTextContent('They always run for API keys');
        expect(screen.getByTestId('refused-classes-meaning')).toHaveTextContent('recorded as would be refused (audit)');
        expect(screen.getByTestId('effective-key_refused_network_classes')).toHaveTextContent('none (no network class refused)');
    });

    it('warns when cloud or other is chosen and the ranges are not usable, and not when they are', async () => {
        granted.add('identity_policy:manage');
        mockFetchClassification.mockResolvedValue(CLASSIFICATION(false, 31));
        render(<GroupIdentityTab group={GROUP} />);
        const classes = within(await screen.findByRole('group', { name: 'Network classes API keys are refused from' }));
        fireEvent.click(classes.getByRole('checkbox', { name: 'Private (RFC 1918, ULA)' }));
        expect(screen.queryByTestId('refused-classes-ranges-warning')).toBeNull();
        fireEvent.click(classes.getByRole('checkbox', { name: 'Cloud provider' }));
        expect(await screen.findByTestId('refused-classes-ranges-warning')).toHaveTextContent('refuses API keys from every public address');
        cleanup();
        mockFetchClassification.mockResolvedValue(CLASSIFICATION(true));
        render(<GroupIdentityTab group={GROUP} />);
        await screen.findByTestId('identity-classification');
        fireEvent.click(within(screen.getByRole('group', { name: 'Network classes API keys are refused from' })).getByRole('checkbox', { name: 'Other public' }));
        expect(screen.queryByTestId('refused-classes-ranges-warning')).toBeNull();
    });

    it('warns as well when the classification status cannot be read', async () => {
        granted.add('identity_policy:manage');
        mockFetchClassification.mockRejectedValue(new Error('503'));
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-classification-error')).toBeInTheDocument();
        fireEvent.click(within(screen.getByRole('group', { name: 'Network classes API keys are refused from' })).getByRole('checkbox', { name: 'Other public' }));
        expect(screen.getByTestId('refused-classes-ranges-warning')).toHaveTextContent('could not be read');
    });

    it('names the floor at the field when a class it inherits is removed', async () => {
        granted.add('identity_policy:manage');
        const floor = { ...PRODUCTION, key_refused_network_classes: ['cloud' as const] };
        mockFetchPolicy.mockResolvedValue(answer({ inherited_floor: floor, effective: floor }));
        render(<GroupIdentityTab group={GROUP} />);
        fireEvent.click(within(await screen.findByRole('group', { name: 'Network classes API keys are refused from' })).getByRole('checkbox', { name: 'Cloud provider' }));
        expect(screen.getByTestId('field-error-key_refused_network_classes')).toHaveTextContent('below the inherited floor (Cloud provider');
    });

    it('opens the editor in enforce mode when an Inbox finding asked for it, once', async () => {
        granted.add('identity_policy:manage');
        const { requestEnforceMode } = await import('../../../../lib/identityFindingActions');
        mockFetchPolicy.mockResolvedValue(answer({ policy: DEVELOPMENT, inherited_floor: DEVELOPMENT, effective: DEVELOPMENT }));
        requestEnforceMode('rg-1');
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByLabelText('Mode')).toHaveValue('enforce');
        expect(screen.getByTestId('identity-notice')).toHaveTextContent('Save the policy to enforce it');
        expect(mockPutPolicy).not.toHaveBeenCalled();
        cleanup();
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByLabelText('Mode')).toHaveValue('audit');
    });
});

describe('GroupIdentityTab: networks, classification and findings', () => {
    it('says how the gateway classifies networks, with the age of the ranges', async () => {
        mockFetchClassification.mockResolvedValue(CLASSIFICATION(true, 26));
        render(<GroupIdentityTab group={GROUP} />);
        const line = await screen.findByTestId('identity-classification');
        expect(line).toHaveAttribute('data-age', 'critical');
        expect(line).toHaveTextContent('AWS ranges of');
        expect(line).toHaveTextContent('26 days old: critical, 3 days left (refresh now)');
        expect(line).toHaveTextContent('IP intelligence database: not configured.');
        expect(screen.getByTestId('identity-classification-key-rule')).toHaveTextContent('enforced as written');
    });

    it('says a warning and the days left before a cloud or other rule fails closed', async () => {
        mockFetchClassification.mockResolvedValue(CLASSIFICATION(true, 21));
        render(<GroupIdentityTab group={GROUP} />);
        const line = await screen.findByTestId('identity-classification');
        expect(line).toHaveAttribute('data-age', 'warning');
        expect(line).toHaveTextContent('21 days old: warning, 8 days left (refresh soon)');
    });

    it('says a cloud or other rule fails closed when the ranges are stale', async () => {
        mockFetchClassification.mockResolvedValue(CLASSIFICATION(false, 40));
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('identity-classification')).toHaveAttribute('data-age', 'refusing');
        expect(screen.getByTestId('identity-classification-key-rule')).toHaveTextContent('fails closed now');
    });

    it('lists each credential’s networks and the class of its last one', async () => {
        mockFetchCredentials.mockResolvedValue({ items: CREDENTIALS.items.map((c, i) => ({ ...c, networks: i + 1, last_network_class: i === 0 ? 'cloud' : null })), total: 2 });
        render(<GroupIdentityTab group={GROUP} />);
        expect(await screen.findByTestId('credential-networks-api_key:k-1')).toHaveTextContent('1');
        expect(screen.getByTestId('credential-last-class-api_key:k-1')).toHaveTextContent('Cloud provider');
        expect(screen.getByTestId('credential-last-class-token:idp-1:spiffe://acme.com/ns/loans/sa/screener')).toHaveTextContent('—');
    });

    it('lists a workload credential’s networks with their labels', async () => {
        mockFetchNetworks.mockResolvedValue({
            items: [{
                credential_ref: 'token:idp-1:sub', credential_class: 'workload', api_key_id: null, api_key_name: null, bound: null, agent_identity_id: 'agent-7',
                networks: [{ source_network: '198.51.100.0/24', network_class: 'cloud', network_label: 'aws:eu-west-1', first_seen: null, last_seen: null, calls: 4, expected: false }],
                client_labels: [],
                networks_total: 1,
                client_labels_total: 0,
            }],
            total: 1,
        });
        render(<GroupIdentityTab group={GROUP} />);
        const row = await screen.findByTestId('identity-networks-token:idp-1:sub');
        expect(row).toHaveTextContent('Agent identity agent-7');
        expect(row).toHaveTextContent('workload credential');
        expect(row).toHaveTextContent('aws:eu-west-1');
        expect(row).toHaveTextContent('Cloud provider');
    });

    it('shows the open identity and partner findings of the system from the Inbox', async () => {
        mockListInbox.mockImplementation((params: { category?: string }) =>
            Promise.resolve({
                items: params.category === 'external_finding'
                    ? [{ id: 'x', tenant_id: 't', ai_system_id: 'rg-1', category: 'external_finding', severity: 'warning', fingerprint: 'f', title: 'Partner says hi', evidence: {}, occurrence_count: 1, first_seen_at: null, last_seen_at: null, state: 'open', acknowledged_at: null, acknowledged_by: null, assignee_admin: null, disposition: null, resolution_note: null, resolved_at: null, resolved_by: null, source: 'external:acme-sec', health_exempt: true }]
                    : [],
                total: params.category === 'external_finding' ? 1 : 0,
                limit: 100,
                offset: 0,
            }),
        );
        render(<GroupIdentityTab group={GROUP} />);
        const panel = await screen.findByTestId('identity-findings-panel');
        expect(await within(panel).findByText('Partner says hi')).toBeInTheDocument();
        expect(mockListInbox).toHaveBeenCalledWith(expect.objectContaining({ ai_system_id: 'rg-1', category: 'identity' }));
        expect(mockListInbox).toHaveBeenCalledWith(expect.objectContaining({ ai_system_id: 'rg-1', category: 'external_finding' }));
    });

    it('has no findings panel for a group that is no AI System', async () => {
        mockFetchPolicy.mockResolvedValue(answer({ is_ai_system: false }));
        render(<GroupIdentityTab group={GROUP} />);
        await screen.findByTestId('identity-tab');
        expect(screen.queryByTestId('identity-findings-panel')).toBeNull();
        expect(mockListInbox).not.toHaveBeenCalled();
    });
});

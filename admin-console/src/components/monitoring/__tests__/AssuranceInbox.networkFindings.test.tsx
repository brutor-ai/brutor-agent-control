/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The network findings in the Assurance Inbox: an API key used from a network
 * not seen for it before, from two networks within ten minutes, or by a new
 * client. Each opens with what it means, the networks (or clients) as a
 * table, "always on" for a network-bound production key, and the way to
 * where the key was used from; never the gate exception's text.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';

import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';
import { identityInboxLinks, identityInboxMeaning, networkFindingOf } from '../../../lib/assuranceInboxTypes';

const mockList = vi.fn();
const mockCounts = vi.fn();
const mockGet = vi.fn();
const gatewayClient = { listAssuranceInbox: mockList, getAssuranceInboxCounts: mockCounts, getAssuranceInboxItem: mockGet };
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));

import AssuranceInbox from '../AssuranceInbox';

const EVIDENCE = {
    finding: 'identity.concurrent_networks',
    credential_ref: 'api_key:k1',
    credential_class: 'key',
    api_key_id: 'k1',
    api_key_name: 'screening',
    ai_system_id: 'sys-1',
    stage: 'active',
    lowered_floor: true,
    guarded_key: true,
    window_minutes: 10,
    networks: [
        { source_network: '203.0.113.0/24', network_class: 'other', network_label: null, first_seen: '2027-01-05T10:00:00+00:00', last_seen: '2027-01-05T10:09:00+00:00', expected: false },
        { source_network: '10.4.4.0/24', network_class: 'private', network_label: null, first_seen: '2027-01-05T10:01:00+00:00', last_seen: '2027-01-05T10:08:00+00:00', expected: false },
    ],
};

const ITEM: AssuranceInboxItem = {
    id: 'item-n',
    tenant_id: 't1',
    ai_system_id: 'sys-1',
    category: 'identity',
    severity: 'critical',
    fingerprint: 'identity:concurrent_networks:sys-1:api_key:k1',
    title: "API key 'screening' was used from 2 networks within 10 minutes: 203.0.113.0/24, 10.4.4.0/24",
    evidence: EVIDENCE,
    occurrence_count: 1,
    first_seen_at: '2027-01-05T10:10:00Z',
    last_seen_at: '2027-01-05T10:10:00Z',
    state: 'open',
    acknowledged_at: null,
    acknowledged_by: null,
    assignee_admin: null,
    disposition: null,
    resolution_note: null,
    resolved_at: null,
    resolved_by: null,
};

beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue({ items: [ITEM], total: 1, limit: 100, offset: 0 });
    mockCounts.mockResolvedValue({ open: 1, acknowledged: 0, resolved: 0, open_critical: 1 });
    mockGet.mockResolvedValue({ ...ITEM, events: [] });
});

describe('a network finding in the Inbox', () => {
    it('says what it found, shows the networks, and that it is always on for this key', async () => {
        const setActiveTab = vi.fn();
        render(<AssuranceInbox setActiveTab={setActiveTab} />);
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        const meaning = await screen.findByTestId('inbox-identity-meaning');
        expect(meaning).toHaveTextContent('two or more networks within 10 minutes');
        expect(meaning).not.toHaveTextContent('gate exception');
        expect(screen.getByTestId('inbox-network-finding-guarded')).toHaveTextContent(
            'network finding on a network-bound production key (always on)',
        );
        const table = screen.getByTestId('inbox-network-finding-networks');
        expect(within(table).getByText('203.0.113.0/24')).toBeInTheDocument();
        expect(within(table).getByText('10.4.4.0/24')).toBeInTheDocument();
        expect(within(table).getByText('Private (RFC 1918, ULA)')).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Where the credential was used from' }));
        expect(setActiveTab).toHaveBeenCalledWith('groups:sys-1:governance:identity');
        expect(screen.queryByRole('button', { name: 'Grant a new exception' })).toBeNull();
    });

    it('reads each finding, and nothing else', () => {
        expect(networkFindingOf(EVIDENCE)?.finding).toBe('concurrent_networks');
        expect(networkFindingOf({ ...EVIDENCE, finding: 'identity.first_seen_client', client_labels: [{ client_label: 'curl/8' }] })?.clients).toEqual([
            { client_label: 'curl/8', first_seen: null, last_seen: null },
        ]);
        expect(networkFindingOf({ exception_id: 'gx-1' })).toBeNull();
        expect(networkFindingOf({ finding: 'identity.something_else' })).toBeNull();
        // Erased evidence (a person's erasure) shows no networks.
        expect(networkFindingOf({ ...EVIDENCE, networks: 'erased' })?.networks).toEqual([]);
    });

    it('means the right thing per finding', () => {
        expect(identityInboxMeaning({ finding: 'identity.first_seen_network' })).toMatch(/network not seen for it before/);
        expect(identityInboxMeaning({ finding: 'identity.first_seen_client' })).toMatch(/client not seen for it before/);
        expect(identityInboxMeaning({ exception_id: 'gx-1' })).toMatch(/gate exception/);
    });

    it('links to the system, never to a new exception', () => {
        expect(identityInboxLinks('identity', 'sys-1', EVIDENCE)).toEqual([{ label: 'Where the credential was used from', tab: 'groups:sys-1:governance:identity' }]);
        expect(identityInboxLinks('identity', null, EVIDENCE)).toEqual([]);
        expect(identityInboxLinks('identity', 'sys-1', { exception_id: 'gx-1' })).toEqual([{ label: 'Grant a new exception', tab: 'groups:sys-1:governance:identity' }]);
    });
});

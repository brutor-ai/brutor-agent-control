/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity category of the Assurance Inbox: the reminders that a gate
 * exception is about to end or has ended. Labelled and iconed in the list,
 * and each opens with the two ways out: move the system to workload
 * identity (the guide), or grant a new exception (the system's governance).
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';
import { INBOX_CATEGORIES, INBOX_CATEGORY_LABELS, LEVEL_NOT_PRESENTABLE_MEANING, WORKLOAD_IDENTITY_GUIDE_URL, identityInboxLinks } from '../../../lib/assuranceInboxTypes';

const mockList = vi.fn();
const mockCounts = vi.fn();
const mockGet = vi.fn();
const gatewayClient = { listAssuranceInbox: mockList, getAssuranceInboxCounts: mockCounts, getAssuranceInboxItem: mockGet };
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));

import AssuranceInbox from '../AssuranceInbox';
import { SCREENS, resolveScreen } from '../../../app/screens';

const ITEM: AssuranceInboxItem = {
    id: 'item-1',
    tenant_id: 't1',
    ai_system_id: 'sys-1',
    category: 'identity',
    severity: 'warning',
    fingerprint: 'identity:exception_expiring:sys-1:gx-1',
    title: 'The gate exception of Loan Pre-screening ends in 14 days',
    evidence: { exception_id: 'gx-1', expires_at: '2027-01-19T00:00:00Z' },
    occurrence_count: 1,
    first_seen_at: '2027-01-05T00:00:00Z',
    last_seen_at: '2027-01-05T00:00:00Z',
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
    mockCounts.mockResolvedValue({ open: 1, acknowledged: 0, resolved: 0, open_critical: 0 });
    mockGet.mockResolvedValue({ ...ITEM, events: [] });
});

describe('the identity inbox category', () => {
    it('is in the vocabulary, before agent (which stays last), labelled Identity', () => {
        expect(INBOX_CATEGORIES).toContain('identity');
        expect(INBOX_CATEGORIES[INBOX_CATEGORIES.length - 1]).toBe('agent');
        expect(INBOX_CATEGORY_LABELS.identity).toBe('Identity');
    });

    it('shows its label and an icon in the list', async () => {
        render(<AssuranceInbox />);
        const chip = (await screen.findAllByTestId('inbox-category-identity'))[0];
        expect(chip).toHaveTextContent('Identity');
        expect(chip.querySelector('svg')).not.toBeNull();
    });

    it('opens with the guide to workload identity and the way to grant a new exception', async () => {
        const setActiveTab = vi.fn();
        render(<AssuranceInbox setActiveTab={setActiveTab} />);
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        const guide = await screen.findByRole('link', { name: 'Move the system to workload identity' });
        expect(guide).toHaveAttribute('href', WORKLOAD_IDENTITY_GUIDE_URL);
        fireEvent.click(screen.getByRole('button', { name: 'Grant a new exception' }));
        expect(setActiveTab).toHaveBeenCalledWith('groups:sys-1:governance:identity');
    });

    it('links nothing for another category, or without a system', () => {
        expect(identityInboxLinks('drift', 'sys-1')).toEqual([]);
        expect(identityInboxLinks('identity', null)).toEqual([]);
    });

    it('the exception link is answered by a screen', () => {
        const [link] = identityInboxLinks('identity', 'sys-1');
        expect(resolveScreen(SCREENS, link.tab)).toBeDefined();
    });
});

describe('the identity finding: a system in service requires a level nobody can present', () => {
    const NOT_PRESENTABLE: AssuranceInboxItem = {
        ...ITEM,
        id: 'item-2',
        severity: 'critical',
        fingerprint: 'identity:level_not_presentable:sys-1',
        title: 'This AI System is active but requires workload_pop, which cannot be presented: every call below it is refused',
        evidence: { required: 'workload_pop', installation_offers_level: false },
    };

    it('opens with what it means and the way to Governance → Identity', async () => {
        mockList.mockResolvedValue({ items: [NOT_PRESENTABLE], total: 1, limit: 100, offset: 0 });
        mockGet.mockResolvedValue({ ...NOT_PRESENTABLE, events: [] });
        const setActiveTab = vi.fn();
        render(<AssuranceInbox setActiveTab={setActiveTab} />);
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        expect(await screen.findByTestId('inbox-identity-meaning')).toHaveTextContent(LEVEL_NOT_PRESENTABLE_MEANING);
        expect(screen.queryByRole('button', { name: 'Grant a new exception' })).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Open Governance → Identity' }));
        expect(setActiveTab).toHaveBeenCalledWith('groups:sys-1:governance:identity');
    });

    it('its link is answered by a screen', () => {
        const [link] = identityInboxLinks('identity', 'sys-1', {}, 'identity:level_not_presentable:sys-1');
        expect(link.tab).toBe('groups:sys-1:governance:identity');
        expect(resolveScreen(SCREENS, link.tab)).toBeDefined();
    });
});


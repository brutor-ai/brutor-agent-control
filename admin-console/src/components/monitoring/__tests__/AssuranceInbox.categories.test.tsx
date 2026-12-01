/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Extension categories of the Assurance Inbox: the chip shows the title the
 * control plane gives a registered category (the raw value when it gives
 * none), and the category filter lists the built-in categories and then the
 * registered ones, read from `GET /v1/admin/assurance-inbox/categories`.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';
import { INBOX_CATEGORIES, inboxCategoryLabel } from '../../../lib/assuranceInboxTypes';

const mockList = vi.fn();
const mockCounts = vi.fn();
const mockCategories = vi.fn();
const gatewayClient = {
    listAssuranceInbox: mockList,
    getAssuranceInboxCounts: mockCounts,
    getAssuranceInboxCategories: mockCategories,
    getAssuranceInboxItem: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));

import AssuranceInbox from '../AssuranceInbox';

const item = (over: Partial<AssuranceInboxItem>): AssuranceInboxItem => ({
    id: 'item-1',
    tenant_id: 't1',
    ai_system_id: 'sys-1',
    category: 'demo_findings',
    category_title: 'Demo findings',
    severity: 'warning',
    fingerprint: 'fp-1',
    title: 'A finding',
    evidence: {},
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
    ...over,
});

const CATEGORIES = {
    categories: [
        ...INBOX_CATEGORIES.map((name) => ({ name, title: null, severities: ['info', 'warning', 'critical'], builtin: true })),
        { name: 'demo_findings', title: 'Demo findings', severities: ['warning', 'critical'], builtin: false },
    ],
};

beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue({ items: [item({})], total: 1, limit: 100, offset: 0 });
    mockCounts.mockResolvedValue({ open: 1, acknowledged: 0, resolved: 0, open_critical: 0 });
    mockCategories.mockResolvedValue(CATEGORIES);
});

describe('extension inbox categories', () => {
    it('shows the registered title on the chip', async () => {
        render(<AssuranceInbox />);
        expect(await screen.findByTestId('inbox-category-demo_findings')).toHaveTextContent('Demo findings');
    });

    it('falls back to the raw value when the item carries no title', async () => {
        mockList.mockResolvedValue({ items: [item({ category: 'odd_kind', category_title: null })], total: 1, limit: 100, offset: 0 });
        render(<AssuranceInbox />);
        expect(await screen.findByTestId('inbox-category-odd_kind')).toHaveTextContent('odd_kind');
    });

    it('keeps the built-in label for a built-in category', async () => {
        mockList.mockResolvedValue({ items: [item({ category: 'drift', category_title: null })], total: 1, limit: 100, offset: 0 });
        render(<AssuranceInbox />);
        expect(await screen.findByTestId('inbox-category-drift')).toHaveTextContent(inboxCategoryLabel('drift'));
    });

    it('lists the built-in categories, then the registered ones, in the filter', async () => {
        render(<AssuranceInbox />);
        const select = await screen.findByLabelText('Category filter');
        await waitFor(() => expect(within(select).getByRole('option', { name: 'Demo findings' })).toBeInTheDocument());
        const names = within(select).getAllByRole('option').map((o) => o.getAttribute('value'));
        expect(names).toEqual(['', ...INBOX_CATEGORIES, 'demo_findings']);
    });

    it('filters by a registered category', async () => {
        render(<AssuranceInbox />);
        const select = await screen.findByLabelText('Category filter');
        await waitFor(() => expect(within(select).getByRole('option', { name: 'Demo findings' })).toBeInTheDocument());
        fireEvent.change(select, { target: { value: 'demo_findings' } });
        await waitFor(() => expect(mockList).toHaveBeenLastCalledWith(expect.objectContaining({ category: 'demo_findings' })));
    });

    it('still lists the built-in categories when the read fails', async () => {
        mockCategories.mockRejectedValue(new Error('boom'));
        render(<AssuranceInbox />);
        const select = await screen.findByLabelText('Category filter');
        await waitFor(() => expect(mockCategories).toHaveBeenCalled());
        const names = within(select).getAllByRole('option').map((o) => o.getAttribute('value'));
        expect(names).toEqual(['', ...INBOX_CATEGORIES]);
        expect(await screen.findByTestId('inbox-categories-failure')).toHaveTextContent(/Only the built-in categories are offered: boom/);
    });
});

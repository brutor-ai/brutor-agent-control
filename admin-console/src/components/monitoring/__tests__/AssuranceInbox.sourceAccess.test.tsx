/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The source_access category of the Assurance Inbox: a knowledge source
 * whose permissions are read incompletely, because the source refused a
 * read for a missing OAuth scope. Labelled and iconed in the list; the
 * drawer says what was refused, which scope is missing and what that does.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';
import { INBOX_CATEGORIES, INBOX_CATEGORY_LABELS } from '../../../lib/assuranceInboxTypes';

const mockList = vi.fn();
const mockCounts = vi.fn();
const mockGet = vi.fn();
const gatewayClient = { listAssuranceInbox: mockList, getAssuranceInboxCounts: mockCounts, getAssuranceInboxItem: mockGet };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));

import AssuranceInbox from '../AssuranceInbox';

const SUMMARY =
    'Jira refused reading the members of groups (HTTP 401): the authorization lacks the OAuth scope ' +
    '`read:group:jira` + `read:user:jira` + `read:avatar:jira` (the read needs the same).';

const ITEM: AssuranceInboxItem = {
    id: 'item-1',
    tenant_id: 't1',
    ai_system_id: null,
    category: 'source_access',
    severity: 'warning',
    fingerprint: 'source_access:kbconn-1',
    title: 'Knowledge-base connector "Engineering Jira" (Jira) lacks the OAuth scope read:group:jira; permissions read incompletely',
    evidence: { connector_id: 'kbconn-1', connector_name: 'Engineering Jira', missing_scopes: ['read:group:jira'], summary: SUMMARY },
    occurrence_count: 1,
    first_seen_at: '2026-11-24T00:00:00Z',
    last_seen_at: '2026-11-24T00:00:00Z',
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

describe('the source_access inbox category', () => {
    it('is in the vocabulary, labelled Source access', () => {
        expect(INBOX_CATEGORIES).toContain('source_access');
        expect(INBOX_CATEGORY_LABELS.source_access).toBe('Source access');
    });

    it('shows its label, an icon, and the scope and the connector in its title', async () => {
        render(<AssuranceInbox />);
        const chip = (await screen.findAllByTestId('inbox-category-source_access'))[0];
        expect(chip).toHaveTextContent('Source access');
        expect(chip.querySelector('svg')).not.toBeNull();
        expect(screen.getAllByText(/read:group:jira/).length).toBeGreaterThan(0);
        expect(screen.getAllByText(/Engineering Jira/).length).toBeGreaterThan(0);
    });

    it('opens with what was refused, the missing scope, and what that does', async () => {
        render(<AssuranceInbox />);
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        const meaning = await screen.findByTestId('inbox-source-access-meaning');
        expect(meaning).toHaveTextContent('`read:group:jira`');
        expect(meaning).toHaveTextContent('left out');
        expect(meaning).toHaveTextContent('resolves itself');
    });
});

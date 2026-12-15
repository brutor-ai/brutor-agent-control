/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The provider_credential category of the Assurance Inbox: a model's provider
 * refused its credential (401, 403) when the health check asked. The model is
 * not marked unhealthy; the item says so. Labelled and iconed in the list; the
 * drawer says what the refusal does and what to do.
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
    'The model stays in service and is not marked unhealthy: its calls get the provider\'s refusal and do ' +
    'not fall over to another model. Renew or correct the model\'s key; the item resolves itself when a ' +
    'health check is answered.';

const ITEM: AssuranceInboxItem = {
    id: 'item-1',
    tenant_id: 't1',
    ai_system_id: null,
    category: 'provider_credential',
    severity: 'critical',
    fingerprint: 'provider_credential:m-1',
    title: "The provider refused the credential of model 'gpt-5' (HTTP 401): the key is not accepted",
    evidence: { finding: 'credential_refused', model_id: 'm-1', model_name: 'gpt-5', provider: 'openai', status_code: 401, summary: SUMMARY },
    occurrence_count: 1,
    first_seen_at: '2026-12-08T00:00:00Z',
    last_seen_at: '2026-12-08T00:00:00Z',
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

describe('the provider_credential inbox category', () => {
    it('is in the vocabulary, labelled Provider credential', () => {
        expect(INBOX_CATEGORIES).toContain('provider_credential');
        expect(INBOX_CATEGORY_LABELS.provider_credential).toBe('Provider credential');
    });

    it('shows its label, an icon, and the model in its title', async () => {
        render(<AssuranceInbox />);
        const chip = (await screen.findAllByTestId('inbox-category-provider_credential'))[0];
        expect(chip).toHaveTextContent('Provider credential');
        expect(chip.querySelector('svg')).not.toBeNull();
        expect(screen.getAllByText(/gpt-5/).length).toBeGreaterThan(0);
    });

    it('opens with what the refusal does and what to do', async () => {
        render(<AssuranceInbox />);
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        const meaning = await screen.findByTestId('inbox-provider-credential-meaning');
        expect(meaning).toHaveTextContent('not marked unhealthy');
        expect(meaning).toHaveTextContent('do not fall over');
        expect(meaning).toHaveTextContent('resolves itself');
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The delegate_basis_nonconforming category (and the cost_rollup category of
 * the daily roll-up): both are in the vocabulary, labelled, before agent; the
 * finding opens with its evidence in words: caller, day, counts by
 * conformance and problem, outcome ids and runs.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';
import { INBOX_CATEGORIES, INBOX_CATEGORY_LABELS, delegateBasisEvidence } from '../../../lib/assuranceInboxTypes';

const mockList = vi.fn();
const mockCounts = vi.fn();
const mockGet = vi.fn();
const gatewayClient = { listAssuranceInbox: mockList, getAssuranceInboxCounts: mockCounts, getAssuranceInboxItem: mockGet };
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));

import AssuranceInbox from '../AssuranceInbox';

/** The day the finding is about: the evidence's, and the day its fingerprint and title name. */
const DAY = '2026-11-23';

const EVIDENCE = {
    caller_system_id: 'sys-caller',
    delegate_system_id: 'sys-1',
    day: DAY,
    missing: 3,
    invalid: 1,
    by_problem: { bad_timestamp: 1 },
    outcome_ids: ['screening_completed.clear'],
    run_ids: ['run-aaa', 'run-bbb'],
};

const ITEM: AssuranceInboxItem = {
    id: 'item-1',
    tenant_id: 't1',
    ai_system_id: 'sys-1',
    category: 'delegate_basis_nonconforming',
    severity: 'warning',
    fingerprint: `delegate_basis_nonconforming:sys-caller:sys-1:${DAY}`,
    title: `Fraud Screener returned 4 outcomes to Screening without a valid basis on ${DAY}`,
    evidence: EVIDENCE,
    occurrence_count: 2,
    first_seen_at: '2026-11-23T10:00:00Z',
    last_seen_at: '2026-11-23T11:00:00Z',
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

describe('vocabulary', () => {
    it('names both categories, with agent still last', () => {
        expect(INBOX_CATEGORIES).toContain('cost_rollup');
        expect(INBOX_CATEGORIES).toContain('delegate_basis_nonconforming');
        expect(INBOX_CATEGORIES[INBOX_CATEGORIES.length - 1]).toBe('agent');
        expect(INBOX_CATEGORY_LABELS.delegate_basis_nonconforming).toBe('Delegate basis nonconforming');
        expect(INBOX_CATEGORY_LABELS.cost_rollup).toBe('Cost roll-up');
    });
});

describe('delegateBasisEvidence', () => {
    it('reads the evidence into words and never reads a record id', () => {
        const e = delegateBasisEvidence({ ...EVIDENCE, record_id: 'A-1', id_hmac: 'rid1:k1:00' });
        expect(e?.lines).toEqual([
            'Caller: sys-caller',
            'Day: 2026-11-23',
            'Missing: 3 · Invalid: 1',
            'By problem: bad_timestamp 1',
            'Outcomes: screening_completed.clear',
            'Runs: run-aaa, run-bbb',
        ]);
        expect(JSON.stringify(e)).not.toContain('A-1');
        expect(JSON.stringify(e)).not.toContain('rid1');
    });

    it('is null on other evidence and survives hostile members', () => {
        expect(delegateBasisEvidence(null)).toBeNull();
        expect(delegateBasisEvidence({})).toBeNull();
        expect(delegateBasisEvidence({ day: 5, missing: 'x', by_problem: [], outcome_ids: [1], run_ids: 'no' })).toBeNull();
    });
});

describe('the finding in the inbox', () => {
    it('shows its label and opens with its evidence in words and a link to the delegate’s runs', async () => {
        const setActiveTab = vi.fn();
        render(<AssuranceInbox setActiveTab={setActiveTab} />);
        const chip = (await screen.findAllByTestId('inbox-category-delegate_basis_nonconforming'))[0];
        expect(chip).toHaveTextContent('Delegate basis nonconforming');
        fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
        const box = await screen.findByTestId('inbox-delegate-basis-evidence');
        expect(box).toHaveTextContent('Caller: sys-caller');
        expect(box).toHaveTextContent('Missing: 3 · Invalid: 1');
        expect(box).toHaveTextContent('Runs: run-aaa, run-bbb');
        expect(box).toHaveTextContent('does not check the system of record');
    });
});

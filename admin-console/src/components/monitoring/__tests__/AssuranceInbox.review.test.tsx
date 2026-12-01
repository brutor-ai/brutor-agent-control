/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Assign a finding and acknowledge several at once, from the console.
 *
 * A finding names who it is assigned to; the drawer assigns it to a user
 * name (the tenant's administrators are offered when the list can be read)
 * until it is resolved. Open findings can be picked in the list and
 * acknowledged in one request, and the console says how many the request
 * acknowledged, as the Control Plane counts them.
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';

const gatewayClient = {
  listAssuranceInbox: vi.fn(),
  getAssuranceInboxCounts: vi.fn(),
  getAssuranceInboxItem: vi.fn(),
  acknowledgeAssuranceInboxItem: vi.fn(),
  assignAssuranceInboxItem: vi.fn(),
  bulkAcknowledgeAssuranceInbox: vi.fn(),
  fetchTenantAdminUsers: vi.fn(),
};

vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => false }) }));
vi.mock('../../../hooks/useGateway', () => ({
  useGateway: () => ({ gatewayClient }),
}));

import AssuranceInbox from '../AssuranceInbox';

const item = (over: Partial<AssuranceInboxItem> = {}): AssuranceInboxItem => ({
  id: 'inbox-1',
  tenant_id: 't1',
  ai_system_id: 'sys-1',
  category: 'drift',
  severity: 'critical',
  fingerprint: 'f1',
  title: 'Drift detected',
  evidence: {},
  occurrence_count: 1,
  first_seen_at: '2026-08-30T10:00:00Z',
  last_seen_at: '2026-08-31T10:00:00Z',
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

const COUNTS = { open: 2, acknowledged: 1, resolved: 0, open_critical: 2 };

beforeEach(() => {
  vi.clearAllMocks();
  gatewayClient.listAssuranceInbox.mockResolvedValue({
    items: [
      item(),
      item({ id: 'inbox-2', fingerprint: 'f2', title: 'Second finding' }),
      item({ id: 'inbox-3', fingerprint: 'f3', title: 'Taken already', state: 'acknowledged' }),
    ],
    total: 3, limit: 100, offset: 0,
  });
  gatewayClient.getAssuranceInboxCounts.mockResolvedValue(COUNTS);
  gatewayClient.getAssuranceInboxItem.mockResolvedValue({ ...item(), events: [] });
  gatewayClient.fetchTenantAdminUsers.mockResolvedValue({ admins: [{ username: 'alice' }, { username: 'bob' }] });
});

async function openFirst() {
  render(<AssuranceInbox />);
  fireEvent.click((await screen.findAllByTestId('inbox-row'))[0]);
  return screen.findByTestId('inbox-detail');
}

describe('assign', () => {
  it('says who a finding is assigned to, and assigns it to a user name', async () => {
    gatewayClient.assignAssuranceInboxItem.mockResolvedValue(item({ assignee_admin: 'alice' }));
    const drawer = await openFirst();
    expect(within(drawer).getByTestId('inbox-assignee')).toHaveTextContent('Unassigned');

    gatewayClient.getAssuranceInboxItem.mockResolvedValue({ ...item({ assignee_admin: 'alice' }), events: [] });
    fireEvent.change(within(drawer).getByLabelText('Assign to'), { target: { value: ' alice ' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Assign' }));

    await waitFor(() => expect(gatewayClient.assignAssuranceInboxItem).toHaveBeenCalledWith('inbox-1', 'alice'));
    await waitFor(() => expect(within(drawer).getByTestId('inbox-assignee')).toHaveTextContent('Assigned to alice'));
  });

  it('offers the tenant\'s administrators', async () => {
    const drawer = await openFirst();
    await waitFor(() => {
      const options = Array.from(drawer.querySelectorAll('datalist option')).map((o) => o.getAttribute('value'));
      expect(options).toEqual(['alice', 'bob']);
    });
  });

  it('still assigns by name when the administrators cannot be listed, and says so', async () => {
    gatewayClient.fetchTenantAdminUsers.mockRejectedValue(new Error('forbidden'));
    const drawer = await openFirst();
    expect(await within(drawer).findByTestId('inbox-assignee-list-failure')).toHaveTextContent(/type a user name/i);
    expect(within(drawer).getByLabelText('Assign to')).toBeEnabled();
  });

  it('shows the refusal and keeps the assignee as it was', async () => {
    gatewayClient.assignAssuranceInboxItem.mockRejectedValue(new Error('Cannot assign a resolved item — reopen it first'));
    const drawer = await openFirst();
    fireEvent.change(within(drawer).getByLabelText('Assign to'), { target: { value: 'alice' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Assign' }));
    expect(await within(drawer).findByText('Cannot assign a resolved item — reopen it first')).toBeInTheDocument();
    expect(within(drawer).getByTestId('inbox-assignee')).toHaveTextContent('Unassigned');
  });

  it('a resolved finding is not assigned', async () => {
    gatewayClient.getAssuranceInboxItem.mockResolvedValue({ ...item({ state: 'resolved', assignee_admin: 'bob' }), events: [] });
    const drawer = await openFirst();
    expect(within(drawer).getByTestId('inbox-assignee')).toHaveTextContent('Assigned to bob');
    expect(within(drawer).queryByLabelText('Assign to')).toBeNull();
  });
});

describe('bulk acknowledge', () => {
  it('picks open findings only, acknowledges them in one request, and says how many', async () => {
    gatewayClient.bulkAcknowledgeAssuranceInbox.mockResolvedValue({ ...COUNTS, acknowledged_now: 2 });
    render(<AssuranceInbox />);
    await screen.findAllByTestId('inbox-row');
    expect(screen.getByLabelText('Select Drift detected')).toBeInTheDocument();
    expect(screen.queryByLabelText('Select Taken already')).toBeNull();
    expect(screen.queryByRole('button', { name: /Acknowledge selected/ })).toBeNull();

    fireEvent.click(screen.getByLabelText('Select Drift detected'));
    fireEvent.click(screen.getByLabelText('Select Second finding'));
    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge selected (2)' }));

    await waitFor(() => expect(gatewayClient.bulkAcknowledgeAssuranceInbox).toHaveBeenCalledWith(['inbox-1', 'inbox-2']));
    expect(await screen.findByTestId('inbox-bulk-result')).toHaveTextContent('2 findings acknowledged');
    await waitFor(() => expect(gatewayClient.listAssuranceInbox).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole('button', { name: /Acknowledge selected/ })).toBeNull();
  });

  it('selects every open finding shown', async () => {
    gatewayClient.bulkAcknowledgeAssuranceInbox.mockResolvedValue({ ...COUNTS, acknowledged_now: 1 });
    render(<AssuranceInbox />);
    await screen.findAllByTestId('inbox-row');
    fireEvent.click(screen.getByLabelText('Select every open finding shown'));
    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge selected (2)' }));
    await waitFor(() => expect(gatewayClient.bulkAcknowledgeAssuranceInbox).toHaveBeenCalledWith(['inbox-1', 'inbox-2']));
    // Fewer than were picked: one was taken meanwhile, and the console says what the request did.
    expect(await screen.findByTestId('inbox-bulk-result')).toHaveTextContent('1 finding acknowledged');
  });

  it('a refused request says why and keeps the selection', async () => {
    gatewayClient.bulkAcknowledgeAssuranceInbox.mockRejectedValue(new Error('Permission denied'));
    render(<AssuranceInbox />);
    await screen.findAllByTestId('inbox-row');
    fireEvent.click(screen.getByLabelText('Select Drift detected'));
    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge selected (1)' }));
    expect(await screen.findByTestId('inbox-bulk-result')).toHaveTextContent('Permission denied');
    expect(screen.getByRole('button', { name: 'Acknowledge selected (1)' })).toBeInTheDocument();
  });
});

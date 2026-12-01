/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Partners' findings and credential actions in the Assurance Inbox.
 *
 * - The Source filter: Native, External, one partner.
 * - An external item carries the partner's chip and says it was reported by
 *   the source and not verified by Brutor; an exempt item says it does not
 *   affect health (and claims no review debt).
 * - Untrusted text: every `untrusted_text_cases` title of the Control
 *   Plane's fixture (`control-plane/tests/fixtures/external_finding_cases.json`)
 *   and its evidence are shown byte for byte as text, and nothing in them
 *   becomes an element, an attribute or a link.
 * - The actions: each one that changes something is confirmed first; Expected
 *   resolves with the disposition `expected`; Bind opens the key's networks
 *   pre-filled; an integration item opens its credential in Settings.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { siblingForTest } from '../../../../scripts/sibling-repositories.mjs';
import type { AssuranceInboxItem } from '../../../lib/assuranceInboxTypes';

const mock = {
    list: vi.fn(),
    counts: vi.fn(),
    get: vi.fn(),
    resolve: vi.fn(),
    revoke: vi.fn(),
    networks: vi.fn(),
    sources: vi.fn(),
};
const granted = new Set<string>();
const gatewayClient = {
    listAssuranceInbox: (...a: unknown[]): unknown => mock.list(...a),
    getAssuranceInboxCounts: (...a: unknown[]): unknown => mock.counts(...a),
    getAssuranceInboxItem: (...a: unknown[]): unknown => mock.get(...a),
    resolveAssuranceInboxItem: (...a: unknown[]): unknown => mock.resolve(...a),
    revokeAPIKey: (...a: unknown[]): unknown => mock.revoke(...a),
    updateGroupAPIKeyNetworks: (...a: unknown[]): unknown => mock.networks(...a),
    listIntegrationSources: (...a: unknown[]): unknown => mock.sources(...a),
    fetchTenantAdminUsers: () => Promise.resolve({ admins: [] }),
};
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));

import AssuranceInbox from '../AssuranceInbox';

const item = (over: Partial<AssuranceInboxItem>): AssuranceInboxItem => ({
    id: 'item-1',
    tenant_id: 'default',
    ai_system_id: 'sys-1',
    category: 'external_finding',
    severity: 'warning',
    fingerprint: 'external_finding:acme-sec:x-1',
    title: 'Key seen in a public paste',
    evidence: { external_finding_id: 'xf-1', kind: 'credential_leak', credential_ref: 'api_key:k-1', api_key_id: 'k-1', auth_method: 'oidc' },
    occurrence_count: 1,
    first_seen_at: '2026-11-23T10:00:00Z',
    last_seen_at: '2026-11-23T10:00:00Z',
    state: 'open',
    acknowledged_at: null,
    acknowledged_by: null,
    assignee_admin: null,
    disposition: null,
    resolution_note: null,
    resolved_at: null,
    resolved_by: null,
    source: 'external:acme-sec',
    health_exempt: true,
    ...over,
});

const open = async (shown: AssuranceInboxItem, props: Partial<React.ComponentProps<typeof AssuranceInbox>> = {}) => {
    mock.list.mockResolvedValue({ items: [shown], total: 1, limit: 100, offset: 0 });
    mock.get.mockResolvedValue({ ...shown, events: [] });
    render(<AssuranceInbox {...props} />);
    fireEvent.click(await screen.findByTestId('inbox-row'));
    return screen.findByTestId('inbox-detail');
};

beforeEach(() => {
    vi.clearAllMocks();
    granted.clear();
    mock.counts.mockResolvedValue({ open: 1, acknowledged: 0, resolved: 0, open_critical: 0 });
    mock.list.mockResolvedValue({ items: [], total: 0, limit: 100, offset: 0 });
    mock.sources.mockResolvedValue([{ source_name: 'acme-sec' }, { source_name: 'beta-intel' }]);
    mock.resolve.mockResolvedValue({});
    mock.revoke.mockResolvedValue(undefined);
    mock.networks.mockResolvedValue({});
});

describe('the Source filter', () => {
    it('asks for Brutor’s own items, every partner’s, or one partner’s', async () => {
        granted.add('integration_credentials:read');
        render(<AssuranceInbox />);
        const filter = await screen.findByRole('combobox', { name: 'Source filter' });
        await waitFor(() => expect(within(filter).getAllByRole('option').map((o) => o.getAttribute('value'))).toEqual(['', 'native', 'external', 'external:acme-sec', 'external:beta-intel']));
        expect(mock.list).toHaveBeenLastCalledWith({ limit: 100 });
        fireEvent.change(filter, { target: { value: 'native' } });
        await waitFor(() => expect(mock.list).toHaveBeenLastCalledWith({ limit: 100, source: 'native' }));
        fireEvent.change(filter, { target: { value: 'external:beta-intel' } });
        await waitFor(() => expect(mock.list).toHaveBeenLastCalledWith({ limit: 100, source: 'external:beta-intel' }));
    });

    it('offers the partners of the items shown when the sources cannot be read', async () => {
        mock.list.mockResolvedValue({ items: [item({ source: 'external:gamma' })], total: 1, limit: 100, offset: 0 });
        render(<AssuranceInbox />);
        await screen.findByTestId('inbox-row');
        expect(mock.sources).not.toHaveBeenCalled();
        expect(within(screen.getByRole('combobox', { name: 'Source filter' })).getByRole('option', { name: 'External: gamma' })).toBeInTheDocument();
    });

    it('says the sources could not be listed, with what the other side said, and still offers the partners of the items shown', async () => {
        granted.add('integration_credentials:read');
        mock.sources.mockRejectedValue(new Error('sources refused'));
        mock.list.mockResolvedValue({ items: [item({ source: 'external:gamma' })], total: 1, limit: 100, offset: 0 });
        render(<AssuranceInbox />);
        expect(await screen.findByTestId('inbox-sources-failure')).toHaveTextContent(/only the partners of the findings shown: sources refused/);
        expect(within(screen.getByRole('combobox', { name: 'Source filter' })).getByRole('option', { name: 'External: gamma' })).toBeInTheDocument();
    });

    it('lists only the categories it is given, one request per category, newest first', async () => {
        mock.list.mockImplementation((params: { category?: string }) =>
            Promise.resolve({
                items: params.category === 'identity' ? [item({ id: 'a', category: 'identity', source: null, health_exempt: false, title: 'older', last_seen_at: '2026-11-20T00:00:00Z' })] : [item({ id: 'b', title: 'newer' })],
                total: 1,
                limit: 100,
                offset: 0,
            }),
        );
        render(<AssuranceInbox aiSystemId="sys-1" categories={['identity', 'external_finding']} />);
        const rows = await screen.findAllByTestId('inbox-row');
        expect(rows.map((r) => r.textContent)).toEqual([expect.stringContaining('newer'), expect.stringContaining('older')]);
        expect(mock.list).toHaveBeenCalledWith({ limit: 100, ai_system_id: 'sys-1', category: 'identity' });
        expect(mock.list).toHaveBeenCalledWith({ limit: 100, ai_system_id: 'sys-1', category: 'external_finding' });
        expect(within(screen.getByRole('combobox', { name: 'Category filter' })).getAllByRole('option').map((o) => o.textContent)).toEqual(['All categories', 'Identity', 'External finding']);
    });
});

describe('an external item', () => {
    it('shows the partner, that it is not verified by Brutor, and that it does not affect health', async () => {
        mock.list.mockResolvedValue({ items: [item({})], total: 1, limit: 100, offset: 0 });
        render(<AssuranceInbox />);
        const row = await screen.findByTestId('inbox-row');
        expect(within(row).getByTestId('inbox-source-chip')).toHaveTextContent('acme-sec');
        expect(within(row).getByTestId('inbox-health-exempt')).toHaveTextContent('does not affect health: source policy');
        mock.get.mockResolvedValue({ ...item({ severity: 'critical' }), events: [] });
        fireEvent.click(row);
        const detail = await screen.findByTestId('inbox-detail');
        expect(within(detail).getByTestId('inbox-external-reported')).toHaveTextContent('Reported by external source acme-sec, not verified by Brutor.');
        expect(within(detail).getByTestId('inbox-detail-health-exempt')).toBeInTheDocument();
        expect(within(detail).queryByText(/Counts toward review debt/)).toBeNull();
    });

    it('a critical native item still counts toward review debt', async () => {
        const detail = await open(item({ category: 'identity', source: null, health_exempt: false, severity: 'critical', evidence: {} }));
        expect(within(detail).getByText(/Counts toward review debt/)).toBeInTheDocument();
        expect(within(detail).queryByTestId('inbox-external-reported')).toBeNull();
    });
});

describe('untrusted text, the Control Plane’s own cases', () => {
    const CONTROL = siblingForTest('control-plane', 'external finding titles are rendered as text');
    const cases = CONTROL
        ? (JSON.parse(readFileSync(resolve(CONTROL, 'tests/fixtures/external_finding_cases.json'), 'utf8')) as {
              untrusted_text_cases: { name: string; title: string; evidence?: Record<string, unknown>; expect: { status: number; returned_title?: string } }[];
          }).untrusted_text_cases.filter((c) => c.expect.status === 201)
        : [];

    it.skipIf(!CONTROL)('are read from the fixture', () => {
        expect(cases.length).toBeGreaterThan(5);
    });

    for (const c of cases) {
        it(`${c.name}: the title and evidence are text, byte for byte, and nothing in them is markup`, async () => {
            const evidence = { external_finding_id: 'xf-1', kind: 'other', ...(c.evidence ?? {}) };
            const title = c.expect.returned_title ?? c.title;
            mock.list.mockResolvedValue({ items: [item({ title, evidence })], total: 1, limit: 100, offset: 0 });
            mock.get.mockResolvedValue({ ...item({ title, evidence }), events: [] });
            const { container } = render(<AssuranceInbox />);
            const row = await screen.findByTestId('inbox-row');
            expect(row.textContent).toContain(title);
            fireEvent.click(row);
            const detail = await screen.findByTestId('inbox-detail');
            expect(within(detail).getByTestId('inbox-detail-title').textContent).toBe(title);
            expect(within(detail).getByTestId('inbox-detail-title').children).toHaveLength(0);
            expect(detail.querySelector('pre')?.textContent).toBe(JSON.stringify(evidence, null, 2));
            // Nothing the partner wrote became an element, an attribute or a link.
            expect(container.querySelectorAll('script, img, iframe, object, embed, svg[onload], [onerror], [onload], [onclick]')).toHaveLength(0);
            const hrefs = [...container.querySelectorAll('a')].map((a) => a.getAttribute('href'));
            expect(hrefs.every((href) => href === null || href.startsWith('https://docs.brutor.ai/'))).toBe(true);
            container.remove();
        });
    }
});

describe('the actions, confirmed first', () => {
    it('revokes the key a partner’s finding names, only after confirmation', async () => {
        const detail = await open(item({}));
        fireEvent.click(within(detail).getByTestId('inbox-action-revoke_key'));
        expect(await screen.findByText(/Every call with it is refused from now on/)).toBeInTheDocument();
        expect(mock.revoke).not.toHaveBeenCalled();
        const confirm = screen.getAllByRole('button', { name: 'Revoke key' }).find((b) => !detail.contains(b));
        fireEvent.click(confirm!);
        await waitFor(() => expect(mock.revoke).toHaveBeenCalledWith('k-1'));
        expect(await screen.findByTestId('inbox-action-notice')).toHaveTextContent('was revoked');
    });

    it('a cancelled confirmation calls nothing', async () => {
        const detail = await open(item({}));
        fireEvent.click(within(detail).getByTestId('inbox-action-revoke_key'));
        fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
        expect(mock.revoke).not.toHaveBeenCalled();
    });

    it('Expected opens the resolution with the disposition expected and what it means', async () => {
        const network = { finding: 'identity.first_seen_network', credential_ref: 'api_key:k-1', credential_class: 'key', api_key_id: 'k-1', guarded_key: false, networks: [{ source_network: '198.51.100.0/24', network_class: 'cloud', network_label: 'aws:eu-west-1', first_seen: null, last_seen: null, expected: false }] };
        const detail = await open(item({ category: 'identity', source: null, health_exempt: false, evidence: network }));
        expect(within(detail).getByTestId('inbox-network-finding-networks')).toHaveTextContent('aws:eu-west-1');
        expect(within(detail).getByTestId('inbox-network-finding-networks')).toHaveTextContent('Cloud provider');
        fireEvent.click(within(detail).getByTestId('inbox-action-expected'));
        expect(within(detail).getByRole('combobox', { name: 'Disposition' })).toHaveValue('expected');
        expect(within(detail).getByTestId('resolve-expected-meaning')).toHaveTextContent('do not raise this finding again');
        fireEvent.click(within(detail).getByRole('button', { name: 'Record disposition' }));
        await waitFor(() => expect(mock.resolve).toHaveBeenCalledWith('item-1', 'expected', 'Expected: a known and intended use of this credential.'));
    });

    it('Bind key to networks opens the key’s networks pre-filled, and saves them', async () => {
        const network = { finding: 'identity.first_seen_network', credential_ref: 'api_key:k-1', credential_class: 'key', api_key_id: 'k-1', guarded_key: false, networks: [{ source_network: '10.1.2.0/24', network_class: 'private', network_label: null, first_seen: null, last_seen: null, expected: false }] };
        const detail = await open(item({ category: 'identity', source: null, health_exempt: false, evidence: network }));
        fireEvent.click(within(detail).getByTestId('inbox-action-bind_key_networks'));
        const dialog = screen.getByRole('dialog', { name: 'Bind key to networks' });
        expect(within(dialog).getByRole('textbox')).toHaveValue('10.1.2.0/24');
        fireEvent.click(within(dialog).getByRole('button', { name: 'Save networks' }));
        await waitFor(() => expect(mock.networks).toHaveBeenCalledWith('k-1', ['10.1.2.0/24']));
    });

    it('Raise policy to enforce asks, then opens the system’s identity policy', async () => {
        const setActiveTab = vi.fn();
        const below = { finding: 'identity.below_policy', credential_ref: 'api_key:k-1', credential_class: 'key', api_key_id: 'k-1', proxy_log_ids: [] };
        const detail = await open(item({ category: 'identity', source: null, health_exempt: false, evidence: below }), { setActiveTab });
        fireEvent.click(within(detail).getByTestId('inbox-action-raise_policy_to_enforce'));
        expect(await screen.findByText(/Nothing changes until you save it/)).toBeInTheDocument();
        expect(setActiveTab).not.toHaveBeenCalled();
        const confirm = screen.getAllByRole('button', { name: 'Raise policy to enforce' }).find((b) => !detail.contains(b));
        fireEvent.click(confirm!);
        expect(setActiveTab).toHaveBeenCalledWith('groups:sys-1:governance:identity');
    });

    it('an integration item opens its credential in Settings → Integrations', async () => {
        const setActiveTab = vi.fn();
        const expiring = { credential_id: 'int-9', credential_name: 'acme', source_name: 'acme-sec', auth_method: 'secret', expires_at: 'x', action: 'Rotate' };
        const detail = await open(item({ category: 'integration', source: null, health_exempt: false, ai_system_id: null, evidence: expiring }), { setActiveTab });
        fireEvent.click(within(detail).getByTestId('inbox-action-integration_rotate'));
        expect(setActiveTab).toHaveBeenCalledWith('config:integrations:int-9');
    });

    it('an embedded list offers only the links it can open', async () => {
        const expiring = { credential_id: 'int-9', action: 'Rotate' };
        const detail = await open(item({ category: 'integration', source: null, health_exempt: false, evidence: expiring }), {
            setActiveTab: vi.fn(),
            canOpenTab: (tab) => tab.startsWith('groups:'),
        });
        expect(within(detail).queryByTestId('inbox-action-integration_rotate')).toBeNull();
    });
});

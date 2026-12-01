/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Versions tab: which version a name reaches and why, revoked and
 * deprecated versions with their state, selecting the active version (a
 * rollback for an older one) and clearing it, and the group pins, all gated
 * on agent_skill:publish, with a refusal said in words.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import SkillVersionsPanel from '../SkillVersionsPanel';
import type { SkillVersionRow, SkillVersionsView } from '../../../lib/skillLifecycle';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = {
    getSkillVersions: vi.fn(),
    selectActiveSkillVersion: vi.fn(),
    clearActiveSkillVersion: vi.fn(),
    unpinSkillVersion: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const row = (version: string, over: Partial<SkillVersionRow> = {}): SkillVersionRow => ({
    skill_id: `s-${version}`, version, status: 'published', enabled: true, content_hash: 'c'.repeat(64),
    published_at: '2026-11-01T00:00:00Z', deprecated_at: null, deprecation_reason: null, revoked_at: null, revoked_by: null, revocation_reason: null,
    assignments: [{ group_id: 'g1', version_pinned: false }], ...over,
});

const view = (over: Partial<SkillVersionsView> = {}): SkillVersionsView => ({
    name: 'refund-check',
    versions: [row('1.2.0'), row('1.1.0'), row('1.0.0', { status: 'deprecated', deprecated_at: '2026-10-01T00:00:00Z', deprecation_reason: 'superseded' })],
    active: null, pins: [], ...over,
});

const mount = (canPublish = true, onChanged = vi.fn()) => {
    render(<SkillVersionsPanel name="refund-check" currentSkillId="s-1.1.0" canPublish={canPublish} onChanged={onChanged} />);
    return { onChanged };
};

beforeEach(() => {
    vi.clearAllMocks();
    client.getSkillVersions.mockResolvedValue(view());
});
afterEach(cleanup);

describe('SkillVersionsPanel', () => {
    it('says which version the name reaches and why', async () => {
        mount();
        expect(await screen.findByTestId('skill-resolution-result')).toHaveTextContent('reaches v1.2.0 through the highest published version');
        expect(screen.getByTestId('skill-resolution-why')).toHaveTextContent('highest published version');
        expect(screen.getByTestId('skill-resolution')).toHaveTextContent('a pin of the caller');
    });

    it('says the active version wins over the highest semver', async () => {
        client.getSkillVersions.mockResolvedValue(view({ active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: 'alice', selected_at: '2026-11-20T10:00:00Z', reason: 'regression in 1.2.0', version: '1.1.0', status: 'published', servable: true } }));
        mount();
        expect(await screen.findByTestId('skill-resolution-result')).toHaveTextContent('reaches v1.1.0 through the active version');
        expect(screen.getByTestId('skill-active-version')).toHaveTextContent('selected');
        expect(screen.getByTestId('skill-active-version')).toHaveTextContent('by alice: regression in 1.2.0');
        expect(screen.getByTestId('skill-version-active')).toBeInTheDocument();
    });

    it('shows a deprecated version as not resolvable by name but still runnable by id', async () => {
        mount();
        const rows = await screen.findAllByTestId('skill-version-row');
        const deprecated = rows[2];
        expect(within(deprecated).getByTestId('skill-version-deprecated')).toHaveTextContent('Not resolvable by name; a group assigned this version still runs it by id');
        expect(within(deprecated).getByTestId('skill-version-deprecated')).toHaveTextContent('superseded');
        // A deprecated version cannot be selected.
        expect(within(deprecated).queryByTestId('skill-version-select')).toBeNull();
    });

    it('shows a revoked version with its reason, who and when, and offers no selection of it', async () => {
        client.getSkillVersions.mockResolvedValue(view({ versions: [row('1.2.0'), row('1.1.0', { status: 'revoked', revoked_at: '2026-11-24T09:00:00Z', revoked_by: 'bob', revocation_reason: 'leaks tokens' })] }));
        mount();
        const rows = await screen.findAllByTestId('skill-version-row');
        const revoked = within(rows[1]);
        expect(revoked.getByTestId('skill-revocation')).toHaveTextContent('by bob: leaks tokens');
        expect(revoked.queryByTestId('skill-version-select')).toBeNull();
    });

    it('rolls back to an older version with a reason, and tells the parent', async () => {
        client.selectActiveSkillVersion.mockResolvedValue({ name: 'refund-check', active: null, previous_skill_id: null });
        const { onChanged } = mount();
        const rows = await screen.findAllByTestId('skill-version-row');
        // The newest is "Select as active"; an older one is a rollback.
        expect(within(rows[0]).getByTestId('skill-version-select')).toHaveTextContent('Select as active');
        const older = within(rows[1]).getByTestId('skill-version-select');
        expect(older).toHaveTextContent('Roll back to this version');
        fireEvent.click(older);
        fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'regression' } });
        fireEvent.click(screen.getByTestId('skill-version-select-confirm'));
        await waitFor(() => expect(client.selectActiveSkillVersion).toHaveBeenCalledWith('refund-check', 's-1.1.0', 'regression'));
        await waitFor(() => expect(onChanged).toHaveBeenCalled());
        expect(toast.success).toHaveBeenCalledWith('v1.1.0 is now the active version of refund-check');
    });

    it('sends no reason when none is typed', async () => {
        client.selectActiveSkillVersion.mockResolvedValue({ name: 'refund-check', active: null, previous_skill_id: null });
        mount();
        const rows = await screen.findAllByTestId('skill-version-row');
        fireEvent.click(within(rows[0]).getByTestId('skill-version-select'));
        fireEvent.click(screen.getByTestId('skill-version-select-confirm'));
        await waitFor(() => expect(client.selectActiveSkillVersion).toHaveBeenCalledWith('refund-check', 's-1.2.0', undefined));
    });

    it('clears the selection', async () => {
        client.getSkillVersions.mockResolvedValue(view({ active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: 'a', selected_at: null, reason: null, version: '1.1.0', status: 'published', servable: true } }));
        client.clearActiveSkillVersion.mockResolvedValue({ name: 'refund-check', active: null, previous_skill_id: 's-1.1.0' });
        mount();
        fireEvent.click(await screen.findByTestId('skill-active-clear'));
        await waitFor(() => expect(client.clearActiveSkillVersion).toHaveBeenCalledWith('refund-check'));
    });

    it('warns when the active version is not servable: the name is unavailable', async () => {
        client.getSkillVersions.mockResolvedValue(view({ active: { skill_name: 'refund-check', skill_id: 's-1.0.0', selected_by: 'a', selected_at: null, reason: null, version: '1.0.0', status: 'deprecated', servable: false } }));
        mount();
        expect(await screen.findByTestId('skill-active-unservable')).toHaveTextContent('the name is unavailable');
        expect(screen.getByTestId('skill-resolution-result')).toHaveTextContent('is unavailable: it reaches no servable version');
    });

    it('lists the pins, flags one on a version that is not servable, and removes one', async () => {
        client.getSkillVersions.mockResolvedValue(view({
            versions: [row('1.2.0'), row('1.1.0', { status: 'revoked', revoked_at: '2026-11-24T09:00:00Z', revoked_by: 'bob', revocation_reason: 'r', assignments: [{ group_id: 'g1', version_pinned: true }] })],
            pins: [{ group_id: 'g1', skill_id: 's-1.1.0', version: '1.1.0', status: 'revoked', servable: false }],
        }));
        client.unpinSkillVersion.mockResolvedValue({ name: 'refund-check', group_id: 'g1', skill_id: null, previous_skill_id: 's-1.1.0' });
        mount();
        const pin = await screen.findByTestId('skill-pin');
        expect(pin).toHaveTextContent('g1');
        expect(pin).toHaveTextContent('pins v1.1.0');
        expect(within(pin).getByTestId('skill-pin-unservable')).toHaveTextContent('unavailable to this group');
        fireEvent.click(within(pin).getByTestId('skill-pin-remove'));
        await waitFor(() => expect(client.unpinSkillVersion).toHaveBeenCalledWith('refund-check', 'g1'));
    });

    it('is read-only without agent_skill:publish', async () => {
        client.getSkillVersions.mockResolvedValue(view({
            active: { skill_name: 'refund-check', skill_id: 's-1.1.0', selected_by: 'a', selected_at: null, reason: null, version: '1.1.0', status: 'published', servable: true },
            pins: [{ group_id: 'g1', skill_id: 's-1.2.0', version: '1.2.0', status: 'published', servable: true }],
        }));
        mount(false);
        expect(await screen.findByTestId('skill-versions-no-publish')).toHaveTextContent('agent_skill:publish');
        expect(screen.queryByTestId('skill-version-select')).toBeNull();
        expect(screen.queryByTestId('skill-active-clear')).toBeNull();
        expect(screen.queryByTestId('skill-pin-remove')).toBeNull();
    });

    it('says a refusal in words', async () => {
        client.selectActiveSkillVersion.mockRejectedValue({ message: 'x', details: { detail: { code: 'skill_version_not_published', message: 'raw' } } });
        mount();
        const rows = await screen.findAllByTestId('skill-version-row');
        fireEvent.click(within(rows[0]).getByTestId('skill-version-select'));
        fireEvent.click(screen.getByTestId('skill-version-select-confirm'));
        expect(await screen.findByTestId('skill-versions-problem')).toHaveTextContent('Only a published version can be pinned or selected');
    });

    it('shows a load failure', async () => {
        client.getSkillVersions.mockRejectedValue(new Error('boom'));
        mount();
        expect(await screen.findByTestId('skill-versions-error')).toHaveTextContent('boom');
    });
});

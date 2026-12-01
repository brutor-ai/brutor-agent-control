/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Version pins in the group's Skills sub-tab: a pin lives on the group's own
 * assignment of a published version, needs agent_skill:publish, and a pin on
 * a version that is revoked, deprecated or disabled says the name is
 * unavailable to the group. Revoked versions show their state in the table.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import type { ResourceGroup } from '../../../../lib/groupTypes';

const gateway = vi.hoisted(() => ({
    fetchEffectiveAgentSkills: vi.fn(),
    removeSkillFromGroup: vi.fn(),
    getSkillGlobalGovernance: vi.fn(),
    updateSkillGlobalGovernance: vi.fn(),
    gatewayClient: { getSkillVersions: vi.fn(), pinSkillVersion: vi.fn(), unpinSkillVersion: vi.fn() },
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const granted = vi.hoisted(() => ({ publish: true }));
vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => p === 'agent_skill:publish' && granted.publish }) }));
vi.mock('../../../common/Toast', () => ({ useToast: () => toast }));

import GroupAgentSkillsTab from '../GroupAgentSkillsTab';

const GROUP = { id: 'rg-1', name: 'eng', display_name: 'Eng' } as ResourceGroup;
const info = (id: string, version: string, over: Record<string, unknown> = {}) => ({
    id, name: 'summarize', version, status: 'published', enabled: true, execution_count: 0, is_inherited: false, ...over,
});
const view = (pins: Array<{ skill_id: string; version: string; status: string; servable: boolean }>) => ({
    name: 'summarize', versions: [], active: null, pins: pins.map((p) => ({ group_id: 'rg-1', ...p })),
});

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    granted.publish = true;
    gateway.fetchEffectiveAgentSkills.mockResolvedValue({
        direct_skills: [info('s-12', '1.2.0'), info('s-11', '1.1.0')],
        inherited_skills: [], effective_skills: [info('s-12', '1.2.0'), info('s-11', '1.1.0')], effective_count: 2,
    });
    gateway.getSkillGlobalGovernance.mockResolvedValue({ skill_global_governance: null });
    gateway.gatewayClient.getSkillVersions.mockResolvedValue(view([]));
});
afterEach(cleanup);

describe('the group\'s version pins', () => {
    it('reads the versions of each name the group assigns once, and shows a pin where it is', async () => {
        gateway.gatewayClient.getSkillVersions.mockResolvedValue(view([{ skill_id: 's-11', version: '1.1.0', status: 'published', servable: true }]));
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('pin-cell-s-11')).toHaveTextContent('Pinned'));
        expect(screen.getByTestId('pin-cell-s-12')).not.toHaveTextContent('Pinned');
        expect(gateway.gatewayClient.getSkillVersions).toHaveBeenCalledTimes(1);
        expect(gateway.gatewayClient.getSkillVersions).toHaveBeenCalledWith('summarize');
    });

    it('pins a published version for this group, and tells the person', async () => {
        gateway.gatewayClient.pinSkillVersion.mockResolvedValue({});
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('pin-s-11'));
        await waitFor(() => expect(gateway.gatewayClient.pinSkillVersion).toHaveBeenCalledWith('summarize', 'rg-1', 's-11'));
        await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Eng now pins Summarize v1.1.0'));
        // The pins are read again after the change.
        await waitFor(() => expect(gateway.gatewayClient.getSkillVersions).toHaveBeenCalledTimes(2));
    });

    it('removes a pin', async () => {
        gateway.gatewayClient.getSkillVersions.mockResolvedValue(view([{ skill_id: 's-11', version: '1.1.0', status: 'published', servable: true }]));
        gateway.gatewayClient.unpinSkillVersion.mockResolvedValue({});
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('unpin-s-11'));
        await waitFor(() => expect(gateway.gatewayClient.unpinSkillVersion).toHaveBeenCalledWith('summarize', 'rg-1'));
    });

    it('says a pin on a version that is no longer servable leaves the name unavailable to the group', async () => {
        gateway.fetchEffectiveAgentSkills.mockResolvedValue({
            direct_skills: [info('s-11', '1.1.0', { status: 'revoked' })], inherited_skills: [], effective_skills: [info('s-11', '1.1.0', { status: 'revoked' })], effective_count: 1,
        });
        gateway.gatewayClient.getSkillVersions.mockResolvedValue(view([{ skill_id: 's-11', version: '1.1.0', status: 'revoked', servable: false }]));
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        expect(await screen.findByTestId('pin-unservable-s-11')).toHaveTextContent('the name is unavailable to this group');
        // The revoked state is in the table.
        expect(within(screen.getByTestId('pin-cell-s-11').closest('tr') as HTMLElement).getByText('Revoked')).toBeInTheDocument();
    });

    it('offers no pin to a version that is not published and enabled', async () => {
        gateway.fetchEffectiveAgentSkills.mockResolvedValue({
            direct_skills: [info('s-10', '1.0.0', { status: 'deprecated' }), info('s-13', '1.3.0', { enabled: false })], inherited_skills: [],
            effective_skills: [info('s-10', '1.0.0', { status: 'deprecated' }), info('s-13', '1.3.0', { enabled: false })], effective_count: 2,
        });
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        expect(await screen.findByTestId('pin-cell-s-10')).toHaveTextContent('Only a published, enabled version is pinned');
        expect(screen.queryByTestId('pin-s-10')).toBeNull();
        expect(screen.queryByTestId('pin-s-13')).toBeNull();
    });

    it('shows pins but changes none without agent_skill:publish', async () => {
        granted.publish = false;
        gateway.gatewayClient.getSkillVersions.mockResolvedValue(view([{ skill_id: 's-11', version: '1.1.0', status: 'published', servable: true }]));
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('pin-cell-s-11')).toHaveTextContent('Pinned'));
        expect(screen.queryByTestId('unpin-s-11')).toBeNull();
        expect(screen.queryByTestId('pin-s-12')).toBeNull();
        expect(screen.getByTestId('skill-pins-help')).toHaveTextContent('agent_skill:publish');
    });

    it('says a refusal in words', async () => {
        gateway.gatewayClient.pinSkillVersion.mockRejectedValue({ message: 'x', details: { detail: { code: 'skill_version_not_assigned', message: 'raw' } } });
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('pin-s-11'));
        await waitFor(() => expect(toast.error).toHaveBeenCalledWith(expect.stringContaining('must be assigned to the group before')));
    });

    it('says when the pins of some skills cannot be read, and still lists the skills', async () => {
        gateway.gatewayClient.getSkillVersions.mockRejectedValue(new Error('down'));
        render(<GroupAgentSkillsTab group={GROUP} onUpdate={vi.fn()} />);
        expect(await screen.findByTestId('skill-pins-error')).toHaveTextContent('could not be read');
        expect(screen.getByTestId('pin-cell-s-12')).toBeInTheDocument();
    });
});

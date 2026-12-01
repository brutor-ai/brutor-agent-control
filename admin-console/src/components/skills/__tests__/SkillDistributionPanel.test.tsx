/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Distribution tab: the per-version "Standard distribution" switch (off
 * by default, agent_skill:publish, a confirmation before it goes on), what a
 * distributed copy means (outside Brutor, execution unobserved), the
 * clearance with its reasons, why the gateway does not distribute, how a
 * forgotten clearance recovers, Evaluate now, and the MCP limits.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillDistributionPanel from '../SkillDistributionPanel';
import type { DistributionClearance, DistributionState } from '../../../lib/skillDistribution';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = {
    getAgentSkillDistribution: vi.fn(),
    setAgentSkillDistribution: vi.fn(),
    evaluateAgentSkillDistribution: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const clearance = (over: Partial<DistributionClearance> = {}): DistributionClearance => ({
    skill_id: 's1', content_hash: 'a'.repeat(64), admitted: true, policy_version: 0,
    scanner_versions: { 'cisco-skill-scanner': '2.3.2', skillspector: '2.13.7' }, refused: [],
    decided_at: '2026-11-25T10:00:00Z', valid_until: null, decided_by: 'admin', ...over,
});

const off = (over: Partial<DistributionState> = {}): DistributionState => ({
    skill_id: 's1', name: 'refund-check', version: '1.0.0', content_hash: 'a'.repeat(64), bundle_digest: null,
    distribution_enabled: false, clearance: null, distributable: false, blocked_by: ['distribution_off'],
    mcp_limits: { resources: 2, bytes: 2048, max_resources: 512, max_bytes: 16 * 1024 * 1024, within: true }, ...over,
});

const on = (over: Partial<DistributionState> = {}): DistributionState =>
    off({ distribution_enabled: true, clearance: clearance(), distributable: true, blocked_by: [], ...over });

const mount = (canPublish = true) => render(<SkillDistributionPanel skillId="s1" canPublish={canPublish} />);

beforeEach(() => {
    vi.clearAllMocks();
    client.getAgentSkillDistribution.mockResolvedValue(off());
});
afterEach(cleanup);

describe('SkillDistributionPanel', () => {
    it('is off by default and says what turning it on means', async () => {
        mount();
        const sw = await screen.findByTestId('skill-distribution-switch');
        expect(sw).not.toBeChecked();
        expect(screen.getByTestId('skill-distribution-switch-state')).toHaveTextContent('Off');
        expect(screen.getByText('Off by default')).toBeInTheDocument();
        expect(screen.getByTestId('skill-distribution-help')).toHaveTextContent('runs outside Brutor');
        expect(screen.getByTestId('skill-distribution-unobserved')).toHaveTextContent('Its execution is unobserved');
        expect(screen.getByTestId('skill-distribution-blocked-distribution_off')).toHaveTextContent('Standard distribution is off');
        expect(screen.getByTestId('skill-clearance-summary')).toHaveAttribute('data-tone', 'neutral');
        expect(screen.queryByTestId('skill-clearance-evaluate')).not.toBeInTheDocument();
    });

    it('asks before turning distribution on, and a cancel sends nothing', async () => {
        mount();
        fireEvent.click(await screen.findByTestId('skill-distribution-switch'));
        expect(screen.getByTestId('skill-distribution-confirm')).toHaveTextContent('unobserved');
        fireEvent.click(screen.getByTestId('skill-distribution-confirm-cancel'));
        expect(screen.queryByTestId('skill-distribution-confirm')).not.toBeInTheDocument();
        expect(client.setAgentSkillDistribution).not.toHaveBeenCalled();
    });

    it('turns it on after the confirmation and shows the clearance', async () => {
        client.setAgentSkillDistribution.mockResolvedValue(on({ clearance: clearance({ valid_until: '2099-01-01T00:00:00Z' }) }));
        mount();
        fireEvent.click(await screen.findByTestId('skill-distribution-switch'));
        fireEvent.click(screen.getByTestId('skill-distribution-confirm-on'));
        await waitFor(() => expect(client.setAgentSkillDistribution).toHaveBeenCalledWith('s1', true));
        expect(await screen.findByTestId('skill-distribution-distributable')).toBeInTheDocument();
        expect(screen.getByTestId('skill-distribution-switch')).toBeChecked();
        expect(screen.getByTestId('skill-clearance-summary')).toHaveAttribute('data-tone', 'ok');
        expect(screen.getByTestId('skill-clearance-summary')).toHaveTextContent('Cleared until');
        expect(screen.getByTestId('skill-clearance-hash')).toHaveTextContent('a'.repeat(64));
        expect(screen.getByTestId('skill-clearance-scanners')).toHaveTextContent('cisco-skill-scanner 2.3.2');
        expect(toast.success).toHaveBeenCalled();
    });

    it('turns it off at once', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on());
        client.setAgentSkillDistribution.mockResolvedValue(off());
        mount();
        fireEvent.click(await screen.findByTestId('skill-distribution-switch'));
        await waitFor(() => expect(client.setAgentSkillDistribution).toHaveBeenCalledWith('s1', false));
        await waitFor(() => expect(screen.getByTestId('skill-distribution-switch')).not.toBeChecked());
    });

    it('shows a refused clearance with its reasons', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on({
            distributable: false, blocked_by: ['admission_blocks'],
            clearance: clearance({ admitted: false, refused: [{ requirement: 'scanner:cisco-skill-scanner', state: 'findings', detail: 'max severity high' }] }),
        }));
        mount();
        expect(await screen.findByTestId('skill-clearance-summary')).toHaveAttribute('data-tone', 'bad');
        expect(screen.getByTestId('skill-clearance-refused')).toHaveTextContent('Scanner cisco-skill-scanner: Findings (max severity high)');
        expect(screen.getByTestId('skill-distribution-blocked-admission_blocks')).toHaveTextContent('Admission does not clear');
    });

    it('says a forgotten clearance recovers on its own, and names the sweep as the decider', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on({ clearance: null, distributable: false, blocked_by: ['admission_blocks'] }));
        mount();
        expect(await screen.findByTestId('skill-clearance-summary')).toHaveTextContent('within 15 seconds');
        expect(screen.getByTestId('skill-clearance-recovery')).toHaveTextContent('after a scan the Core Gateway settled');
        cleanup();
        client.getAgentSkillDistribution.mockResolvedValue(on({ clearance: clearance({ decided_by: 'system:clearance-sweep' }) }));
        mount();
        expect(await screen.findByTestId('skill-clearance-decided')).toHaveTextContent('the Control Plane (decided again on its own)');
    });

    it('decides the clearance now on Evaluate now', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on({ clearance: null, distributable: false, blocked_by: ['admission_blocks'] }));
        client.evaluateAgentSkillDistribution.mockResolvedValue(on());
        mount();
        fireEvent.click(await screen.findByTestId('skill-clearance-evaluate'));
        await waitFor(() => expect(client.evaluateAgentSkillDistribution).toHaveBeenCalledWith('s1'));
        expect(await screen.findByTestId('skill-distribution-distributable')).toBeInTheDocument();
    });

    it('without agent_skill:publish nothing can be switched or evaluated', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on());
        mount(false);
        expect(await screen.findByTestId('skill-distribution-switch')).toBeDisabled();
        expect(screen.getByTestId('skill-distribution-no-publish')).toHaveTextContent('agent_skill:publish');
        expect(screen.queryByTestId('skill-clearance-evaluate')).not.toBeInTheDocument();
    });

    it('says a refusal of the switch in words', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on());
        client.setAgentSkillDistribution.mockRejectedValue(new Error('Insufficient permissions: agent_skill:publish'));
        mount();
        fireEvent.click(await screen.findByTestId('skill-distribution-switch'));
        expect(await screen.findByTestId('skill-distribution-problem')).toHaveTextContent('agent_skill:publish');
        expect(screen.getByTestId('skill-distribution-switch')).toBeChecked();
    });

    it('says when the version is over the MCP extension limits', async () => {
        client.getAgentSkillDistribution.mockResolvedValue(on({ mcp_limits: { resources: 600, bytes: 20 * 1024 * 1024, max_resources: 512, max_bytes: 16 * 1024 * 1024, within: false } }));
        mount();
        expect(await screen.findByTestId('skill-distribution-mcp-limits')).toHaveTextContent('not served over the MCP Skills extension');
    });

    it('says a failed read and can try again', async () => {
        client.getAgentSkillDistribution.mockRejectedValueOnce(new Error('boom')).mockResolvedValue(off());
        mount();
        expect(await screen.findByTestId('skill-distribution-error')).toHaveTextContent('boom');
        fireEvent.click(screen.getByText('Try again'));
        expect(await screen.findByTestId('skill-distribution-switch')).toBeInTheDocument();
    });
});

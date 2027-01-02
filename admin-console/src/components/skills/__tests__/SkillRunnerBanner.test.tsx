/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill runner's state on the Agent Skills screen: a banner for every state
 * but `ready`, carrying the effect and the whole cause-and-remedy line, and
 * a quiet warning when the status cannot be read.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';

const gatewayClient = { getSkillRunnerStatus: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));

import SkillRunnerBanner from '../SkillRunnerBanner';

const REMEDY =
    'landlock, seccomp: the kernel lacks them; run the runner on Linux 6.2 or later, or use the gvisor backend (BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)';

const status = (extra: object = {}) => ({
    state: 'unavailable',
    detail: REMEDY,
    effect: 'Skill scripts are refused; LLM, MCP and A2A traffic keep working.',
    backend: 'native',
    failed_checks: { landlock: 'fail: no Landlock' },
    checked_at: '2026-12-02T10:00:00Z',
    ...extra,
});

describe('SkillRunnerBanner', () => {
    beforeEach(() => {
        gatewayClient.getSkillRunnerStatus.mockReset();
    });
    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('unavailable: titles the refusal and shows effect, the whole remedy, backend and check time', async () => {
        gatewayClient.getSkillRunnerStatus.mockResolvedValue(status());
        render(<SkillRunnerBanner />);
        const banner = await screen.findByTestId('skill-runner-banner');
        expect(banner).toHaveAttribute('data-state', 'unavailable');
        expect(screen.getByTestId('skill-runner-banner-title')).toHaveTextContent(
            "Skill scripts are refused: the skill runner's sandbox is not available",
        );
        expect(screen.getByTestId('skill-runner-banner-effect')).toHaveTextContent('LLM, MCP and A2A traffic keep working');
        expect(screen.getByTestId('skill-runner-banner-detail')).toHaveTextContent(REMEDY);
        expect(screen.getByTestId('skill-runner-banner-meta')).toHaveTextContent('Sandbox backend: native');
        expect(screen.getByTestId('skill-runner-banner-meta')).toHaveTextContent('Checked');
    });

    it.each(['unreachable', 'not_configured', 'unknown'])('%s: shows a banner', async (state) => {
        gatewayClient.getSkillRunnerStatus.mockResolvedValue(status({ state, backend: null, checked_at: null }));
        render(<SkillRunnerBanner />);
        expect(await screen.findByTestId('skill-runner-banner')).toHaveAttribute('data-state', state);
        expect(screen.queryByTestId('skill-runner-banner-meta')).toBeNull();
    });

    it('ready: no banner', async () => {
        gatewayClient.getSkillRunnerStatus.mockResolvedValue(status({ state: 'ready', detail: '' }));
        render(<SkillRunnerBanner />);
        await waitFor(() => expect(gatewayClient.getSkillRunnerStatus).toHaveBeenCalledTimes(1));
        expect(screen.queryByTestId('skill-runner-banner')).toBeNull();
    });

    it('ready with a scanner that does not work: a warning that names it and says why', async () => {
        const scanners = [
            { id: 'cisco-skill-scanner', state: 'broken', detail: 'It ends without a report.', checked_at: null },
            { id: 'skillspector', state: 'works', detail: 'It scanned.', checked_at: null },
        ];
        gatewayClient.getSkillRunnerStatus.mockResolvedValue(status({ state: 'ready', detail: '', scanners }));
        render(<SkillRunnerBanner />);
        const banner = await screen.findByTestId('skill-runner-banner-scanners');
        expect(banner).toHaveTextContent('A skill scanner does not work here');
        expect(banner).toHaveTextContent('cisco-skill-scanner: It ends without a report.');
        expect(banner).not.toHaveTextContent('skillspector');
        expect(screen.queryByTestId('skill-runner-banner')).toBeNull();
    });

    it('a failed fetch says so in a warning and does not throw', async () => {
        gatewayClient.getSkillRunnerStatus.mockRejectedValue(new Error('boom'));
        render(<SkillRunnerBanner />);
        expect(await screen.findByTestId('skill-runner-banner-failed')).toHaveTextContent('boom');
        expect(screen.queryByTestId('skill-runner-banner')).toBeNull();
    });
});

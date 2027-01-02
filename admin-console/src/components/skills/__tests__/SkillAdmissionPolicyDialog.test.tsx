/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The admission policy form: what is sent is the whole policy and the version it replaces; without agent_skill:admission:manage it only reads. */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillAdmissionPolicyDialog from '../SkillAdmissionPolicyDialog';
import type { AdmissionPolicyUpdateBody } from '../../../lib/skillAdmission';
import { thrownByClient } from '../../../test/serverAnswers';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));

const client = {
    getSkillAdmissionPolicy: vi.fn(),
    listSkillAdmissionPolicyVersions: vi.fn(),
    putSkillAdmissionPolicy: vi.fn(),
    getSkillRunnerStatus: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const POLICY = {
    origins: {
        manual: { required_scanners: [], separation_of_duties: false, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
        zip: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
        git: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
    },
    trusted_origins: ['git', 'manual', 'zip'],
    block_severity: 'high',
    max_evidence_age_days: 30,
    max_exception_days: 90, rescan_days: 7, on_bad_rescan: 'alert',
};

beforeEach(() => {
    vi.clearAllMocks();
    client.getSkillAdmissionPolicy.mockResolvedValue({ version: 0, is_default: true, policy: POLICY });
    client.listSkillAdmissionPolicyVersions.mockResolvedValue([]);
    client.getSkillRunnerStatus.mockResolvedValue({ state: 'ready', scanners: [] });
});
afterEach(cleanup);

describe('SkillAdmissionPolicyDialog', () => {
    it('states the default and sends the whole changed policy with the version it replaces', async () => {
        client.putSkillAdmissionPolicy.mockResolvedValue({ version: 1, is_default: false, policy: POLICY });
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        await screen.findByTestId('policy-zip-sod');
        expect(screen.getByTestId('admission-policy')).toHaveTextContent('The default is in force');
        expect(screen.getByTestId('policy-save')).toBeDisabled();

        // Require the scanner for console-written skills, and loosen the threshold and freshness.
        fireEvent.click(screen.getByTestId('policy-manual-scanner-cisco-skill-scanner'));
        fireEvent.change(screen.getByTestId('policy-block-severity'), { target: { value: 'medium' } });
        fireEvent.change(screen.getByTestId('policy-evidence-age'), { target: { value: '7' } });
        fireEvent.click(screen.getByTestId('policy-git-trusted'));
        fireEvent.change(screen.getByTestId('policy-reason'), { target: { value: 'tighten' } });
        fireEvent.click(screen.getByTestId('policy-save'));

        await waitFor(() => expect(client.putSkillAdmissionPolicy).toHaveBeenCalled());
        expect(client.putSkillAdmissionPolicy).toHaveBeenCalledWith({
            expected_version: 0,
            policy: {
                ...POLICY,
                origins: { ...POLICY.origins, manual: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: false, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' } },
                trusted_origins: ['manual', 'zip'],
                block_severity: 'medium',
                max_evidence_age_days: 7,
            },
            reason: 'tighten',
        });
    });

    it('sets the dependency check per origin, off by default, and sends it with the whole policy', async () => {
        client.putSkillAdmissionPolicy.mockResolvedValue({ version: 1, is_default: false, policy: POLICY });
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        const zip = await screen.findByTestId('policy-zip-pinning');
        expect(zip).toHaveValue('off');
        fireEvent.change(zip, { target: { value: 'pinned_and_hashed' } });
        fireEvent.change(screen.getByTestId('policy-git-pinning'), { target: { value: 'pinned' } });
        fireEvent.click(screen.getByTestId('policy-save'));
        await waitFor(() => expect(client.putSkillAdmissionPolicy).toHaveBeenCalled());
        const sent = (client.putSkillAdmissionPolicy.mock.calls[0][0] as AdmissionPolicyUpdateBody).policy.origins;
        expect(sent.zip.dependency_pinning).toBe('pinned_and_hashed');
        expect(sent.git.dependency_pinning).toBe('pinned');
        expect(sent.manual.dependency_pinning).toBe('off');
    });

    it('sets what the content check does per origin, and sends it', async () => {
        client.putSkillAdmissionPolicy.mockResolvedValue({ version: 1, is_default: false, policy: POLICY });
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        const commands = await screen.findByTestId('policy-zip-commands_on_load');
        expect(commands).toHaveValue('block');
        fireEvent.change(commands, { target: { value: 'report' } });
        fireEvent.change(screen.getByTestId('policy-git-preapproved_shells'), { target: { value: 'block' } });
        fireEvent.click(screen.getByTestId('policy-save'));
        await waitFor(() => expect(client.putSkillAdmissionPolicy).toHaveBeenCalled());
        const sent = (client.putSkillAdmissionPolicy.mock.calls[0][0] as AdmissionPolicyUpdateBody).policy.origins;
        expect(sent.zip.commands_on_load).toBe('report');
        expect(sent.git).toMatchObject({ commands_on_load: 'block', preapproved_shells: 'block' });
        fireEvent.click(screen.getByTestId('policy-zip-commands_on_load-help'));
        expect(screen.getByTestId('policy-zip-commands_on_load-help-popover')).toHaveTextContent('Claude Code');
    });

    it('sets when a version is scanned again and what a bad result does', async () => {
        client.putSkillAdmissionPolicy.mockResolvedValue({ version: 1, is_default: false, policy: POLICY });
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        const days = await screen.findByTestId('policy-rescan-days');
        expect(days).toHaveValue(7);
        expect(screen.getByTestId('policy-on-bad-rescan')).toHaveValue('alert');
        expect(screen.getByTestId('policy-rescan')).toHaveTextContent('not recalled');
        fireEvent.change(days, { target: { value: '40' } });
        expect(screen.getByTestId('policy-rescan-late')).toBeInTheDocument();
        fireEvent.change(days, { target: { value: '0' } });
        expect(screen.getByTestId('policy-rescan-off')).toHaveTextContent('only when somebody asks');
        fireEvent.change(screen.getByTestId('policy-on-bad-rescan'), { target: { value: 'switch_off' } });
        fireEvent.click(screen.getByTestId('policy-save'));
        await waitFor(() => expect(client.putSkillAdmissionPolicy).toHaveBeenCalled());
        expect((client.putSkillAdmissionPolicy.mock.calls[0][0] as AdmissionPolicyUpdateBody).policy)
            .toMatchObject({ rescan_days: 0, on_bad_rescan: 'switch_off' });
        fireEvent.click(screen.getByTestId('policy-on-bad-rescan-help'));
        expect(screen.getByTestId('policy-on-bad-rescan-help-popover')).toHaveTextContent('never switches anything off');
    });

    it('says beside each origin that requires it that a scanner does not work here', async () => {
        client.getSkillRunnerStatus.mockResolvedValue({ state: 'ready', scanners: [
            { id: 'cisco-skill-scanner', state: 'broken', detail: 'It ends without a report.', checked_at: null },
            { id: 'skillspector', state: 'works', detail: 'It scanned.', checked_at: null },
        ] });
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        expect(await screen.findByTestId('policy-zip-scanner-cisco-skill-scanner-trouble')).toHaveTextContent('cisco-skill-scanner cannot scan here. It ends without a report.');
        expect(screen.queryByTestId('policy-manual-scanner-cisco-skill-scanner-trouble')).toBeNull();
        fireEvent.click(screen.getByTestId('policy-manual-scanner-cisco-skill-scanner'));
        expect(screen.getByTestId('policy-manual-scanner-cisco-skill-scanner-trouble')).toBeInTheDocument();
        fireEvent.click(screen.getByTestId('policy-manual-scanner-skillspector'));
        expect(screen.queryByTestId('policy-manual-scanner-skillspector-trouble')).toBeNull();
    });

    it('works as before when the runner cannot be asked', async () => {
        client.getSkillRunnerStatus.mockRejectedValue(new Error('no answer'));
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        expect(await screen.findByTestId('policy-zip-sod')).toBeEnabled();
        expect(await screen.findByTestId('policy-scanners-unknown')).toHaveTextContent('Whether the scanners work here could not be read: no answer');
        expect(screen.queryByTestId('policy-error')).toBeNull();
    });

    it('explains each field at the field, and shows no wall of text', async () => {
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        await screen.findByTestId('policy-zip-sod');
        for (const origin of ['manual', 'zip', 'git']) {
            for (const [field, says] of [
                ['scanner-cisco-skill-scanner', 'missing, failed, timed out or partial blocks'],
                ['scanner-skillspector', 'missing, failed, timed out or partial blocks'],
                ['sod', 'imported or synchronised it'],
                ['pinning', 'never installs what a skill declares'],
                ['commands_on_load', 'Block refuses publication and distribution'],
                ['preapproved_shells', 'Block refuses publication and distribution'],
                ['trusted', 'is never published'],
            ]) {
                const help = `policy-${origin}-${field}-help`;
                expect(screen.getByTestId('admission-policy')).not.toHaveTextContent(says);
                fireEvent.click(screen.getByTestId(help));
                expect(screen.getByTestId(`${help}-popover`)).toHaveTextContent(says);
                fireEvent.click(screen.getByTestId(help));
            }
        }
        fireEvent.click(screen.getByTestId('policy-help'));
        expect(screen.getByTestId('policy-help-popover')).toHaveTextContent('An imported skill needs a clean scan');
        // No paragraph of the form is longer than two short sentences.
        for (const p of screen.getByTestId('admission-policy').querySelectorAll('p')) {
            expect((p.textContent ?? '').length, p.textContent ?? '').toBeLessThan(200);
        }
    });

    it('reads only, and says what is needed, without agent_skill:admission:manage', async () => {
        render(<SkillAdmissionPolicyDialog canManage={false} onClose={() => {}} />);
        await screen.findByTestId('policy-zip-sod');
        expect(screen.getByTestId('policy-read-only')).toHaveTextContent('agent_skill:admission:manage');
        expect(screen.getByTestId('policy-zip-sod')).toBeDisabled();
        expect(screen.queryByTestId('policy-save')).toBeNull();
    });

    it('reloads and says so when another administrator changed the policy', async () => {
        client.putSkillAdmissionPolicy.mockRejectedValue(await thrownByClient(409, {
            detail: { code: 'policy_changed', message: 'changed', version_in_force: 3 },
        }));
        render(<SkillAdmissionPolicyDialog canManage onClose={() => {}} />);
        await screen.findByTestId('policy-zip-sod');
        fireEvent.click(screen.getByTestId('policy-zip-sod'));
        fireEvent.click(screen.getByTestId('policy-save'));
        expect(await screen.findByTestId('policy-error')).toHaveTextContent('Another administrator changed the policy');
        await waitFor(() => expect(client.getSkillAdmissionPolicy).toHaveBeenCalledTimes(2));
    });
});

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
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const POLICY = {
    origins: {
        manual: { required_scanners: [], separation_of_duties: false, dependency_pinning: 'off' },
        zip: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off' },
        git: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off' },
    },
    trusted_origins: ['git', 'manual', 'zip'],
    block_severity: 'high',
    max_evidence_age_days: 30,
    max_exception_days: 90,
};

beforeEach(() => {
    vi.clearAllMocks();
    client.getSkillAdmissionPolicy.mockResolvedValue({ version: 0, is_default: true, policy: POLICY });
    client.listSkillAdmissionPolicyVersions.mockResolvedValue([]);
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
                origins: { ...POLICY.origins, manual: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: false, dependency_pinning: 'off' } },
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
        expect(screen.getByTestId('admission-policy')).toHaveTextContent('the skill runner never installs');
        fireEvent.change(zip, { target: { value: 'pinned_and_hashed' } });
        fireEvent.change(screen.getByTestId('policy-git-pinning'), { target: { value: 'pinned' } });
        fireEvent.click(screen.getByTestId('policy-save'));
        await waitFor(() => expect(client.putSkillAdmissionPolicy).toHaveBeenCalled());
        const sent = (client.putSkillAdmissionPolicy.mock.calls[0][0] as AdmissionPolicyUpdateBody).policy.origins;
        expect(sent.zip.dependency_pinning).toBe('pinned_and_hashed');
        expect(sent.git.dependency_pinning).toBe('pinned');
        expect(sent.manual.dependency_pinning).toBe('off');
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

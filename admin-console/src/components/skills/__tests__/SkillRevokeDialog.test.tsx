/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Revoking a version is final: the dialog says so, needs a reason and the
 * typed name, sends exactly the reason, reports what it cancelled, and says
 * a refusal in words.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillRevokeDialog from '../SkillRevokeDialog';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = { revokeAgentSkill: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const effects = { cancelled_execution_ids: ['e1', 'e2'], voided_approval_ids: ['a1'], pinned_group_ids: ['g1'], was_active: false };

function mount() {
    const onClose = vi.fn();
    const onRevoked = vi.fn();
    render(<SkillRevokeDialog skillId="s1" name="refund-check" version="1.2.0" onClose={onClose} onRevoked={onRevoked} />);
    return { onClose, onRevoked };
}

beforeEach(() => vi.clearAllMocks());
afterEach(cleanup);

describe('SkillRevokeDialog', () => {
    it('says the revocation is final and cannot be undone', () => {
        mount();
        const notice = screen.getByTestId('skill-revoke-final');
        expect(notice).toHaveTextContent('final and cannot be undone');
        expect(notice).toHaveTextContent('never changes status again');
        expect(notice).toHaveTextContent('executions are cancelled');
    });

    it('stays disabled until there is a reason and the version is typed', () => {
        mount();
        const submit = screen.getByTestId('skill-revoke-submit');
        expect(submit).toBeDisabled();
        fireEvent.change(screen.getByTestId('skill-revoke-reason'), { target: { value: 'leaks tokens' } });
        expect(submit).toBeDisabled();
        fireEvent.change(screen.getByTestId('skill-revoke-confirm'), { target: { value: 'refund-check v1.1.0' } });
        expect(submit).toBeDisabled();
        fireEvent.change(screen.getByTestId('skill-revoke-confirm'), { target: { value: 'refund-check v1.2.0' } });
        expect(submit).toBeEnabled();
        // A blank reason is no reason.
        fireEvent.change(screen.getByTestId('skill-revoke-reason'), { target: { value: '   ' } });
        expect(submit).toBeDisabled();
    });

    it('revokes with the reason, and reports what it cancelled and voided', async () => {
        client.revokeAgentSkill.mockResolvedValue({ skill: { id: 's1', status: 'revoked' }, revocation: effects });
        const { onRevoked } = mount();
        fireEvent.change(screen.getByTestId('skill-revoke-reason'), { target: { value: ' leaks tokens ' } });
        fireEvent.change(screen.getByTestId('skill-revoke-confirm'), { target: { value: 'refund-check v1.2.0' } });
        fireEvent.click(screen.getByTestId('skill-revoke-submit'));
        await waitFor(() => expect(client.revokeAgentSkill).toHaveBeenCalledWith('s1', 'leaks tokens'));
        await waitFor(() => expect(onRevoked).toHaveBeenCalledTimes(1));
        expect(toast.success).toHaveBeenCalledWith('refund-check v1.2.0 is revoked; 2 execution(s) cancelled; 1 approval(s) voided');
    });

    it('says a refusal in words and stays open', async () => {
        client.revokeAgentSkill.mockRejectedValue({ message: 'x', details: { detail: { code: 'skill_revoke_refused', message: 'This version is already revoked' } } });
        const { onRevoked, onClose } = mount();
        fireEvent.change(screen.getByTestId('skill-revoke-reason'), { target: { value: 'why' } });
        fireEvent.change(screen.getByTestId('skill-revoke-confirm'), { target: { value: 'refund-check v1.2.0' } });
        fireEvent.click(screen.getByTestId('skill-revoke-submit'));
        expect(await screen.findByTestId('skill-revoke-error')).toHaveTextContent('draft or validated version was never served');
        expect(onRevoked).not.toHaveBeenCalled();
        expect(onClose).not.toHaveBeenCalled();
    });
});

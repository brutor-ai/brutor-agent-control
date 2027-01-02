/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Block this skill" and an entry for an address: what it matches is shown
 * before anything is saved, revoking is said to be final and confirmed, a
 * repository revokes nothing unless that is chosen, and the versions left
 * running are named.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillBlockDialog from '../SkillBlockDialog';
import type { BlockPreview } from '../../../lib/skillBlockList';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = { previewSkillBlock: vi.fn(), addSkillBlock: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const HASH = 'a'.repeat(64);
const match = {
    skill_id: 's1', name: 'refund-check', version: '1.2.0', status: 'published', enabled: true, distribution_enabled: false,
    content_hash: HASH, source_repository: 'github.com/acme/skills', served: true,
    systems: [{ id: 'g1', name: 'Support Assistant', is_ai_system: true }],
    recent_use: { days: 30, loads: 2, script_runs: 1, distributions: 0, last_at: '2026-12-20T10:00:00Z' },
};
const preview = (over: Partial<BlockPreview> = {}): BlockPreview => ({
    kind: 'content_hash', value: HASH, whole_owner: false, existing: null, versions: [match], versions_total: 1, served_total: 1, sources: [], same_files: [], same_files_total: 0, same_files_served_total: 0, files_known: true, ...over,
});
const added = (over = {}) => ({ entry: { id: 'skb-1' }, created: true, revoked: [], left_running: [], same_files_running: [], distribution_ended: [], ...over });
const version = { name: 'refund-check', version: '1.2.0', content_hash: HASH, source_repository: 'github.com/acme/skills' };

function mount(v?: typeof version | { name: string; version: string; content_hash: string }) {
    const onClose = vi.fn();
    const onBlocked = vi.fn();
    render(<SkillBlockDialog version={v} onClose={onClose} onBlocked={onBlocked} />);
    return { onClose, onBlocked };
}
const type = (id: string, value: string) => fireEvent.change(screen.getByTestId(id), { target: { value } });

beforeEach(() => {
    vi.clearAllMocks();
    client.previewSkillBlock.mockResolvedValue(preview());
});
afterEach(cleanup);

describe('SkillBlockDialog on a version', () => {
    it('shows what goes, then needs a reason and an understood revocation', async () => {
        client.addSkillBlock.mockResolvedValue(added({ revoked: [{ skill_id: 's1', name: 'refund-check', version: '1.2.0' }] }));
        const { onClose, onBlocked } = mount(version);
        const line = await screen.findByTestId('block-match');
        expect(line).toHaveTextContent('will be revoked');
        expect(line).toHaveTextContent('Assigned to Support Assistant');
        expect(line).toHaveTextContent('2 loads, 1 script run');
        const final = screen.getByTestId('block-final');
        expect(final).toHaveTextContent('Lifting the entry later does not bring a revoked version back');
        const save = screen.getByTestId('block-save');
        type('block-reason', 'steals keys');
        expect(save).toBeDisabled();
        fireEvent.click(screen.getByTestId('block-understood'));
        expect(save).toBeEnabled();
        expect(save).toHaveTextContent('Block and revoke');
        fireEvent.click(save);
        await waitFor(() => expect(onClose).toHaveBeenCalled());
        expect(client.addSkillBlock).toHaveBeenCalledWith({ kind: 'content_hash', content_hash: HASH, reason: 'steals keys' });
        expect(onBlocked).toHaveBeenCalled();
        expect(toast.success).toHaveBeenCalledWith('Added to the block list; 1 version revoked');
    });

    it('names the versions with the same files apart, and never says they are revoked', async () => {
        client.previewSkillBlock.mockResolvedValue(preview({ same_files: [{ ...match, skill_id: 's2', version: '1.2.1' }], same_files_total: 1, same_files_served_total: 1 }));
        client.addSkillBlock.mockResolvedValue(added({ same_files_running: [{ skill_id: 's2', name: 'refund-check', version: '1.2.1' }] }));
        mount(version);
        expect(await screen.findByTestId('block-same-file')).toHaveTextContent('goes on running');
        expect(screen.getByTestId('block-same-files')).toHaveTextContent('never revokes them');
        expect(screen.getByTestId('block-final')).toHaveTextContent('1 version will be revoked');
        type('block-reason', 'x');
        fireEvent.click(screen.getByTestId('block-understood'));
        fireEvent.click(screen.getByTestId('block-save'));
        expect(await screen.findByTestId('block-left-running')).toHaveTextContent('refund-check v1.2.1');
    });

    it('says when the files are not known', async () => {
        client.previewSkillBlock.mockResolvedValue(preview({ files_known: false }));
        mount(version);
        expect(await screen.findByTestId('block-files-unknown')).toHaveTextContent('only the hash itself is blocked');
    });

    it('leaves a repository\'s versions running unless told, and names them', async () => {
        client.previewSkillBlock.mockResolvedValue(preview({ kind: 'repository', value: 'github.com/acme/skills' }));
        client.addSkillBlock.mockResolvedValue(added({ left_running: [{ skill_id: 's1', name: 'refund-check', version: '1.2.0' }] }));
        const { onClose } = mount(version);
        fireEvent.click(screen.getByTestId('block-choice-repository'));
        await waitFor(() => expect(screen.getByTestId('block-match-effect')).toHaveTextContent('goes on running'));
        expect(client.previewSkillBlock).toHaveBeenLastCalledWith({ kind: 'repository', repository: 'github.com/acme/skills', whole_owner: false });
        expect(screen.queryByTestId('block-final')).toBeNull();
        type('block-reason', 'steals keys');
        fireEvent.click(screen.getByTestId('block-save'));
        const left = await screen.findByTestId('block-left-running');
        expect(left).toHaveTextContent('refund-check v1.2.0');
        expect(client.addSkillBlock).toHaveBeenCalledWith({
            kind: 'repository', repository: 'github.com/acme/skills', whole_owner: false, reason: 'steals keys', revoke_versions: false,
        });
        expect(onClose).not.toHaveBeenCalled();
    });

    it('asks again for the confirmation when more is chosen', async () => {
        mount(version);
        fireEvent.click(screen.getByTestId('block-choice-owner'));
        fireEvent.click(screen.getByTestId('block-revoke'));
        type('block-reason', 'x');
        fireEvent.click(await screen.findByTestId('block-understood'));
        expect(screen.getByTestId('block-save')).toBeEnabled();
        fireEvent.click(screen.getByTestId('block-choice-content_hash'));
        await screen.findByTestId('block-understood');
        expect(screen.getByTestId('block-save')).toBeDisabled();
    });

    it('offers no repository for a version that has none', () => {
        mount({ name: 'n', version: '1.0.0', content_hash: HASH });
        expect(screen.queryByTestId('block-choice-repository')).toBeNull();
    });
});

describe('SkillBlockDialog for an address', () => {
    it('saves only what it has shown', async () => {
        client.previewSkillBlock.mockResolvedValue(preview({ kind: 'repository', value: 'github.com/acme/x', versions: [], versions_total: 0, served_total: 0 }));
        mount();
        type('block-reason', 'steals keys');
        type('block-value', 'git@github.com:Acme/x.git');
        expect(screen.getByTestId('block-save')).toBeDisabled();
        fireEvent.click(screen.getByTestId('block-check'));
        expect(await screen.findByTestId('block-preview')).toHaveTextContent('github.com/acme/x');
        expect(screen.getByTestId('block-no-match')).toBeInTheDocument();
        expect(screen.getByTestId('block-save')).toBeEnabled();
        type('block-value', 'git@github.com:Acme/y.git');
        expect(screen.getByTestId('block-save')).toBeDisabled();
        expect(client.previewSkillBlock).toHaveBeenCalledTimes(1);
    });

    it('says why an address is refused, and why an entry is', async () => {
        client.previewSkillBlock.mockRejectedValue(new Error('github.com/acme names an owner and no repository'));
        mount();
        type('block-value', 'github.com/acme');
        fireEvent.click(screen.getByTestId('block-check'));
        expect(await screen.findByTestId('block-preview-failed')).toHaveTextContent('names an owner and no repository');
        cleanup();
        client.previewSkillBlock.mockResolvedValue(preview({ versions: [], versions_total: 0, served_total: 0 }));
        client.addSkillBlock.mockRejectedValue({ details: { detail: { code: 'x', message: 'The server says no' } } });
        mount(version);
        await screen.findByTestId('block-no-match');
        type('block-reason', 'x');
        fireEvent.click(screen.getByTestId('block-save'));
        expect(await screen.findByTestId('block-error')).toHaveTextContent('The server says no');
    });

    it('explains every field', () => {
        mount();
        for (const id of ['block-help-content_hash', 'block-help-repository', 'block-help-owner', 'block-revoke-help', 'block-reason-help']) {
            expect(screen.getByTestId(id)).toBeInTheDocument();
        }
    });
});

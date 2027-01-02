/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The block list: who, when and why for live and lifted entries, lifting with
 * a reason, words for an empty and a failed list, and buttons held for a role
 * without the permissions. And the mark on a blocked version.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import SkillBlockListDialog from '../SkillBlockListDialog';
import SkillBlockNotice from '../SkillBlockNotice';
import { RoleContext } from '../../../app/role';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = { listSkillBlocks: vi.fn(), liftSkillBlock: vi.fn(), previewSkillBlock: vi.fn(), addSkillBlock: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const entry = {
    id: 'skb-1', tenant_id: 't', kind: 'repository', value: 'github.com/acme/skills', whole_owner: false, versions: [], bundle_digest: null, reason: 'steals keys',
    live: true, created_by: 'rosie', created_at: '2026-12-29T10:00:00Z', lifted_by: null, lifted_at: null, lift_reason: null,
};
const page = (entries: unknown[], total = entries.length) => ({ entries, total, limit: 50, offset: 0 });

function mount(holds: (p: string) => boolean = () => true) {
    const onChanged = vi.fn();
    render(<RoleContext.Provider value={holds}><SkillBlockListDialog onClose={vi.fn()} onChanged={onChanged} /></RoleContext.Provider>);
    return { onChanged };
}

beforeEach(() => {
    vi.clearAllMocks();
    client.listSkillBlocks.mockResolvedValue(page([entry]));
});
afterEach(cleanup);

describe('SkillBlockListDialog', () => {
    it('lists an entry with who, when and why, and lifts it with a reason', async () => {
        client.liftSkillBlock.mockResolvedValue({ entry: { ...entry, live: false }, distribution_decided: [] });
        const { onChanged } = mount();
        const row = await screen.findByTestId('block-entry');
        expect(row).toHaveTextContent('github.com/acme/skills');
        expect(row).toHaveTextContent('steals keys');
        expect(row).toHaveTextContent('Added by rosie');
        expect(client.listSkillBlocks).toHaveBeenCalledTimes(1);
        fireEvent.click(screen.getByTestId('block-lift'));
        expect(screen.getByTestId('block-lift-form')).toHaveTextContent('A version that was revoked stays revoked');
        expect(screen.getByTestId('block-lift-confirm')).toBeDisabled();
        fireEvent.change(screen.getByTestId('block-lift-reason'), { target: { value: ' a false alarm ' } });
        fireEvent.click(screen.getByTestId('block-lift-confirm'));
        await waitFor(() => expect(client.liftSkillBlock).toHaveBeenCalledWith('skb-1', 'a false alarm'));
        await waitFor(() => expect(onChanged).toHaveBeenCalled());
    });

    it('names the version a hash belongs to, also when it is lifted, and says when no version has it', async () => {
        const hash = { ...entry, kind: 'content_hash', value: 'aea5785e0734acf1'.repeat(4) };
        client.listSkillBlocks.mockResolvedValue(page([{ ...hash, versions: [{ skill_id: 's', name: 'invoice-reader', version: '1.0.0' }] }, { ...hash, id: 'skb-2' }]));
        client.liftSkillBlock.mockResolvedValue({ entry: hash, distribution_decided: [] });
        mount();
        const [known, unknown] = await screen.findAllByTestId('block-entry');
        expect(within(known).getByText('invoice-reader v1.0.0')).toBeInTheDocument();
        expect(within(known).getByTestId('block-entry-hash')).toHaveTextContent('Content aea5785e0734acf1');
        expect(within(unknown).getByText('Content aea5785e0734acf1')).toBeInTheDocument();
        expect(within(unknown).getByTestId('block-entry-hash')).toHaveTextContent('No version here has this content hash');
        fireEvent.click(within(known).getByTestId('block-lift'));
        fireEvent.change(screen.getByTestId('block-lift-reason'), { target: { value: 'x' } });
        fireEvent.click(screen.getByTestId('block-lift-confirm'));
        await waitFor(() => expect(toast.success).toHaveBeenCalledWith('invoice-reader v1.0.0 is off the block list'));
    });

    it('says whether an entry holds for the same files too', async () => {
        const hash = { ...entry, kind: 'content_hash', value: 'a'.repeat(64) };
        client.listSkillBlocks.mockResolvedValue(page([{ ...hash, bundle_digest: 'sha256:x' }, { ...hash, id: 'skb-2', bundle_digest: null }]));
        mount();
        const [known, unknown] = await screen.findAllByTestId('block-entry-files');
        expect(known).toHaveTextContent('Also refuses versions with the same files');
        expect(unknown).toHaveTextContent('its files are not known');
    });

    it('shows the lifted ones with who lifted them and why', async () => {
        mount();
        await screen.findByTestId('block-entry');
        client.listSkillBlocks.mockResolvedValue(page([{ ...entry, live: false, lifted_by: 'sam', lifted_at: '2026-12-30T10:00:00Z', lift_reason: 'false alarm' }]));
        fireEvent.click(screen.getByTestId('block-state-lifted'));
        expect(await screen.findByTestId('block-lifted')).toHaveTextContent('Lifted by sam');
        expect(client.listSkillBlocks).toHaveBeenLastCalledWith('lifted', 0);
        expect(screen.queryByTestId('block-lift')).toBeNull();
    });

    it('says when nothing is blocked, and when the list could not be read', async () => {
        client.listSkillBlocks.mockResolvedValue(page([]));
        mount();
        expect(await screen.findByTestId('block-empty')).toHaveTextContent('Nothing is blocked');
        cleanup();
        client.listSkillBlocks.mockRejectedValue(new Error('no answer'));
        mount();
        expect(await screen.findByTestId('read-failed')).toHaveTextContent('no answer');
        expect(screen.queryByTestId('block-empty')).toBeNull();
    });

    it('holds adding and lifting for a role without the permissions', async () => {
        mount((p) => p === 'agent_skill:read' || p === 'agent_skill:update');
        await screen.findByTestId('block-entry');
        for (const id of ['block-add', 'block-lift']) {
            expect(screen.getByTestId(id)).toHaveAttribute('aria-disabled', 'true');
        }
    });

    it('pages through a long list', async () => {
        client.listSkillBlocks.mockResolvedValue(page([entry], 120));
        mount();
        fireEvent.click(await screen.findByText('Older'));
        await waitFor(() => expect(client.listSkillBlocks).toHaveBeenLastCalledWith('live', 50));
    });
});

describe('SkillBlockNotice', () => {
    const mark = { id: 'skb-1', kind: 'repository' as const, value: 'github.com/acme/skills', matched_by: 'repository' as const, reason: 'steals keys', created_by: 'rosie', created_at: '2026-12-29T10:00:00Z' };

    it('marks a version, and says that one that ran before still runs', () => {
        render(<SkillBlockNotice compact block={mark} />);
        expect(screen.getByTestId('skill-blocked')).toHaveTextContent('Blocked: steals keys');
        cleanup();
        render(<SkillBlockNotice block={mark} status="published" />);
        expect(screen.getByTestId('skill-blocked')).toHaveTextContent('still runs');
        cleanup();
        render(<SkillBlockNotice block={mark} status="draft" />);
        expect(screen.getByTestId('skill-blocked')).toHaveTextContent('cannot be published');
        expect(screen.getByTestId('skill-blocked')).not.toHaveTextContent('still runs');
        cleanup();
        render(<SkillBlockNotice block={{ ...mark, kind: 'content_hash', matched_by: 'files' }} />);
        expect(screen.getByTestId('skill-blocked')).toHaveTextContent('A version with the same files is on the block list');
    });
});

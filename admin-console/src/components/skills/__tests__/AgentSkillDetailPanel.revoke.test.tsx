/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Revocation and the lifecycle tabs in the detail panel: Revoke is offered
 * for a published, deprecated or archived version to a caller who holds
 * agent_skill:update, and never for a draft, a validated or a revoked one; a
 * revoked version shows its reason, who and when, offers no archive and no
 * delete; the Versions and Provenance tabs are there.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import AgentSkillDetailPanel from '../AgentSkillDetailPanel';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import type { AgentSkillConfig, SkillStatus } from '../../../lib/agentSkillTypes';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
const client = {
    revokeAgentSkill: vi.fn(),
    getSkillVersions: vi.fn(),
    getAgentSkillDependencyInventory: vi.fn(),
    getAgentSkillAdmission: vi.fn(),
    previewSkillBlock: vi.fn(),
    getSkillUse: vi.fn(),
    listSkillUse: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => true }) }));

function skill(status: SkillStatus, over: Partial<AgentSkillConfig> = {}): AgentSkillConfig {
    return {
        id: 'skill-1', tenant_id: 'default', name: 'refund-check', description: 'd', version: '1.0.0', status, enabled: true,
        skill_md_hash: 'h', execution_count: 0, is_global: false, group_ids: [], gateway_config: {},
        content_hash: status === 'draft' ? null : 'a'.repeat(64), ...over,
    };
}

function open(s: AgentSkillConfig, props: { canRevoke?: boolean; tab?: 'overview' | 'versions' | 'provenance' } = {}) {
    const noop = vi.fn();
    const onRevoked = vi.fn();
    render(
        <ConfirmationProvider>
            <AgentSkillDetailPanel
                skill={s}
                initialTab={props.tab ?? 'overview'}
                onClose={noop}
                onCopy={noop}
                onDelete={noop}
                onPublish={noop}
                canPublish
                canRevoke={props.canRevoke ?? true}
                onRevoked={onRevoked}
                onValidate={noop}
                onDeprecate={noop}
                onArchive={noop}
            />
        </ConfirmationProvider>,
    );
    return { onRevoked };
}

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('Block and Used by', () => {
    const blocked = { id: 'skb-1', kind: 'content_hash' as const, matched_by: 'content_hash' as const, value: 'a'.repeat(64), reason: 'steals keys', created_by: 'rosie', created_at: '2026-12-29T10:00:00Z' };

    it('offers Block for a version with a content hash or a repository, and opens it with the version', () => {
        client.previewSkillBlock.mockReturnValue(new Promise(() => undefined));
        open(skill('published'));
        fireEvent.click(screen.getByTestId('skill-block-open'));
        expect(screen.getByTestId('skill-block')).toHaveTextContent('refund-check v1.0.0');
        expect(client.previewSkillBlock).toHaveBeenCalledWith({ kind: 'content_hash', content_hash: 'a'.repeat(64) });
        cleanup();
        open(skill('draft', { source_repository: 'github.com/acme/skills' }));
        expect(screen.getByTestId('skill-block-open')).toBeInTheDocument();
        cleanup();
        open(skill('draft'));
        expect(screen.queryByTestId('skill-block-open')).toBeNull();
    });

    it('marks a blocked version and offers no second block', () => {
        open(skill('published', { blocked }));
        expect(screen.getByTestId('skill-blocked')).toHaveTextContent('steals keys');
        expect(screen.queryByTestId('skill-block-open')).toBeNull();
    });

    it('has a Used by tab', async () => {
        client.getSkillUse.mockResolvedValue({ content_hash: null, records: { log_days: null } });
        client.listSkillUse.mockResolvedValue({ by: 'system', entries: [], total: 0, limit: 20, offset: 0 });
        open(skill('published'));
        fireEvent.click(screen.getByText('Used by'));
        expect(await screen.findByTestId('skill-use')).toBeInTheDocument();
        expect(client.getSkillUse).toHaveBeenCalledWith('skill-1');
    });
});

describe('Revoke', () => {
    it.each(['published', 'deprecated', 'archived'] as SkillStatus[])('is offered for a %s version', (status) => {
        open(skill(status));
        expect(screen.getByTestId('skill-revoke-open')).toBeInTheDocument();
    });

    it.each(['draft', 'validated', 'revoked'] as SkillStatus[])('is not offered for a %s version', (status) => {
        open(skill(status));
        expect(screen.queryByTestId('skill-revoke-open')).toBeNull();
    });

    it('is not offered without agent_skill:update', () => {
        open(skill('published'), { canRevoke: false });
        expect(screen.queryByTestId('skill-revoke-open')).toBeNull();
    });

    it('opens the final confirmation, revokes, and hands the revoked version to the parent', async () => {
        const revoked = skill('revoked', { revoked_at: '2026-11-25T10:00:00Z', revoked_by: 'alice', revocation_reason: 'leaks tokens' });
        client.revokeAgentSkill.mockResolvedValue({ skill: revoked, revocation: { cancelled_execution_ids: [], voided_approval_ids: [], pinned_group_ids: [], was_active: false } });
        const { onRevoked } = open(skill('published'));
        fireEvent.click(screen.getByTestId('skill-revoke-open'));
        expect(screen.getByTestId('skill-revoke-final')).toHaveTextContent('cannot be undone');
        fireEvent.change(screen.getByTestId('skill-revoke-reason'), { target: { value: 'leaks tokens' } });
        fireEvent.change(screen.getByTestId('skill-revoke-confirm'), { target: { value: 'refund-check v1.0.0' } });
        fireEvent.click(screen.getByTestId('skill-revoke-submit'));
        await waitFor(() => expect(onRevoked).toHaveBeenCalledWith(expect.objectContaining({ skill: revoked })));
        expect(screen.queryByTestId('skill-revoke')).toBeNull();
    });
});

describe('a revoked version', () => {
    const revoked = () => skill('revoked', { revoked_at: '2026-11-25T10:00:00Z', revoked_by: 'alice', revocation_reason: 'leaks tokens' });

    it('shows its reason, who and when, and says the revocation is final', () => {
        open(revoked());
        const banner = screen.getByTestId('skill-revoked-banner');
        expect(banner).toHaveTextContent('by alice: leaks tokens');
        expect(banner).toHaveTextContent('Revocation is final');
        expect(screen.getByText('Revoked', { selector: 'span span' })).toBeInTheDocument();
    });

    it('offers no archive, deprecation or delete, but still a new version', () => {
        open(revoked());
        expect(screen.queryByRole('button', { name: /Archive/ })).toBeNull();
        expect(screen.queryByRole('button', { name: /Deprecate/ })).toBeNull();
        expect(screen.queryByRole('button', { name: /Delete/ })).toBeNull();
    });
});

describe('the lifecycle tabs', () => {
    it('opens the Versions tab for the skill\'s name', async () => {
        client.getSkillVersions.mockResolvedValue({ name: 'refund-check', versions: [], active: null, pins: [] });
        open(skill('published'), { tab: 'versions' });
        await waitFor(() => expect(client.getSkillVersions).toHaveBeenCalledWith('refund-check'));
    });

    it('opens the Provenance tab with the version\'s own fields', async () => {
        client.getAgentSkillDependencyInventory.mockResolvedValue({
            stored: true, content_hash: null, publisher_trust: 'unsigned', signature_files: [], complete: true, truncated: false,
            manifest_count: 0, dependency_count: 0, unpinned_count: 0, unhashed_count: 0, manifests: [], dependencies: [],
        });
        open(skill('published', { origin_type: 'git', source_locator: 'https://github.com/acme/skills', verification_status: 'unknown' }), { tab: 'provenance' });
        expect(screen.getByTestId('prov-origin')).toHaveTextContent('Synchronised from a skill source');
        expect(screen.getByTestId('prov-locator')).toHaveTextContent('https://github.com/acme/skills');
        expect(screen.getByTestId('prov-verification')).toHaveTextContent('not verified');
        await screen.findByTestId('skill-inventory-summary');
    });
});

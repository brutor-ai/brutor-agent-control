/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Skill versions in the detail panel.
 *
 * A draft and a validated version are edited (editing a validated one returns
 * it to draft; the panel says so, with the validated content hash). A
 * published, deprecated or archived version shows that its content is fixed,
 * with its content hash, and offers a new version (a draft copy). Its content
 * fields and files are read-only, and so is its egress allow-list on the
 * Network tab, which an editable version edits and saves.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import type { Mock } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import AgentSkillDetailPanel from '../AgentSkillDetailPanel';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import type { AgentSkillConfig, SkillStatus } from '../../../lib/agentSkillTypes';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: {} }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: () => true }) }));

const HASH = 'a'.repeat(64);

function skill(status: SkillStatus, over: Partial<AgentSkillConfig> = {}): AgentSkillConfig {
    return {
        id: 'skill-1',
        tenant_id: 'default',
        name: 'refund-check',
        description: 'Applies the refund policy',
        version: '1.0.0',
        status,
        enabled: true,
        skill_md_hash: 'h',
        execution_count: 0,
        is_global: false,
        group_ids: [],
        gateway_config: {},
        content_hash: status === 'draft' ? null : HASH,
        egress_allowlist: [{ host: 'api.example.com', ports: [443] }],
        ...over,
    };
}

interface Opened {
    onSave: Mock<(data: Record<string, unknown>) => Promise<string | void>>;
    onNewVersion: Mock<(version?: string) => Promise<void>>;
}

function open(s: AgentSkillConfig, initialTab: 'overview' | 'basic-info' | 'network' = 'overview'): Opened {
    const noop = vi.fn();
    const props: Opened = {
        onSave: vi.fn<(data: Record<string, unknown>) => Promise<string | void>>().mockResolvedValue(undefined),
        onNewVersion: vi.fn<(version?: string) => Promise<void>>().mockResolvedValue(undefined),
    };
    render(
        <ConfirmationProvider>
            <AgentSkillDetailPanel
                skill={s}
                initialTab={initialTab}
                onClose={noop}
                onCopy={noop}
                onDelete={noop}
                onPublish={noop}
                canPublish
                onValidate={noop}
                onDeprecate={noop}
                onArchive={noop}
                onSave={props.onSave}
                onNewVersion={props.onNewVersion}
            />
        </ConfirmationProvider>,
    );
    return props;
}

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('a published, deprecated or archived version', () => {
    it.each(['published', 'deprecated', 'archived'] as SkillStatus[])(
        'shows %s content as fixed, with its content hash, and offers a new version',
        (status) => {
            open(skill(status));
            const notice = screen.getByTestId('skill-version-locked');
            expect(notice).toHaveTextContent(`v1.0.0 is ${status}: its content and files are fixed.`);
            expect(notice).toHaveTextContent(`Content hash ${HASH}`);
            expect(screen.getByRole('button', { name: /New version/ })).toBeInTheDocument();
        },
    );

    it('keeps its content fields read-only and offers no Save', () => {
        open(skill('deprecated'), 'basic-info');
        expect(screen.getByPlaceholderText('query-sales-data')).toBeDisabled();
        expect(screen.queryByRole('button', { name: 'Save Basic Info' })).not.toBeInTheDocument();
    });

    it('creates a new version with the version typed, or the next patch when it is left empty', async () => {
        const props = open(skill('published'));
        fireEvent.click(screen.getByRole('button', { name: /New version/ }));
        fireEvent.click(screen.getByRole('button', { name: 'Create draft' }));
        await waitFor(() => expect(props.onNewVersion).toHaveBeenCalledWith(undefined));
        // The form closes once the creation has settled; clicking before that would toggle it shut.
        await waitFor(() => expect(screen.queryByLabelText(/New version of refund-check/)).not.toBeInTheDocument());
        fireEvent.click(screen.getByRole('button', { name: /New version/ }));
        const input = screen.getByLabelText(/New version of refund-check/);
        fireEvent.change(input, { target: { value: 'one' } });
        expect(screen.getByRole('button', { name: 'Create draft' })).toBeDisabled();
        fireEvent.change(input, { target: { value: '1.1.0' } });
        fireEvent.click(screen.getByRole('button', { name: 'Create draft' }));
        await waitFor(() => expect(props.onNewVersion).toHaveBeenCalledWith('1.1.0'));
    });

    it('shows its egress allow-list read-only', () => {
        open(skill('published'), 'network');
        const editor = screen.getByTestId('skill-egress-editor');
        expect(within(editor).getByLabelText('Host or network of rule 1')).toBeDisabled();
        expect(within(editor).queryByRole('button', { name: /Add destination/ })).not.toBeInTheDocument();
    });
});

describe('a validated version', () => {
    it('stays editable and says that an edit returns it to draft', () => {
        open(skill('validated'), 'basic-info');
        const notice = screen.getByTestId('skill-version-validated');
        expect(notice).toHaveTextContent('Editing its content or files returns it to draft');
        expect(notice).toHaveTextContent(`Content hash ${HASH}`);
        expect(screen.queryByTestId('skill-version-locked')).not.toBeInTheDocument();
        expect(screen.getByPlaceholderText('query-sales-data')).not.toBeDisabled();
        expect(screen.getByRole('button', { name: 'Save Basic Info' })).toBeInTheDocument();
        expect(screen.getByRole('button', { name: /Publish/ })).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /New version/ })).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Return to draft/ })).not.toBeInTheDocument();
    });

    it('edits its egress allow-list', () => {
        open(skill('validated'), 'network');
        expect(screen.getByLabelText('Host or network of rule 1')).not.toBeDisabled();
    });
});

describe('a draft', () => {
    it('has no lock notice and no new-version action', () => {
        open(skill('draft'));
        expect(screen.queryByTestId('skill-version-locked')).not.toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /New version/ })).not.toBeInTheDocument();
        expect(screen.getByRole('button', { name: /Validate/ })).toBeInTheDocument();
    });

    it('edits and saves its egress allow-list, the default port being 443', async () => {
        const props = open(skill('draft'), 'network');
        fireEvent.click(screen.getByRole('button', { name: /Add destination/ }));
        fireEvent.change(screen.getByLabelText('Kind of rule 2'), { target: { value: 'cidr' } });
        fireEvent.change(screen.getByLabelText('Host or network of rule 2'), { target: { value: '10.20.0.0/16' } });
        fireEvent.change(screen.getByLabelText('Ports of rule 2'), { target: { value: '5432, 5433' } });
        fireEvent.click(screen.getByRole('button', { name: /Save network access/ }));
        await waitFor(() => expect(props.onSave).toHaveBeenCalledWith({
            egress_allowlist: [
                { host: 'api.example.com', ports: [443] },
                { cidr: '10.20.0.0/16', ports: [5432, 5433] },
            ],
        }));
    });

    it('refuses a port that is not one, before anything is sent', () => {
        const props = open(skill('draft'), 'network');
        fireEvent.change(screen.getByLabelText('Ports of rule 1'), { target: { value: '70000' } });
        fireEvent.click(screen.getByRole('button', { name: /Save network access/ }));
        expect(screen.getByRole('alert')).toHaveTextContent('Row 1: ports are numbers from 1 to 65535');
        expect(props.onSave).not.toHaveBeenCalled();
    });

    it('allows no network when every rule is removed', async () => {
        const props = open(skill('draft'), 'network');
        fireEvent.click(screen.getByRole('button', { name: 'Remove rule 1' }));
        expect(screen.getByText(/No network: the scripts of this version cannot connect anywhere/)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: /Save network access/ }));
        await waitFor(() => expect(props.onSave).toHaveBeenCalledWith({ egress_allowlist: [] }));
    });

    it('says beside the download that it is a full copy and is recorded', () => {
        open(skill('published'));
        fireEvent.click(screen.getByRole('button', { name: 'Help: Export' }));
        expect(screen.getByText(/The zip is a full copy of the skill\. The download is recorded in the audit trail\./)).toBeInTheDocument();
    });
});

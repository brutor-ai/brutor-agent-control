/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The "Skill enabled" switch in Basic Info.
 *
 * A draft's switch is part of the form and goes with Create or Save. A
 * published skill's content is fixed, but whether the gateway serves it is
 * not: there the switch saves on its own, at once, and sends nothing else.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import AgentSkillDetailPanel from '../AgentSkillDetailPanel';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import type { AgentSkillConfig } from '../../../lib/agentSkillTypes';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: {} }) }));

function skill(over: Partial<AgentSkillConfig> = {}): AgentSkillConfig {
    return {
        id: 'skill-1',
        tenant_id: 'default',
        name: 'refund-check',
        description: 'Applies the refund policy',
        version: '1.0.0',
        status: 'published',
        enabled: true,
        skill_md_hash: 'h',
        execution_count: 0,
        is_global: false,
        group_ids: [],
        gateway_config: {},
        ...over,
    };
}

function open(s: AgentSkillConfig, onSave: (d: Record<string, unknown>) => Promise<string | void>) {
    const noop = vi.fn();
    render(
        <ConfirmationProvider>
            <AgentSkillDetailPanel
                skill={s}
                initialTab="basic-info"
                onClose={noop}
                onCopy={noop}
                onDelete={noop}
                onPublish={noop}
                onValidate={noop}
                onDeprecate={noop}
                onArchive={noop}
                onSave={onSave}
            />
        </ConfirmationProvider>,
    );
    return screen.getByLabelText('Skill enabled (available for execution)');
}

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('the Skill enabled switch', () => {
    it('turns a published skill off at once, sending only the switch', async () => {
        const onSave = vi.fn().mockResolvedValue(undefined);
        const box = open(skill(), onSave);
        expect(box).not.toBeDisabled();
        fireEvent.click(box);
        await waitFor(() => expect(onSave).toHaveBeenCalledWith({ enabled: false }));
        expect(onSave).toHaveBeenCalledTimes(1);
        expect(box).not.toBeChecked();
    });

    it('puts the switch back and says why when the save fails', async () => {
        const onSave = vi.fn().mockRejectedValue(new Error('Agent Skill not found'));
        const box = open(skill({ enabled: false }), onSave);
        fireEvent.click(box);
        await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Agent Skill not found'));
        expect(box).not.toBeChecked();
    });

    it('on a draft, is part of the form and saves nothing by itself', () => {
        const onSave = vi.fn().mockResolvedValue(undefined);
        const box = open(skill({ status: 'draft' }), onSave);
        fireEvent.click(box);
        expect(box).not.toBeChecked();
        expect(onSave).not.toHaveBeenCalled();
    });
});

// The run history and the trust toggles read the session; this file is about something else.
vi.mock('../../common/FactSourceTrustToggle', () => ({ default: () => null }));

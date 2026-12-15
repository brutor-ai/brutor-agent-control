/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The surfaces of a guardrail check are the ones the Control Plane answers:
 * the picker and the override editor offer the surfaces a save may add, and
 * a surface the configuration names outside them (an extension's) is shown
 * and kept on save, never dropped.
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import GuardrailForm from '../components/guardrails/GuardrailForm';
import { COMMUNITY_CHECK_SURFACES } from '../test/guardrails/checkSurfaces';
import type { CheckSurfaceVocabulary } from '../lib/guardrailTypes';

const mockCreate = vi.fn().mockResolvedValue({ config: { id: 'gr-new' } });
const mockUpdate = vi.fn().mockResolvedValue({ config: { id: 'gr-existing' } });
const mockFetchGroups = vi.fn().mockResolvedValue([]);

vi.mock('../hooks/useGateway.ts', () => ({
    useGateway: () => ({
        createGuardrailConfig: mockCreate,
        updateGuardrailConfigById: mockUpdate,
        fetchGroupHierarchy: mockFetchGroups,
    }),
}));

vi.mock('../components/common/Toast', () => ({
    useToast: () => ({
        success: vi.fn(),
        error: vi.fn(),
        loading: vi.fn(),
        dismiss: vi.fn(),
    }),
}));


function buildExistingConfig(overrides: Partial<Record<string, unknown>> = {}) {
    return {
        id: 'gr-existing',
        tenant_id: 't1',
        name: 'PII per-surface fixture',
        description: '',
        is_default: false,
        priority: 0,
        scope_mcp_server_id: null,
        scope_tool_name: null,
        group_ids: [],
        groups: [],
        enabled: true,
        surfaces: {
            chat_input: true, chat_output: true,
            mcp_input: true, mcp_output: true,
            skill_input: true, skill_output: true,
            a2a_inbound: true, a2a_outbound: true,
        },
        builtin: {
            pii: {
                enabled: true, action: 'redact', provider: 'built_in', categories: null,
                surfaces: ['chat_input', 'chat_output', 'mcp_input', 'mcp_output'],
                per_surface: { chat_output: { action: 'block', provider: 'presidio' } },
            },
            prompt_injection: {
                enabled: true, action: 'block', sensitivity: 0.7, provider: 'built_in',
                surfaces: ['chat_input', 'mcp_input'],
            },
            jailbreak: {
                enabled: true, action: 'block', provider: 'built_in',
                surfaces: ['chat_input', 'mcp_input'],
            },
            toxic_content: {
                enabled: false, action: 'warn', threshold: 0.8, provider: 'built_in',
                category_thresholds: null,
                surfaces: ['chat_input', 'chat_output'],
            },
            banned_words: [],
            banned_patterns: [],
            banned_words_match_mode: null,
            banned_words_surfaces: ['chat_input', 'chat_output', 'mcp_input', 'mcp_output'],
            banned_patterns_surfaces: ['chat_input', 'chat_output', 'mcp_input', 'mcp_output'],
        },
        providers: [],
        max_check_timeout_ms: 2000,
        fail_open: true,
        fail_open_overrides: null,
        log_all_checks: false,
        ...overrides,
    } as unknown;
}

function renderForm(config: unknown = null, checkSurfaces: CheckSurfaceVocabulary = COMMUNITY_CHECK_SURFACES) {
    return render(
        <GuardrailForm
            config={config as never}
            providers={[]}
            checkSurfaces={checkSurfaces}
            onClose={vi.fn()}
            onSave={vi.fn().mockResolvedValue(undefined)}
        />,
    );
}

function openChecksTab() {
    // Left-nav has "Checks" as one of six top-level tabs (TabId='builtin').
    fireEvent.click(screen.getByText('Checks'));
}

function openPiiSubTab() {
    // Sub-tab strip labels checks "PII Detection", "Prompt Injection", etc.
    openChecksTab();
    fireEvent.click(screen.getByRole('button', { name: 'PII Detection' }));
}

function fillName(value: string) {
    fireEvent.change(screen.getByPlaceholderText(/Strict External Partners/i), {
        target: { value },
    });
}

function clickSubmit() {
    const btn = screen.getByText(/Create Configuration|Save Configuration/);
    fireEvent.click(btn);
}


/** The part of a sent body these tests read. */
const sentBody = (body: unknown) => body as { builtin: Record<string, unknown> };

const WITH_EXTENSION: CheckSurfaceVocabulary = {
    stored: [...COMMUNITY_CHECK_SURFACES.stored, 'ext_surface'],
    selectable: COMMUNITY_CHECK_SURFACES.selectable,
};

function configWithExtensionSurface() {
    const base = buildExistingConfig() as { builtin: Record<string, Record<string, unknown>> };
    return {
        ...base,
        builtin: {
            ...base.builtin,
            pii: {
                ...base.builtin.pii,
                surfaces: ['chat_input', 'ext_surface'],
                per_surface: { chat_input: { action: 'block' }, ext_surface: { action: 'warn' } },
            },
        },
    };
}

describe('GuardrailForm — the surfaces the Control Plane answers', () => {
    beforeEach(() => {
        mockCreate.mockClear();
        mockUpdate.mockClear();
    });

    it('offers only the surfaces a save may add', () => {
        renderForm(buildExistingConfig(), {
            stored: COMMUNITY_CHECK_SURFACES.stored,
            selectable: COMMUNITY_CHECK_SURFACES.selectable.filter((s) => s !== 'chat_output'),
        });
        openPiiSubTab();
        expect(screen.getAllByText('Chat input').length).toBeGreaterThan(0);
        expect(screen.queryByText('Chat output')).toBeNull();
    });

    it('starts a new configuration on the defaults it may add', async () => {
        renderForm(null, { stored: ['chat_input', 'mcp_input'], selectable: ['chat_input', 'mcp_input'] });
        fillName('Only two surfaces');
        clickSubmit();
        await vi.waitFor(() => expect(mockCreate).toHaveBeenCalled());
        const payload = sentBody(mockCreate.mock.calls[0][0]);
        expect(payload.builtin.pii_surfaces).toEqual(['chat_input', 'mcp_input']);
        expect(payload.builtin.prompt_injection_surfaces).toEqual(['chat_input', 'mcp_input']);
    });

    it('shows a stored surface outside the selectable ones, and its override, as kept', () => {
        renderForm(configWithExtensionSurface(), WITH_EXTENSION);
        openPiiSubTab();
        expect(screen.getByTestId('check-surface-kept-ext_surface')).toHaveTextContent('Kept as stored');
        expect(screen.getByTestId('per-surface-kept-ext_surface')).toHaveTextContent('Kept as stored');
        // Its override cannot be removed here; the console's own can.
        expect(screen.getAllByText('Remove')).toHaveLength(1);
    });

    it('keeps that surface and its override on save, when another surface is changed', async () => {
        renderForm(configWithExtensionSurface(), WITH_EXTENSION);
        openPiiSubTab();
        // Tick MCP input on for PII.
        const row = screen.getAllByText('MCP input')[0].closest('tr') as HTMLElement;
        fireEvent.click(row.querySelector('input[type="checkbox"]') as HTMLInputElement);
        clickSubmit();
        await vi.waitFor(() => expect(mockUpdate).toHaveBeenCalled());
        const payload = sentBody(mockUpdate.mock.calls[0][1]);
        expect(payload.builtin.pii_surfaces).toEqual(['chat_input', 'mcp_input', 'ext_surface']);
        expect(payload.builtin.pii_per_surface).toEqual({ chat_input: { action: 'block' }, ext_surface: { action: 'warn' } });
    });

    it('offers prompt injection and jailbreak no surface that carries a model\'s generation', () => {
        renderForm(buildExistingConfig());
        openChecksTab();
        fireEvent.click(screen.getByRole('button', { name: 'Prompt Injection' }));
        expect(screen.getAllByText('MCP output').length).toBeGreaterThan(0);
        expect(screen.queryByText('Chat output')).toBeNull();
        fireEvent.click(screen.getByRole('button', { name: 'Jailbreak' }));
        expect(screen.getAllByText('Skill output').length).toBeGreaterThan(0);
        expect(screen.queryByText('Chat output')).toBeNull();
    });

    it('drops such a stored surface from the injection lists on save', async () => {
        const base = buildExistingConfig() as { builtin: Record<string, Record<string, unknown>> };
        renderForm({
            ...base,
            builtin: {
                ...base.builtin,
                prompt_injection: { ...base.builtin.prompt_injection, surfaces: ['chat_input', 'chat_output', 'mcp_output'], per_surface: { chat_output: { action: 'warn' }, mcp_output: { action: 'block' } } },
                jailbreak: { ...base.builtin.jailbreak, surfaces: ['chat_input', 'batch_output'] },
            },
        });
        clickSubmit();
        await vi.waitFor(() => expect(mockUpdate).toHaveBeenCalled());
        const payload = sentBody(mockUpdate.mock.calls[0][1]);
        expect(payload.builtin.prompt_injection_surfaces).toEqual(['chat_input', 'mcp_output']);
        expect(payload.builtin.prompt_injection_per_surface).toEqual({ mcp_output: { action: 'block' } });
        expect(payload.builtin.jailbreak_surfaces).toEqual(['chat_input']);
    });
});

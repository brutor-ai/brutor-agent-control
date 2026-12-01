/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The argument-policy form, given a surface it does not offer a choice of
 * and the routes it saves through (`fixedSurface`, `save`,
 * `defaultGroupIds`): a page that owns a surface of its own reuses the one
 * editor, with the same checks, and its policy reaches its own routes.
 *
 * Without the props the form is the console's own: the body goes to the
 * Community routes, exactly as before (the rest of the form's tests,
 * `ArgumentPolicyForm.test.tsx`, hold that, unchanged).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const gatewayClient = {
    fetchGroupHierarchyTree: vi.fn(),
    fetchServers: vi.fn(),
    listAgentSkills: vi.fn(),
};
const gateway = {
    gatewayClient,
    createArgumentPolicy: vi.fn(),
    updateArgumentPolicy: vi.fn(),
    setArgumentPolicyGroups: vi.fn(),
};
const toast = { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() };

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));
vi.mock('../../common/HierarchicalGroupSelector', () => ({
    default: ({ selectedGroupIds, onSelectionChange }: { selectedGroupIds: string[]; onSelectionChange: (ids: string[]) => void }) => (
        <button type="button" onClick={() => onSelectionChange([...selectedGroupIds, 'g-new'])}>
            pick group ({selectedGroupIds.join(',')})
        </button>
    ),
}));

import ArgumentPolicyForm, { type ArgumentPolicySave, type EditableArgumentPolicy } from '../ArgumentPolicyForm';

/** A surface of a page's own, not one the console offers a choice of. */
const OWN = { value: 'own_surface', label: 'Own tool input', help: 'Checked before the own tool runs.' };
const SEVERITIES = {
    llm_output_tool_calls: ['deny', 'warn'],
    mcp_input: ['deny', 'approval_required', 'warn'],
    skill_input: ['deny', 'approval_required', 'warn'],
    own_surface: ['deny', 'approval_required', 'warn'],
} as const;
const CREATE_SURFACES = ['llm_output_tool_calls', 'mcp_input', 'skill_input'];

const STORED: EditableArgumentPolicy = {
    id: 'ap-own',
    tenant_id: 't-1',
    name: 'letters-only',
    description: null,
    surface: 'own_surface',
    target: 'write_file',
    argument_key: 'path',
    analyzer: 'path',
    analyzer_config: null,
    rules: [{ allow_only_if: 'inside_root', values: ['/letters/'] }],
    enabled: true,
    severity: 'deny',
    revision: 1,
    group_ids: ['grp-a'],
};

const onClose = vi.fn();
let save: { create: ReturnType<typeof vi.fn>; update: ReturnType<typeof vi.fn> };

const own = (extra: Partial<React.ComponentProps<typeof ArgumentPolicyForm>> = {}) =>
    render(
        <ArgumentPolicyForm
            policy={null}
            onClose={onClose}
            severitiesBySurface={SEVERITIES}
            createSurfaces={CREATE_SURFACES}
            fixedSurface={OWN}
            save={save as unknown as ArgumentPolicySave}
            {...extra}
        />,
    );

const fill = () => {
    fireEvent.change(screen.getByPlaceholderText('e.g. pg-readonly-analytics'), { target: { value: 'letters-only' } });
    fireEvent.change(screen.getByPlaceholderText('e.g. sql, url, command'), { target: { value: 'path' } });
    fireEvent.change(screen.getByPlaceholderText('postgres_query (or *)'), { target: { value: 'write_file' } });
};

beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    gatewayClient.fetchGroupHierarchyTree.mockResolvedValue({ tree: [{ id: 'grp-a', name: 'Loans' }] });
    gatewayClient.fetchServers.mockResolvedValue([]);
    gatewayClient.listAgentSkills.mockResolvedValue({ skills: {} });
    save = { create: vi.fn().mockResolvedValue({}), update: vi.fn().mockResolvedValue({}) };
});

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('a fixed surface', () => {
    it('is shown with its own words and offers no other surface', () => {
        own();
        expect(screen.queryByTestId('argument-policy-surface')).toBeNull();
        expect(screen.getByTestId('argument-policy-fixed-surface')).toHaveTextContent('Own tool input');
        expect(screen.getByTestId('argument-policy-fixed-surface')).toHaveTextContent('Checked before the own tool runs.');
    });

    it('offers the severities the list answered for it, approval included', () => {
        own();
        const severity = screen.getAllByText('Severity')[0].closest('label')?.parentElement?.querySelector('select');
        const offered = [...(severity?.querySelectorAll('option') ?? [])].map((o) => o.value);
        expect(offered).toEqual(['deny', 'approval_required', 'warn']);
    });
});

describe('the routes a page saves through', () => {
    it('create the policy on the fixed surface, with the default groups, through the page and not the console', async () => {
        own({ defaultGroupIds: ['grp-a'] });
        fill();
        fireEvent.click(screen.getByRole('button', { name: 'Create Policy' }));
        await waitFor(() => expect(save.create).toHaveBeenCalledTimes(1));
        const [body, groups] = save.create.mock.calls[0] as [Record<string, unknown>, string[]];
        expect(body).toMatchObject({ name: 'letters-only', surface: 'own_surface', target: 'write_file', argument_key: 'path' });
        expect(body).not.toHaveProperty('group_ids');
        expect(groups).toEqual(['grp-a']);
        expect(gateway.createArgumentPolicy).not.toHaveBeenCalled();
        await waitFor(() => expect(onClose).toHaveBeenCalledWith(true));
    });

    it('update the policy with its groups in one call when the page has no separate group route', async () => {
        own({ policy: STORED });
        fireEvent.click(screen.getByRole('button', { name: 'Access Control' }));
        fireEvent.click(await screen.findByRole('button', { name: /pick group/ }));
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        await waitFor(() => expect(save.update).toHaveBeenCalledTimes(1));
        const [id, body, groups] = save.update.mock.calls[0] as [string, Record<string, unknown>, string[]];
        expect(id).toBe('ap-own');
        expect(body).toMatchObject({ surface: 'own_surface', rules: [expect.objectContaining({ allow_only_if: 'inside_root', values: ['/letters/'] })] });
        expect(groups).toEqual(['grp-a', 'g-new']);
        expect(gateway.updateArgumentPolicy).not.toHaveBeenCalled();
        expect(gateway.setArgumentPolicyGroups).not.toHaveBeenCalled();
    });

    it('set the groups through the page when it has a route for them', async () => {
        const setGroups = vi.fn().mockResolvedValue({});
        save.update.mockResolvedValue({ revision: 2 });
        own({ policy: STORED, save: { ...(save as unknown as ArgumentPolicySave), setGroups } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        // The groups' change is made against the revision the update left.
        await waitFor(() => expect(setGroups).toHaveBeenCalledWith('ap-own', ['grp-a'], 2));
        expect(save.update).toHaveBeenCalledTimes(1);
        expect(save.update.mock.calls[0][1]).toMatchObject({ revision: 1 });
    });

    it('refuse to set the groups when the update states no revision', async () => {
        const setGroups = vi.fn().mockResolvedValue({});
        own({ policy: STORED, save: { ...(save as unknown as ArgumentPolicySave), setGroups } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        expect(await screen.findAllByText(/did not state its revision/)).not.toHaveLength(0);
        expect(setGroups).not.toHaveBeenCalled();
        expect(onClose).not.toHaveBeenCalledWith(true);
    });

    it('show the page refusal and stay open', async () => {
        save.create.mockRejectedValue(new Error('An argument policy named letters-only already exists'));
        own();
        fill();
        fireEvent.click(screen.getByRole('button', { name: 'Create Policy' }));
        expect(await screen.findAllByText(/already exists/)).not.toHaveLength(0);
        expect(onClose).not.toHaveBeenCalledWith(true);
    });
});

describe('without the props', () => {
    it('saves through the console routes, as it always did', async () => {
        render(<ArgumentPolicyForm policy={null} onClose={onClose} severitiesBySurface={SEVERITIES} createSurfaces={CREATE_SURFACES} />);
        expect(screen.getByTestId('argument-policy-surface')).toBeInTheDocument();
        fill();
        fireEvent.click(screen.getByRole('button', { name: 'Create Policy' }));
        await waitFor(() => expect(gateway.createArgumentPolicy).toHaveBeenCalledTimes(1));
        expect(gateway.createArgumentPolicy.mock.calls[0][0]).toMatchObject({ surface: 'llm_output_tool_calls', group_ids: [] });
    });
});

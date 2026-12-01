/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * DataScopePanel — run data scope and record reach.
 *
 * Pinned:
 *   - the stored config renders (mode, keys, rules, unscoped tools);
 *   - an MCP rule names one server's tool: picked server, then tool, with no
 *     "any server" and no pattern; a stored name without its server says the
 *     gateway refuses that tool on every server;
 *   - save PUTs the edited config and shows the API's warnings verbatim;
 *   - a 422 shows the control plane's `detail`, not a generic failure;
 *   - the activity table highlights verdicts `enforce` would refuse;
 *   - a reach preview shows over-limit groups and p95/p99 next to the limit;
 *   - a reach rule is created from the form, grouped by a scope key.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';

const mockFetch = vi.fn();
const mockUpdate = vi.fn();
const mockActivity = vi.fn();
const mockRules = vi.fn();
const mockCreateRule = vi.fn();
const mockUpdateRule = vi.fn();
const mockDeleteRule = vi.fn();
const mockPreview = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchDataScope: mockFetch,
        updateDataScope: mockUpdate,
        fetchDataScopeActivity: mockActivity,
        fetchReachRules: mockRules,
        createReachRule: mockCreateRule,
        updateReachRule: mockUpdateRule,
        deleteReachRule: mockDeleteRule,
        previewReachRule: mockPreview,
    }),
}));

import DataScopePanel from '../DataScopePanel';
import type { DataScopeConfig, ReachRule } from '../../../lib/aiSystemTypes';

function config(overrides: Partial<DataScopeConfig> = {}): DataScopeConfig {
    return {
        ai_system_id: 'sys-1',
        configured: true,
        mode: 'audit',
        on_unbound: 'deny',
        keys: [{ key: 'customer_id', source: 'declared' }],
        rules: [{ tool: 'mcp-crm/get_customer', argument: 'id', key: 'customer_id' }],
        unscoped_tools: ['mcp-crm/search_docs'],
        mcp_tool_servers: [
            {
                server_id: 'mcp-billing',
                server_name: 'billing',
                system: false,
                tools: [{ name: 'get_customer', description: 'A billing customer' }],
            },
            {
                server_id: 'mcp-crm',
                server_name: 'crm',
                system: false,
                tools: [
                    { name: 'get_customer', description: 'A CRM customer' },
                    { name: 'search_docs', description: '' },
                ],
            },
        ],
        version: 3,
        updated_at: '2026-11-07T10:00:00Z',
        updated_by: 'admin',
        warnings: [],
        ...overrides,
    };
}

/**
 * Wait for the stored config to arrive. The status line exists while the
 * request is in flight too ("Loading the data scope…"), so waiting for it
 * races the load; the mode select renders only once the config is known.
 */
function loaded(): Promise<HTMLElement> {
    return screen.findByTestId('data-scope-mode');
}

function rule(overrides: Partial<ReachRule> = {}): ReachRule {
    return {
        id: 'rrl-1',
        ai_system_id: 'sys-1',
        scope_key: 'customer_id',
        group_by: 'subject',
        window_hours: 24,
        max_distinct: 50,
        severity: 'high',
        enabled: true,
        ...overrides,
    };
}

describe('DataScopePanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockFetch.mockResolvedValue(config());
        mockActivity.mockResolvedValue({
            ai_system_id: 'sys-1',
            days: 7,
            rows: [
                { tool: 'mcp-crm/get_customer', verdict: 'in_scope', count: 120 },
                { tool: 'mcp-crm/get_customer', verdict: 'out_of_scope', count: 4 },
                { tool: 'mcp-crm/search_docs', verdict: 'unscoped_tool', count: 30 },
            ],
        });
        mockRules.mockResolvedValue({ rules: [] });
    });

    it('renders the stored config', async () => {
        render(<DataScopePanel aiSystemId="sys-1" />);
        expect(await loaded()).toHaveValue('audit');
        expect(screen.getByTestId('data-scope-status')).toHaveTextContent('Version 3');
        expect(screen.getByTestId('data-scope-on-unbound')).toHaveValue('deny');
        expect(screen.getByTestId('data-scope-key-name')).toHaveValue('customer_id');
        expect(screen.getByTestId('data-scope-key-source')).toHaveValue('declared');
        expect(screen.getAllByTestId('data-scope-rule-row')).toHaveLength(1);
        expect(screen.getByLabelText('Rule 1 kind')).toHaveValue('mcp');
        expect(screen.getByLabelText('Rule 1 MCP server')).toHaveValue('mcp-crm');
        expect(screen.getByLabelText('Rule 1 Tool')).toHaveValue('get_customer');
        expect(screen.getAllByTestId('data-scope-unscoped-row')).toHaveLength(1);
        expect(screen.getByLabelText('Unscoped tool 1 MCP server')).toHaveValue('mcp-crm');
        expect(screen.getByLabelText('Unscoped tool 1 Tool')).toHaveValue('search_docs');
        expect(screen.queryByTestId('data-scope-unqualified')).toBeNull();
        expect(mockActivity).toHaveBeenCalledWith('sys-1', 7);
    });

    it('says plainly when nothing is configured', async () => {
        mockFetch.mockResolvedValue(
            config({ configured: false, mode: 'off', keys: [], rules: [], unscoped_tools: [], version: 0 }),
        );
        render(<DataScopePanel aiSystemId="sys-1" />);
        await loaded();
        expect(screen.getByTestId('data-scope-status')).toHaveTextContent('Not configured');
        // A reach limit counts a key, so none can be added before one exists.
        expect(screen.getByTestId('reach-add')).toBeDisabled();
    });

    it('highlights the calls enforce would refuse', async () => {
        render(<DataScopePanel aiSystemId="sys-1" />);
        const row = await screen.findByTestId('data-scope-activity-mcp-crm/get_customer');
        expect(within(row).getByTestId('data-scope-violation')).toHaveTextContent('4');
        expect(within(screen.getByTestId('data-scope-activity-mcp-crm/search_docs')).queryByTestId('data-scope-violation')).toBeNull();
    });

    it('saves the edited config and shows the warnings verbatim', async () => {
        mockUpdate.mockResolvedValue(
            config({ mode: 'enforce', version: 4, warnings: ['1 reach rule(s) count a key this config no longer has.'] }),
        );
        render(<DataScopePanel aiSystemId="sys-1" />);
        await loaded();
        fireEvent.change(screen.getByTestId('data-scope-mode'), { target: { value: 'enforce' } });
        // The same tool name on another server is another rule.
        fireEvent.click(screen.getByTestId('data-scope-add-rule'));
        fireEvent.change(screen.getByLabelText('Rule 2 MCP server'), { target: { value: 'mcp-billing' } });
        fireEvent.change(screen.getByLabelText('Rule 2 Tool'), { target: { value: 'get_customer' } });
        fireEvent.change(screen.getByLabelText('Rule 2 argument'), { target: { value: 'customer' } });
        // A skill is named by prefix.
        fireEvent.click(screen.getByTestId('data-scope-add-rule'));
        fireEvent.change(screen.getByLabelText('Rule 3 kind'), { target: { value: 'skill' } });
        fireEvent.change(screen.getByLabelText('Rule 3 name'), { target: { value: 'report' } });
        fireEvent.change(screen.getByLabelText('Rule 3 argument'), { target: { value: 'customer_id' } });
        // A tool the server does not report yet, by its exact name.
        fireEvent.click(screen.getByTestId('data-scope-add-unscoped'));
        fireEvent.change(screen.getByLabelText('Unscoped tool 2 MCP server'), { target: { value: 'mcp-crm' } });
        fireEvent.change(screen.getByLabelText('Unscoped tool 2 Tool'), { target: { value: '__pattern__' } });
        fireEvent.change(screen.getByLabelText('Unscoped tool 2 Tool name'), { target: { value: ' get_weather ' } });
        fireEvent.click(screen.getByTestId('data-scope-save'));

        await waitFor(() =>
            expect(mockUpdate).toHaveBeenCalledWith('sys-1', {
                mode: 'enforce',
                on_unbound: 'deny',
                keys: [{ key: 'customer_id', source: 'declared' }],
                rules: [
                    { tool: 'mcp-crm/get_customer', argument: 'id', key: 'customer_id' },
                    { tool: 'mcp-billing/get_customer', argument: 'customer', key: 'customer_id' },
                    { tool: 'skill:report', argument: 'customer_id', key: 'customer_id' },
                ],
                unscoped_tools: ['mcp-crm/search_docs', 'mcp-crm/get_weather'],
            }),
        );
        expect(await screen.findByTestId('data-scope-warning')).toHaveTextContent(
            '1 reach rule(s) count a key this config no longer has.',
        );
        expect(screen.getByTestId('data-scope-status')).toHaveTextContent('Version 4');
    });

    it('names one server and one tool: no any-server, no every-tool, no pattern', async () => {
        render(<DataScopePanel aiSystemId="sys-1" />);
        await loaded();
        const servers = within(screen.getByLabelText('Rule 1 MCP server')).getAllByRole('option');
        expect(servers.map((o) => o.getAttribute('value'))).toEqual(['', 'mcp-billing', 'mcp-crm']);
        const tools = within(screen.getByLabelText('Rule 1 Tool')).getAllByRole('option');
        expect(tools.map((o) => o.getAttribute('value'))).toEqual(['', 'get_customer', 'search_docs', '__pattern__']);
        expect(screen.queryByText(/Any server/)).toBeNull();
        expect(screen.queryByText(/Every tool/)).toBeNull();
        // A server picked without its tool is no name yet.
        fireEvent.click(screen.getByTestId('data-scope-add-rule'));
        fireEvent.change(screen.getByLabelText('Rule 2 MCP server'), { target: { value: 'mcp-billing' } });
        fireEvent.click(screen.getByTestId('data-scope-save'));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
        const sent = mockUpdate.mock.calls[0][1] as { rules: { tool: string }[] };
        expect(sent.rules[1].tool).toBe('');
    });

    it('says what the gateway does with a stored name without its server', async () => {
        const warning =
            'Rule 1 names no MCP server: the gateway refuses every call of that tool, on every server, until the rule names its server.';
        mockFetch.mockResolvedValue(
            config({ rules: [{ tool: 'get_customer', argument: 'id', key: 'customer_id' }], warnings: [warning] }),
        );
        render(<DataScopePanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('data-scope-unqualified')).toHaveTextContent(
            'refuses every call of this tool, on every server',
        );
        expect(screen.getByLabelText('Rule 1 MCP server')).toHaveValue('');
        expect(screen.getByTestId('data-scope-warning')).toHaveTextContent(warning);
        // Picking the server and the tool names it.
        fireEvent.change(screen.getByLabelText('Rule 1 MCP server'), { target: { value: 'mcp-crm' } });
        fireEvent.change(screen.getByLabelText('Rule 1 Tool'), { target: { value: 'get_customer' } });
        expect(screen.queryByTestId('data-scope-unqualified')).toBeNull();
    });

    it("shows the control plane's 422 detail on an invalid config", async () => {
        mockUpdate.mockRejectedValue(
            Object.assign(new Error("rule 1: key 'account_id' is not a configured key"), { status: 422 }),
        );
        render(<DataScopePanel aiSystemId="sys-1" />);
        await loaded();
        fireEvent.click(screen.getByTestId('data-scope-save'));
        expect(await screen.findByTestId('data-scope-save-error')).toHaveTextContent(
            "rule 1: key 'account_id' is not a configured key",
        );
        expect(screen.queryByTestId('data-scope-saved')).not.toBeInTheDocument();
    });

    it('previews a draft reach limit against the last 30 days', async () => {
        mockPreview.mockResolvedValue({
            days: 30,
            groups_seen: 12,
            groups_over_limit: 2,
            top: [
                { group: 'user-7', max_distinct_records: 180 },
                { group: 'user-2', max_distinct_records: 40 },
            ],
            p95: 95,
            p99: 170,
            partial: false,
        });
        render(<DataScopePanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('reach-add'));
        fireEvent.change(screen.getByTestId('reach-max'), { target: { value: '100' } });
        fireEvent.click(screen.getByTestId('reach-preview'));

        const result = await screen.findByTestId('reach-preview-result');
        expect(mockPreview).toHaveBeenCalledWith('sys-1', {
            scope_key: 'customer_id',
            group_by: 'subject',
            window_hours: 24,
            max_distinct: 100,
            severity: 'high',
            enabled: true,
        });
        expect(within(result).getByTestId('reach-over-limit')).toHaveTextContent('2');
        expect(result).toHaveTextContent('of 12 groups');
        expect(within(result).getByTestId('reach-percentiles')).toHaveTextContent('p95 95 · p99 170 · limit 100');
        expect(within(result).getByTestId('reach-top')).toHaveTextContent('user-7');
        expect(within(result).queryByTestId('reach-partial')).toBeNull();
    });

    it('creates a reach rule grouped by a scope key', async () => {
        mockCreateRule.mockResolvedValue(rule({ group_by: 'scope:customer_id' }));
        render(<DataScopePanel aiSystemId="sys-1" />);
        fireEvent.click(await screen.findByTestId('reach-add'));
        fireEvent.change(screen.getByTestId('reach-group-by'), { target: { value: 'scope:customer_id' } });
        fireEvent.change(screen.getByTestId('reach-window'), { target: { value: '48' } });
        fireEvent.change(screen.getByTestId('reach-max'), { target: { value: '20' } });
        fireEvent.change(screen.getByTestId('reach-severity'), { target: { value: 'critical' } });
        mockRules.mockResolvedValue({ rules: [rule({ id: 'rrl-9', group_by: 'scope:customer_id' })] });
        fireEvent.click(screen.getByTestId('reach-create'));

        await waitFor(() =>
            expect(mockCreateRule).toHaveBeenCalledWith('sys-1', {
                scope_key: 'customer_id',
                group_by: 'scope:customer_id',
                window_hours: 48,
                max_distinct: 20,
                severity: 'critical',
                enabled: true,
            }),
        );
        expect(await screen.findByTestId('reach-rule-rrl-9')).toHaveTextContent('Per customer_id');
        expect(screen.queryByTestId('reach-form')).not.toBeInTheDocument();
    });

    it('toggles and deletes an existing reach rule', async () => {
        mockRules.mockResolvedValue({ rules: [rule()] });
        mockUpdateRule.mockResolvedValue(rule({ enabled: false }));
        mockDeleteRule.mockResolvedValue(undefined);
        render(<DataScopePanel aiSystemId="sys-1" />);
        const row = await screen.findByTestId('reach-rule-rrl-1');
        fireEvent.click(within(row).getByTestId('reach-rule-enabled'));
        await waitFor(() => expect(mockUpdateRule).toHaveBeenCalledWith('sys-1', 'rrl-1', { enabled: false }));
        // The row's buttons stay disabled until the change has landed; a
        // click before that is dropped.
        await waitFor(() => expect(within(screen.getByTestId('reach-rule-rrl-1')).getByTestId('reach-rule-delete')).toBeEnabled());
        fireEvent.click(within(screen.getByTestId('reach-rule-rrl-1')).getByTestId('reach-rule-delete'));
        await waitFor(() => expect(mockDeleteRule).toHaveBeenCalledWith('sys-1', 'rrl-1'));
    });

    it('surfaces a load failure instead of an empty panel', async () => {
        mockFetch.mockRejectedValue(new Error('control plane unreachable'));
        render(<DataScopePanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('data-scope-error')).toHaveTextContent('control plane unreachable');
        // A failed load knows nothing: it never says "Not configured", and
        // offers no form to save over a config it could not read.
        const status = screen.getByTestId('data-scope-status');
        expect(status).toHaveTextContent('Unknown — the data scope could not be loaded.');
        expect(status).not.toHaveTextContent('Not configured');
        expect(screen.queryByTestId('data-scope-mode')).toBeNull();
        expect(screen.queryByTestId('data-scope-save')).toBeNull();
        expect(screen.queryByTestId('reach-add')).toBeNull();
        expect(screen.queryByTestId('reach-empty')).toBeNull();
    });

    it('says it is loading while the data scope is in flight, never "Not configured"', async () => {
        let answer: (c: DataScopeConfig) => void = () => {};
        mockFetch.mockReturnValue(new Promise<DataScopeConfig>((resolve) => (answer = resolve)));
        render(<DataScopePanel aiSystemId="sys-1" />);
        const status = screen.getByTestId('data-scope-status');
        expect(status).toHaveTextContent('Loading the data scope…');
        expect(status).not.toHaveTextContent('Not configured');
        // Nothing to edit or save before the stored config is known: a save
        // now would write an empty config over the stored one.
        expect(screen.queryByTestId('data-scope-mode')).toBeNull();
        expect(screen.queryByTestId('data-scope-save')).toBeNull();
        // Nor a reach-limit claim ("No reach limit") before the rules arrive.
        expect(screen.queryByTestId('reach-empty')).toBeNull();
        expect(screen.queryByTestId('reach-add')).toBeNull();

        answer(config());
        expect(await screen.findByTestId('data-scope-mode')).toHaveValue('audit');
        expect(screen.getByTestId('data-scope-status')).toHaveTextContent('Version 3');
    });
});

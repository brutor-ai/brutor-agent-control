/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Test for Governance → Agent Policies (grants surface).
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import AgentPoliciesTab from '../components/governance/AgentPoliciesTab';

const _toast = { showToast: vi.fn(), success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() };
vi.mock('../components/common/Toast', () => ({ useToast: () => _toast }));

const mockList = vi.fn();
const mockGrants = vi.fn();
const mockAddGrant = vi.fn();
const mockDelGrant = vi.fn();
const mockUpdate = vi.fn();

const _client = {
    listAgentIdentities: mockList,
    listAgentGrants: mockGrants,
    addAgentGrant: mockAddGrant,
    deleteAgentGrant: mockDelGrant,
    updateAgentIdentity: mockUpdate,
};
vi.mock('../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: _client }) }));

function agent(over = {}) {
    return {
        id: 'agent-1', tenant_id: 't', name: 'billing-bot', source: 'manual',
        enabled: true, status: 'active', default_deny: true, enforcement_mode: 'enforce', ...over,
    };
}

beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue({ agents: [agent()], total: 1 });
    mockGrants.mockResolvedValue({ grants: [], total: 0, grant_action_types: ['llm_call', 'mcp_tool', 'a2a_call', 'skill_exec'] });
    mockAddGrant.mockResolvedValue({ id: 'g-1' });
});

describe('AgentPoliciesTab', () => {
    it('lists agents, auto-selects the first, and loads its grants', async () => {
        render(<AgentPoliciesTab />);
        await waitFor(() => expect(screen.getByText('How agent policies work')).toBeInTheDocument());
        await waitFor(() => expect(screen.getAllByText('billing-bot').length).toBeGreaterThan(0));
        // First agent auto-selected → grants fetched for it.
        await waitFor(() => expect(mockGrants).toHaveBeenCalledWith('agent-1'));
    });

    it('adds a grant to the selected agent', async () => {
        render(<AgentPoliciesTab />);
        await waitFor(() => expect(mockGrants).toHaveBeenCalledWith('agent-1'));
        await waitFor(() => expect(screen.getByTestId('grant-add')).toBeEnabled());
        fireEvent.click(screen.getByText('Add grant'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith(
            'agent-1', expect.objectContaining({ action_type: 'llm_call', effect: 'allow' }),
        ));
    });

    it('shows the empty-grants default-deny hint', async () => {
        render(<AgentPoliciesTab />);
        await waitFor(() => expect(mockGrants).toHaveBeenCalledWith('agent-1'));
        await waitFor(() =>
            expect(screen.getByText(/this agent can do nothing/i)).toBeInTheDocument(),
        );
    });
});

describe('AgentPoliciesTab grant action types', () => {
    it('offers the action types the Control Plane answers, in its order, and adds a grant with the one chosen', async () => {
        mockGrants.mockResolvedValue({ grants: [], total: 0, grant_action_types: ['mcp_tool', 'llm_call'] });
        mockAddGrant.mockResolvedValue({});
        render(<AgentPoliciesTab />);
        const select = await screen.findByTestId('grant-action-type');
        await waitFor(() => expect(within(select).getAllByRole('option').map((o) => o.textContent)).toEqual(['mcp_tool', 'llm_call']));
        expect((select as HTMLSelectElement).value).toBe('mcp_tool');
        fireEvent.change(select, { target: { value: 'llm_call' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', { action_type: 'llm_call', target: '*', effect: 'allow' }));
    });

    it('adds no grant when the Control Plane did not say which action types it takes', async () => {
        mockGrants.mockResolvedValue({ grants: [], total: 0 });
        render(<AgentPoliciesTab />);
        expect(await screen.findByTestId('grant-action-types-unknown')).toBeInTheDocument();
        expect(screen.getByTestId('grant-add')).toBeDisabled();
    });
});

describe('AgentPoliciesTab grant constraints', () => {
    const KEYS = {
        llm_call: ['max_delegation_depth', 'rate', 'time_window'],
        mcp_tool: ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'],
        skill_exec: ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'],
        a2a_call: ['deny_tool_risk', 'max_delegation_depth', 'rate', 'time_window'],
    };
    const answer = (over: object = {}) => ({
        grants: [],
        total: 0,
        grant_action_types: ['llm_call', 'mcp_tool', 'a2a_call', 'skill_exec'],
        grant_constraint_keys: KEYS,
        risk_classes: ['destructive', 'idempotent', 'open_world', 'read_only'],
        mcp_tool_servers: [{ server_id: 'mcp-crm', server_name: 'CRM', system: false, tools: [{ name: 'lookup', description: '' }] }],
        ...over,
    });

    async function openConstraints(type: string) {
        render(<AgentPoliciesTab />);
        const select = await screen.findByTestId('grant-action-type');
        await waitFor(() => expect(within(select).getAllByRole('option').length).toBe(4));
        fireEvent.change(select, { target: { value: type } });
        fireEvent.click(screen.getByTestId('grant-constraints-toggle'));
    }

    it('offers the risk classes on a skill grant, with what a target of no declared risk meets', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('skill_exec');
        const risk = screen.getByTestId('grant-constraint-deny_tool_risk');
        expect(within(risk).getAllByRole('checkbox')).toHaveLength(4);
        // A skill declares no risk classes: such a grant refuses every call it covers.
        expect(risk).toHaveTextContent('Skills declare no risk classes, so their risk is not known');
        expect(risk).toHaveTextContent('refuses every skill call this grant covers');
    });

    it('offers the risk classes on an A2A grant too', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('a2a_call');
        expect(screen.getByTestId('grant-constraint-deny_tool_risk')).toHaveTextContent(
            "An agent card's skills declare no risk classes, so their risk is not known",
        );
    });

    it('says how an MCP tool\'s risk is known on an MCP grant', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('mcp_tool');
        const risk = screen.getByTestId('grant-constraint-deny_tool_risk');
        expect(risk).toHaveTextContent('a tool without annotations counts as destructive and open world');
        expect(risk).toHaveTextContent('a tool the gateway has no definition of is refused');
    });

    it('offers no constraint the Control Plane does not list for the action type', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('llm_call');
        expect(screen.queryByTestId('grant-constraint-deny_tool_risk')).toBeNull();
        expect(screen.getByTestId('grant-constraint-rate')).toBeInTheDocument();
        expect(screen.getByTestId('grant-constraint-time_window')).toBeInTheDocument();
        expect(screen.getByTestId('grant-constraint-max_delegation_depth')).toBeInTheDocument();
    });

    it('offers none when the Control Plane did not say which a grant takes', async () => {
        mockGrants.mockResolvedValue(answer({ grant_constraint_keys: undefined, risk_classes: undefined }));
        render(<AgentPoliciesTab />);
        await screen.findByTestId('grant-action-type');
        await waitFor(() => expect(screen.getByTestId('grant-add')).toBeEnabled());
        expect(screen.queryByTestId('grant-constraints-toggle')).toBeNull();
        expect(screen.getByTestId('grant-constraints-unknown')).toBeInTheDocument();
    });

    it('adds a skill grant with the constraints entered', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('skill_exec');
        const risk = screen.getByTestId('grant-constraint-deny_tool_risk');
        fireEvent.click(within(risk).getByLabelText('Destructive'));
        fireEvent.click(within(risk).getByLabelText('Open world'));
        fireEvent.change(screen.getByLabelText('Most calls'), { target: { value: '50' } });
        fireEvent.change(screen.getByLabelText('Per'), { target: { value: 'day' } });
        fireEvent.click(screen.getByLabelText('Mon'));
        fireEvent.click(screen.getByLabelText('Tue'));
        fireEvent.change(screen.getByLabelText('From'), { target: { value: '09:00' } });
        fireEvent.change(screen.getByLabelText('Until'), { target: { value: '17:00' } });
        fireEvent.change(screen.getByLabelText('Deepest delegation'), { target: { value: '1' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() =>
            expect(mockAddGrant).toHaveBeenCalledWith('agent-1', {
                action_type: 'skill_exec',
                target: '*',
                effect: 'allow',
                constraints: {
                    deny_tool_risk: ['destructive', 'open_world'],
                    rate: { max: 50, window: 'day' },
                    time_window: { days: [1, 2], start: '09:00', end: '17:00' },
                    max_delegation_depth: 1,
                },
            }),
        );
    });

    it('drops a constraint the new action type does not take', async () => {
        mockGrants.mockResolvedValue(answer());
        await openConstraints('mcp_tool');
        fireEvent.click(within(screen.getByTestId('grant-constraint-deny_tool_risk')).getByLabelText('Destructive'));
        fireEvent.change(screen.getByTestId('grant-action-type'), { target: { value: 'llm_call' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', { action_type: 'llm_call', target: '*', effect: 'allow' }));
    });

    it('shows each refused constraint beside its field', async () => {
        mockGrants.mockResolvedValue(answer());
        mockAddGrant.mockRejectedValue(
            Object.assign(new Error('422'), {
                details: {
                    detail: {
                        code: 'grant_constraints_invalid',
                        message: "The grant's constraints cannot be saved",
                        problems: [{ key: 'rate.max', problem: 'must be a whole number from 1 to 1000000000' }],
                    },
                },
            }),
        );
        await openConstraints('mcp_tool');
        fireEvent.change(screen.getByTestId('mcp-target-server'), { target: { value: 'mcp-crm' } });
        fireEvent.change(screen.getByLabelText('Most calls'), { target: { value: '0' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        expect(await screen.findByTestId('grant-constraint-problems-rate')).toHaveTextContent('max must be a whole number from 1 to 1000000000');
    });

    it('says a stored grant\'s constraints in words', async () => {
        mockGrants.mockResolvedValue(
            answer({
                grants: [
                    {
                        id: 'g1', agent_id: 'agent-1', action_type: 'skill_exec', target: 'report_*', effect: 'allow', enabled: true,
                        constraints: { deny_tool_risk: ['destructive'], rate: { max: 10 } },
                    },
                ],
                total: 1,
            }),
        );
        render(<AgentPoliciesTab />);
        const stored = await screen.findByTestId('grant-constraints-g1');
        expect(stored).toHaveTextContent('Refuses targets that are destructive, and targets whose risk is not known');
        expect(stored).toHaveTextContent('At most 10 calls an hour');
        expect(stored).not.toHaveTextContent('{');
    });
});

describe('AgentPoliciesTab: an MCP grant names its server', () => {
    // Two servers offer a tool of the same name: a grant names one of them.
    const SERVERS = [
        { server_id: 'mcp-billing', server_name: 'Billing', system: false, tools: [
            { name: 'delete_record', description: 'Delete a billing record' }, { name: 'read_record', description: '' },
        ] },
        { server_id: 'mcp-crm', server_name: 'CRM', system: false, tools: [{ name: 'delete_record', description: '' }] },
        { server_id: 'system-agent-skill-server-default', server_name: 'Agent Skills', system: true, tools: [
            { name: 'skills__list', description: 'List skills' },
        ] },
    ];
    const answer = (extra: Record<string, unknown> = {}) => ({
        grants: [], total: 0, grant_action_types: ['mcp_tool', 'skill_exec'], mcp_tool_servers: SERVERS, ...extra,
    });
    const options = (el: HTMLElement) => Array.from(el.querySelectorAll('option')).map((o) => o.getAttribute('value'));

    beforeEach(() => {
        mockList.mockResolvedValue({ agents: [agent()], total: 1 });
        mockAddGrant.mockReset();
        mockAddGrant.mockResolvedValue({});
    });

    it('offers the servers first, then the chosen server\'s own tools', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        const server = await screen.findByTestId('mcp-target-server');
        expect(options(server)).toEqual(['', 'mcp-billing', 'mcp-crm', 'system-agent-skill-server-default', '*']);
        expect(server.querySelector('option[value="system-agent-skill-server-default"]')?.textContent).toBe('Agent Skills (system)');
        expect(screen.queryByTestId('mcp-target-tool')).toBeNull();
        fireEvent.change(server, { target: { value: 'mcp-crm' } });
        expect(options(screen.getByTestId('mcp-target-tool'))).toEqual(['*', 'delete_record', '__pattern__']);
        fireEvent.change(server, { target: { value: 'mcp-billing' } });
        expect(options(screen.getByTestId('mcp-target-tool'))).toEqual(['*', 'delete_record', 'read_record', '__pattern__']);
        expect(screen.getByTestId('grant-mcp-target-note')).toHaveTextContent('a tool of the same name on another server is not');
    });

    it('cannot add an MCP grant before a server is chosen: never a bare tool name', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        await screen.findByTestId('mcp-target-server');
        expect(screen.getByTestId('grant-add')).toBeDisabled();
        expect(screen.queryByPlaceholderText('target (glob, * = any)')).toBeNull();
    });

    it('adds a grant on one server\'s tool, named by the server', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        fireEvent.change(await screen.findByTestId('mcp-target-server'), { target: { value: 'mcp-billing' } });
        fireEvent.change(screen.getByTestId('mcp-target-tool'), { target: { value: 'delete_record' } });
        expect(screen.getByTestId('mcp-target-value')).toHaveTextContent('mcp-billing/delete_record');
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', {
            action_type: 'mcp_tool', target: 'mcp-billing/delete_record', effect: 'allow',
        }));
    });

    it('adds a grant on every tool of a server, and on a pattern of its tools', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        fireEvent.change(await screen.findByTestId('mcp-target-server'), { target: { value: 'system-agent-skill-server-default' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', {
            action_type: 'mcp_tool', target: 'system-agent-skill-server-default/*', effect: 'allow',
        }));
        // The form starts again; a pattern needs a tool part before it is a target.
        fireEvent.change(await screen.findByTestId('mcp-target-server'), { target: { value: 'mcp-billing' } });
        fireEvent.change(screen.getByTestId('mcp-target-tool'), { target: { value: '__pattern__' } });
        expect(screen.getByTestId('grant-add')).toBeDisabled();
        fireEvent.change(screen.getByTestId('mcp-target-pattern'), { target: { value: 'read_*' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenLastCalledWith('agent-1', {
            action_type: 'mcp_tool', target: 'mcp-billing/read_*', effect: 'allow',
        }));
    });

    it('says what "any server" reaches', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        const server = await screen.findByTestId('mcp-target-server');
        expect(server.querySelector('option[value="*"]')?.textContent).toContain('every server');
        fireEvent.change(server, { target: { value: '*' } });
        fireEvent.change(screen.getByTestId('mcp-target-tool'), { target: { value: '__pattern__' } });
        fireEvent.change(screen.getByTestId('mcp-target-pattern'), { target: { value: 'search__web' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', {
            action_type: 'mcp_tool', target: '*/search__web', effect: 'allow',
        }));
    });

    it('keeps a free glob for another action type', async () => {
        mockGrants.mockResolvedValue(answer());
        render(<AgentPoliciesTab />);
        // The MCP picker exists only once the grants (and their server list) settled.
        await screen.findByTestId('mcp-target-picker');
        fireEvent.change(screen.getByTestId('grant-action-type'), { target: { value: 'skill_exec' } });
        expect(screen.queryByTestId('mcp-target-picker')).toBeNull();
        fireEvent.change(screen.getByPlaceholderText('target (glob, * = any)'), { target: { value: 'report_*' } });
        fireEvent.click(screen.getByTestId('grant-add'));
        await waitFor(() => expect(mockAddGrant).toHaveBeenCalledWith('agent-1', {
            action_type: 'skill_exec', target: 'report_*', effect: 'allow',
        }));
    });

    it('adds no MCP grant when the Control Plane does not list the servers', async () => {
        mockGrants.mockResolvedValue(answer({ mcp_tool_servers: undefined }));
        render(<AgentPoliciesTab />);
        const server = await screen.findByTestId('mcp-target-server');
        expect(options(server)).toEqual(['', '*']);
        expect(screen.getByTestId('grant-mcp-target-note')).toHaveTextContent('did not list the servers');
    });
});

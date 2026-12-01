/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The client's declared-price calls: an MCP server's table in its create
 * and update, the price preview, a skill's price and an agent card's task
 * prices; the body each sends and how each answer is read.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { A2aApi } from '../a2a';
import { AgentSkillsApi } from '../agentSkills';
import { McpServersApi, SERVER_UPDATE_FIELDS } from '../mcpServers';

function client<T extends object>(proto: T, response: unknown) {
    const c = Object.create(proto) as T;
    const request = vi.fn().mockResolvedValue(response);
    (c as unknown as { request: typeof request }).request = request;
    (c as unknown as { errorReporter: () => void }).errorReporter = () => {};
    return { c, request };
}

const sent = (request: ReturnType<typeof vi.fn>, call = 0): unknown => {
    const init = request.mock.calls[call][1] as { body: string };
    return JSON.parse(init.body) as unknown;
};

const TABLE = { currency: 'USD', default_per_call: 0.1, tools: { screen_entity: { per_call: 0.4 } } };

describe('an MCP server\'s declared prices', () => {
    beforeEach(() => vi.clearAllMocks());

    it('are a field an update sends', () => {
        expect(SERVER_UPDATE_FIELDS).toContain('tool_pricing');
    });

    it('are sent in an update as they are, and removed with null', async () => {
        const { c, request } = client(McpServersApi.prototype, { id: 'm1' });
        await c.updateServer('m1', { tool_pricing: TABLE });
        expect(sent(request)).toEqual({ tool_pricing: TABLE });
        await c.updateServer('m1', { tool_pricing: null });
        expect(sent(request, 1)).toEqual({ tool_pricing: null });
    });

    it('are left out of an update that does not name them', async () => {
        const { c, request } = client(McpServersApi.prototype, { id: 'm1' });
        await c.updateServer('m1', { name: 'n' });
        expect(sent(request)).toEqual({ name: 'n' });
    });

    it('are sent in a create', async () => {
        const { c, request } = client(McpServersApi.prototype, { id: 'm1' });
        await c.createServer({ name: 'n', base_url: 'http://x', tool_pricing: TABLE }, false);
        expect(sent(request)).toMatchObject({ name: 'n', base_url: 'http://x', tool_pricing: TABLE });
    });
});

describe('the price preview', () => {
    beforeEach(() => vi.clearAllMocks());

    it('asks for one item, with an unsaved table when one is given', async () => {
        const { c, request } = client(McpServersApi.prototype, { priced: 400000, amount: '0.4', charge_on: 'dispatch' });
        const answer = await c.resolveToolPrice('m/1', { kind: 'tool', item: 'screen_entity', table: TABLE });
        expect(request.mock.calls[0][0]).toBe('/v1/admin/mcp-servers/m%2F1/tool-pricing/resolve');
        expect((request.mock.calls[0][1] as { method: string }).method).toBe('POST');
        expect(sent(request)).toEqual({ kind: 'tool', item: 'screen_entity', table: TABLE });
        expect(answer).toEqual({ priced: true, micros: 400000, amount: '0.4', chargeOn: 'dispatch', matchedPattern: null });
    });

    it('leaves the table out to ask about the stored one, and sends null to try none', async () => {
        const { c, request } = client(McpServersApi.prototype, { unpriced: true });
        expect(await c.resolveToolPrice('m1', { kind: 'prompt', item: 'p' })).toEqual({ priced: false });
        expect(sent(request)).toEqual({ kind: 'prompt', item: 'p' });
        await c.resolveToolPrice('m1', { kind: 'prompt', item: 'p', table: null });
        expect(sent(request, 1)).toEqual({ kind: 'prompt', item: 'p', table: null });
    });

    it('names the pattern that priced a resource read', async () => {
        const { c } = client(McpServersApi.prototype, {
            priced: 50000, amount: '0.05', charge_on: 'success', matched_pattern: 'bureau://reports/{id}',
        });
        expect(await c.resolveToolPrice('m1', { kind: 'resource', item: 'bureau://reports/7' })).toEqual({
            priced: true, micros: 50000, amount: '0.05', chargeOn: 'success', matchedPattern: 'bureau://reports/{id}',
        });
    });

    it('refuses an answer it cannot read rather than pass it on', async () => {
        for (const bad of [null, {}, { priced: '400000' }, { priced: 1, charge_on: 'later' }]) {
            const { c } = client(McpServersApi.prototype, bad);
            await expect(c.resolveToolPrice('m1', { kind: 'tool', item: 't' })).rejects.toThrow(/price preview/i);
        }
    });
});

describe('a skill\'s price and a card\'s task prices', () => {
    beforeEach(() => vi.clearAllMocks());

    it('sets a skill\'s price, or removes it with null', async () => {
        const { c, request } = client(AgentSkillsApi.prototype, { skill: { id: 's1' } });
        const pricing = { currency: 'USD', per_invocation: 0.15 };
        await c.setAgentSkillPricing('s/1', pricing);
        expect(request.mock.calls[0][0]).toBe('/v1/admin/agent-skills/s%2F1');
        expect((request.mock.calls[0][1] as { method: string }).method).toBe('PATCH');
        expect(sent(request)).toEqual({ pricing });
        await c.setAgentSkillPricing('s1', null);
        expect(sent(request, 1)).toEqual({ pricing: null });
    });

    it('sets a card\'s task prices, or removes them with null', async () => {
        const { c, request } = client(A2aApi.prototype, { id: 'c1' });
        const table = { currency: 'USD', default_per_task: 0.5 };
        await c.setA2AAgentCardTaskPricing('c/1', table);
        expect(request.mock.calls[0][0]).toBe('/v1/admin/agent-cards/c%2F1');
        expect((request.mock.calls[0][1] as { method: string }).method).toBe('PATCH');
        expect(sent(request)).toEqual({ task_pricing: table });
        await c.setA2AAgentCardTaskPricing('c1', null);
        expect(sent(request, 1)).toEqual({ task_pricing: null });
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The client's standard distribution routes and the tenant's MCP Skills extension switch. */

import { describe, expect, it, vi } from 'vitest';

import { AgentSkillsApi } from '../agentSkills';
import { TenantApi } from '../tenant';

function stub<T extends object>(proto: T, response: unknown) {
    const c = Object.create(proto) as T;
    const request = vi.fn().mockResolvedValue(response);
    Object.assign(c as unknown as Record<string, unknown>, { request });
    return { c, request };
}

describe('AgentSkillsApi distribution', () => {
    it('reads the distribution state', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { skill_id: 's/1' });
        await c.getAgentSkillDistribution('s/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/agent-skills/s%2F1/distribution', { method: 'GET' });
    });

    it('switches distribution with a PUT of the switch alone', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, {});
        await c.setAgentSkillDistribution('s1', true);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/distribution', { method: 'PUT', body: '{"enabled":true}' });
        await c.setAgentSkillDistribution('s1', false);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/distribution', { method: 'PUT', body: '{"enabled":false}' });
    });

    it('decides the clearance now', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, {});
        await c.evaluateAgentSkillDistribution('s1');
        expect(request).toHaveBeenCalledWith('/v1/admin/agent-skills/s1/distribution/evaluate', { method: 'POST' });
    });
});

describe('TenantApi MCP Skills extension', () => {
    it('sends only the switch and answers it as saved', async () => {
        const { c, request } = stub(TenantApi.prototype, { id: 'default', skills_mcp_extension: true });
        await expect(c.updateSkillsMcpExtension(true)).resolves.toBe(true);
        expect(request).toHaveBeenCalledWith('/v1/admin/tenants/current', { method: 'PATCH', body: '{"skills_mcp_extension":true}' });
    });

    it('reads anything but true as off', async () => {
        const { c } = stub(TenantApi.prototype, { id: 'default' });
        await expect(c.updateSkillsMcpExtension(true)).resolves.toBe(false);
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The client's skill conformance, scan, admission, exception and policy routes, and the AI System enforcement switch. */

import { describe, expect, it, vi } from 'vitest';

import { AgentSkillsApi } from '../agentSkills';
import { ResourceGroupsApi } from '../resourceGroups';

function stub<T extends object>(proto: T, response: unknown) {
    const c = Object.create(proto) as T;
    const request = vi.fn().mockResolvedValue(response);
    Object.assign(c as unknown as Record<string, unknown>, { request });
    return { c, request };
}

describe('AgentSkillsApi admission', () => {
    it('checks zips as multipart without writing', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { conforms: true, archives: [] });
        const file = new File(['x'], 'a.zip');
        await c.checkAgentSkillUploads([file]);
        const [path, init] = request.mock.calls[0] as [string, RequestInit];
        expect(path).toBe('/v1/admin/agent-skills/conformance');
        expect(init.method).toBe('POST');
        expect((init.body as FormData).getAll('files')).toEqual([file]);
    });

    it('reads the conformance of a stored version', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, {});
        await c.getAgentSkillConformance('s/1');
        expect(request).toHaveBeenCalledWith('/v1/admin/agent-skills/s%2F1/conformance', { method: 'GET' });
    });

    it('scans every scanner, or the ones named', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { evidence: [], admission: {} });
        await c.scanAgentSkill('s1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/scans', { method: 'POST', body: '{}' });
        await c.scanAgentSkill('s1', ['cisco-skill-scanner']);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/scans', { method: 'POST', body: JSON.stringify({ scanners: ['cisco-skill-scanner'] }) });
    });

    it('lists the evidence of the current content and unwraps the decision and exceptions', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { admission: { admitted: true }, exceptions: [{ id: 'x' }], evidence: [], total: 0 });
        await c.listAgentSkillScans('s1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/scans?current=true&limit=200&offset=0', { method: 'GET' });
        expect(await c.getAgentSkillAdmission('s1')).toEqual({ admitted: true });
        expect(await c.listAgentSkillAdmissionExceptions('s1')).toEqual([{ id: 'x' }]);
    });

    it('grants and revokes an exception with the fields the Control Plane takes', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { exception: { id: 'x' } });
        const body = { scanner_id: 'cisco-skill-scanner', kind: 'findings' as const, reason: 'r', expires_at: '2026-12-01T00:00:00Z' };
        await c.grantAgentSkillAdmissionException('s1', body);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/admission/exceptions', { method: 'POST', body: JSON.stringify(body) });
        await c.revokeAgentSkillAdmissionException('s1', 'x', 'done');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/admission/exceptions/x/revoke', { method: 'POST', body: JSON.stringify({ reason: 'done' }) });
    });

    it('reads the policy and its versions, and puts the whole policy with the version it replaces', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { versions: [{ version: 2 }], version: 3 });
        expect(await c.listSkillAdmissionPolicyVersions()).toEqual([{ version: 2 }]);
        await c.getSkillAdmissionPolicy();
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-admission/policy', { method: 'GET' });
        const policy = {
            origins: {
                manual: { required_scanners: [], separation_of_duties: false, dependency_pinning: 'off' as const, commands_on_load: 'block' as const, preapproved_shells: 'report' as const },
                zip: { required_scanners: [], separation_of_duties: true, dependency_pinning: 'off' as const, commands_on_load: 'block' as const, preapproved_shells: 'report' as const },
                git: { required_scanners: [], separation_of_duties: true, dependency_pinning: 'off' as const, commands_on_load: 'block' as const, preapproved_shells: 'report' as const },
            },
            trusted_origins: ['manual' as const],
            block_severity: 'high' as const,
            max_evidence_age_days: 30,
            max_exception_days: 90, rescan_days: 7, on_bad_rescan: 'alert' as const,
        };
        await c.putSkillAdmissionPolicy({ expected_version: 2, policy });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-admission/policy', { method: 'PUT', body: JSON.stringify({ expected_version: 2, policy }) });
    });
});

describe('AgentSkillsApi scan requests, inventory and lifecycle', () => {
    it('lists the scan requests of the current content and unwraps them', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { skill_id: 's1', requests: [{ id: 'sq1', status: 'running' }], total: 1 });
        expect(await c.listAgentSkillScanRequests('s/1')).toEqual([{ id: 'sq1', status: 'running' }]);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s%2F1/scan-requests?current=true&limit=200&offset=0', { method: 'GET' });
        await c.listAgentSkillScanRequests('s1', false);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/scan-requests?current=false&limit=200&offset=0', { method: 'GET' });
    });

    it('reads every page of the scans and the scan requests, past the first', async () => {
        const scans = Array.from({ length: 450 }, (_, i) => ({ id: `ev-${i}` }));
        const c = Object.create(AgentSkillsApi.prototype) as AgentSkillsApi;
        const request = vi.fn((url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const [limit, offset] = [Number(q.get('limit')), Number(q.get('offset'))];
            const page = scans.slice(offset, offset + limit);
            return Promise.resolve(url.includes('/scan-requests')
                ? { requests: page, total: scans.length }
                : { skill_id: 's1', content_hash: 'h', evidence: page, total: scans.length });
        });
        Object.assign(c as unknown as Record<string, unknown>, { request });
        expect((await c.listAgentSkillScans('s1')).evidence).toHaveLength(450);
        expect(await c.listAgentSkillScanRequests('s1')).toHaveLength(450);
        expect(request.mock.calls.map(([u]) => u).filter((u) => u.includes('/scans?'))).toEqual([
            '/v1/admin/agent-skills/s1/scans?current=true&limit=200&offset=0',
            '/v1/admin/agent-skills/s1/scans?current=true&limit=200&offset=200',
            '/v1/admin/agent-skills/s1/scans?current=true&limit=200&offset=400',
        ]);
    });

    it('reads the dependency inventory and unwraps it', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { skill_id: 's1', inventory: { stored: true, dependencies: [] } });
        expect(await c.getAgentSkillDependencyInventory('s1')).toEqual({ stored: true, dependencies: [] });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/dependency-inventory', { method: 'GET' });
    });

    it('revokes with exactly the reason', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { skill: {}, revocation: {} });
        await c.revokeAgentSkill('s1', 'leaks tokens');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-skills/s1/revoke', { method: 'POST', body: JSON.stringify({ reason: 'leaks tokens' }) });
    });

    it('reads the versions of a name, with the name encoded', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { name: 'a b', versions: [] });
        await c.getSkillVersions('a b');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/a%20b', { method: 'GET' });
    });

    it('selects and clears the active version; the reason is sent only when given', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { name: 'n', active: null });
        await c.selectActiveSkillVersion('n', 's1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/n/active', { method: 'PUT', body: JSON.stringify({ skill_id: 's1' }) });
        await c.selectActiveSkillVersion('n', 's1', 'rollback');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/n/active', { method: 'PUT', body: JSON.stringify({ skill_id: 's1', reason: 'rollback' }) });
        await c.clearActiveSkillVersion('n');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/n/active', { method: 'DELETE' });
    });

    it('pins and unpins a group', async () => {
        const { c, request } = stub(AgentSkillsApi.prototype, { name: 'n', group_id: 'g/1' });
        await c.pinSkillVersion('n', 'g/1', 's1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/n/pins/g%2F1', { method: 'PUT', body: JSON.stringify({ skill_id: 's1' }) });
        await c.unpinSkillVersion('n', 'g/1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/skill-versions/n/pins/g%2F1', { method: 'DELETE' });
    });
});

describe('ResourceGroupsApi enforce_declared_skills', () => {
    it('patches the one field', async () => {
        const { c, request } = stub(ResourceGroupsApi.prototype, {});
        await c.setEnforceDeclaredSkills('sys 1', true);
        expect(request).toHaveBeenCalledWith('/v1/admin/resource-groups/sys%201', { method: 'PATCH', body: JSON.stringify({ enforce_declared_skills: true }) });
    });
});

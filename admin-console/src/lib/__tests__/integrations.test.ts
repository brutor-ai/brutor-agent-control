/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Partner integrations, as the console reads and writes them: the
 * credentials (a secret answered only for a shared secret, only on create
 * and rotate), the sources and their trust policy, what a change widens,
 * and the requests the client issues.
 */

import { describe, expect, it, vi } from 'vitest';

import { GatewayAPIError } from '../gatewayApi/base';
import { IntegrationsApi } from '../gatewayApi/integrations';
import {
    AUTH_METHODS,
    EXPIRY_CEILING_DAYS,
    expiryProblem,
    integrationRefusal,
    parseIntegrationCredentials,
    parseIntegrationSources,
    parseIssuedCredential,
    sourceChangeProblems,
    sourceWidenings,
    type IntegrationSource,
} from '../integrations';

const CREDENTIAL = {
    id: 'int-01JSEC',
    name: 'acme poster',
    source_name: 'acme-sec',
    auth_method: 'secret',
    key_prefix: 'brutor_int_abcde',
    oidc_idp_server_id: null,
    oidc_subject: null,
    oidc_audience: null,
    mtls_idp_server_id: null,
    mtls_spiffe_id: null,
    scope: 'findings:write',
    created_by: 'admin',
    created_at: '2026-11-23T12:00:00+00:00',
    rotated_at: null,
    expires_at: '2027-02-21T12:00:00+00:00',
    previous_key_expires_at: null,
    revoked_at: null,
    revoked_by: null,
    suspended_at: null,
    suspended_reason: null,
    last_used_at: null,
    state: 'active',
};

const SOURCE: IntegrationSource = {
    source_name: 'acme-sec',
    display_name: null,
    max_severity: 'warning',
    affects_health: false,
    allowed_kinds: ['anomalous_usage', 'credential_leak'],
    max_findings_per_hour_per_credential: 300,
    max_findings_per_hour_per_system: 100,
    burst_per_minute: 60,
    max_open_items: 500,
    suspend_on_abuse: true,
    updated_by: 'admin',
    updated_at: null,
    credentials: 1,
    open_items: 2,
    findings_last_24h: 3,
    rate_limited_last_24h: 4,
};

describe('reading', () => {
    it('offers the methods recommended first, the shared secret last', () => {
        expect(AUTH_METHODS).toEqual(['oidc', 'mtls', 'secret']);
        expect(EXPIRY_CEILING_DAYS).toEqual({ secret: 90, oidc: 365, mtls: 365 });
    });

    it('reads the list, and refuses one entry it cannot read', () => {
        expect(parseIntegrationCredentials({ credentials: [CREDENTIAL] })[0]).toMatchObject({ id: 'int-01JSEC', auth_method: 'secret', state: 'active' });
        expect(() => parseIntegrationCredentials({ credentials: [{ ...CREDENTIAL, state: 'paused' }] })).toThrow(/could not be read/);
        expect(() => parseIntegrationCredentials({ credentials: [{ ...CREDENTIAL, auth_method: 'password' }] })).toThrow();
        expect(() => parseIntegrationCredentials({})).toThrow();
    });

    it('a secret is answered for a shared secret only', () => {
        expect(parseIssuedCredential({ ...CREDENTIAL, secret: 'brutor_int_x' }).secret).toBe('brutor_int_x');
        expect(() => parseIssuedCredential(CREDENTIAL)).toThrow();
        expect(() => parseIssuedCredential({ ...CREDENTIAL, auth_method: 'oidc', key_prefix: null, secret: 'leaked' })).toThrow();
        expect(parseIssuedCredential({ ...CREDENTIAL, auth_method: 'oidc', key_prefix: null }).secret).toBeNull();
    });

    it('reads a source with its policy and counts', () => {
        expect(parseIntegrationSources({ sources: [SOURCE] })).toEqual([SOURCE]);
        expect(() => parseIntegrationSources({ sources: [{ ...SOURCE, max_severity: 'emergency' }] })).toThrow();
        expect(() => parseIntegrationSources({ sources: [{ ...SOURCE, burst_per_minute: undefined }] })).toThrow();
    });
});

describe('checking before sending', () => {
    const now = new Date('2026-11-24T00:00:00Z');

    it('an expiry: in the future, within the method’s ceiling; empty is the ceiling', () => {
        expect(expiryProblem('secret', '', now)).toBeNull();
        expect(expiryProblem('secret', '2027-02-20T00:00:00Z', now)).toBeNull();
        expect(expiryProblem('secret', '2027-02-23T00:00:00Z', now)).toBe('At most 90 days from now.');
        expect(expiryProblem('oidc', '2027-11-23T00:00:00Z', now)).toBeNull();
        expect(expiryProblem('mtls', '2027-11-25T00:00:00Z', now)).toBe('At most 365 days from now.');
        expect(expiryProblem('oidc', '2026-11-01T00:00:00Z', now)).toBe('The expiry must be in the future.');
        expect(expiryProblem('oidc', 'soon', now)).toBe('Not a date.');
    });

    it('a source change: each limit in its range, at least one kind', () => {
        expect(sourceChangeProblems({ burst_per_minute: 600, max_open_items: 1 })).toEqual({});
        expect(sourceChangeProblems({ burst_per_minute: 601, max_open_items: 0, max_findings_per_hour_per_system: 1.5, allowed_kinds: [] })).toEqual({
            burst_per_minute: 'Between 1 and 600.',
            max_open_items: 'Between 1 and 5000.',
            max_findings_per_hour_per_system: 'Between 1 and 10000.',
            allowed_kinds: 'Allow at least one kind of finding.',
        });
    });

    it('names each widening with its consequence, and nothing for a narrowing', () => {
        const widen = sourceWidenings(SOURCE, { max_severity: 'critical', affects_health: true });
        expect(widen).toHaveLength(2);
        expect(widen[0]).toMatch(/may then be critical/);
        expect(widen[1]).toMatch(/lower the health/);
        expect(sourceWidenings({ ...SOURCE, max_severity: 'critical', affects_health: true }, { max_severity: 'info', affects_health: false })).toEqual([]);
        expect(sourceWidenings(SOURCE, { burst_per_minute: 10 })).toEqual([]);
    });

    it('reads a refusal: the Control Plane’s sentence, the code and the field', () => {
        const error = new GatewayAPIError('x', 422, undefined, { detail: { code: 'integration_spiffe_id_invalid', message: 'Not in the trust domain.', field: 'mtls_spiffe_id' } });
        expect(integrationRefusal(error)).toEqual({ code: 'integration_spiffe_id_invalid', text: 'Not in the trust domain.', field: 'mtls_spiffe_id' });
        const bare = new GatewayAPIError('x', 409, undefined, { detail: { code: 'integration_credential_already_suspended' } });
        expect(integrationRefusal(bare)?.text).toBe('The credential is already suspended.');
        expect(integrationRefusal(new Error('network'))).toBeNull();
    });
});

describe('the requests', () => {
    function client(answer: unknown) {
        const api = Object.create(IntegrationsApi.prototype) as IntegrationsApi;
        const request = vi.fn().mockResolvedValue(answer);
        (api as unknown as { request: typeof request }).request = request;
        return { api, request };
    }
    const sent = (request: ReturnType<typeof vi.fn>) => {
        const [path, init] = request.mock.calls[0] as [string, { method?: string; body?: string } | undefined];
        return { path, method: init?.method ?? 'GET', body: init?.body ? (JSON.parse(init.body) as unknown) : undefined };
    };

    it('lists credentials and sources', async () => {
        const a = client({ credentials: [CREDENTIAL], total: 1, limit: 500, offset: 0 });
        await a.api.listIntegrationCredentials();
        expect(sent(a.request)).toEqual({ path: '/v1/admin/integration-credentials?limit=500&offset=0', method: 'GET', body: undefined });
        const b = client({ sources: [SOURCE], total: 1, limit: 500, offset: 0 });
        await b.api.listIntegrationSources();
        expect(sent(b.request).path).toBe('/v1/admin/integration-sources?limit=500&offset=0');
    });

    it('reads every page of credentials and sources, not the first', async () => {
        const paged = (key: string, rows: unknown[]) => (url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const limit = Number(q.get('limit'));
            const offset = Number(q.get('offset'));
            return Promise.resolve({ [key]: rows.slice(offset, offset + limit), total: rows.length, limit, offset });
        };
        const credentials = Array.from({ length: 501 }, (_, i) => ({ ...CREDENTIAL, id: `int-${i}` }));
        const api = Object.create(IntegrationsApi.prototype) as IntegrationsApi;
        const request = vi.fn(paged('credentials', credentials));
        (api as unknown as { request: typeof request }).request = request;
        const all = await api.listIntegrationCredentials();
        expect(all).toHaveLength(501);
        expect(all[500].id).toBe('int-500');
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/integration-credentials?limit=500&offset=0',
            '/v1/admin/integration-credentials?limit=500&offset=500',
        ]);
        const sources = Array.from({ length: 600 }, (_, i) => ({ ...SOURCE, source_name: `s-${i}` }));
        const sapi = Object.create(IntegrationsApi.prototype) as IntegrationsApi;
        const srequest = vi.fn(paged('sources', sources));
        (sapi as unknown as { request: typeof srequest }).request = srequest;
        expect(await sapi.listIntegrationSources()).toHaveLength(600);
        expect(srequest).toHaveBeenCalledTimes(2);
    });

    it('creates with the method’s fields only', async () => {
        const { api, request } = client({ ...CREDENTIAL, auth_method: 'oidc', key_prefix: null });
        await api.createIntegrationCredential({ name: 'n', source_name: 'acme-sec', auth_method: 'oidc', oidc_idp_server_id: 'idp-1', oidc_subject: 'partner' });
        expect(sent(request)).toEqual({
            path: '/v1/admin/integration-credentials',
            method: 'POST',
            body: { name: 'n', source_name: 'acme-sec', auth_method: 'oidc', oidc_idp_server_id: 'idp-1', oidc_subject: 'partner' },
        });
    });

    it('rotates, renews, suspends, reinstates and revokes, each at its route', async () => {
        const id = 'int/1';
        const rotate = client({ ...CREDENTIAL, secret: 'brutor_int_next' });
        expect((await rotate.api.rotateIntegrationCredential(id, { overlap_hours: 24 })).secret).toBe('brutor_int_next');
        expect(sent(rotate.request)).toEqual({ path: '/v1/admin/integration-credentials/int%2F1/rotate', method: 'POST', body: { overlap_hours: 24 } });

        const renew = client({ ...CREDENTIAL, auth_method: 'mtls', key_prefix: null });
        await renew.api.renewIntegrationCredential(id);
        expect(sent(renew.request)).toEqual({ path: '/v1/admin/integration-credentials/int%2F1/renew', method: 'POST', body: {} });

        const suspend = client({ ...CREDENTIAL, state: 'suspended', suspended_reason: 'administrator', suspended_at: 'x' });
        expect((await suspend.api.suspendIntegrationCredential(id, 'leaked')).state).toBe('suspended');
        expect(sent(suspend.request)).toEqual({ path: '/v1/admin/integration-credentials/int%2F1/suspend', method: 'POST', body: { reason: 'leaked' } });

        const reinstate = client(CREDENTIAL);
        await reinstate.api.reinstateIntegrationCredential(id, 'fixed');
        expect(sent(reinstate.request)).toEqual({ path: '/v1/admin/integration-credentials/int%2F1/reinstate', method: 'POST', body: { reason: 'fixed' } });

        const revoke = client(undefined);
        await revoke.api.revokeIntegrationCredential(id);
        expect(sent(revoke.request)).toEqual({ path: '/v1/admin/integration-credentials/int%2F1', method: 'DELETE', body: undefined });
    });

    it('patches a source with the members changed', async () => {
        const { api, request } = client({ ...SOURCE, max_severity: 'critical' });
        expect((await api.updateIntegrationSource('acme-sec', { max_severity: 'critical' })).max_severity).toBe('critical');
        expect(sent(request)).toEqual({ path: '/v1/admin/integration-sources/acme-sec', method: 'PATCH', body: { max_severity: 'critical' } });
    });
});

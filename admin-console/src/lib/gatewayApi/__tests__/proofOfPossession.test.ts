/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The client's proof-of-possession routes: the trust settings and sources of
 * a SPIFFE provider, its status, distrust and re-trust, certificate
 * verification (the chain in the body only, never in what a failure
 * reports), certificate denials and the credential forms of an AI System.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { IdpApi } from '../idp';
import { MetricsApi } from '../metrics';
import { IdentityApi } from '../identity';
import { ResourceGroupsApi } from '../resourceGroups';
import { AiAssetsApi } from '../aiAssets';

function stub<T extends object>(proto: T, response: unknown) {
    const c = Object.create(proto) as T;
    const request = vi.fn().mockResolvedValue(response);
    const errorReporter = vi.fn();
    Object.assign(c as unknown as Record<string, unknown>, { request, errorReporter });
    return { c, request, errorReporter };
}

const PEM = '-----BEGIN CERTIFICATE-----\nMARKER-CHAIN-91c2\n-----END CERTIFICATE-----';

describe('IdpApi trust bundles', () => {
    beforeEach(() => vi.clearAllMocks());

    it('changes the trust settings alone, naming only what changed', async () => {
        const { c, request } = stub(IdpApi.prototype, { idp: {} });
        await c.updateIdPTrustSettings('idp/1', { trust_bundle_grace_s: 0, certificate_revocation_mode: 'require' });
        expect(request).toHaveBeenCalledWith('/v1/admin/idps/idp%2F1', { method: 'PATCH', body: JSON.stringify({ trust_bundle_grace_s: 0, certificate_revocation_mode: 'require' }) });
    });

    it('adds, changes and removes a source', async () => {
        const { c, request } = stub(IdpApi.prototype, {});
        await c.createTrustBundleSource('spire', { kind: 'https_spiffe', label: 'SPIRE', url: 'https://s:8443', endpoint_spiffe_id: 'spiffe://example.org/spire/server', bootstrap_pem: PEM });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/idps/spire/trust-bundle-sources', {
            method: 'POST',
            body: JSON.stringify({ kind: 'https_spiffe', label: 'SPIRE', url: 'https://s:8443', endpoint_spiffe_id: 'spiffe://example.org/spire/server', bootstrap_pem: PEM }),
        });
        await c.updateTrustBundleSource('spire', 'tbsrc-1', { label: 'Renamed' });
        expect(request).toHaveBeenLastCalledWith('/v1/admin/idps/spire/trust-bundle-sources/tbsrc-1', { method: 'PATCH', body: JSON.stringify({ label: 'Renamed' }) });
        await c.deleteTrustBundleSource('spire', 'tbsrc-1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/idps/spire/trust-bundle-sources/tbsrc-1', { method: 'DELETE' });
    });

    it('reads the status', async () => {
        const { c, request } = stub(IdpApi.prototype, { state: 'ok', sources: [] });
        expect((await c.fetchTrustBundleStatus('spire')).state).toBe('ok');
        expect(request).toHaveBeenCalledWith('/v1/admin/idps/spire/trust-bundle-status');
    });

    it('distrusts with the reason and re-trusts with the typed trust domain and the material', async () => {
        const { c, request } = stub(IdpApi.prototype, {});
        await c.distrustTrustBundle('spire', 'CA key leaked');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/idps/spire/trust-bundle/distrust', { method: 'POST', body: JSON.stringify({ reason: 'CA key leaked' }) });
        await c.retrustTrustBundle('spire', 'example.org', [{ id: 'tbsrc-2', pem: PEM }]);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/idps/spire/trust-bundle/retrust', {
            method: 'POST',
            body: JSON.stringify({ confirm_trust_domain: 'example.org', sources: [{ id: 'tbsrc-2', pem: PEM }] }),
        });
    });

    it('verifies a certificate with the chain in the body, and reports a failure without it', async () => {
        const { c, request, errorReporter } = stub(IdpApi.prototype, { verified: true, checks: [], x5t_s256: 'A'.repeat(43) });
        const read = await c.verifyIdpCertificate('spire', { certificate_pem: PEM });
        expect(request).toHaveBeenCalledWith('/v1/admin/idps/spire/verify-certificate', { method: 'POST', body: JSON.stringify({ certificate_pem: PEM, resource_group_id: null }) });
        expect(String(request.mock.calls[0][0])).not.toContain('MARKER-CHAIN');
        expect(read.x5t_s256).toHaveLength(43);
        request.mockRejectedValueOnce(new Error('HTTP 503'));
        await expect(c.verifyIdpCertificate('spire', { certificate_pem: PEM })).rejects.toThrow('HTTP 503');
        expect(JSON.stringify(errorReporter.mock.calls)).not.toContain('MARKER-CHAIN');
    });
});

describe('certificate denials of an agent', () => {
    it('lists, adds and removes', async () => {
        const { c, request } = stub(MetricsApi.prototype, { denials: [], total: 0 });
        expect((await c.listCertificateDenials('agent/1')).total).toBe(0);
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-identities/agent%2F1/certificate-denials?limit=200');
        request.mockResolvedValueOnce({ id: 'certdeny-1', x5t_s256: 'B'.repeat(43), reason: 'leaked' });
        const made = await c.createCertificateDenial('agent-1', { x5t_s256: 'B'.repeat(43), reason: 'leaked' });
        expect(made.id).toBe('certdeny-1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-identities/agent-1/certificate-denials', { method: 'POST', body: JSON.stringify({ x5t_s256: 'B'.repeat(43), reason: 'leaked' }) });
        await c.deleteCertificateDenial('agent-1', 'certdeny-1');
        expect(request).toHaveBeenLastCalledWith('/v1/admin/agent-identities/agent-1/certificate-denials/certdeny-1', { method: 'DELETE' });
    });

    it('sends the credential binding with an identity update', async () => {
        const { c, request } = stub(MetricsApi.prototype, {});
        await c.updateAgentIdentity('agent-1', { credential_binding: 'pop' });
        expect(request).toHaveBeenCalledWith('/v1/admin/agent-identities/agent-1', { method: 'PATCH', body: JSON.stringify({ credential_binding: 'pop' }) });
    });
});

describe('the credential forms of an AI System', () => {
    it('are read from the identity route of the system', async () => {
        const { c, request } = stub(IdentityApi.prototype, { forms: [], agents: [], total: 0 });
        expect((await c.fetchCredentialForms('rg 1')).forms).toEqual([]);
        expect(request).toHaveBeenCalledWith('/v1/admin/ai-systems/rg%201/identity/credential-forms?limit=500&offset=0');
    });
});

describe('the preview of a resource group update', () => {
    it('sends the same body as the update, as a dry run, and reads the floor change', async () => {
        const change = { ai_system_id: 'rg-1', min_assurance_before: 'workload', min_assurance_after: 'workload_pop', credentials_refused_from_now: [], total: 0 };
        const { c, request } = stub(ResourceGroupsApi.prototype, { identity_floor_change: [change], dry_run: true });
        const preview = await c.previewResourceGroupUpdate('rg 1', { eu_ai_act_risk_tier: 'high' });
        expect(request).toHaveBeenCalledWith('/v1/admin/resource-groups/rg%201?dry_run=true', { method: 'PATCH', body: JSON.stringify({ eu_ai_act_risk_tier: 'high' }) });
        expect(preview.map((p) => p.min_assurance_after)).toEqual(['workload_pop']);
    });

    it('refuses an answer that is not a dry run: nothing may have been written unnoticed', async () => {
        const { c } = stub(ResourceGroupsApi.prototype, { id: 'rg-1' });
        await expect(c.previewResourceGroupUpdate('rg-1', { eu_ai_act_risk_tier: 'high' })).rejects.toThrow(/not a preview/);
    });
});

describe('the preview of a compliance profile declaration', () => {
    it('sends the same profile as a dry run, and reads the floor change', async () => {
        const { c, request } = stub(AiAssetsApi.prototype, { identity_floor_change: [], dry_run: true });
        const body = { core: {}, frameworks: { korea: { classification: 'high_impact' } } };
        expect(await c.previewAISystemComplianceProfile('rg 1', body)).toEqual([]);
        expect(request).toHaveBeenCalledWith('/v1/admin/compliance/ai-systems/rg%201/profile?dry_run=true', { method: 'PUT', body: JSON.stringify(body) });
    });

    it('refuses an answer that is not a dry run', async () => {
        const { c } = stub(AiAssetsApi.prototype, { ai_system_id: 'rg-1', sealed: true });
        await expect(c.previewAISystemComplianceProfile('rg-1', { core: {}, frameworks: {} })).rejects.toThrow(/not a preview/);
    });
});

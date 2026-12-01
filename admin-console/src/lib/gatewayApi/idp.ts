/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Identity providers: for single sign-on, and as workload issuers that
 * agents authenticate with.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import type { ApiBodyExactly, ApiRequestBody, ApiResponse } from '../api/controlPlaneTypes';
import { verifyTokenResultOf, type VerifyTokenResult } from '../workloadPresets';
import { parseTrustBundleStatus, verifyCertificateResultOf, type TrustBundleStatus, type VerifyCertificateResult } from '../trustBundles';
import type { components } from '../generated/control-plane-api';
import { GatewayApiBase } from './base';
import { everyPage } from '../paging';

/** The largest page the initial access token list answers. */
export const DCR_TOKENS_PAGE_MAX = 500;
export type DcrInitialAccessToken =
    ApiResponse<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens', 'get'>['tokens'][number];
/** A provider's DCR settings with every one of its initial access tokens (read whole). */
export type IdpDcrSettings = ApiResponse<'/v1/admin/idps/{idp_id}/dcr', 'get'> & {
    initial_access_tokens: DcrInitialAccessToken[];
};

export class IdpApi extends GatewayApiBase {

    // =============================================================================
    // Identity Provider (IdP) Management Operations (Admin)
    // =============================================================================

    /**
     * List all IdP configurations
     */
    async fetchIdPConfigs(params: {
        enabled_only?: boolean;
    } = {}): Promise<{
        idps: Record<string, any>;
        total: number;
        enabled_count: number;
        accessed_by: any;
    }> {
        try {
            const searchParams = new URLSearchParams();
            if (params.enabled_only) searchParams.append('enabled_only', 'true');

            return await this.request(`/v1/admin/idps?${searchParams}`);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_idp_configs',
                resource: 'idp_configs',
                ...params
            });
            throw error;
        }
    }

    /**
     * Get specific IdP configuration details
     */
    async fetchIdPConfig(idpId: string): Promise<ApiResponse<'/v1/admin/idps/{idp_id}', 'get'>> {
        try {
            return await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}`);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_idp_config',
                resource: 'idp_config',
                idpId
            });
            throw error;
        }
    }

    /**
     * Create new IdP configuration: an OIDC provider, or an AWS IAM workload
     * issuer (protocol `aws_iam`, which names no issuer: the Control Plane
     * gives it one from its server id).
     */
    async createIdPConfig<Sent>(idpData: ApiBodyExactly<'/v1/admin/idps', 'post', Sent>): Promise<any> {
        try {
            return await this.request('/v1/admin/idps', {
                method: 'POST',
                body: JSON.stringify(idpData)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'create_idp_config',
                resource: 'idp_config',
                idpName: idpData.name
            });
            throw error;
        }
    }

    /**
     * Update existing IdP configuration. PATCH semantics — undefined
     * fields are left alone.
     */
    async updateIdPConfig<Sent>(idpId: string, updates: ApiBodyExactly<'/v1/admin/idps/{idp_id}', 'patch', Sent>): Promise<ApiResponse<'/v1/admin/idps/{idp_id}', 'patch'>> {
        try {
            return await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}`, {
                method: 'PATCH',
                body: JSON.stringify(updates)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'update_idp_config',
                resource: 'idp_config',
                idpId
            });
            throw error;
        }
    }

    /**
     * Delete IdP configuration
     */
    async deleteIdPConfig(idpId: string): Promise<any> {
        try {
            return await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}`, {
                method: 'DELETE'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'delete_idp_config',
                resource: 'idp_config',
                idpId
            });
            throw error;
        }
    }

    /**
     * Discover IdP endpoints via OIDC discovery
     */
    async discoverIdPEndpoints(idpId: string, forceRefresh: boolean = false): Promise<ApiResponse<'/v1/admin/idps/{idp_id}/discover', 'post'>> {
        try {
            const searchParams = new URLSearchParams();
            if (forceRefresh) searchParams.append('force_refresh', 'true');

            return await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}/discover?${searchParams}`, {
                method: 'POST'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'discover_idp_endpoints',
                resource: 'idp_discovery',
                idpId
            });
            throw error;
        }
    }

    /**
     * Test existing IdP configuration
     */
    async testExistingIdP(idpId: string): Promise<ApiResponse<'/v1/admin/idps/{idp_id}/test', 'post'>> {
        try {
            return await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}/test`, {
                method: 'POST'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'test_existing_idp',
                resource: 'idp_test',
                idpId
            });
            throw error;
        }
    }

    /**
     * Verify a token against this provider, as the gateway would at
     * authentication, without side effects. The token is in the body only:
     * never in the URL, and never in what is reported of a failure.
     */
    async verifyIdpToken(idpId: string, body: { token: string; resource_group_id?: string | null }): Promise<VerifyTokenResult> {
        try {
            const answer: unknown = await this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}/verify-token`, {
                method: 'POST',
                body: JSON.stringify({ token: body.token, resource_group_id: body.resource_group_id ?? null } satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/verify-token', 'post'>),
            });
            return verifyTokenResultOf(answer);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'verify_idp_token',
                resource: 'idp_verify_token',
                idpId
            });
            throw error;
        }
    }

    // =============================================================================
    // Trust bundles of a SPIFFE identity provider (X.509-SVIDs)
    // =============================================================================

    /**
     * Change the trust settings of a SPIFFE provider alone: the grace of its
     * endpoint sources, the quorum of its sources and its certificate
     * revocation mode. Answers the provider.
     */
    async updateIdPTrustSettings(idpId: string, settings: ApiRequestBody<'/v1/admin/idps/{idp_id}', 'patch'>): Promise<unknown> {
        const body = {
            ...(settings.trust_bundle_grace_s !== undefined ? { trust_bundle_grace_s: settings.trust_bundle_grace_s } : {}),
            ...(settings.trust_bundle_quorum !== undefined ? { trust_bundle_quorum: settings.trust_bundle_quorum } : {}),
            ...(settings.certificate_revocation_mode !== undefined ? { certificate_revocation_mode: settings.certificate_revocation_mode } : {}),
        };
        return this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}`, {
            method: 'PATCH',
            body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}', 'patch'>),
        });
    }

    /** Add a trust bundle source (an endpoint or a PEM) to a SPIFFE provider. Answers the source. */
    async createTrustBundleSource(idpId: string, source: ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources', 'post'>): Promise<unknown> {
        return this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle-sources`, {
            method: 'POST',
            body: JSON.stringify(source satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources', 'post'>),
        });
    }

    /** Change a trust bundle source (anything but its kind). Answers the source. */
    async updateTrustBundleSource(idpId: string, sourceId: string, changes: ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources/{source_id}', 'patch'>): Promise<unknown> {
        return this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle-sources/${encodeURIComponent(sourceId)}`, {
            method: 'PATCH',
            body: JSON.stringify(changes satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources/{source_id}', 'patch'>),
        });
    }

    /** Remove a trust bundle source. */
    async deleteTrustBundleSource(idpId: string, sourceId: string): Promise<void> {
        await this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle-sources/${encodeURIComponent(sourceId)}`, {
            method: 'DELETE',
        });
    }

    /**
     * The trust bundle state of a SPIFFE provider as one gateway replica
     * serves it: the provider's state, each source's, the merged
     * authorities, the revocation caches, the number of denials.
     */
    async fetchTrustBundleStatus(idpId: string): Promise<TrustBundleStatus> {
        return parseTrustBundleStatus(await this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle-status`));
    }

    /**
     * Distrust the provider's trust domain now: every gateway replica refuses
     * every credential of it within 30 seconds, until a re-trust. Answers the
     * provider and when the distrust takes effect.
     */
    async distrustTrustBundle(idpId: string, reason: string): Promise<unknown> {
        return this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle/distrust`, {
            method: 'POST',
            body: JSON.stringify({ reason } satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle/distrust', 'post'>),
        });
    }

    /**
     * Re-trust a distrusted trust domain: its name typed, and the new
     * material of every PEM source and every own-domain https_spiffe source.
     * The material is in the body only.
     */
    async retrustTrustBundle(idpId: string, confirmTrustDomain: string, sources: components['schemas']['TrustBundleRetrustSource'][]): Promise<unknown> {
        return this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/trust-bundle/retrust`, {
            method: 'POST',
            body: JSON.stringify({ confirm_trust_domain: confirmTrustDomain, sources } satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle/retrust', 'post'>),
        });
    }

    /**
     * Verify a certificate chain against this provider, as the gateway would
     * at authentication, without side effects. The chain is in the body only,
     * never in what is reported of a failure.
     */
    async verifyIdpCertificate(idpId: string, body: { certificate_pem: string; resource_group_id?: string | null }): Promise<VerifyCertificateResult> {
        try {
            const wire = {
                certificate_pem: body.certificate_pem,
                resource_group_id: body.resource_group_id ?? null,
            } satisfies ApiRequestBody<'/v1/admin/idps/{idp_id}/verify-certificate', 'post'>;
            const answer = await this.request<unknown>(`/v1/admin/idps/${encodeURIComponent(idpId)}/verify-certificate`, {
                method: 'POST',
                body: JSON.stringify(wire),
            });
            return verifyCertificateResultOf(answer);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'verify_idp_certificate',
                resource: 'idp_verify_certificate',
                idpId,
            });
            throw error;
        }
    }

    // =============================================================================
    // Dynamic client registration of an identity provider
    // =============================================================================

    /**
     * Who may register clients against the provider (`dcr_mode`), where they
     * register, and every one of its initial access tokens.
     * GET /v1/admin/idps/{idp_id}/dcr
     */
    async getIdpDcr(idpId: string): Promise<IdpDcrSettings> {
        const settings = await this.request<ApiResponse<'/v1/admin/idps/{idp_id}/dcr', 'get'>>(
            `/v1/admin/idps/${encodeURIComponent(idpId)}/dcr`,
        );
        return { ...settings, initial_access_tokens: await this.listDcrInitialAccessTokens(idpId) };
    }

    /**
     * Every initial access token of the provider, newest first: every page.
     * GET /v1/admin/idps/{idp_id}/dcr/initial-access-tokens
     */
    async listDcrInitialAccessTokens(idpId: string): Promise<DcrInitialAccessToken[]> {
        const { rows } = await everyPage(
            (page) => this.request<ApiResponse<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens', 'get'>>(
                `/v1/admin/idps/${encodeURIComponent(idpId)}/dcr/initial-access-tokens?limit=${page.limit}&offset=${page.offset}`,
            ),
            (r) => r.tokens,
            DCR_TOKENS_PAGE_MAX,
        );
        return rows;
    }

    /**
     * Set who may register clients: disabled, initial_access_token or open.
     * PUT /v1/admin/idps/{idp_id}/dcr
     */
    async setIdpDcrMode<Sent>(
        idpId: string,
        body: ApiBodyExactly<'/v1/admin/idps/{idp_id}/dcr', 'put', Sent>,
    ): Promise<IdpDcrSettings> {
        const settings = await this.request<ApiResponse<'/v1/admin/idps/{idp_id}/dcr', 'put'>>(
            `/v1/admin/idps/${encodeURIComponent(idpId)}/dcr`, { method: 'PUT', body: JSON.stringify(body) },
        );
        return { ...settings, initial_access_tokens: await this.listDcrInitialAccessTokens(idpId) };
    }

    /**
     * Issue an initial access token; the token is in this answer only.
     * POST /v1/admin/idps/{idp_id}/dcr/initial-access-tokens
     */
    async issueDcrInitialAccessToken<Sent>(
        idpId: string,
        body: ApiBodyExactly<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens', 'post', Sent>,
    ): Promise<ApiResponse<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens', 'post'>> {
        return this.request(`/v1/admin/idps/${encodeURIComponent(idpId)}/dcr/initial-access-tokens`, {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * Revoke an initial access token.
     * DELETE /v1/admin/idps/{idp_id}/dcr/initial-access-tokens/{token_id}
     */
    async revokeDcrInitialAccessToken(
        idpId: string,
        tokenId: string,
    ): Promise<ApiResponse<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens/{token_id}', 'delete'>> {
        return this.request(
            `/v1/admin/idps/${encodeURIComponent(idpId)}/dcr/initial-access-tokens/${encodeURIComponent(tokenId)}`,
            { method: 'DELETE' },
        );
    }
}

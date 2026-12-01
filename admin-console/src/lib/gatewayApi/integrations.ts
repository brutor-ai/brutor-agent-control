/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Partner integrations (Community): the credentials partners post findings
 * with, and each partner's trust policy.
 *
 *   GET    /v1/admin/integration-credentials                 paged (limit, offset, total): read whole
 *   POST   /v1/admin/integration-credentials                 create (a shared secret is answered once)
 *   POST   /v1/admin/integration-credentials/{id}/rotate     shared secret: the next one, with an overlap
 *   POST   /v1/admin/integration-credentials/{id}/renew      OIDC / mTLS: review the binding
 *   POST   /v1/admin/integration-credentials/{id}/suspend    an administrator's suspension (a reason)
 *   POST   /v1/admin/integration-credentials/{id}/reinstate  lift a suspension (a reason)
 *   DELETE /v1/admin/integration-credentials/{id}            revoke (the row stays)
 *   GET    /v1/admin/integration-sources                     paged (limit, offset, total): read whole
 *   PATCH  /v1/admin/integration-sources/{source_name}       the source's trust policy
 *
 * A secret is returned to the caller and goes no further: never logged,
 * never in an error report, never stored by the console.
 */

import {
    parseIntegrationCredential,
    parseIntegrationCredentials,
    parseIntegrationSource,
    parseIntegrationSources,
    parseIssuedCredential,
    type CreateCredential,
    type IntegrationCredential,
    type IntegrationSource,
    type IssuedCredential,
    type SourceChange,
} from '../integrations';
import type { ApiRequestBody } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';
import { everyPage, pageQuery, type ServerPage } from '../paging';
import { getNumber } from '../narrow';

/** The largest page the credential and source lists answer. */
export const INTEGRATION_PAGE_MAX = 500;

function serverPage(value: unknown, what: string): ServerPage & { body: unknown } {
    const total = getNumber(value, 'total');
    if (total === undefined) throw new Error(`The Control Plane's answer about ${what} could not be read.`);
    return { total, body: value };
}

function readCredential(value: unknown): IntegrationCredential {
    const credential = parseIntegrationCredential(value);
    if (!credential) throw new Error("The Control Plane's answer about the integration credential could not be read.");
    return credential;
}

export class IntegrationsApi extends GatewayApiBase {
    /** Every integration credential of the tenant, by source and name: every page of the list. */
    async listIntegrationCredentials(): Promise<IntegrationCredential[]> {
        const { rows } = await everyPage(
            async (page) => serverPage(
                await this.request<unknown>(`/v1/admin/integration-credentials${pageQuery(page)}`),
                'the integration credentials',
            ),
            (page) => parseIntegrationCredentials(page.body),
            INTEGRATION_PAGE_MAX,
        );
        return rows;
    }

    /**
     * Create a credential. The first credential naming a new source creates
     * the source with the default policy (at most `warning`, no effect on
     * health). A shared secret is in this answer only.
     */
    async createIntegrationCredential(body: CreateCredential): Promise<IssuedCredential> {
        return parseIssuedCredential(
            await this.request<unknown>('/v1/admin/integration-credentials', {
                method: 'POST',
                body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/integration-credentials', 'post'>),
            }),
        );
    }

    /** The next shared secret, shown once; the replaced one stays valid for `overlap_hours`. */
    async rotateIntegrationCredential(id: string, body: { overlap_hours: number; expires_at?: string }): Promise<IssuedCredential> {
        return parseIssuedCredential(
            await this.request<unknown>(`/v1/admin/integration-credentials/${encodeURIComponent(id)}/rotate`, {
                method: 'POST',
                body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/integration-credentials/{credential_id}/rotate', 'post'>),
            }),
        );
    }

    /** Review an OIDC or mTLS binding: its expiry counts again from now. */
    async renewIntegrationCredential(id: string, body: { expires_at?: string } = {}): Promise<IntegrationCredential> {
        return readCredential(
            await this.request<unknown>(`/v1/admin/integration-credentials/${encodeURIComponent(id)}/renew`, {
                method: 'POST',
                body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/integration-credentials/{credential_id}/renew', 'post'>),
            }),
        );
    }

    /** Suspend at once (reason `administrator`): it authenticates nothing until reinstated. The reason is audited. */
    async suspendIntegrationCredential(id: string, reason: string): Promise<IntegrationCredential> {
        return readCredential(
            await this.request<unknown>(`/v1/admin/integration-credentials/${encodeURIComponent(id)}/suspend`, {
                method: 'POST',
                body: JSON.stringify({ reason } satisfies ApiRequestBody<'/v1/admin/integration-credentials/{credential_id}/suspend', 'post'>),
            }),
        );
    }

    /** Lift a suspension; the reason is audited. */
    async reinstateIntegrationCredential(id: string, reason: string): Promise<IntegrationCredential> {
        return readCredential(
            await this.request<unknown>(`/v1/admin/integration-credentials/${encodeURIComponent(id)}/reinstate`, {
                method: 'POST',
                body: JSON.stringify({ reason } satisfies ApiRequestBody<'/v1/admin/integration-credentials/{credential_id}/reinstate', 'post'>),
            }),
        );
    }

    /** Revoke: the credential authenticates nothing from now on; the row stays as evidence. */
    async revokeIntegrationCredential(id: string): Promise<void> {
        await this.request<void>(`/v1/admin/integration-credentials/${encodeURIComponent(id)}`, { method: 'DELETE' });
    }

    /** Every partner of the tenant with its trust policy and the counts of the last 24 hours: every page of the list. */
    async listIntegrationSources(): Promise<IntegrationSource[]> {
        const { rows } = await everyPage(
            async (page) => serverPage(
                await this.request<unknown>(`/v1/admin/integration-sources${pageQuery(page)}`),
                'the integration sources',
            ),
            (page) => parseIntegrationSources(page.body),
            INTEGRATION_PAGE_MAX,
        );
        return rows;
    }

    /** Change a source's trust policy; a change of `affects_health` re-stamps its open items at once. */
    async updateIntegrationSource(sourceName: string, change: SourceChange): Promise<IntegrationSource> {
        const answer = parseIntegrationSource(
            await this.request<unknown>(`/v1/admin/integration-sources/${encodeURIComponent(sourceName)}`, {
                method: 'PATCH',
                body: JSON.stringify(change satisfies ApiRequestBody<'/v1/admin/integration-sources/{source_name}', 'patch'>),
            }),
        );
        if (!answer) throw new Error("The Control Plane's answer about the integration source could not be read.");
        return answer;
    }
}

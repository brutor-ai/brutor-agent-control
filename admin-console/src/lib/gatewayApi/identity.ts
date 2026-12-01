/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Identity policy: a group's policy (effective, inherited floor, sources),
 * its write, the credentials an AI System has seen, where its API keys were
 * used from and its identity summary,
 * the tenant identity default and the tenant setting that accepts
 * network-bound keys in production; an API key's allowed networks and its
 * rotation; the gate exceptions of an AI System.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class. Every answer is read by
 * `lib/identityPolicy.ts`.
 */

import {
    identityPolicyDefaultOf,
    networkBoundSettingOf,
    parseGateException,
    parseGateExceptions,
    parseIdentityCredentials,
    parseIdentityNetworks,
    parseIdentityPolicyResponse,
    parseIdentitySummary,
    parseNetworkClassification,
    parseRotation,
    type GateException,
    type IdentityCredentialList,
    type IdentityPolicy,
    type IdentityPolicyDefault,
    type IdentityPolicyResponse,
    type IdentitySummary,
    type CredentialSightingsList,
    type NetworkClassification,
    type NetworkBoundSetting,
    type Rotation,
} from '../identityPolicy';
import type { ApiRequestBody } from '../api/controlPlaneTypes';
import { parseCredentialForms, type CredentialForms } from '../credentialForms';
import { GatewayApiBase } from './base';
import { everyPage } from '../paging';

/** The credential-forms route's largest page of agents. */
const CREDENTIAL_FORMS_PAGE_MAX = 500;

export class IdentityApi extends GatewayApiBase {

    /** The group's stored policy, its effective policy, the floor it inherits and where each field comes from. */
    async fetchIdentityPolicy(groupId: string): Promise<IdentityPolicyResponse> {
        return parseIdentityPolicyResponse(
            await this.request<unknown>(`/v1/admin/resource-groups/${encodeURIComponent(groupId)}/identity-policy`),
        );
    }

    /**
     * Store the group's own policy; null removes it. Refused (422,
     * `identity_policy_below_floor`) when it is looser than what the group
     * inherits, with every such field named.
     */
    async putIdentityPolicy(groupId: string, policy: IdentityPolicy | null): Promise<IdentityPolicyResponse> {
        return parseIdentityPolicyResponse(
            await this.request<unknown>(
                `/v1/admin/resource-groups/${encodeURIComponent(groupId)}/identity-policy`,
                {
                    method: 'PUT',
                    body: JSON.stringify({ policy } satisfies ApiRequestBody<'/v1/admin/resource-groups/{group_id}/identity-policy', 'put'>),
                },
            ),
        );
    }

    /** The credentials that reached an AI System (its whole subtree) in the last `days`, newest first. */
    async fetchIdentityCredentials(
        aiSystemId: string,
        { days = 30, limit = 100, offset = 0 }: { days?: number; limit?: number; offset?: number } = {},
    ): Promise<IdentityCredentialList> {
        return parseIdentityCredentials(
            await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/identity/credentials?days=${days}&limit=${limit}&offset=${offset}`,
            ),
        );
    }

    /**
     * Set the tenant identity default alone (null removes it), and answer
     * the default the tenant now holds. Needs `identity_policy:manage` on
     * top of the permission the tenant update itself needs.
     */
    async updateTenantIdentityPolicyDefault(value: IdentityPolicyDefault | null): Promise<IdentityPolicyDefault | null> {
        return identityPolicyDefaultOf(
            await this.request<unknown>('/v1/admin/tenants/current', {
                method: 'PATCH',
                body: JSON.stringify({ identity_policy_default: value } satisfies ApiRequestBody<'/v1/admin/tenants/current', 'patch'>),
            }),
        );
    }

    /**
     * The networks and clients each credential of an AI System was used from
     * in the last `days`, most recently used first: its API keys always, its
     * workload credentials as well (newest 20 networks per credential).
     */
    async fetchIdentityNetworks(
        aiSystemId: string,
        { days = 30, limit = 100, offset = 0 }: { days?: number; limit?: number; offset?: number } = {},
    ): Promise<CredentialSightingsList> {
        return parseIdentityNetworks(
            await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/identity/networks?days=${days}&limit=${limit}&offset=${offset}`,
            ),
        );
    }

    /**
     * How the gateway classifies client networks now: the cloud IP ranges of
     * each provider (with their fetch time and staleness), the operator's IP
     * intelligence database, and whether a rule refusing API keys from cloud
     * or other networks is enforced as written (`key_rule.ranges_usable`).
     * 503 `network_classification_core_unavailable` when the gateway does not answer.
     */
    async fetchNetworkClassification(): Promise<NetworkClassification> {
        return parseNetworkClassification(await this.request<unknown>('/v1/admin/identity/network-classification'));
    }

    /** Calls by level, the share of them at `bound_key` (network-attributed) and what lowered the production floor, over the last `days`. */
    async fetchIdentitySummary(aiSystemId: string, days = 30): Promise<IdentitySummary> {
        return parseIdentitySummary(await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/identity/summary?days=${days}`));
    }

    /**
     * Turn the tenant setting that accepts network-bound keys in production
     * on (with the minimum prefixes, or the defaults) or off (null), alone,
     * and answer the setting the tenant now holds. Needs
     * `identity_policy:manage` on top of the permission the tenant update
     * itself needs.
     */
    async updateTenantNetworkBoundKeys(value: { min_ipv4_prefix_length?: number; min_ipv6_prefix_length?: number } | null): Promise<NetworkBoundSetting | null> {
        return networkBoundSettingOf(
            await this.request<unknown>('/v1/admin/tenants/current', {
                method: 'PATCH',
                body: JSON.stringify({ network_bound_keys_in_production: value } satisfies ApiRequestBody<'/v1/admin/tenants/current', 'patch'>),
            }),
        );
    }

    /**
     * Bind an API key to the networks it may be used from (1 to 20 CIDRs),
     * or unbind it (null). Refused when the group's policy needs a bound key
     * (`key_network_binding_required`) or a network is too wide for a
     * lowered production floor (`allowed_cidrs_too_wide`).
     */
    async updateGroupAPIKeyNetworks(keyId: string, allowedCidrs: string[] | null): Promise<unknown> {
        return this.request<unknown>(`/v1/admin/resource-groups/api-keys/${encodeURIComponent(keyId)}`, {
            method: 'PATCH',
            body: JSON.stringify({ allowed_cidrs: allowedCidrs } satisfies ApiRequestBody<'/v1/admin/resource-groups/api-keys/{key_id}', 'patch'>),
        });
    }

    /**
     * Rotate an API key: a successor with the same bindings (its secret is
     * answered once), and the old key ends at the end of the overlap.
     */
    async rotateGroupAPIKey(keyId: string, body: { overlap_hours: number; expires_at: string | null }): Promise<Rotation> {
        return parseRotation(
            await this.request<unknown>(`/v1/admin/resource-groups/api-keys/${encodeURIComponent(keyId)}/rotate`, {
                method: 'POST',
                body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/resource-groups/api-keys/{key_id}/rotate', 'post'>),
            }),
        );
    }

    /** The gate exceptions of an AI System, revoked and ended ones included. */
    async fetchGateExceptions(aiSystemId: string): Promise<{ items: GateException[]; total: number }> {
        return parseGateExceptions(await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/gate-exceptions`));
    }

    /**
     * Grant an AI System an exception: its production floor accepts
     * `bound_key` instead of workload identity until `expires_at` (at most
     * 180 days away). Refused for a high-risk system and while one is active.
     */
    async grantGateException(aiSystemId: string, grant: { justification: string; expires_at: string }): Promise<GateException> {
        const body = {
            requirement: 'workload_identity_enforced',
            granted_level: 'bound_key',
            ...grant,
        } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/gate-exceptions', 'post'>;
        const granted = parseGateException(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/gate-exceptions`, {
                method: 'POST',
                body: JSON.stringify(body),
            }),
        );
        if (!granted) throw new Error("The Control Plane's answer about the granted exception could not be read.");
        return granted;
    }

    /** Revoke an exception; the Control Plane keeps it as evidence. */
    async revokeGateException(aiSystemId: string, exceptionId: string): Promise<void> {
        await this.request<void>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/gate-exceptions/${encodeURIComponent(exceptionId)}`, {
            method: 'DELETE',
        });
    }

    /**
     * The credential forms this installation offers the tenant and, for each
     * agent of the AI System, which of them it can present and why not.
     */
    /** The credential forms of an AI System with every agent's verdicts (read page after page of 500). */
    async fetchCredentialForms(aiSystemId: string): Promise<CredentialForms> {
        const { rows, last } = await everyPage(
            async (page) => parseCredentialForms(await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/identity/credential-forms?limit=${page.limit}&offset=${page.offset}`,
            )),
            (forms) => forms.agents,
            CREDENTIAL_FORMS_PAGE_MAX,
        );
        return { ...last, agents: rows };
    }
}

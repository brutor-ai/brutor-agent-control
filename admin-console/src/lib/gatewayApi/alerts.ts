/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Usage alerts, system alerts, notification channels and the Assurance Inbox, Checks and Digests.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import type {
    AssuranceInboxCategoriesResponse,
    AssuranceInboxCounts,
    AssuranceInboxItem,
    AssuranceInboxItemDetail,
    AssuranceInboxListResponse,
} from '../assuranceInboxTypes';
import type {
    NotificationChannel,
    NotificationDelivery,
    NotificationDeliveryListResponse,
    NotificationSubscription,
    NotificationTestSendResponse,
} from '../notificationTypes';
import type {
    AssuranceCheck,
    AssuranceCheckVersion,
    CheckBacktestResponse,
    CheckCompileAssistResponse,
    CheckCompileResponse,
    CheckResultListResponse,
    DigestContent,
    DigestListResponse,
} from '../assuranceCheckTypes';
import {
    TenantAlertsResponse,
    GroupAlertResponse,
    AlertAcknowledgeResponse,
    UsageAlertQueryParams,
    SystemAlertsListResponse,
    SystemAlertAcknowledgeResponse,
    SystemAlertResolveResponse,
} from '../groupTypes';
import { GatewayApiBase } from './base';
import { everyPage, pageQuery } from '../paging';

/** The usage-alert routes' largest pages. */
const USAGE_ALERTS_PAGE_MAX = 500;
const GROUP_USAGE_ALERTS_PAGE_MAX = 200;
const SYSTEM_ALERTS_PAGE_MAX = 500;

function usageAlertQuery(params: UsageAlertQueryParams | undefined, page: { limit: number; offset: number }): string {
    const q = new URLSearchParams();
    if (params?.status) q.append('status', params.status);
    if (params?.resource_type) q.append('resource_type', params.resource_type);
    if (params?.alert_type) q.append('alert_type', params.alert_type);
    if (params?.group_id) q.append('group_id', params.group_id);
    q.append('limit', String(page.limit));
    q.append('offset', String(page.offset));
    return q.toString();
}
import type { ApiBodyExactly, ApiRequestBody, ApiResponse } from '../api/controlPlaneTypes';

/** `ofNoTenant`: the installation's own alerts, also for who works for a tenant on every page (`workingFor`). */
type AlertsOf = { ofNoTenant?: boolean };

export class AlertsApi extends GatewayApiBase {

    // =============================================================================
    // Usage Alert Operations
    // =============================================================================

    /**
     * Every usage alert of the tenant matching `params`, read page after page
     * (the route pages at most 500), with the counts of every match.
     * GET /v1/admin/resource-groups/usage-alerts
     */
    async fetchAllUsageAlerts(
        params?: UsageAlertQueryParams
    ): Promise<TenantAlertsResponse> {
        const { rows, last } = await everyPage(
            (page) => this.request<TenantAlertsResponse>(
                `/v1/admin/resource-groups/usage-alerts?${usageAlertQuery(params, page)}`,
            ),
            (r) => r.alerts,
            USAGE_ALERTS_PAGE_MAX,
        );
        return { ...last, alerts: rows, limit: rows.length, offset: 0 };
    }

    /**
     * Every usage alert of one resource group matching `params`, read page
     * after page (the route pages at most 200), with the counts of every match.
     * GET /v1/admin/resource-groups/{groupId}/usage-alerts
     */
    async fetchGroupAlerts(
        groupId: string,
        params?: UsageAlertQueryParams
    ): Promise<GroupAlertResponse> {
        const { rows, last } = await everyPage(
            (page) => this.request<GroupAlertResponse>(
                `/v1/admin/resource-groups/${groupId}/usage-alerts?${usageAlertQuery({ ...params, group_id: undefined }, page)}`,
            ),
            (r) => r.alerts,
            GROUP_USAGE_ALERTS_PAGE_MAX,
        );
        return { ...last, alerts: rows, limit: rows.length, offset: 0 };
    }

    /**
     * Acknowledge a usage alert
     * POST /v1/admin/resource-groups/usage-alerts/{alertId}/acknowledge
     */
    async acknowledgeUsageAlert(
        alertId: string
    ): Promise<AlertAcknowledgeResponse> {
        return this.request<AlertAcknowledgeResponse>(
            `/v1/admin/resource-groups/usage-alerts/${alertId}/acknowledge`,
            { method: 'POST' }
        );
    }

    // =============================================================================
    // System Alerts (downstream failures, health transitions, infra thresholds,
    // internal errors). Distinct from usage_alerts which is quota-scoped.
    // =============================================================================

    /**
     * List notification channels. Configs come back
     * masked — the API never returns webhook URLs or secrets.
     *
     * GET /v1/admin/notifications/channels
     */
    async listNotificationChannels(): Promise<NotificationChannel[]> {
        return this.request<NotificationChannel[]>('/v1/admin/notifications/channels');
    }

    /**
     * POST /v1/admin/notifications/channels
     */
    async createNotificationChannel<Sent>(body: ApiBodyExactly<'/v1/admin/notifications/channels', 'post', Sent>): Promise<NotificationChannel> {
        return this.request<NotificationChannel>('/v1/admin/notifications/channels', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * PATCH /v1/admin/notifications/channels/{channel_id} — omitting
     * `config` keeps the stored (encrypted) one.
     */
    async updateNotificationChannel<Sent>(
        channelId: string,
        body: ApiBodyExactly<'/v1/admin/notifications/channels/{channel_id}', 'patch', Sent>,
    ): Promise<NotificationChannel> {
        return this.request<NotificationChannel>(
            `/v1/admin/notifications/channels/${channelId}`,
            { method: 'PATCH', body: JSON.stringify(body) },
        );
    }

    /**
     * DELETE /v1/admin/notifications/channels/{channel_id}
     */
    async deleteNotificationChannel(channelId: string): Promise<{ deleted: boolean }> {
        return this.request<{ deleted: boolean }>(
            `/v1/admin/notifications/channels/${channelId}`,
            { method: 'DELETE' },
        );
    }

    /**
     * POST /v1/admin/notifications/channels/{channel_id}/test
     */
    async testNotificationChannel(
        channelId: string,
    ): Promise<NotificationTestSendResponse> {
        return this.request<NotificationTestSendResponse>(
            `/v1/admin/notifications/channels/${channelId}/test`,
            { method: 'POST' },
        );
    }

    /**
     * GET /v1/admin/notifications/subscriptions
     */
    async listNotificationSubscriptions(): Promise<NotificationSubscription[]> {
        return this.request<NotificationSubscription[]>(
            '/v1/admin/notifications/subscriptions',
        );
    }

    /**
     * POST /v1/admin/notifications/subscriptions
     */
    async createNotificationSubscription<Sent>(body: ApiBodyExactly<'/v1/admin/notifications/subscriptions', 'post', Sent>): Promise<NotificationSubscription> {
        return this.request<NotificationSubscription>(
            '/v1/admin/notifications/subscriptions',
            { method: 'POST', body: JSON.stringify(body) },
        );
    }

    /**
     * PATCH /v1/admin/notifications/subscriptions/{subscription_id}
     */
    async updateNotificationSubscription<Sent>(
        subscriptionId: string,
        body: ApiBodyExactly<'/v1/admin/notifications/subscriptions/{subscription_id}', 'patch', Sent>,
    ): Promise<NotificationSubscription> {
        return this.request<NotificationSubscription>(
            `/v1/admin/notifications/subscriptions/${subscriptionId}`,
            { method: 'PATCH', body: JSON.stringify(body) },
        );
    }

    /**
     * DELETE /v1/admin/notifications/subscriptions/{subscription_id}
     */
    async deleteNotificationSubscription(
        subscriptionId: string,
    ): Promise<{ deleted: boolean }> {
        return this.request<{ deleted: boolean }>(
            `/v1/admin/notifications/subscriptions/${subscriptionId}`,
            { method: 'DELETE' },
        );
    }

    /**
     * GET /v1/admin/notifications/deliveries — the audit trail of what
     * was sent (or coalesced / failed), newest first.
     */
    async listNotificationDeliveries(params?: {
        channel_id?: string;
        status?: NotificationDelivery['status'];
        limit?: number;
        offset?: number;
    }): Promise<NotificationDeliveryListResponse> {
        const qs = new URLSearchParams();
        if (params?.channel_id) qs.append('channel_id', params.channel_id);
        if (params?.status) qs.append('status', params.status);
        if (params?.limit) qs.append('limit', String(params.limit));
        if (params?.offset) qs.append('offset', String(params.offset));
        const q = qs.toString();
        return this.request<NotificationDeliveryListResponse>(
            `/v1/admin/notifications/deliveries${q ? `?${q}` : ''}`,
        );
    }

    /**
     * List assurance-inbox items — the per-tenant triage queue
     * of findings awaiting human review. All filters optional.
     *
     * GET /v1/admin/assurance-inbox
     */
    async listAssuranceInbox(params?: {
        state?: 'open' | 'acknowledged' | 'resolved';
        severity?: 'info' | 'warning' | 'critical';
        category?: string;
        ai_system_id?: string;
        /** `native` (Brutor's own), `external` (every partner's) or `external:<name>` (one partner's). */
        source?: string;
        limit?: number;
        offset?: number;
    }): Promise<AssuranceInboxListResponse> {
        const qs = new URLSearchParams();
        if (params?.state) qs.append('state', params.state);
        if (params?.severity) qs.append('severity', params.severity);
        if (params?.category) qs.append('category', params.category);
        if (params?.source) qs.append('source', params.source);
        if (params?.ai_system_id) qs.append('ai_system_id', params.ai_system_id);
        if (params?.limit) qs.append('limit', String(params.limit));
        if (params?.offset) qs.append('offset', String(params.offset));
        const q = qs.toString();
        return this.request<AssuranceInboxListResponse>(
            `/v1/admin/assurance-inbox${q ? `?${q}` : ''}`,
        );
    }

    /**
     * The inbox categories: the built-in ones, then those an extension
     * registers, each with its title and the severities it may be raised with.
     *
     * GET /v1/admin/assurance-inbox/categories
     */
    async getAssuranceInboxCategories(): Promise<AssuranceInboxCategoriesResponse> {
        return this.request<AssuranceInboxCategoriesResponse>('/v1/admin/assurance-inbox/categories');
    }

    /**
     * Badge counts for Mission Control.
     *
     * GET /v1/admin/assurance-inbox/counts
     */
    async getAssuranceInboxCounts(): Promise<AssuranceInboxCounts> {
        return this.request<AssuranceInboxCounts>('/v1/admin/assurance-inbox/counts');
    }

    /**
     * One item with its append-only event trail.
     *
     * GET /v1/admin/assurance-inbox/{item_id}
     */
    async getAssuranceInboxItem(itemId: string): Promise<AssuranceInboxItemDetail> {
        return this.request<AssuranceInboxItemDetail>(
            `/v1/admin/assurance-inbox/${itemId}`,
        );
    }

    /**
     * POST /v1/admin/assurance-inbox/{item_id}/acknowledge
     */
    async acknowledgeAssuranceInboxItem(itemId: string): Promise<AssuranceInboxItem> {
        return this.request<AssuranceInboxItem>(
            `/v1/admin/assurance-inbox/${itemId}/acknowledge`,
            { method: 'POST' },
        );
    }

    /**
     * POST /v1/admin/assurance-inbox/{item_id}/assign
     */
    async assignAssuranceInboxItem(
        itemId: string,
        assignee: string,
    ): Promise<AssuranceInboxItem> {
        return this.request<AssuranceInboxItem>(
            `/v1/admin/assurance-inbox/${itemId}/assign`,
            { method: 'POST', body: JSON.stringify({ assignee } satisfies ApiRequestBody<'/v1/admin/assurance-inbox/{item_id}/assign', 'post'>) },
        );
    }

    /**
     * Resolve with a disposition + note — dispositions are report
     * evidence, so the note is REQUIRED server-side.
     *
     * POST /v1/admin/assurance-inbox/{item_id}/resolve
     */
    async resolveAssuranceInboxItem(
        itemId: string,
        disposition: 'true_positive' | 'false_positive' | 'expected' | 'fixed',
        note: string,
    ): Promise<AssuranceInboxItem> {
        return this.request<AssuranceInboxItem>(
            `/v1/admin/assurance-inbox/${itemId}/resolve`,
            { method: 'POST', body: JSON.stringify({ disposition, note } satisfies ApiRequestBody<'/v1/admin/assurance-inbox/{item_id}/resolve', 'post'>) },
        );
    }

    /**
     * POST /v1/admin/assurance-inbox/{item_id}/reopen
     */
    async reopenAssuranceInboxItem(
        itemId: string,
        reason: string,
    ): Promise<AssuranceInboxItem> {
        return this.request<AssuranceInboxItem>(
            `/v1/admin/assurance-inbox/${itemId}/reopen`,
            { method: 'POST', body: JSON.stringify({ reason } satisfies ApiRequestBody<'/v1/admin/assurance-inbox/{item_id}/reopen', 'post'>) },
        );
    }

    /**
     * POST /v1/admin/assurance-inbox/bulk-acknowledge
     */
    async bulkAcknowledgeAssuranceInbox(
        itemIds: string[],
    ): Promise<ApiResponse<'/v1/admin/assurance-inbox/bulk-acknowledge', 'post'>> {
        return this.request(
            '/v1/admin/assurance-inbox/bulk-acknowledge',
            { method: 'POST', body: JSON.stringify({ item_ids: itemIds } satisfies ApiRequestBody<'/v1/admin/assurance-inbox/bulk-acknowledge', 'post'>) },
        );
    }

    // ── Continuous Assurance Checks ───────────────

    /** GET /v1/admin/assurance-checks */
    async listAssuranceChecks(): Promise<AssuranceCheck[]> {
        return this.request<AssuranceCheck[]>('/v1/admin/assurance-checks');
    }

    /** POST /v1/admin/assurance-checks — creates version 1, disabled. */
    async createAssuranceCheck<Sent>(body: ApiBodyExactly<'/v1/admin/assurance-checks', 'post', Sent>): Promise<AssuranceCheck> {
        return this.request<AssuranceCheck>('/v1/admin/assurance-checks', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * PATCH /v1/admin/assurance-checks/{id} — spec-field changes bump the
     * version and drop enablement until re-approved; enabling records the
     * approver.
     */
    async updateAssuranceCheck<Sent>(
        checkId: string,
        body: ApiBodyExactly<'/v1/admin/assurance-checks/{check_id}', 'patch', Sent>,
    ): Promise<AssuranceCheck> {
        return this.request<AssuranceCheck>(
            `/v1/admin/assurance-checks/${checkId}`,
            { method: 'PATCH', body: JSON.stringify(body) },
        );
    }

    /** DELETE /v1/admin/assurance-checks/{id} */
    async deleteAssuranceCheck(checkId: string): Promise<void> {
        await this.request<void>(`/v1/admin/assurance-checks/${checkId}`, {
            method: 'DELETE',
        });
    }

    /** GET /v1/admin/assurance-checks/{id}/versions — immutable snapshots. */
    async listAssuranceCheckVersions(
        checkId: string,
    ): Promise<AssuranceCheckVersion[]> {
        return this.request<AssuranceCheckVersion[]>(
            `/v1/admin/assurance-checks/${checkId}/versions`,
        );
    }

    /**
     * POST /v1/admin/assurance-checks/{id}/backtest — evaluate the current
     * version against recorded runs. Dispatches nothing, raises nothing.
     */
    async backtestAssuranceCheck(
        checkId: string,
        windowDays: number,
    ): Promise<CheckBacktestResponse> {
        return this.request<CheckBacktestResponse>(
            `/v1/admin/assurance-checks/${checkId}/backtest`,
            { method: 'POST', body: JSON.stringify({ window_days: windowDays } satisfies ApiRequestBody<'/v1/admin/assurance-checks/{check_id}/backtest', 'post'>) },
        );
    }

    /** GET /v1/admin/assurance-checks/{id}/results */
    async listAssuranceCheckResults(
        checkId: string,
        params?: { backtest?: boolean; limit?: number; offset?: number },
    ): Promise<CheckResultListResponse> {
        const qs = new URLSearchParams();
        if (params?.backtest !== undefined) {
            qs.append('backtest', String(params.backtest));
        }
        if (params?.limit !== undefined) qs.append('limit', String(params.limit));
        if (params?.offset !== undefined) qs.append('offset', String(params.offset));
        const q = qs.toString();
        return this.request<CheckResultListResponse>(
            `/v1/admin/assurance-checks/${checkId}/results${q ? `?${q}` : ''}`,
        );
    }

    /**
     * POST /v1/admin/assurance-checks/compile — parse + profile-check +
     * sample-evaluate an expression against the Rust core's evaluator.
     */
    async compileAssuranceCheck(
        expression: string,
        output?: string,
    ): Promise<CheckCompileResponse> {
        return this.request<CheckCompileResponse>(
            '/v1/admin/assurance-checks/compile',
            { method: 'POST', body: JSON.stringify({ expression, output } satisfies ApiRequestBody<'/v1/admin/assurance-checks/compile', 'post'>) },
        );
    }

    /**
     * POST /v1/admin/assurance-checks/compile-assist — NL question →
     * proposed spec. Nothing persists; the operator reviews and creates.
     */
    async compileAssistAssuranceCheck(
        question: string,
        scopeHint?: string,
    ): Promise<CheckCompileAssistResponse> {
        return this.request<CheckCompileAssistResponse>(
            '/v1/admin/assurance-checks/compile-assist',
            {
                method: 'POST',
                body: JSON.stringify({ question, scope_hint: scopeHint } satisfies ApiRequestBody<'/v1/admin/assurance-checks/compile-assist', 'post'>),
            },
        );
    }

    // ── Weekly assurance digest ──────────────────────

    /** GET /v1/admin/assurance-digest — one page of the stored digests (limit 1 to 52), newest first. */
    async listAssuranceDigests(page?: { limit?: number; offset?: number }): Promise<DigestListResponse> {
        return this.request<DigestListResponse>(`/v1/admin/assurance-digest${pageQuery(page)}`);
    }

    /** POST /v1/admin/assurance-digest/preview — current week, live. */
    async previewAssuranceDigest(): Promise<DigestContent> {
        return this.request<DigestContent>('/v1/admin/assurance-digest/preview', {
            method: 'POST',
        });
    }

    /**
     * List system alerts for the current tenant.
     *
     * The server also takes `tenant_scope=all` from a system administrator
     * (every tenant's alerts); nothing here sends it.
     *
     * GET /v1/admin/system-alerts
     */
    async fetchSystemAlerts(params?: {
        status?: 'active' | 'acknowledged' | 'resolved';
        severity?: 'critical' | 'high' | 'medium' | 'low';
        category?:
            | 'downstream_provider'
            | 'downstream_idp'
            | 'downstream_cache'
            | 'downstream_vector_db'
            | 'resource_health'
            | 'infrastructure_threshold'
            | 'internal_error';
    }, whose: AlertsOf = {}): Promise<SystemAlertsListResponse> {
        const filter = new URLSearchParams();
        if (params?.status) filter.append('status', params.status);
        if (params?.severity) filter.append('severity', params.severity);
        if (params?.category) filter.append('category', params.category);
        // Every page: the drawer and its bell hold every alert matching.
        const { rows, last } = await everyPage(
            (page) => {
                const q = new URLSearchParams(filter);
                q.append('limit', String(page.limit));
                q.append('offset', String(page.offset));
                return this.request<SystemAlertsListResponse>(`/v1/admin/system-alerts?${q.toString()}`, whose);
            },
            (r) => r.alerts,
            SYSTEM_ALERTS_PAGE_MAX,
        );
        return { ...last, alerts: rows, limit: rows.length, offset: 0 };
    }

    /**
     * Acknowledge a system alert.
     *
     * Idempotent: acknowledging an already-acknowledged alert returns the
     * existing state instead of erroring. Acknowledged alerts are never
     * auto-resolved — the operator owns them until explicit resolution.
     *
     * POST /v1/admin/system-alerts/{alertId}/acknowledge
     */
    async acknowledgeSystemAlert(
        alertId: string,
        whose: AlertsOf = {},
    ): Promise<SystemAlertAcknowledgeResponse> {
        return this.request<SystemAlertAcknowledgeResponse>(
            `/v1/admin/system-alerts/${alertId}/acknowledge`,
            { method: 'POST', ofNoTenant: whose.ofNoTenant },
        );
    }

    /**
     * Resolve a system alert with an optional note.
     *
     * After resolution the dedup index no longer matches the row, so a
     * new occurrence of the same failure produces a fresh active alert
     * rather than bumping the closed one.
     *
     * POST /v1/admin/system-alerts/{alertId}/resolve
     */
    async resolveSystemAlert(
        alertId: string,
        resolutionNote?: string,
        whose: AlertsOf = {},
    ): Promise<SystemAlertResolveResponse> {
        const body = { resolution_note: resolutionNote ?? null } satisfies ApiRequestBody<'/v1/admin/system-alerts/{alert_id}/resolve', 'post'>;
        return this.request<SystemAlertResolveResponse>(
            `/v1/admin/system-alerts/${alertId}/resolve`,
            {
                method: 'POST',
                body: JSON.stringify(body),
                ofNoTenant: whose.ofNoTenant,
            },
        );
    }
}

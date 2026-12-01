/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The system operations console: overview, counters, caches, audit chains, connections, tasks, sessions, log levels and maintenance.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import { AuditChainReport } from '../types';
import type {
    CacheStatsResponse,
    ConnectionListResponse,
    CounterFilter,
    CounterListResponse,
    DbVacuumResponse,
    LogLevelListResponse,
    MaintenanceStateResponse,
    PoolRecycleResponse,
    RestartRollingResponse,
    RecyclablePoolKind,
    SchedulerListResponse,
    SetLogLevelResponse,
    SystemAuditFacetsResponse,
    SystemAuditFilter,
    SystemAuditListResponse,
    SystemOverviewResponse,
    UsageDeadLetterDetail,
    UsageDeadLetterFilter,
    UsageDeadLetterListResponse,
    UsageDeadLetterReinsertRequest,
    UsageDeadLetterReinsertResponse,
} from '../systemOpsTypes';
import { GatewayAPIError, GatewayApiBase, hasSession } from './base';
import { getRecord, getString } from '../narrow';
import { parseAcknowledgedAction, parseReplicaAcknowledgement, type AcknowledgedAction } from '../replicaAcknowledgement';
import type { ApiBodyExactly, ApiRequestBody, ApiResponse } from '../api/controlPlaneTypes';

export class SystemOpsApi extends GatewayApiBase {

    // ─── System Operations Console ───────────────────────────
    //
    // Tenant-scoped operator surface. Distinct from `getPlatformOverview`
    // above (platform admin only, cross-tenant aggregation). Reads need
    // `system:read`; the action endpoints require `system:operate` or
    // `system:maintenance:toggle` as appropriate — the backend gates,
    // the UI deeply hints disabled state.

    async getSystemOverview(): Promise<SystemOverviewResponse> {
        return this.request<SystemOverviewResponse>('/v1/admin/system/overview');
    }

    // --- Audit hash chains ---------------------------------
    //
    // Both proxy to the Rust core, which owns the canonical row format and is
    // therefore the only thing that can recompute a row hash. A 503 means no
    // check ran — it is never a statement about the records.

    /** One page of the chains, newest first, with the `total` of every chain. */
    async listAuditChains(
        offset = 0,
        limit = 50,
    ): Promise<ApiResponse<'/v1/admin/audit/chains', 'get'>> {
        return this.request<ApiResponse<'/v1/admin/audit/chains', 'get'>>(
            `/v1/admin/audit/chains?limit=${limit}&offset=${offset}`,
        );
    }

    async verifyAuditChain(
        chainId: string,
        fromSeq = 0,
        limit = 10000,
    ): Promise<AuditChainReport> {
        return this.request<AuditChainReport>(
            `/v1/admin/audit/chains/${encodeURIComponent(chainId)}/verify` +
                `?from_seq=${fromSeq}&limit=${limit}`,
            { method: 'POST' },
        );
    }
    // ─── counters-rust-consumer-and-ui ───
    /**
     * Counter list for the Counters page.
     *
     * The backend treats every filter field as optional. We forward
     * them verbatim as query-string params so the request signature
     * matches the FastAPI Query(default=None) shape; an empty value
     * is omitted to avoid sending `?group_id=` (FastAPI would coerce
     * that to empty-string and miss the "unset" intent).
     */
    async listSystemCounters(
        filter: CounterFilter,
    ): Promise<CounterListResponse> {
        const qs = new URLSearchParams();
        if (filter.group_id) qs.set('group_id', filter.group_id);
        if (filter.kind) qs.set('kind', filter.kind);
        if (filter.subject_id) qs.set('subject_id', filter.subject_id);
        if (filter.scope) qs.set('scope', filter.scope);
        if (filter.only_cooling_down) qs.set('only_cooling_down', 'true');
        const suffix = qs.toString();
        return this.request<CounterListResponse>(
            `/v1/admin/system/counters${suffix ? `?${suffix}` : ''}`,
        );
    }

    /**
     * Reset a counter bucket. Every live gateway replica carries it out and
     * acknowledges; the answer says how many applied it, and which did
     * not. 404 for a subject outside the tenant; 503 when it could not be
     * sent (nothing changed, no audit row). Requires `system:operate`.
     */
    async resetSystemCounter<Sent>(body: ApiBodyExactly<'/v1/admin/system/counters/reset', 'post', Sent>): Promise<AcknowledgedAction> {
        return parseAcknowledgedAction(
            await this.request<unknown>('/v1/admin/system/counters/reset', {
                method: 'POST',
                body: JSON.stringify(body),
            }),
            'the counter reset',
        );
    }

    /**
     * Release every cooldown of the subject; acknowledged by the replicas
     * as a reset is. Requires `system:operate`.
     */
    async releaseSystemCooldown<Sent>(body: ApiBodyExactly<'/v1/admin/system/counters/release-cooldown', 'post', Sent>): Promise<AcknowledgedAction> {
        return parseAcknowledgedAction(
            await this.request<unknown>('/v1/admin/system/counters/release-cooldown', {
                method: 'POST',
                body: JSON.stringify(body),
            }),
            'the cooldown release',
        );
    }


    // ─── caches ───
    /**
     * Per-layer cache stats for the System → Caches page. Semantic
     * hit/miss is aggregated from proxy_logs over the last 60 min;
     * other layers surface zeros with a `detail` hint until the
     * gateway-core fan-out reply round-trip ships.
     */
    async listSystemCaches(): Promise<CacheStatsResponse> {
        return this.request<CacheStatsResponse>('/v1/admin/system/caches');
    }

    /**
     * Publish a cache flush via NOTIFY. The audit row is written
     * before NOTIFY so the action is durable even if a replica is
     * briefly offline. The backend validates (layer, scope) pairs
     * via the channel registry — invalid combinations return 4xx
     * with the underlying Pydantic error.
     */
    async flushSystemCache<Sent>(body: ApiBodyExactly<'/v1/admin/system/caches/flush', 'post', Sent>): Promise<{ status: string; channel: string; payload: string }> {
        return this.request('/v1/admin/system/caches/flush', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    }


    // ─── audit ───

    /**
     * List audit rows from the System Console.
     *
     * Multi-value filters are sent as repeated query params (the
     * FastAPI side reads them as `Query(default_factory=list)`).
     * Pagination + sort piggy-back on the same URL — no body
     * needed because the envelope is small and the endpoint is
     * cache-friendly when intermediaries see GETs.
     */
    async listSystemAudit(
        filter: SystemAuditFilter & { limit?: number; offset?: number; sort_order?: 'asc' | 'desc' },
    ): Promise<SystemAuditListResponse> {
        const q = new URLSearchParams();
        for (const v of filter.actions ?? []) q.append('actions', v);
        for (const v of filter.scope_kinds ?? []) q.append('scope_kinds', v);
        for (const v of filter.actor_admin_ids ?? []) q.append('actor_admin_ids', v);
        for (const v of filter.actor_types ?? []) q.append('actor_types', v);
        if (filter.start) q.append('start', filter.start);
        if (filter.end) q.append('end', filter.end);
        if (filter.q) q.append('q', filter.q);
        if (filter.limit !== undefined) q.append('limit', String(filter.limit));
        if (filter.offset !== undefined) q.append('offset', String(filter.offset));
        if (filter.sort_order) q.append('sort_order', filter.sort_order);
        const qs = q.toString();
        return this.request<SystemAuditListResponse>(
            `/v1/admin/system/audit${qs ? `?${qs}` : ''}`,
        );
    }

    /**
     * Faceted counts for the Audit sidebar. Same envelope as
     * listSystemAudit so counts always match the table.
     */
    async getSystemAuditFacets(
        filter: SystemAuditFilter & { per_field_limit?: number },
    ): Promise<SystemAuditFacetsResponse> {
        const q = new URLSearchParams();
        for (const v of filter.actions ?? []) q.append('actions', v);
        for (const v of filter.scope_kinds ?? []) q.append('scope_kinds', v);
        for (const v of filter.actor_admin_ids ?? []) q.append('actor_admin_ids', v);
        for (const v of filter.actor_types ?? []) q.append('actor_types', v);
        if (filter.start) q.append('start', filter.start);
        if (filter.end) q.append('end', filter.end);
        if (filter.q) q.append('q', filter.q);
        if (filter.per_field_limit !== undefined) q.append('per_field_limit', String(filter.per_field_limit));
        const qs = q.toString();
        return this.request<SystemAuditFacetsResponse>(
            `/v1/admin/system/audit/facets${qs ? `?${qs}` : ''}`,
        );
    }

    /**
     * Stream filtered audit rows as CSV. Mirrors the filter shape
     * of listSystemAudit. Resolves to a {blob, filename} so the
     * caller can drive a browser download via createObjectURL.
     */
    async downloadSystemAuditCsv(
        filter: SystemAuditFilter,
    ): Promise<{ blob: Blob; filename?: string }> {
        const q = new URLSearchParams();
        for (const v of filter.actions ?? []) q.append('actions', v);
        for (const v of filter.scope_kinds ?? []) q.append('scope_kinds', v);
        for (const v of filter.actor_admin_ids ?? []) q.append('actor_admin_ids', v);
        for (const v of filter.actor_types ?? []) q.append('actor_types', v);
        if (filter.start) q.append('start', filter.start);
        if (filter.end) q.append('end', filter.end);
        if (filter.q) q.append('q', filter.q);
        const qs = q.toString();
        return this.streamExport(
            `/v1/admin/system/audit/export${qs ? `?${qs}` : ''}`,
            'export_system_audit',
        );
    }


    // ─── connections ───

    /**
     * List outbound connection pools.
     *
     * Backend builds one entry per known pool: Postgres (real SQLAlchemy
     * stats), Redis (honest 'unknown' until a persistent client lands),
     * Qdrant (one client per request, latency from system_alerts), and
     * one entry per configured LLM provider. Requires `system:read`.
     */
    async listSystemConnections(): Promise<ConnectionListResponse> {
        return this.request<ConnectionListResponse>(
            '/v1/admin/system/connections',
        );
    }

    /**
     * Recycle a pool. `postgres` disposes the Control Plane's pool;
     * `redis` has every live gateway replica reopen its Redis connection
     * and acknowledge, as a counter reset does. Requires `system:operate`.
     */
    async recycleSystemPool<Sent extends { kind: RecyclablePoolKind }>(body: ApiBodyExactly<'/v1/admin/system/connections/recycle', 'post', Sent>): Promise<PoolRecycleResponse> {
        const answer = await this.request<unknown>('/v1/admin/system/connections/recycle', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
        const status = getString(answer, 'status');
        if (status === undefined) throw new Error("The Control Plane's answer about the recycle could not be read.");
        const acknowledgement = getRecord(answer, 'acknowledgement');
        return {
            kind: body.kind,
            status,
            detail: getString(answer, 'detail') ?? '',
            acknowledgement: acknowledgement === undefined ? null : parseReplicaAcknowledgement(acknowledgement, 'the recycle'),
        };
    }


    // ─── tasks ───

    /**
     * GET /v1/admin/system/tasks — list background scheduler status.
     * Requires `system:read`. Returns one entry per KNOWN_SCHEDULERS
     * constant; rows that have never been paused appear with default
     * state synthesised by the backend.
     */
    async listSystemTasks(): Promise<SchedulerListResponse> {
        return this.request<SchedulerListResponse>('/v1/admin/system/tasks');
    }

    /**
     * POST /v1/admin/system/tasks/trigger — fire one out-of-band tick.
     * Requires `system:operate`. No mutation on scheduler_runtime_state.
     */
    async triggerSystemTask<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/tasks/trigger', 'post', Sent>,
    ): Promise<{ status: string; channel: string; payload: string }> {
        return this.request('/v1/admin/system/tasks/trigger', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * POST /v1/admin/system/tasks/pause — flip paused=TRUE + NOTIFY.
     * Requires `system:operate`. Idempotent.
     */
    async pauseSystemTask<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/tasks/pause', 'post', Sent>,
    ): Promise<{ status: string; channel: string; payload: string }> {
        return this.request('/v1/admin/system/tasks/pause', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * POST /v1/admin/system/tasks/resume — flip paused=FALSE + NOTIFY.
     * Requires `system:operate`. Idempotent.
     */
    async resumeSystemTask<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/tasks/resume', 'post', Sent>,
    ): Promise<{ status: string; channel: string; payload: string }> {
        return this.request('/v1/admin/system/tasks/resume', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }


    // ─── sessions ───

    // ─── System Operations — Sessions ──────────────────
    //
    // Tenant-scoped session enumeration + revoke. The list path takes a
    // single `kind` query param so the UI can render one table component
    // across the three credential families. Revoke writes an audit row
    // server-side and publishes `brutor:session:revoke` NOTIFY before
    // returning 202.

    /** One page of the live sessions of a kind, with the `total` of the kind. */
    async listSystemSessions(
        kind: 'admin' | 'portal' | 'api_key',
        offset = 0,
        limit = 50,
    ): Promise<import('../systemOpsTypes').SessionListResponse> {
        return this.request<import('../systemOpsTypes').SessionListResponse>(
            `/v1/admin/system/sessions?kind=${encodeURIComponent(kind)}&limit=${limit}&offset=${offset}`,
        );
    }

    async revokeSystemSession<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/sessions/revoke', 'post', Sent>,
    ): Promise<import('../systemOpsTypes').SessionRevokeResponse> {
        return this.request<import('../systemOpsTypes').SessionRevokeResponse>(
            '/v1/admin/system/sessions/revoke',
            {
                method: 'POST',
                body: JSON.stringify(body),
            },
        );
    }


    // ─── logs ───

    /**
     * GET /v1/admin/system/logs/levels — curated module list + any
     * ad-hoc overrides. Both LIVE effective levels and persisted
     * override metadata so the UI can highlight drift.
     */
    async getLogLevels(): Promise<LogLevelListResponse> {
        return this.request<LogLevelListResponse>('/v1/admin/system/logs/levels');
    }

    /**
     * POST /v1/admin/system/logs/levels — mutate a module's runtime
     * level. Default scope='all' fans the change out across replicas
     * via Postgres NOTIFY. Requires system:operate; the backend gates.
     */
    async setLogLevel<Sent>(body: ApiBodyExactly<'/v1/admin/system/logs/levels', 'post', Sent>): Promise<SetLogLevelResponse> {
        return this.request<SetLogLevelResponse>('/v1/admin/system/logs/levels', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /**
     * Open a WebSocket to the runtime log tail.
     *
     * A WebSocket upgrade carries no CSRF token, and the session is never
     * put in an address. The tail opens with
     * a ticket: `POST /v1/admin/system/logs/tail/ticket` (authenticated like
     * any request, `system:read`) answers a random, single-use ticket good
     * for 30 seconds, presented as `?ticket=…`. The socket is `wss://`
     * whenever the base URL is `https://`.
     *
     * Resolves to null without a session or where the browser has no
     * WebSocket; a refused ticket request rejects.
     */
    async openLogsWebSocket(level?: string, module?: string): Promise<WebSocket | null> {
        if (!hasSession()) return null;
        if (typeof window === 'undefined' || typeof window.WebSocket === 'undefined') {
            return null;
        }
        const { ticket } = await this.request<ApiResponse<'/v1/admin/system/logs/tail/ticket', 'post'>>(
            '/v1/admin/system/logs/tail/ticket',
            { method: 'POST' },
        );
        const wsBase = this.baseUrl.replace(/^http/, 'ws');
        const params = new URLSearchParams({ ticket });
        if (level) params.set('level', level);
        if (module) params.set('module', module);
        return new WebSocket(`${wsBase}/v1/admin/system/logs/tail?${params.toString()}`);
    }


        // ─── maintenance ───
    /**
     * Read the per-tenant maintenance state. Used by the System →
     * Maintenance page and by the portal banner to colour the
     * "tenant is in read-only mode" pill.
     */
    async getMaintenance(): Promise<MaintenanceStateResponse> {
        return this.request<MaintenanceStateResponse>(
            '/v1/admin/system/maintenance',
        );
    }

    /**
     * Toggle maintenance mode. Server enforces system:maintenance:toggle;
     * UI also gates the buttons client-side for the disabled affordance.
     */
    async patchMaintenance<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/maintenance', 'patch', Sent>,
    ): Promise<MaintenanceStateResponse> {
        return this.request<MaintenanceStateResponse>(
            '/v1/admin/system/maintenance',
            { method: 'PATCH', body: JSON.stringify(body) },
        );
    }

    /**
     * Record an operator-initiated rolling restart in the Audit log.
     * Does NOT actually restart any process — the real rollout is
     * operator-driven via kubectl/ECS tooling.
     */
    async restartRolling<Sent>(
        body: ApiBodyExactly<'/v1/admin/system/maintenance/restart-rolling', 'post', Sent>,
    ): Promise<RestartRollingResponse> {
        return this.request<RestartRollingResponse>(
            '/v1/admin/system/maintenance/restart-rolling',
            { method: 'POST', body: JSON.stringify(body) },
        );
    }

    /**
     * Execute VACUUM ANALYZE on a whitelisted table.
     * Endpoint enforces the whitelist; a non-whitelisted table 400s.
     */
    async dbVacuum<Sent>(body: ApiBodyExactly<'/v1/admin/system/maintenance/db-vacuum', 'post', Sent>): Promise<DbVacuumResponse> {
        return this.request<DbVacuumResponse>(
            '/v1/admin/system/maintenance/db-vacuum',
            { method: 'POST', body: JSON.stringify(body) },
        );
    }

    // ─── usage dead letters ───

    /**
     * GET /v1/admin/system/usage-dead-letters — usage records the gateway
     * set aside because the database kept refusing them. Requires
     * `system:read`.
     */
    async listUsageDeadLetters(
        filter: UsageDeadLetterFilter = {},
    ): Promise<UsageDeadLetterListResponse> {
        const q = new URLSearchParams();
        if (filter.status) q.set('status', filter.status);
        if (filter.unattributed) q.set('unattributed', 'true');
        if (filter.limit !== undefined) q.set('limit', String(filter.limit));
        if (filter.offset !== undefined) q.set('offset', String(filter.offset));
        const qs = q.toString();
        return this.request<UsageDeadLetterListResponse>(
            `/v1/admin/system/usage-dead-letters${qs ? `?${qs}` : ''}`,
        );
    }

    /** GET /v1/admin/system/usage-dead-letters/{id}. Requires `system:read`. */
    async getUsageDeadLetter(id: string): Promise<UsageDeadLetterDetail> {
        return this.request<UsageDeadLetterDetail>(
            `/v1/admin/system/usage-dead-letters/${encodeURIComponent(id)}`,
        );
    }

    /**
     * POST /v1/admin/system/usage-dead-letters/{id}/reinsert — write the
     * record (with corrections) to the usage ledger. Requires
     * `system:operate`. Idempotent. A record the database refuses again is
     * answered 422 with `outcome: refused`: that is an outcome, returned
     * here, not thrown.
     */
    async reinsertUsageDeadLetter(
        id: string,
        body: UsageDeadLetterReinsertRequest,
    ): Promise<UsageDeadLetterReinsertResponse> {
        try {
            return await this.request<UsageDeadLetterReinsertResponse>(
                `/v1/admin/system/usage-dead-letters/${encodeURIComponent(id)}/reinsert`,
                { method: 'POST', body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/system/usage-dead-letters/{dead_letter_id}/reinsert', 'post'>) },
            );
        } catch (e) {
            if (
                e instanceof GatewayAPIError
                && e.status === 422
                && getString(e.details, 'outcome') === 'refused'
            ) {
                return e.details as UsageDeadLetterReinsertResponse;
            }
            throw e;
        }
    }
}

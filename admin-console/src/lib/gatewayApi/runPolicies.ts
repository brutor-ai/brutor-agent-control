/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run policies, fact extractors, a run's history and the trust of fact
 * sources.
 *
 * A module of the Admin Console's API client. Its methods are installed on
 * `GatewayApiClient` by the module registry (./modules.ts); call them on the
 * client, not on this class. Every answer is read through `lib/runPolicies.ts`.
 */

import type { ApiRequestBody } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';
import {
    parseBacktestJob,
    parseBacktestSamplesPage,
    parseProposal,
    type BacktestJob,
    type BacktestSamplesPage,
    type PolicyProposal,
} from '../runPolicyBacktest';
import {
    parseExtractorTest,
    parseFactExtractor,
    parseFactExtractorList,
    parseRunEventsPage,
    parseRunPolicy,
    parseRunPolicyDecisions,
    parseRunPolicyList,
    parseToolFactTrust,
    type ExtractorTestResult,
    type FactDeclaration,
    type FactExtractor,
    type FactExtractorList,
    type RunEventsPage,
    type RunPolicy,
    type RunPolicyDecision,
    type RunPolicyList,
    type RunPolicyRule,
    type ToolFactTrust,
    type ToolFactTrustRow,
} from '../runPolicies';
import { parseCheckOutcome, parseConditionSchema, type CheckOutcome, type ConditionSchema } from '../runPolicyChecks';
import { fetchEveryPage, pageQuery } from '../paging';

export class RunPoliciesApi extends GatewayApiBase {
    async listRunPolicies(aiSystemId: string): Promise<RunPolicyList> {
        return parseRunPolicyList(await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies`));
    }

    /** Create; 422 `run_policy_invalid` with `problems[]` at field paths, 409 `run_policy_exists`. */
    async createRunPolicy(aiSystemId: string, rule: RunPolicyRule, enabled = true): Promise<RunPolicy> {
        const body = { ...rule, enabled } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies', 'post'>;
        return parseRunPolicy(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies`, {
                method: 'POST',
                body: JSON.stringify(body),
            }),
        );
    }

    /** Full replace; the body's `id` must equal the path. */
    async updateRunPolicy(aiSystemId: string, policyId: string, rule: RunPolicyRule, enabled = true): Promise<RunPolicy> {
        const body = { ...rule, id: policyId, enabled } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}', 'put'>;
        return parseRunPolicy(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/${encodeURIComponent(policyId)}`, {
                method: 'PUT',
                body: JSON.stringify(body),
            }),
        );
    }

    /**
     * What saving a draft would do, saving nothing: the problems that stop the
     * save, the save-time checks against the system's other rules, and `save`.
     * A draft carrying the `id` of a stored rule is checked as that rule's edit.
     * 503 `condition_evaluator_unavailable` while a draft with a condition
     * cannot be compiled.
     */
    async checkRunPolicy(aiSystemId: string, draft: RunPolicyRule, enabled = true): Promise<CheckOutcome> {
        return parseCheckOutcome(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/check`, {
                method: 'POST',
                body: JSON.stringify({ definition: draft, enabled } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies/check', 'post'>),
            }),
        );
    }

    /** What a condition can read: the profiles' variables, members and functions, the budgets, and this system's actions with their facts. */
    async getRunPolicyConditionSchema(aiSystemId: string): Promise<ConditionSchema> {
        return parseConditionSchema(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/condition-schema`),
        );
    }

    async deleteRunPolicy(aiSystemId: string, policyId: string): Promise<void> {
        await this.request<void>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/${encodeURIComponent(policyId)}`, { method: 'DELETE' });
    }

    /**
     * Start a backtest job over the last `windowDays` days: of a stored policy
     * (its own rule, or `definition` in its place), or of an unsaved draft
     * (`policyId` null, `definition` required). 429 `backtest_busy`, 503
     * `backtest_unavailable`, 422 as at save.
     */
    async startRunPolicyBacktest(
        aiSystemId: string,
        policyId: string | null,
        windowDays: number,
        definition?: RunPolicyRule,
    ): Promise<BacktestJob> {
        const system = encodeURIComponent(aiSystemId);
        if (policyId === null) {
            const body = { definition, window_days: windowDays } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies/backtest', 'post'>;
            return parseBacktestJob(
                await this.request<unknown>(`/v1/admin/ai-systems/${system}/run-policies/backtest`, { method: 'POST', body: JSON.stringify(body) }),
            );
        }
        const body = { ...(definition ? { definition } : {}), window_days: windowDays } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}/backtest', 'post'>;
        return parseBacktestJob(
            await this.request<unknown>(`/v1/admin/ai-systems/${system}/run-policies/${encodeURIComponent(policyId)}/backtest`, { method: 'POST', body: JSON.stringify(body) }),
        );
    }

    async fetchRunPolicyBacktest(aiSystemId: string, jobId: string): Promise<BacktestJob> {
        return parseBacktestJob(
            await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/backtest-jobs/${encodeURIComponent(jobId)}`,
            ),
        );
    }

    /** One page of every step a succeeded backtest would have refused; `after` is the previous page's `next`. */
    async fetchRunPolicyBacktestSamples(aiSystemId: string, jobId: string, params?: { after?: string; limit?: number }): Promise<BacktestSamplesPage> {
        const q = new URLSearchParams();
        if (params?.after) q.set('after', params.after);
        if (params?.limit) q.set('limit', String(params.limit));
        const suffix = q.toString() ? `?${q.toString()}` : '';
        return parseBacktestSamplesPage(
            await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/backtest-jobs/${encodeURIComponent(jobId)}/samples${suffix}`,
            ),
        );
    }

    /** Cancel a queued or running job (`run_policy:manage`); a finished job is returned unchanged. */
    async cancelRunPolicyBacktest(aiSystemId: string, jobId: string): Promise<BacktestJob> {
        return parseBacktestJob(
            await this.request<unknown>(
                `/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/backtest-jobs/${encodeURIComponent(jobId)}`,
                { method: 'DELETE' },
            ),
        );
    }

    /** Draft policies from a baseline metric (`run_policy:manage`); nothing is saved. 422 `not_enough_runs`. */
    async proposeRunPolicies(aiSystemId: string, metricKey: string, windowDays = 14, margin = 0.2): Promise<PolicyProposal> {
        const body = { metric_key: metricKey, window_days: windowDays, margin } satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/run-policies/propose', 'post'>;
        return parseProposal(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/run-policies/propose`, {
                method: 'POST',
                body: JSON.stringify(body),
            }),
        );
    }

    async listFactExtractors(aiSystemId: string): Promise<FactExtractorList> {
        return parseFactExtractorList(await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/fact-extractors`));
    }

    async createFactExtractor(aiSystemId: string, extractor: { action: string; phase: string; facts: FactDeclaration[] }): Promise<FactExtractor> {
        const body = extractor satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/fact-extractors', 'post'>;
        return parseFactExtractor(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/fact-extractors`, { method: 'POST', body: JSON.stringify(body) }),
        );
    }

    async updateFactExtractor(
        aiSystemId: string,
        extractorId: string,
        extractor: { action: string; phase: string; facts: FactDeclaration[] },
    ): Promise<FactExtractor> {
        const body = extractor satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/fact-extractors/{extractor_id}', 'put'>;
        return parseFactExtractor(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/fact-extractors/${encodeURIComponent(extractorId)}`, {
                method: 'PUT',
                body: JSON.stringify(body),
            }),
        );
    }

    async deleteFactExtractor(aiSystemId: string, extractorId: string): Promise<void> {
        await this.request<void>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/fact-extractors/${encodeURIComponent(extractorId)}`, { method: 'DELETE' });
    }

    /** Try an extractor on a pasted result or a recorded call of the system (422 `recorded_result_incomplete`). */
    async testFactExtractor(
        aiSystemId: string,
        body: { extractor: { action: string; phase: string; facts: FactDeclaration[] }; result?: unknown; proxy_log_id?: string },
    ): Promise<ExtractorTestResult> {
        const wire = body satisfies ApiRequestBody<'/v1/admin/ai-systems/{ai_system_id}/fact-extractors/test', 'post'>;
        return parseExtractorTest(
            await this.request<unknown>(`/v1/admin/ai-systems/${encodeURIComponent(aiSystemId)}/fact-extractors/test`, { method: 'POST', body: JSON.stringify(wire) }),
        );
    }

    /** One page of a run's history, by `seq`; `limit` is at most 500. */
    async fetchRunEvents(runId: string, params?: { afterSeq?: number; limit?: number }): Promise<RunEventsPage> {
        const q = new URLSearchParams();
        if (params?.afterSeq) q.set('after_seq', String(params.afterSeq));
        if (params?.limit) q.set('limit', String(params.limit));
        const suffix = q.toString() ? `?${q.toString()}` : '';
        return parseRunEventsPage(await this.request<unknown>(`/v1/admin/runs/${encodeURIComponent(runId)}/events${suffix}`));
    }

    async fetchRunPolicyDecisions(runId: string): Promise<RunPolicyDecision[]> {
        // Every page: a run may hold more verdicts than one page serves.
        return parseRunPolicyDecisions(
            await fetchEveryPage(
                (page) =>
                    this.request<unknown>(`/v1/admin/runs/${encodeURIComponent(runId)}/policy-decisions${pageQuery(page)}`),
                'decisions',
            ),
        );
    }

    async fetchToolFactTrust(serverId: string): Promise<ToolFactTrust> {
        return parseToolFactTrust(await this.request<unknown>(`/v1/admin/mcp-servers/${encodeURIComponent(serverId)}/tool-fact-trust`));
    }

    /** Full replace of the per-tool overrides (at most 256). */
    async putToolFactTrust(serverId: string, overrides: ToolFactTrustRow[]): Promise<ToolFactTrust> {
        const body = { overrides: Array.from(overrides, (o) => ({ tool_name: o.toolName, trusted: o.trusted })) } satisfies ApiRequestBody<'/v1/admin/mcp-servers/{server_id}/tool-fact-trust', 'put'>;
        return parseToolFactTrust(
            await this.request<unknown>(`/v1/admin/mcp-servers/${encodeURIComponent(serverId)}/tool-fact-trust`, {
                method: 'PUT',
                body: JSON.stringify(body),
            }),
        );
    }

    /** The trust of an MCP server as a fact source: needs `mcp:server:update` and `run_policy:manage`. */
    async setMcpServerFactTrust(serverId: string, trusted: boolean): Promise<void> {
        await this.request<unknown>(`/v1/admin/mcp-servers/${encodeURIComponent(serverId)}`, {
            method: 'PATCH',
            body: JSON.stringify({ trusted_fact_source: trusted } satisfies ApiRequestBody<'/v1/admin/mcp-servers/{server_id}', 'patch'>),
        });
    }

    async setAgentSkillFactTrust(skillId: string, trusted: boolean): Promise<void> {
        await this.request<unknown>(`/v1/admin/agent-skills/${encodeURIComponent(skillId)}`, {
            method: 'PATCH',
            body: JSON.stringify({ trusted_fact_source: trusted } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}', 'patch'>),
        });
    }

    async setAgentCardFactTrust(cardId: string, trusted: boolean): Promise<void> {
        await this.request<unknown>(`/v1/admin/agent-cards/${encodeURIComponent(cardId)}`, {
            method: 'PATCH',
            body: JSON.stringify({ trusted_fact_source: trusted } satisfies ApiRequestBody<'/v1/admin/agent-cards/{card_id}', 'patch'>),
        });
    }

    /**
     * An AI System's run timeouts: `run_idle_timeout_seconds` (null restores
     * the 24 h default) and `a2a_pending_timeout_seconds` (60 to 86400; null
     * restores the 1 h default). Only the members given are sent.
     */
    async setAISystemRunTimeouts(
        groupId: string,
        timeouts: { run_idle_timeout_seconds?: number | null; a2a_pending_timeout_seconds?: number | null },
    ): Promise<void> {
        await this.request<unknown>(`/v1/admin/resource-groups/${encodeURIComponent(groupId)}`, {
            method: 'PATCH',
            body: JSON.stringify(timeouts satisfies ApiRequestBody<'/v1/admin/resource-groups/{group_id}', 'patch'>),
        });
    }
}

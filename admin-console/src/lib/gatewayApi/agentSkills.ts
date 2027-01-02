/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Agent skills: lifecycle, catalog, files, sources and export. (The skill
 * workflow builder is not in this release: its routes are not called.)
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import type {
    AgentSkillConfig,
    AgentSkillCreateRequest,
    AgentSkillListResponse,
    AgentSkillDetailResponse,
    AgentSkillCatalogResponse,
    AgentSkillImportResponse,
    SkillValidationResponse,
    AgentSkillSearchResponse,
    ExecutionSummary,
    AgentSkillResource,
    AgentSkillResourceListResponse,
    AgentSkillScript,
    AgentSkillScriptListResponse,
    AgentSkillAsset,
    AgentSkillAssetListResponse,
    SkillSourceResponse,
    SkillSourceListResponse,
    SkillRunnerStatus,
} from '../agentSkillTypes';
import { GatewayApiBase } from './base';
import { everyPage } from '../paging';

/** The scan and scan-request routes' largest page. */
const SKILL_SCANS_PAGE_MAX = 200;
import type { ApiBodyExactly, ApiRequestBody, ApiResponse } from '../api/controlPlaneTypes';
import type { SkillPricingTable } from '../declaredPrices';
import type {
    AdmissionDecision,
    AdmissionException,
    AdmissionPolicyInForce,
    AdmissionPolicyUpdateBody,
    ConformanceRowReport,
    ConformanceUploadReport,
    EvidenceList,
    ExceptionGrantBody,
    ScanRequestRecord,
    ScanResult,
} from '../skillAdmission';
import type { DependencyInventory, InventoryResponse } from '../skillProvenance';
import type { PinResult, RevokeResult, SelectionResult, SkillVersionsView } from '../skillLifecycle';
import { BLOCK_LIST_PAGE, USE_PAGE } from '../skillBlockList';
import type {
    BlockAdded,
    BlockLifted,
    BlockList,
    BlockPreview,
    BlockRequest,
    BlockState,
    BlockTarget,
    SkillUse,
    SkillUseEntries,
    UseBy,
} from '../skillBlockList';
import type { DistributionState } from '../skillDistribution';

export class AgentSkillsApi extends GatewayApiBase {

    // ============================================================================
    // Agent Skill CRUD
    // ============================================================================

    /**
     * List all agent skills for the current tenant.
     * Returns a dict keyed by skill ID (matches LLM listing pattern).
     */
    async listAgentSkills(params?: {
        status?: string;
        enabled?: boolean;
        category?: string;
        include_groups?: boolean;
        include_content?: boolean;
    }): Promise<AgentSkillListResponse> {
        const searchParams = new URLSearchParams();
        if (params?.status) searchParams.append('status', params.status);
        if (params?.enabled !== undefined) searchParams.append('enabled', String(params.enabled));
        if (params?.category) searchParams.append('category', params.category);
        if (params?.include_groups !== undefined) searchParams.append('include_groups', String(params.include_groups));
        if (params?.include_content !== undefined) searchParams.append('include_content', String(params.include_content));

        const qs = searchParams.toString();
        const url = qs ? `/v1/admin/agent-skills?${qs}` : '/v1/admin/agent-skills';
        return this.request<AgentSkillListResponse>(url, { method: 'GET' });
    }

    /**
     * Get a single agent skill by ID with full details.
     */
    async getAgentSkill(skillId: string): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}`,
            { method: 'GET' }
        );
        return response.skill;
    }

    /**
     * Create a new agent skill.
     *
     * Returns the full DetailResponse so callers can read the
     * `auto_bound_server_group_ids` side-effect field — the
     * backend auto-binds the system Agent Skill MCP server to any
     * group that lacks it whenever a skill→group assignment runs,
     * and the UI surfaces a toast informing the admin. Pre-bound
     * groups return an empty array / null.
     */
    async createAgentSkill(data: AgentSkillCreateRequest): Promise<AgentSkillDetailResponse> {
        return this.request<AgentSkillDetailResponse>(
            '/v1/admin/agent-skills',
            { method: 'POST', body: JSON.stringify(data satisfies ApiRequestBody<'/v1/admin/agent-skills', 'post'>) }
        );
    }

    /**
     * Declare a skill's price per invocation, or remove it with null. The
     * price belongs to the skill, not to a version: a published skill's
     * price can be changed. A price the Control Plane refuses is its 422
     * `skill_pricing_invalid`.
     */
    async setAgentSkillPricing(skillId: string, pricing: SkillPricingTable | null): Promise<AgentSkillDetailResponse> {
        return this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}`,
            {
                method: 'PATCH',
                body: JSON.stringify({ pricing } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}', 'patch'>),
            }
        );
    }

    /**
     * Update an existing agent skill (partial update).
     * Published skills cannot be updated. Returns the full
     * DetailResponse for the same reason as createAgentSkill —
     * see comment there.
     */
    async updateAgentSkill<Sent>(skillId: string, data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}', 'patch', Sent>): Promise<AgentSkillDetailResponse> {
        return this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}`,
            { method: 'PATCH', body: JSON.stringify(data) }
        );
    }

    /**
     * Delete an agent skill.
     */
    async deleteAgentSkill(skillId: string): Promise<{ success: boolean; message: string }> {
        return this.request<{ success: boolean; message: string }>(
            `/v1/admin/agent-skills/${skillId}`,
            { method: 'DELETE' }
        );
    }

    /**
     * Bulk-delete agent skills. Published skills are skipped (returned in
     * `skipped` with a reason) rather than failing the whole call.
     */
    async bulkDeleteAgentSkills(skillIds: string[]): Promise<{
        deleted: string[];
        skipped: { skill_id: string; reason: string }[];
        deleted_count: number;
        skipped_count: number;
    }> {
        return this.request(
            `/v1/admin/agent-skills/bulk-delete`,
            { method: 'POST', body: JSON.stringify({ skill_ids: skillIds } satisfies ApiRequestBody<'/v1/admin/agent-skills/bulk-delete', 'post'>) }
        );
    }

    // ============================================================================
    // Agent Skill Lifecycle
    // ============================================================================

    /**
     * Validate a skill against agentskills.io spec compliance.
     * Transitions: draft → validated (if valid).
     */
    async validateAgentSkill(skillId: string): Promise<SkillValidationResponse> {
        return this.request<SkillValidationResponse>(
            `/v1/admin/agent-skills/${skillId}/validate`,
            { method: 'POST' }
        );
    }

    /**
     * Publish a skill (draft/validated → published). Its content was fixed
     * when it left draft; a change is a new version.
     */
    async publishAgentSkill(skillId: string): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/publish`,
            { method: 'POST' }
        );
        return response.skill;
    }

    /**
     * Create a new draft version copied from this one (its content, files,
     * egress allow-list and group assignments with their settings). Without
     * `version`, the Control Plane takes the next patch after the highest
     * version of the skill's name.
     */
    async createAgentSkillVersion(skillId: string, version?: string): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/versions`,
            { method: 'POST', body: JSON.stringify((version ? { version } : {}) satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/versions', 'post'>) }
        );
        return response.skill;
    }

    /**
     * Deprecate a published skill.
     * Still executable but marked as superseded.
     */
    async deprecateAgentSkill(skillId: string, reason: string): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/deprecate`,
            { method: 'POST', body: JSON.stringify({ skill_id: skillId, reason } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/deprecate', 'post'>) }
        );
        return response.skill;
    }

    /**
     * Archive a skill (any status → archived).
     * Fully disables the skill.
     */
    async archiveAgentSkill(skillId: string): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/archive`,
            { method: 'POST' }
        );
        return response.skill;
    }

    // ============================================================================
    // Agent Skill Import
    // ============================================================================

    /**
     * Import agent skills from zip file(s).
     * Each zip should contain a SKILL.md at the root directory level.
     * Skills are imported as DRAFT and assigned to the Default Resource Group.
     */
    async importAgentSkills(files: File[]): Promise<AgentSkillImportResponse> {
        const formData = new FormData();
        for (const file of files) {
            formData.append('files', file);
        }
        return this.request<AgentSkillImportResponse>(
            '/v1/admin/agent-skills/import',
            {
                method: 'POST',
                body: formData,
                headers: {} // Let browser set Content-Type for FormData
            }
        );
    }

    // ============================================================================
    // Agent Skill Catalog & Search
    // ============================================================================

    /**
     * Get lightweight skill catalog (published + enabled only).
     * ~50-100 tokens per entry. For agent discovery.
     */
    async getAgentSkillCatalog(): Promise<AgentSkillCatalogResponse> {
        return this.request<AgentSkillCatalogResponse>(
            '/v1/admin/agent-skills/catalog',
            { method: 'GET' }
        );
    }

    /**
     * Advanced search across skills with pagination and filtering.
     */
    async searchAgentSkills<Sent>(request: ApiBodyExactly<'/v1/admin/agent-skills/search', 'post', Sent>): Promise<AgentSkillSearchResponse> {
        return this.request<AgentSkillSearchResponse>(
            '/v1/admin/agent-skills/search',
            { method: 'POST', body: JSON.stringify(request) }
        );
    }

    // ============================================================================
    // Agent Skill Group Assignments
    // ============================================================================

    /**
     * Assign skill to additional groups (merges with existing).
     */
    async assignSkillToGroups(skillId: string, groupIds: string[]): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/groups`,
            { method: 'POST', body: JSON.stringify({ group_ids: groupIds } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/groups', 'post'>) }
        );
        return response.skill;
    }

    /**
     * Remove skill from groups.
     */
    async removeSkillFromGroups(skillId: string, groupIds: string[]): Promise<AgentSkillConfig> {
        const response = await this.request<AgentSkillDetailResponse>(
            `/v1/admin/agent-skills/${skillId}/groups`,
            { method: 'DELETE', body: JSON.stringify({ group_ids: groupIds }) }
        );
        return response.skill;
    }

    // ============================================================================
    // Agent Skill Executions
    // ============================================================================

    /**
     * List executions for a skill (with pagination).
     */
    async listAgentSkillExecutions(
        skillId: string,
        params?: { status?: string; offset?: number; limit?: number }
    ): Promise<{ executions: ExecutionSummary[]; total: number }> {
        const searchParams = new URLSearchParams();
        if (params?.status) searchParams.append('status', params.status);
        if (params?.offset !== undefined) searchParams.append('offset', String(params.offset));
        if (params?.limit !== undefined) searchParams.append('limit', String(params.limit));

        const qs = searchParams.toString();
        const url = qs
            ? `/v1/admin/agent-skills/${skillId}/executions?${qs}`
            : `/v1/admin/agent-skills/${skillId}/executions`;

        return this.request<{ executions: ExecutionSummary[]; total: number }>(url, { method: 'GET' });
    }

    /**
     * Get a single execution detail.
     */
    async getAgentSkillExecution(executionId: string): Promise<any> {
        const response = await this.request<{ execution: any }>(
            `/v1/admin/agent-skills/executions/${executionId}`,
            { method: 'GET' }
        );
        return response.execution;
    }

    // =============================================================================
    // Skill Resources (references/ directory)
    // =============================================================================

    /**
     * List all resource files for a skill (without content bodies).
     */
    async listSkillResources(skillId: string): Promise<AgentSkillResourceListResponse> {
        return this.request<AgentSkillResourceListResponse>(
            `/v1/admin/agent-skills/${skillId}/resources`,
            { method: 'GET' }
        );
    }

    /**
     * Get a single resource file including its content.
     */
    async getSkillResource(skillId: string, resourceId: string): Promise<AgentSkillResource> {
        const resp = await this.request<{ resource: AgentSkillResource }>(
            `/v1/admin/agent-skills/${skillId}/resources/${resourceId}`,
            { method: 'GET' }
        );
        return resp.resource;
    }

    /**
     * Create a new resource file for a skill.
     */
    async createSkillResource<Sent>(
        skillId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/resources', 'post', Sent>): Promise<AgentSkillResource> {
        const resp = await this.request<{ resource: AgentSkillResource }>(
            `/v1/admin/agent-skills/${skillId}/resources`,
            { method: 'POST', body: JSON.stringify(data) }
        );
        return resp.resource;
    }

    /**
     * Update a resource file.
     */
    async updateSkillResource<Sent>(
        skillId: string,
        resourceId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/resources/{resource_id}', 'patch', Sent>
    ): Promise<AgentSkillResource> {
        const resp = await this.request<{ resource: AgentSkillResource }>(
            `/v1/admin/agent-skills/${skillId}/resources/${resourceId}`,
            { method: 'PATCH', body: JSON.stringify(data) }
        );
        return resp.resource;
    }

    /**
     * Delete a resource file.
     */
    async deleteSkillResource(
        skillId: string,
        resourceId: string
    ): Promise<{ success: boolean; message: string }> {
        return this.request<{ success: boolean; message: string }>(
            `/v1/admin/agent-skills/${skillId}/resources/${resourceId}`,
            { method: 'DELETE' }
        );
    }

    // =============================================================================
    // Skill Scripts (scripts/ directory)
    // =============================================================================

    /**
     * List all script files for a skill (without content bodies).
     */
    async listSkillScripts(skillId: string): Promise<AgentSkillScriptListResponse> {
        return this.request<AgentSkillScriptListResponse>(
            `/v1/admin/agent-skills/${skillId}/scripts`,
            { method: 'GET' }
        );
    }

    /**
     * Get a single script file including source code.
     */
    async getSkillScript(skillId: string, scriptId: string): Promise<AgentSkillScript> {
        const resp = await this.request<{ script: AgentSkillScript }>(
            `/v1/admin/agent-skills/${skillId}/scripts/${scriptId}`,
            { method: 'GET' }
        );
        return resp.script;
    }

    /**
     * Create a new script file for a skill.
     */
    async createSkillScript<Sent>(
        skillId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/scripts', 'post', Sent>): Promise<AgentSkillScript> {
        const resp = await this.request<{ script: AgentSkillScript }>(
            `/v1/admin/agent-skills/${skillId}/scripts`,
            { method: 'POST', body: JSON.stringify(data) }
        );
        return resp.script;
    }

    /**
     * Update a script file.
     */
    async updateSkillScript<Sent>(
        skillId: string,
        scriptId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/scripts/{script_id}', 'patch', Sent>
    ): Promise<AgentSkillScript> {
        const resp = await this.request<{ script: AgentSkillScript }>(
            `/v1/admin/agent-skills/${skillId}/scripts/${scriptId}`,
            { method: 'PATCH', body: JSON.stringify(data) }
        );
        return resp.script;
    }

    /**
     * Delete a script file.
     */
    async deleteSkillScript(
        skillId: string,
        scriptId: string
    ): Promise<{ success: boolean; message: string }> {
        return this.request<{ success: boolean; message: string }>(
            `/v1/admin/agent-skills/${skillId}/scripts/${scriptId}`,
            { method: 'DELETE' }
        );
    }

    // =============================================================================
    // Skill Assets (assets/ directory)
    // =============================================================================

    /**
     * List all asset files for a skill (without content bodies).
     */
    async listSkillAssets(skillId: string): Promise<AgentSkillAssetListResponse> {
        return this.request<AgentSkillAssetListResponse>(
            `/v1/admin/agent-skills/${skillId}/assets`,
            { method: 'GET' }
        );
    }

    /**
     * Get a single asset file including content.
     */
    async getSkillAsset(skillId: string, assetId: string): Promise<AgentSkillAsset> {
        const resp = await this.request<{ asset: AgentSkillAsset }>(
            `/v1/admin/agent-skills/${skillId}/assets/${assetId}`,
            { method: 'GET' }
        );
        return resp.asset;
    }

    /**
     * Create a new asset file for a skill.
     */
    async createSkillAsset<Sent>(
        skillId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/assets', 'post', Sent>): Promise<AgentSkillAsset> {
        const resp = await this.request<{ asset: AgentSkillAsset }>(
            `/v1/admin/agent-skills/${skillId}/assets`,
            { method: 'POST', body: JSON.stringify(data) }
        );
        return resp.asset;
    }

    /**
     * Update an asset file.
     */
    async updateSkillAsset<Sent>(
        skillId: string,
        assetId: string,
        data: ApiBodyExactly<'/v1/admin/agent-skills/{skill_id}/assets/{asset_id}', 'patch', Sent>
    ): Promise<AgentSkillAsset> {
        const resp = await this.request<{ asset: AgentSkillAsset }>(
            `/v1/admin/agent-skills/${skillId}/assets/${assetId}`,
            { method: 'PATCH', body: JSON.stringify(data) }
        );
        return resp.asset;
    }

    /**
     * Delete an asset file.
     */
    async deleteSkillAsset(
        skillId: string,
        assetId: string
    ): Promise<{ success: boolean; message: string }> {
        return this.request<{ success: boolean; message: string }>(
            `/v1/admin/agent-skills/${skillId}/assets/${assetId}`,
            { method: 'DELETE' }
        );
    }

// ============================================================================
// Skill Sources — git-sourced Agent Skill repositories
// ============================================================================

    //
    // Operators paste a GitHub URL; the Control Plane's sync scheduler
    // walks the repo on its cadence and ingests every SKILL.md it finds,
    // reading it with the credential saved on the source, or with none.
    // Manual `refreshSkillSource()` clears `last_attempted_at` so the next
    // scheduler tick picks the row up immediately.

    async listSkillSources(params?: {
        enabled?: boolean;
        status?: 'idle' | 'syncing' | 'failed';
    }): Promise<SkillSourceListResponse> {
        const qs = new URLSearchParams();
        if (params?.enabled !== undefined) qs.append('enabled', String(params.enabled));
        if (params?.status) qs.append('status', params.status);
        const url = qs.toString()
            ? `/v1/admin/skill-sources?${qs}`
            : '/v1/admin/skill-sources';
        return this.request<SkillSourceListResponse>(url, { method: 'GET' });
    }

    /**
     * The skill runner's state: whether skill scripts can run, and if not why
     * and what to do. The runner can be up while its sandbox is not.
     */
    async getSkillRunnerStatus(): Promise<SkillRunnerStatus> {
        return this.request<SkillRunnerStatus>(
            '/v1/admin/agent-skills/runner-status',
            { method: 'GET' },
        );
    }

    async getSkillSource(id: string): Promise<SkillSourceResponse> {
        return this.request<SkillSourceResponse>(
            `/v1/admin/skill-sources/${id}`,
            { method: 'GET' },
        );
    }

    async createSkillSource<Sent>(
        data: ApiBodyExactly<'/v1/admin/skill-sources', 'post', Sent>,
    ): Promise<SkillSourceResponse> {
        return this.request<SkillSourceResponse>(
            '/v1/admin/skill-sources',
            { method: 'POST', body: JSON.stringify(data) },
        );
    }

    async updateSkillSource<Sent>(
        id: string,
        data: ApiBodyExactly<'/v1/admin/skill-sources/{source_id}', 'patch', Sent>,
    ): Promise<SkillSourceResponse> {
        return this.request<SkillSourceResponse>(
            `/v1/admin/skill-sources/${id}`,
            { method: 'PATCH', body: JSON.stringify(data) },
        );
    }

    async deleteSkillSource(id: string): Promise<void> {
        await this.request<void>(
            `/v1/admin/skill-sources/${id}`,
            { method: 'DELETE' },
        );
    }

    /**
     * Trigger an immediate sync. Idempotent — the scheduler is the
     * single writer; this endpoint just clears `last_attempted_at` so
     * the next 60s tick processes the source. Polling getSkillSource()
     * for `status === 'idle' && last_synced_at` is the wait-for-finish
     * pattern.
     */
    async refreshSkillSource(id: string): Promise<SkillSourceResponse> {
        return this.request<SkillSourceResponse>(
            `/v1/admin/skill-sources/${id}/refresh`,
            { method: 'POST' },
        );
    }

    /**
     * Make a new draft of a skill from what its repository holds now, and
     * return it.
     */
    async createSkillVersionFromSource(sourceId: string, skillId: string): Promise<AgentSkillConfig> {
        const made = await this.request<ApiResponse<'/v1/admin/skill-sources/{source_id}/versions', 'post'>>(
            `/v1/admin/skill-sources/${sourceId}/versions`,
            { method: 'POST', body: JSON.stringify({ skill_id: skillId } satisfies ApiRequestBody<'/v1/admin/skill-sources/{source_id}/versions', 'post'>) },
        );
        return this.getAgentSkill(made.skill_id);
    }

    /**
     * Test the source's stored credential against its repository again.
     * The answer is the source, with the credential shown valid or invalid.
     */
    async testSkillSourceCredential(id: string): Promise<SkillSourceResponse> {
        return this.request<SkillSourceResponse>(
            `/v1/admin/skill-sources/${id}/credential/test`,
            { method: 'POST' },
        );
    }

// ============================================================================
// Agent Skill Export — SKILL.md-portable ZIP for Claude Desktop, etc.
// ============================================================================

    /**
     * Download a skill as a ZIP bundle that drops cleanly into
     * `~/.claude/skills/`, `~/.cursor/skills/`, Codex, VS Code, Kiro,
     * or Goose. SKILL.md is rewritten with `brutor-skill-id`,
     * `brutor-tenant-id`, `brutor-bundle-sha256` provenance keys so
     * the bundle is traceable back to its origin.
     */
    async exportAgentSkill(skillId: string): Promise<Blob> {
        return await this.request<Blob>(
            `/v1/admin/agent-skills/${skillId}/export`,
            { method: 'POST' },
        );
    }

    // ============================================================================
    // Conformance (dry run), scans and admission
    // ============================================================================

    /** Check zip(s) against the Agent Skills format: every rule broken, nothing written. */
    async checkAgentSkillUploads(files: File[]): Promise<ConformanceUploadReport> {
        const formData = new FormData();
        for (const file of files) {
            formData.append('files', file);
        }
        return this.request<ConformanceUploadReport>('/v1/admin/agent-skills/conformance', {
            method: 'POST',
            body: formData,
            headers: {}, // Let the browser set Content-Type for FormData
        });
    }

    /** Check a stored skill version against the format: every rule it breaks. */
    async getAgentSkillConformance(skillId: string): Promise<ConformanceRowReport> {
        return this.request<ConformanceRowReport>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/conformance`,
            { method: 'GET' },
        );
    }

    /** Scan the version's exact content (all scanners, or the ones named). */
    async scanAgentSkill(skillId: string, scanners?: string[]): Promise<ScanResult> {
        const body = (scanners ? { scanners } : {}) satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/scans', 'post'>;
        return this.request<ScanResult>(`/v1/admin/agent-skills/${encodeURIComponent(skillId)}/scans`, {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    /** Every scan of the version, newest first (read page after page); `current`: only of its current content hash. */
    async listAgentSkillScans(skillId: string, current = true): Promise<EvidenceList> {
        const { rows, last } = await everyPage(
            (page) => this.request<EvidenceList>(
                `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/scans?current=${current ? 'true' : 'false'}&limit=${page.limit}&offset=${page.offset}`,
                { method: 'GET' },
            ),
            (r) => r.evidence,
            SKILL_SCANS_PAGE_MAX,
        );
        return { ...last, evidence: rows, limit: rows.length, offset: 0 };
    }

    /** The admission decision for the version, with the caller as the would-be publisher. */
    async getAgentSkillAdmission(skillId: string): Promise<AdmissionDecision> {
        const response = await this.request<{ admission: AdmissionDecision }>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/admission`,
            { method: 'GET' },
        );
        return response.admission;
    }

    async listAgentSkillAdmissionExceptions(skillId: string): Promise<AdmissionException[]> {
        const response = await this.request<{ exceptions: AdmissionException[] }>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/admission/exceptions`,
            { method: 'GET' },
        );
        return response.exceptions;
    }

    /** Waive one scanner requirement for the version's current content hash, with a reason, until an expiry. */
    async grantAgentSkillAdmissionException(skillId: string, body: ExceptionGrantBody): Promise<AdmissionException> {
        const sent = body satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/admission/exceptions', 'post'>;
        const response = await this.request<{ exception: AdmissionException }>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/admission/exceptions`,
            { method: 'POST', body: JSON.stringify(sent) },
        );
        return response.exception;
    }

    async revokeAgentSkillAdmissionException(skillId: string, exceptionId: string, reason: string): Promise<AdmissionException> {
        const sent = { reason } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/admission/exceptions/{exception_id}/revoke', 'post'>;
        const response = await this.request<{ exception: AdmissionException }>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/admission/exceptions/${encodeURIComponent(exceptionId)}/revoke`,
            { method: 'POST', body: JSON.stringify(sent) },
        );
        return response.exception;
    }

    /** The admission policy in force (version 0: the default). */
    async getSkillAdmissionPolicy(): Promise<AdmissionPolicyInForce> {
        return this.request<AdmissionPolicyInForce>('/v1/admin/skill-admission/policy', { method: 'GET' });
    }

    /** Every version of the admission policy, newest first. */
    async listSkillAdmissionPolicyVersions(): Promise<AdmissionPolicyInForce[]> {
        const response = await this.request<{ versions: AdmissionPolicyInForce[] }>(
            '/v1/admin/skill-admission/policy/versions',
            { method: 'GET' },
        );
        return response.versions;
    }

    /** Store the whole policy as the next version; `expected_version` is the version in force. */
    async putSkillAdmissionPolicy(body: AdmissionPolicyUpdateBody): Promise<AdmissionPolicyInForce> {
        const sent = body satisfies ApiRequestBody<'/v1/admin/skill-admission/policy', 'put'>;
        return this.request<AdmissionPolicyInForce>('/v1/admin/skill-admission/policy', {
            method: 'PUT',
            body: JSON.stringify(sent),
        });
    }

    // ============================================================================
    // The block list, and who used a version
    // ============================================================================

    /** One page of the block list, the newest first. */
    async listSkillBlocks(state: BlockState, offset = 0): Promise<BlockList> {
        return this.request<BlockList>(
            `/v1/admin/skill-admission/block-list?state=${state}&limit=${BLOCK_LIST_PAGE}&offset=${offset}`, { method: 'GET' });
    }

    /** What an entry would hold for. Writes nothing. */
    async previewSkillBlock(target: BlockTarget): Promise<BlockPreview> {
        const sent = target satisfies ApiRequestBody<'/v1/admin/skill-admission/block-list/preview', 'post'>;
        return this.request<BlockPreview>('/v1/admin/skill-admission/block-list/preview', { method: 'POST', body: JSON.stringify(sent) });
    }

    /** Add an entry (or find the live one there is); revokes what it says. Needs agent_skill:admission:manage and agent_skill:update. */
    async addSkillBlock(body: BlockRequest): Promise<BlockAdded> {
        const sent = body satisfies ApiRequestBody<'/v1/admin/skill-admission/block-list', 'post'>;
        return this.request<BlockAdded>('/v1/admin/skill-admission/block-list', { method: 'POST', body: JSON.stringify(sent) });
    }

    /** Lift an entry, with a reason. No revoked version comes back. */
    async liftSkillBlock(entryId: string, reason: string): Promise<BlockLifted> {
        const sent = { reason } satisfies ApiRequestBody<'/v1/admin/skill-admission/block-list/{entry_id}/lift', 'post'>;
        return this.request<BlockLifted>(
            `/v1/admin/skill-admission/block-list/${encodeURIComponent(entryId)}/lift`, { method: 'POST', body: JSON.stringify(sent) });
    }

    /** Counts, first and last use of a version, and how far back the records go. */
    async getSkillUse(skillId: string): Promise<SkillUse> {
        return this.request<SkillUse>(`/v1/admin/agent-skills/${encodeURIComponent(skillId)}/use`, { method: 'GET' });
    }

    /** One page of a version's uses by AI System, caller or run, the latest first. */
    async listSkillUse(skillId: string, by: UseBy, offset = 0): Promise<SkillUseEntries> {
        return this.request<SkillUseEntries>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/use/entries?by=${by}&limit=${USE_PAGE}&offset=${offset}`, { method: 'GET' });
    }

    /** The version's scan requests, newest first: queued, running and settled (`current`: only of its current content hash). */
    async listAgentSkillScanRequests(skillId: string, current = true): Promise<ScanRequestRecord[]> {
        // Every page: the panel shows every request of the version.
        const { rows } = await everyPage(
            (page) => this.request<{ requests: ScanRequestRecord[]; total: number }>(
                `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/scan-requests?current=${current ? 'true' : 'false'}&limit=${page.limit}&offset=${page.offset}`,
                { method: 'GET' },
            ),
            (r) => r.requests,
            SKILL_SCANS_PAGE_MAX,
        );
        return rows;
    }

    /** What the version's files declare and lock, bound to its content hash, with the unpinned and unhashed counts and the publisher trust status. */
    async getAgentSkillDependencyInventory(skillId: string): Promise<DependencyInventory> {
        const response = await this.request<InventoryResponse>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/dependency-inventory`,
            { method: 'GET' },
        );
        return response.inventory;
    }

    // ============================================================================
    // Lifecycle: revocation, versions of a name, the active version, pins
    // ============================================================================

    /** Revoke the version for good, with a reason (final: it never changes status again). Needs agent_skill:update. */
    async revokeAgentSkill(skillId: string, reason: string): Promise<RevokeResult<AgentSkillConfig>> {
        const sent = { reason } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/revoke', 'post'>;
        return this.request<RevokeResult<AgentSkillConfig>>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/revoke`,
            { method: 'POST', body: JSON.stringify(sent) },
        );
    }

    /** Every version of a name (highest first), the tenant's active version and the group pins. */
    async getSkillVersions(name: string): Promise<SkillVersionsView> {
        return this.request<SkillVersionsView>(`/v1/admin/skill-versions/${encodeURIComponent(name)}`, { method: 'GET' });
    }

    /** Select the tenant's active version of a name (an older published version is a rollback). Needs agent_skill:publish. */
    async selectActiveSkillVersion(name: string, skillId: string, reason?: string): Promise<SelectionResult> {
        const sent = (reason ? { skill_id: skillId, reason } : { skill_id: skillId }) satisfies ApiRequestBody<'/v1/admin/skill-versions/{name}/active', 'put'>;
        return this.request<SelectionResult>(`/v1/admin/skill-versions/${encodeURIComponent(name)}/active`, {
            method: 'PUT',
            body: JSON.stringify(sent),
        });
    }

    /** Clear the selection: a group then reaches the highest published version assigned to it. Needs agent_skill:publish. */
    async clearActiveSkillVersion(name: string): Promise<SelectionResult> {
        return this.request<SelectionResult>(`/v1/admin/skill-versions/${encodeURIComponent(name)}/active`, { method: 'DELETE' });
    }

    /** Pin a group to a published version of a name that is assigned to it. Needs agent_skill:publish. */
    async pinSkillVersion(name: string, groupId: string, skillId: string): Promise<PinResult> {
        const sent = { skill_id: skillId } satisfies ApiRequestBody<'/v1/admin/skill-versions/{name}/pins/{group_id}', 'put'>;
        return this.request<PinResult>(
            `/v1/admin/skill-versions/${encodeURIComponent(name)}/pins/${encodeURIComponent(groupId)}`,
            { method: 'PUT', body: JSON.stringify(sent) },
        );
    }

    /** Remove a group's pin on a name. Needs agent_skill:publish. */
    async unpinSkillVersion(name: string, groupId: string): Promise<PinResult> {
        return this.request<PinResult>(
            `/v1/admin/skill-versions/${encodeURIComponent(name)}/pins/${encodeURIComponent(groupId)}`,
            { method: 'DELETE' },
        );
    }

    // ============================================================================
    // Standard distribution: the switch, admission's clearance
    // ============================================================================

    /** The version's standard distribution: the switch, admission's clearance (decided again when it is not in force), whether it is distributed and why not. */
    async getAgentSkillDistribution(skillId: string): Promise<DistributionState> {
        return this.request<DistributionState>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/distribution`,
            { method: 'GET' },
        );
    }

    /** Switch the version's standard distribution on or off (off by default). Needs agent_skill:publish. */
    async setAgentSkillDistribution(skillId: string, enabled: boolean): Promise<DistributionState> {
        const sent = { enabled } satisfies ApiRequestBody<'/v1/admin/agent-skills/{skill_id}/distribution', 'put'>;
        return this.request<DistributionState>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/distribution`,
            { method: 'PUT', body: JSON.stringify(sent) },
        );
    }

    /** Decide the version's distribution clearance now. Needs agent_skill:publish. */
    async evaluateAgentSkillDistribution(skillId: string): Promise<DistributionState> {
        return this.request<DistributionState>(
            `/v1/admin/agent-skills/${encodeURIComponent(skillId)}/distribution/evaluate`,
            { method: 'POST' },
        );
    }
}

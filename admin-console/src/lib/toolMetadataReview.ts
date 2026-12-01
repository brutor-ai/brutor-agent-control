/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Tool metadata that breaks the built-in injection baseline is refused
 * (`tool_metadata_injection`, or `tool_metadata_review_stale` when a review
 * of other metadata was sent) unless an administrator reviews exactly that
 * metadata. One shape for upstream MCP servers and virtual servers.
 */

import { GatewayAPIError } from './gatewayApi/base';
import type { PoisonedToolFinding } from './types';
import { getArray, getRecord, getString } from './narrow';

export const TOOL_METADATA_INJECTION = 'tool_metadata_injection';
export const TOOL_METADATA_REVIEW_STALE = 'tool_metadata_review_stale';

/** What an administrator sends to accept the findings. */
export interface MetadataReview {
    metadata_hash: string;
    reason: string;
}

/** A write the baseline refused. */
export interface ToolMetadataRefusal {
    code: typeof TOOL_METADATA_INJECTION | typeof TOOL_METADATA_REVIEW_STALE;
    message: string;
    resourceType: 'mcp_server' | 'virtual_server';
    metadataHash: string;
    findings: PoisonedToolFinding[];
}

/** The shortest reason the control plane accepts. */
export const MIN_REVIEW_REASON = 10;

/** The refusal `error` carries, or `null` for any other error. */
export function toolMetadataRefusal(error: unknown): ToolMetadataRefusal | null {
    if (!(error instanceof GatewayAPIError)) return null;
    const detail = getRecord(error.details, 'detail');
    const code = getString(detail, 'code');
    if (code !== TOOL_METADATA_INJECTION && code !== TOOL_METADATA_REVIEW_STALE) return null;
    const resourceType = getString(detail, 'resource_type');
    const metadataHash = getString(detail, 'metadata_hash');
    if ((resourceType !== 'mcp_server' && resourceType !== 'virtual_server') || !metadataHash) return null;
    return {
        code,
        message: getString(detail, 'message') ?? '',
        resourceType,
        metadataHash,
        findings: (getArray(detail, 'findings') ?? []) as PoisonedToolFinding[],
    };
}

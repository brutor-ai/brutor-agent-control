/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect } from 'vitest';
import { GatewayAPIError } from '../gatewayApi/base';
import { toolMetadataRefusal } from '../toolMetadataReview';

const refusal = (detail: unknown, status = 422) => new GatewayAPIError('x', status, undefined, { detail });

describe('toolMetadataRefusal', () => {
    it('reads the refusal of both resource types, and the stale one', () => {
        const findings = [{ tool_name: 't', field_kind: 'name', description_excerpt: 'x', description_truncated: false, rules: [] }];
        for (const resource_type of ['mcp_server', 'virtual_server'] as const) {
            expect(toolMetadataRefusal(refusal({
                code: 'tool_metadata_injection', message: 'm', resource_type, metadata_hash: 'h', findings,
            }))).toEqual({ code: 'tool_metadata_injection', message: 'm', resourceType: resource_type, metadataHash: 'h', findings });
        }
        expect(toolMetadataRefusal(refusal({
            code: 'tool_metadata_review_stale', message: 'm', resource_type: 'mcp_server', metadata_hash: 'h', findings,
        }, 409))?.code).toBe('tool_metadata_review_stale');
    });

    it('is null for any other error', () => {
        expect(toolMetadataRefusal(new Error('x'))).toBeNull();
        expect(toolMetadataRefusal(refusal({ code: 'guardrail_provider_unknown', message: 'm' }))).toBeNull();
        expect(toolMetadataRefusal(refusal({ code: 'tool_metadata_injection', resource_type: 'other', metadata_hash: 'h' }))).toBeNull();
        expect(toolMetadataRefusal(refusal('a sentence'))).toBeNull();
    });
});

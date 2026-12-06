/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Configuration as code: which configuration stack owns a resource, and the
 * JSON Schemas of the configuration kinds (what an editor of
 * `ai.brutor/config/v1` documents checks them against).
 *
 * A module of the Admin Console's API client. Its methods are installed on
 * `GatewayApiClient` by the module registry (./modules.ts). The answer is
 * read through `lib/configOwnership.ts`.
 */

import { GatewayApiBase } from './base';
import { parseConfigOwnership, type ConfigKind, type ConfigOwnershipList } from '../configOwnership';
import { getRecord } from '../narrow';

export class ConfigApi extends GatewayApiBase {
    /**
     * The resources configuration stacks own, of `kind` (every kind the caller may read without one).
     * 403 when the caller may not read that kind.
     */
    async fetchConfigOwnership(kind?: ConfigKind): Promise<ConfigOwnershipList> {
        const query = kind ? `?kind=${encodeURIComponent(kind)}` : '';
        return parseConfigOwnership(await this.request<unknown>(`/v1/admin/config/ownership${query}`, { method: 'GET' }));
    }

    /**
     * The JSON Schema of each configuration kind (`kinds`: kind name → its
     * document's schema), as `GET /v1/admin/config/schema` answers it; an
     * empty map when the answer holds none.
     */
    async fetchConfigKindSchemas(): Promise<Record<string, unknown>> {
        const answer = await this.request<unknown>('/v1/admin/config/schema', { method: 'GET' });
        return getRecord(answer, 'kinds') ?? {};
    }
}

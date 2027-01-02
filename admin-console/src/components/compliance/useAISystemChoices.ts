/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback } from 'react';

import { useAuth } from '../../hooks/useAuth';
import { useGateway } from '../../hooks/useGateway';
import { fetchEveryAISystem } from '../../lib/aiSystemList';
import type { AISystemSummary } from '../../lib/aiSystemTypes';
import { RESOURCE_GROUP_READ } from '../../lib/groupTypes';
import { useKeyedLoad } from '../../hooks/useKeyedLoad';

const NONE: AISystemSummary[] = [];

/**
 * The AI Systems a page of the console can be narrowed to, by name. They are
 * read with a permission of their own: a role without it (a Tenant Auditor)
 * sees the page over all systems, and nothing is asked.
 */
export function useAISystemChoices(): AISystemSummary[] {
    const { fetchAISystems } = useGateway();
    const mayRead = useAuth().hasPermission(RESOURCE_GROUP_READ);
    const load = useCallback(
        async () => (mayRead ? (await fetchEveryAISystem(fetchAISystems)).systems : NONE),
        [fetchAISystems, mayRead],
    );
    return useKeyedLoad('systems', load).data ?? NONE;
}

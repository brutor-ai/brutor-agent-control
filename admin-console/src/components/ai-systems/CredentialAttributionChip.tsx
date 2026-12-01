/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A run's credential attribution, wherever a run is shown: the Runs list,
 * the run's details and the Composition's run picker.
 */

import { ATTRIBUTION_LABELS, ATTRIBUTION_MEANING, credentialAttributionOf } from '../../lib/identityPolicy';

/** Who a run's calls are attributed to by their credential: "Network-attributed" for a run at bound_key. Nothing when the run has none. */
export function CredentialAttributionChip({ run, id }: { run: unknown; id: string }) {
    const attribution = credentialAttributionOf(run);
    if (!attribution) return null;
    return (
        <span
            className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${attribution === 'workload' ? 'bg-surface-alt text-secondary' : 'bg-amber-50 text-amber-800'}`}
            title={ATTRIBUTION_MEANING[attribution]}
            data-testid={`run-attribution-${id}`}
        >
            {ATTRIBUTION_LABELS[attribution]}
        </span>
    );
}

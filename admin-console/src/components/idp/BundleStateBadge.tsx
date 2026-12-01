/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The state of a trust bundle (a trust domain, or one of its sources) as the
 * gateway reports it: `ok`, `degraded`, `grace` with when it goes stale,
 * `stale`, `error`, `distrusted` with who, when and why, `awaiting_fetch`,
 * `not_loaded`. A state this console does not know is shown as it was
 * answered, never as a known one. The meaning of each state is the badge's
 * title, for the operator who hovers or focuses it.
 */

import React from 'react';

import { BUNDLE_STATE_LABELS, BUNDLE_STATE_MEANINGS, type BundleState, type Distrust } from '../../lib/trustBundles';

const TONES: Record<BundleState, string> = {
    ok: 'bg-green-100 text-green-800 dark:bg-green-950/40 dark:text-green-200',
    degraded: 'bg-amber-100 text-amber-800 dark:bg-amber-950/40 dark:text-amber-200',
    grace: 'bg-amber-100 text-amber-900 dark:bg-amber-950/40 dark:text-amber-200',
    stale: 'bg-red-100 text-red-800 dark:bg-red-950/40 dark:text-red-200',
    error: 'bg-red-100 text-red-800 dark:bg-red-950/40 dark:text-red-200',
    distrusted: 'bg-red-600 text-white',
    awaiting_fetch: 'bg-blue-100 text-blue-800 dark:bg-blue-950/40 dark:text-blue-200',
    not_loaded: 'bg-surface-raised text-secondary',
};

interface BundleStateBadgeProps {
    state: BundleState | null;
    /** The state as answered, shown when it is not one this console knows. */
    rawState?: string | null;
    /** For `grace`: when it goes stale. */
    staleAt?: string | null;
    /** For `distrusted`: who, when and why. */
    distrust?: Distrust | null;
    /** Why the gateway reports the state, in words; added to the title. */
    detail?: string | null;
    testId?: string;
}

const BundleStateBadge: React.FC<BundleStateBadgeProps> = ({ state, rawState, staleAt, distrust, detail: why, testId }) => {
    if (state === null) {
        return (
            <span className="inline-flex items-center rounded px-2 py-0.5 text-xs font-medium bg-surface-raised text-default" data-testid={testId} data-state={rawState ?? 'unknown'} title="A state this console does not know">
                {rawState ?? 'unknown'}
            </span>
        );
    }
    const detail =
        state === 'grace' && staleAt
            ? ` · stale at ${staleAt}`
            : state === 'distrusted' && distrust
              ? ` by ${distrust.by} at ${distrust.at}${distrust.reason ? `: ${distrust.reason}` : ''}`
              : '';
    return (
        <span
            className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${TONES[state]}`}
            data-testid={testId}
            data-state={state}
            title={why ? `${BUNDLE_STATE_MEANINGS[state]} ${why}` : BUNDLE_STATE_MEANINGS[state]}
        >
            {BUNDLE_STATE_LABELS[state]}
            {detail && <span className="font-normal">{detail}</span>}
        </span>
    );
};

export default BundleStateBadge;

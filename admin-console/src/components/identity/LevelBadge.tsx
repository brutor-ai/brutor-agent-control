/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A credential level as a badge: key, bound key (network-attributed),
 * workload, workload with proof of possession (a DPoP-bound token, an
 * X.509-SVID over mutual TLS, a token on a verified mutual-TLS connection);
 * or a credential outside the ladder (a person's session, the platform
 * service).
 */

import React from 'react';
import { KeyRound } from 'lucide-react';

import { LEVEL_LABELS, type AssuranceLevel } from '../../lib/identityPolicy';

const TONES: Record<AssuranceLevel, string> = {
    key: 'bg-amber-100 text-amber-900 dark:bg-amber-950/40 dark:text-amber-200',
    bound_key: 'bg-yellow-100 text-yellow-900 dark:bg-yellow-950/40 dark:text-yellow-200',
    workload: 'bg-blue-100 text-blue-800 dark:bg-blue-950/40 dark:text-blue-200',
    workload_pop: 'bg-green-100 text-green-800 dark:bg-green-950/40 dark:text-green-200',
};

const LevelBadge: React.FC<{ level: AssuranceLevel | null }> = ({ level }) =>
    level ? (
        <span className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium ${TONES[level]}`} data-testid="level-badge" data-level={level}>
            {level === 'workload_pop' && <KeyRound className="h-3 w-3" aria-hidden="true" />}
            {LEVEL_LABELS[level]}
        </span>
    ) : (
        <span className="text-xs text-muted" data-testid="level-badge" data-level="none">
            outside the ladder
        </span>
    );

export default LevelBadge;

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { ShieldX } from 'lucide-react';
import { revocationSentence, type RevocationInfo } from '../../lib/skillLifecycle';

/** A revoked version's reason, who and when: shown wherever a version is listed. */
const SkillRevocationNotice: React.FC<{ info: RevocationInfo; compact?: boolean }> = ({ info, compact = false }) => (
    <p
        className={`flex items-start gap-1.5 text-red-800 ${compact ? 'text-xs' : 'text-sm p-3 rounded-lg border border-red-300 bg-red-50'}`}
        data-testid="skill-revocation"
    >
        <ShieldX className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
        <span>{revocationSentence(info)}</span>
    </p>
);

export default SkillRevocationNotice;

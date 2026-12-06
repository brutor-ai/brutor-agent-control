/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Managed as code": the mark of a resource a configuration stack owns.
 *
 * `ManagedAsCodeBadge` draws the mark (nothing for a resource no stack
 * owns), `ManagedAsCodeBanner` the standing line of a detail page. The
 * warning before an edit is `useManagedEditGuard`
 * (`hooks/useManagedEditGuard.tsx`).
 */

import React from 'react';
import { FileCode2 } from 'lucide-react';

import type { OwnedResource } from '../../lib/configOwnership';

interface BadgeProps {
    owner: OwnedResource | undefined;
    className?: string;
}

export const ManagedAsCodeBadge: React.FC<BadgeProps> = ({ owner, className = '' }) => {
    if (!owner) return null;
    const label = `Managed as code (stack ${owner.stack})`;
    const applied = owner.appliedAt ? `, last applied ${owner.appliedAt}${owner.appliedBy ? ` by ${owner.appliedBy}` : ''}` : '';
    return (
        <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium rounded-full border bg-indigo-100 text-indigo-700 border-indigo-200 ${className}`}
            title={`${label}${applied}`}
            aria-label={label}
            data-testid="managed-as-code-badge"
        >
            <FileCode2 className="w-3 h-3" aria-hidden="true" />
            <span>Managed as code</span>
            <span className="font-normal opacity-80">· {owner.stack}</span>
        </span>
    );
};

/**
 * A standing line on a detail page whose parts each save on their own (a
 * Resource Group's tabs): says the stack owns the resource and what an edit
 * here means. Nothing for a resource no stack owns.
 */
export const ManagedAsCodeBanner: React.FC<BadgeProps> = ({ owner, className = '' }) => {
    if (!owner) return null;
    return (
        <div
            role="note"
            className={`px-4 py-2.5 bg-surface-alt border border-default rounded-lg flex items-center gap-3 ${className}`}
            data-testid="managed-as-code-banner"
        >
            <FileCode2 className="w-5 h-5 text-muted flex-shrink-0" aria-hidden="true" />
            <div className="flex-1 text-sm min-h-0 min-w-0">
                <span className="font-medium text-secondary">Managed as code (stack {owner.stack})</span>
                <span className="text-muted ml-2">
                    — A change made here is reported as changed outside by the next apply of the stack, which may revert
                    it. Make lasting changes in the stack&apos;s files.
                </span>
            </div>
        </div>
    );
};

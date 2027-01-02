/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useContext } from 'react';
import { Lock } from 'lucide-react';

import { PlanContext } from '../../app/plan';

interface InstallationOnlyNoticeProps {
    /** Names the notice in tests: `<section>-operator-only`. */
    section: string;
    title: string;
    /** Why it is the system administrator's, in one or two sentences. */
    children: React.ReactNode;
}

/**
 * What a tenant's administrator sees in place of a page or a card that belongs
 * to the whole installation. Nothing for a tenant that has a plan: somebody
 * else runs its installation, and there is nobody here it would be for.
 */
const InstallationOnlyNotice: React.FC<InstallationOnlyNoticeProps> = ({ section, title, children }) => {
    const { plan } = useContext(PlanContext);
    if (plan !== null) return null;
    return (
        <section
            data-testid={`${section}-operator-only`}
            className="max-w-2xl bg-surface rounded-lg border border-default p-4 flex items-start gap-3"
        >
            <Lock className="w-4 h-4 mt-1 flex-shrink-0 text-tertiary" />
            <div>
                <h3 className="text-base font-semibold text-default">{title}</h3>
                <p className="text-sm text-secondary mt-1">{children}</p>
            </div>
        </section>
    );
};

export default InstallationOnlyNotice;

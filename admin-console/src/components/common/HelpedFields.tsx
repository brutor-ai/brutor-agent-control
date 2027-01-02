/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The fields of a form as every newer page draws them: related ones in a
 * group, and a help at each field and each group.
 */

import React, { useId } from 'react';

import { HelpTip } from '../ui/HelpTip';

/** One field: its name, the help behind an information mark, and the control, which gets the id the name points at. */
export const Field: React.FC<{ label: string; help: string; optional?: boolean; children: (id: string) => React.ReactNode }> = ({ label, help, optional, children }) => {
    const id = useId();
    return (
        <div className="min-w-0">
            <div className="flex items-center gap-1 mb-1">
                <label htmlFor={id} className="text-sm font-medium text-default">{label}</label>
                {optional && <span className="text-xs text-muted">(optional)</span>}
                <HelpTip text={help} ariaLabel={`Help: ${label}`} />
            </div>
            {children(id)}
        </div>
    );
};

/** Related fields under one title, with a help of their own. `level`: the heading under the one that stands above. */
export const Group: React.FC<{ title: string; help: string; level?: 2 | 3 | 4; children: React.ReactNode }> = ({ title, help, level = 3, children }) => {
    const id = useId();
    const Heading = `h${level}` as const;
    return (
        <section aria-labelledby={id} className="p-4 border border-default rounded-lg bg-surface space-y-4">
            <Heading id={id} className="flex items-center gap-1 text-base font-semibold text-default">
                {title} <HelpTip text={help} ariaLabel={`Help: ${title}`} />
            </Heading>
            {children}
        </section>
    );
};

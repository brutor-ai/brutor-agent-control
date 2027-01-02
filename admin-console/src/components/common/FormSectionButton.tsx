/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';

interface FormSectionButtonProps<T extends string> {
    id: T;
    label: string;
    icon: React.ReactNode;
    /** The section that is open. */
    active: T;
    onSelect: (id: T) => void;
}

/** One section in the list at the left of a large form (model, MCP server, guardrail, policies). */
export function FormSectionButton<T extends string>({ id, label, icon, active, onSelect }: FormSectionButtonProps<T>) {
    return (
        <button
            type="button"
            onClick={() => onSelect(id)}
            className={`flex items-center space-x-2.5 w-full px-3 py-2.5 text-sm font-medium rounded-lg transition-colors text-left ${
                active === id
                    ? 'bg-primary-50 text-primary-700 border-l-3 border-primary-500'
                    : 'text-secondary hover:text-default hover:bg-surface-alt'
            }`}
        >
            {icon}
            <span>{label}</span>
        </button>
    );
}

export default FormSectionButton;

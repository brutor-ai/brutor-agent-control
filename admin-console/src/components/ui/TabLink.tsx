/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { ReactNode } from 'react';

/** The name of another page inside a sentence: pressing it opens the page. Without a way to go there it is only the name. */
export function TabLink({ tab, setActiveTab, children }: { tab: string; setActiveTab?: (tab: string) => void; children: ReactNode }) {
    if (!setActiveTab) return <strong>{children}</strong>;
    return (
        <button type="button" onClick={() => setActiveTab(tab)} className="font-semibold text-primary-600 underline hover:no-underline">
            {children}
        </button>
    );
}

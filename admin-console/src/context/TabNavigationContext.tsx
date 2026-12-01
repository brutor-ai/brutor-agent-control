/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Opening another page of the console from deep inside one (a price form
 * that links to the exchange rates). The console provides it; a component
 * rendered without it has no link to show and says where the page is.
 */

import React, { createContext, useContext } from 'react';

type OpenTab = (tab: string) => void;

const TabNavigationContext = createContext<OpenTab | null>(null);

export const TabNavigationProvider: React.FC<{ openTab: OpenTab; children: React.ReactNode }> = ({ openTab, children }) => (
    <TabNavigationContext.Provider value={openTab}>{children}</TabNavigationContext.Provider>
);

/** Opens a tab by id, or null where the console does not provide it. */
// eslint-disable-next-line react-refresh/only-export-components -- a hook beside its provider
export function useOpenTab(): OpenTab | null {
    return useContext(TabNavigationContext);
}

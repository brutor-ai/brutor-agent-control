/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The few screens with a web address of their own (`ScreenRoute.address`),
 * for a link from outside the console: a mail, another product.
 *
 * The console has no URL router and every other screen is at its base. Going
 * to a screen with an address makes an entry in the browser's history, and so
 * does going on from it. Each of the two keeps the tab that was shown there,
 * so the back and forward buttons lead to it. A console none of whose screens
 * has an address never touches the history here.
 */

import { useCallback, useEffect, useRef } from 'react';

import { consoleBasePath } from '../env';
import { getString, isRecord } from '../lib/narrow';
import { resolveScreen, type ScreenRoute } from './screens';

type Path = Pick<Location, 'pathname'>;

/** The tab of the screen at this address, or null for any other address. */
export function tabAtAddress(screens: readonly ScreenRoute[], { pathname }: Path): string | null {
    const path = pathname.replace(/\/+$/, '');
    const screen = screens.find(({ address }) => address !== undefined && path === `${consoleBasePath}/${address}`);
    return screen?.ids?.[0] ?? null;
}

const stateWith = (tab: string): object => {
    const state: unknown = window.history.state;
    return { ...(isRecord(state) ? state : {}), tab };
};

/** Make the address bar and the history say that the console goes from one tab to another. */
export function goInHistory(screens: readonly ScreenRoute[], from: string, to: string): void {
    const address = resolveScreen(screens, to)?.address;
    if (address === undefined && tabAtAddress(screens, window.location) === null) {
        // From one screen without an address to another: no entry, but one that is gone back to later says where it was left.
        if (getString(window.history.state, 'tab') !== undefined) window.history.replaceState(stateWith(to), '');
        return;
    }
    const target = `${consoleBasePath}/${address ?? ''}`;
    if (target === window.location.pathname) return;
    window.history.replaceState(stateWith(from), '');
    window.history.pushState({ tab: to }, '', target);
}

/** `open` goes to a tab and says so in the history; `show` is what the back and forward buttons call. */
export function useScreenAddress(screens: readonly ScreenRoute[], activeTab: string, show: (tab: string) => void): (tab: string) => void {
    const shown = useRef(activeTab);
    useEffect(() => { shown.current = activeTab; }, [activeTab]);
    useEffect(() => {
        const back = () => {
            const tab = tabAtAddress(screens, window.location) ?? getString(window.history.state, 'tab');
            if (tab !== undefined) show(tab);
        };
        window.addEventListener('popstate', back);
        return () => { window.removeEventListener('popstate', back); };
    }, [screens, show]);
    return useCallback((tab: string) => {
        goInHistory(screens, shown.current, tab);
        show(tab);
    }, [screens, show]);
}

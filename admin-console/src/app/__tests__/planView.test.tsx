/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';

import { NAV_SECTIONS } from '../navigation';
import { navForPlan, renderScreenByPlan } from '../planView';
import { SUB_SECTIONS } from '../../components/system/systemConsoleSections';
import { SCREENS, type ScreenContext, type ScreenRoute } from '../screens';

const ctx = (activeTab: string): ScreenContext => ({
    activeTab, setActiveTab: () => {}, user: {} as ScreenContext['user'], isFeatureEnabled: () => true, refreshGroupTree: () => {},
});

describe('without a plan', () => {
    it('the navigation is the very one given, and every screen is rendered by itself', () => {
        expect(navForPlan(NAV_SECTIONS, SCREENS, null)).toBe(NAV_SECTIONS);
        const render = vi.fn(() => 'the screen');
        const screens: ScreenRoute[] = [{ name: 'x', ids: ['x'], edition: 'portal', render }];
        expect(renderScreenByPlan(screens, ctx('x'), { plan: null, pending: false }, undefined)).toBe('the screen');
    });
});

describe('with a plan', () => {
    const none = { features: {}, plansUrl: null };

    it('the Community console loses what is of the whole installation, and nothing else', () => {
        const ids = (sections: readonly { items: readonly object[] }[]): string[] => {
            const walk = (entries: readonly object[]): string[] =>
                (entries as { id: string; children?: object[] }[]).flatMap((e) => [e.id, ...walk(e.children ?? [])]);
            return sections.flatMap((section) => walk(section.items));
        };
        const gone = ids(NAV_SECTIONS).filter((id) => !ids(navForPlan(NAV_SECTIONS, SCREENS, none)).includes(id));
        expect(gone).toEqual(['system-connections', 'system-tasks', 'system-logs']);
        // The tabs of the page itself say the same.
        expect(SUB_SECTIONS.filter((one) => one.ofInstallation).map((one) => one.routeId)).toEqual(gone);
        const render = vi.fn(() => 'the screen');
        const screens: ScreenRoute[] = [{ name: 'x', ids: ['x'], render }];
        expect(renderScreenByPlan(screens, ctx('x'), { plan: none, pending: true }, undefined)).toBe('the screen');
    });

    it('a screen whose feature is off is not rendered, also when nothing says why', () => {
        const render = vi.fn(() => 'the screen');
        const screens: ScreenRoute[] = [{ name: 'x', ids: ['x'], edition: 'portal', render }];
        const off = { features: { portal: 'off' as const }, plansUrl: null };
        expect(renderScreenByPlan(screens, ctx('x'), { plan: off, pending: false }, undefined)).toBeNull();
        expect(render).not.toHaveBeenCalled();
    });
});

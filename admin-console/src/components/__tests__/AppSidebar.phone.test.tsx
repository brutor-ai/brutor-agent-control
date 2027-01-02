/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render } from '@testing-library/react';

vi.mock('../../context/TenantThemeContext', () => ({
    useTenantTheme: () => ({ theme: { primary_color: '#1bb5e8', secondary_color: '#87ceeb' } }),
}));
vi.mock('../../hooks/useTheme', () => ({
    useTheme: () => ({ theme: 'light', setTheme: vi.fn() }),
}));

import AppSidebar from '../AppSidebar';

const sidebar = () => (
    <AppSidebar
        activeTab="mission-control"
        onTabChange={vi.fn()}
        username="admin"
        tenantId="t1"
        isTenantAdmin
        onLogout={vi.fn()}
        hasErrors={false}
        errorCount={0}
        hasCriticalErrors={false}
        inboxBadges={null}
        groupTree={[]}
        groupTreeLoading={false}
        onRefreshGroupTree={vi.fn()}
        hasPermission={() => true}
    />
);

/** Drawn on a screen this wide; whether the names of the sections are there, as they are in the wide sidebar only. */
function isWide(px: number): boolean {
    vi.stubGlobal('innerWidth', px);
    const { queryByTestId } = render(sidebar());
    const wide = queryByTestId('nav-section-administration') !== null;
    cleanup();
    return wide;
}

describe('AppSidebar on a phone', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
        localStorage.clear();
    });

    it('begins narrow, so that there is room for the page a mail led to', () => {
        expect(isWide(390)).toBe(false);
    });

    it('begins wide anywhere else', () => {
        expect(isWide(1280)).toBe(true);
    });

    it('is as the person left it, on any screen', () => {
        localStorage.setItem('sidebar-collapsed', 'false');
        expect(isWide(390)).toBe(true);
        localStorage.setItem('sidebar-collapsed', 'true');
        expect(isWide(1280)).toBe(false);
    });
});

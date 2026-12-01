/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/react';

vi.mock('../../context/TenantThemeContext', () => ({
    useTenantTheme: () => ({ theme: { primary_color: '#1bb5e8', secondary_color: '#87ceeb' } }),
}));
vi.mock('../../hooks/useTheme', () => ({
    useTheme: () => ({ theme: 'light', setTheme: vi.fn() }),
}));

import AppSidebar from '../AppSidebar';

const sidebar = (version?: string | null, versionFailure?: string | null) => (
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
        version={version}
        versionFailure={versionFailure}
    />
);

describe('AppSidebar: the version', () => {
    it('shows the version the server answered', () => {
        const { container } = render(sidebar('7.8.9'));
        expect(container.textContent).toContain('v7.8.9');
    });

    it('shows no version when the server gave none (not asked yet, or the read failed)', () => {
        for (const version of [null, undefined]) {
            const { container, unmount } = render(sidebar(version));
            expect(container.textContent).not.toMatch(/\bv\d/);
            expect(container.textContent).not.toContain('vnull');
            expect(container.textContent).not.toContain('vundefined');
            unmount();
        }
    });

    it('says the version could not be read, with the reason beside it', () => {
        const { getByTestId } = render(sidebar(null, 'Failed to read the version of the Control Plane: 403'));
        expect(getByTestId('version-failure')).toHaveTextContent('Version unavailable');
        expect(getByTestId('version-failure')).toHaveAttribute('title', 'Failed to read the version of the Control Plane: 403');
    });
});

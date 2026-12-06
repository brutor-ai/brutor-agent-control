/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// A deployment gate whose probe asks a tenant-scoped route (the MCP Registry
// instance's status needs a tenant) is probed for a tenant administrator only.
// For the system administrator the route answers 400, which the browser shows
// as a console error on every page; the gate stays closed instead, as for any
// gate nobody reports.

import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/react';

vi.mock('../../context/TenantThemeContext', () => ({
  useTenantTheme: () => ({
    theme: { primary_color: '#1bb5e8', secondary_color: '#87ceeb' },
  }),
}));
vi.mock('../../hooks/useTheme', () => ({
  useTheme: () => ({ theme: 'light', setTheme: vi.fn() }),
}));

import AppSidebar from '../AppSidebar';
import { SlotProvider } from '../../app/SlotProvider';
import type { SlotRegistry } from '../../app/slots';

const probed: string[] = [];

const TenantProbe: React.FC = () => {
  probed.push('tenant-gate');
  return null;
};
const AnyProbe: React.FC = () => {
  probed.push('any-gate');
  return null;
};
const slots: SlotRegistry = {
  'app.nav-gates': [
    { id: 'tenant-gate', requiresTenantAdmin: true, Probe: TenantProbe },
    { id: 'any-gate', Probe: AnyProbe },
  ],
};

const sidebar = (isTenantAdmin: boolean) => (
  <SlotProvider slots={slots}>
    <AppSidebar
      activeTab="mission-control"
      onTabChange={vi.fn()}
      username="admin"
      tenantId={isTenantAdmin ? 't1' : ''}
      isTenantAdmin={isTenantAdmin}
      onLogout={vi.fn()}
      hasErrors={false}
      errorCount={0}
      hasCriticalErrors={false}
      inboxBadges={null}
      groupTree={[]}
      groupTreeLoading={false}
      onRefreshGroupTree={vi.fn()}
      hasPermission={() => true}
      version="1.0.0"
      versionFailure={null}
    />
  </SlotProvider>
);

describe('AppSidebar: deployment gates', () => {
  it('probes a tenant gate for a tenant administrator', () => {
    probed.length = 0;
    render(sidebar(true));
    expect(new Set(probed)).toEqual(new Set(['tenant-gate', 'any-gate']));
  });

  it('never probes a tenant gate for an administrator of no tenant', () => {
    probed.length = 0;
    render(sidebar(false));
    expect(probed).not.toContain('tenant-gate');
    expect(probed).toContain('any-gate');
  });
});

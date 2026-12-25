/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The probe of a deployment gate runs for every administrator: a gate that is
// not the signed-in administrator's to ask about says so itself (the MCP
// Registry's asks only for who operates the installation), so an entry of an
// administrator of no tenant can require one too.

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

const Probe: React.FC = () => {
  probed.push('gate');
  return null;
};
const slots: SlotRegistry = {
  'app.nav-gates': [
    { id: 'gate', Probe },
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
  it.each([
    ['a tenant administrator', true],
    ['an administrator of no tenant', false],
  ])('are probed for %s', (_, isTenantAdmin) => {
    probed.length = 0;
    render(sidebar(isTenantAdmin));
    expect(new Set(probed)).toEqual(new Set(['gate']));
  });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Settings page and its `settings.tabs` slot: the page's own tabs in
 * their order, a contributed tab placed after the tab it names, and a page
 * that works with nothing contributed.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';

vi.mock('../configuration/TenantSettingsTab.tsx', () => ({
    default: ({ initialSubTab }: { initialSubTab?: string }) => <div>panel: tenant {initialSubTab ?? ''}</div>,
}));
vi.mock('../configuration/SearchConfigurationTab.tsx', () => ({ default: () => <div>panel: search</div> }));
vi.mock('../configuration/NotificationSettingsTab.tsx', () => ({ default: () => <div>panel: notifications</div> }));
vi.mock('../configuration/AppearanceSettings.tsx', () => ({ default: () => <div>panel: appearance</div> }));
vi.mock('../configuration/KeysSettingsTab.tsx', () => ({ default: () => <div>panel: keys</div> }));
vi.mock('../configuration/IntegrationSourcesPanel.tsx', () => ({ default: () => <div>panel: integration sources</div> }));
vi.mock('../configuration/IntegrationCredentialsPanel.tsx', () => ({
    default: ({ focusCredentialId }: { focusCredentialId?: string }) => <div>panel: integration credentials {focusCredentialId ?? 'none'}</div>,
}));
// What a role that reads the settings holds; the Keys and Integrations tabs are for one more permission each.
const READS_SETTINGS = ['ai:model:read', 'gateway:config:read', 'notification:read'];
const granted = new Set(READS_SETTINGS);
vi.mock('../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

import ConfigurationTab from '../ConfigurationTab';
import { WithBuiltinSlots } from '../../test/builtinSlots';
import { PlanContext } from '../../app/plan';
import { SlotProvider } from '../../app/SlotProvider';
import type { TabSlotItem } from '../../app/slots';

const tabLabels = () => screen.getAllByRole('button').map((b) => b.textContent);

describe('ConfigurationTab — the Keys tab', () => {
    afterEach(() => {
        cleanup();
        granted.clear();
        READS_SETTINGS.forEach((permission) => granted.add(permission));
    });

    it('is shown, after Notifications, only to a holder of keyring:read', () => {
        render(<ConfigurationTab />);
        expect(tabLabels()).not.toContain('Keys');
        cleanup();
        granted.add('keyring:read');
        render(<ConfigurationTab />);
        expect(tabLabels()).toEqual(['Tenant', 'Search Configuration', 'Notifications', 'Keys', 'Appearance']);
        fireEvent.click(screen.getByRole('button', { name: 'Keys' }));
        expect(screen.getByText('panel: keys')).toBeInTheDocument();
    });

    it('is not there for a tenant that has a plan, not by its address either: the keys are the installation\'s', () => {
        granted.add('keyring:read');
        const plan = { features: {}, plansUrl: null };
        render(<PlanContext.Provider value={{ plan, pending: false }}><ConfigurationTab initialTab="keys" /></PlanContext.Provider>);
        expect(tabLabels()).toEqual(['Tenant', 'Search Configuration', 'Notifications', 'Appearance']);
        expect(screen.queryByText('panel: keys')).toBeNull();
        expect(screen.getByText(/panel: tenant/)).toBeInTheDocument();
    });
});

describe('ConfigurationTab — a role that reads less', () => {
    afterEach(() => {
        cleanup();
        READS_SETTINGS.forEach((permission) => granted.add(permission));
    });

    it('has the tabs it may read, and opens on the first of them, by the address of another too', () => {
        granted.delete('ai:model:read');
        granted.delete('gateway:config:read');
        render(<ConfigurationTab initialTab="search" />);
        expect(tabLabels()).toEqual(['Notifications', 'Appearance']);
        expect(screen.getByText('panel: notifications')).toBeInTheDocument();
        expect(screen.queryByText(/panel: (tenant|search)/)).toBeNull();
    });

    it('has a contributed tab only with the permission the tab names', () => {
        const tab = { id: 'extra', label: 'Extra', icon: () => null, requiresPermission: 'extra:read', render: () => <div>panel: extra</div> };
        const show = () => render(<SlotProvider slots={{ 'settings.tabs': [tab] }}><ConfigurationTab initialTab="extra" /></SlotProvider>);
        show();
        expect(tabLabels()).not.toContain('Extra');
        cleanup();
        granted.add('extra:read');
        show();
        expect(screen.getByText('panel: extra')).toBeInTheDocument();
        granted.delete('extra:read');
    });
});

describe('ConfigurationTab — the Integrations tab', () => {
    afterEach(() => {
        cleanup();
        granted.clear();
        READS_SETTINGS.forEach((permission) => granted.add(permission));
    });

    it('is shown, after Notifications, only to a holder of integration_credentials:read, with its sources and credentials', () => {
        render(<ConfigurationTab />);
        expect(tabLabels()).not.toContain('Integrations');
        cleanup();
        granted.add('integration_credentials:read');
        render(<ConfigurationTab />);
        expect(tabLabels()).toEqual(['Tenant', 'Search Configuration', 'Notifications', 'Integrations', 'Appearance']);
        fireEvent.click(screen.getByRole('button', { name: 'Integrations' }));
        expect(screen.getByText('panel: integration sources')).toBeInTheDocument();
        expect(screen.getByText('panel: integration credentials none')).toBeInTheDocument();
    });

    it('opens on the credential an Inbox action names (config:integrations:<id>)', () => {
        granted.add('integration_credentials:read');
        render(<ConfigurationTab initialTab="integrations" initialTenantSubTab="int-9" />);
        expect(screen.getByText('panel: integration credentials int-9')).toBeInTheDocument();
    });
});

describe('ConfigurationTab — with the built-in slot items', () => {
    afterEach(cleanup);

    it.each([
        ['Search Configuration', 'panel: search'],
        ['Notifications', 'panel: notifications'],
        ['Appearance', 'panel: appearance'],
    ])('%s shows only its own panel', (tab, panel) => {
        render(<ConfigurationTab />, { wrapper: WithBuiltinSlots });
        fireEvent.click(screen.getByRole('button', { name: tab }));
        expect(screen.getByText(panel)).toBeInTheDocument();
        expect(screen.queryByText('panel: registry')).not.toBeInTheDocument();
    });

    it('an unknown deep link opens Tenant', () => {
        render(<ConfigurationTab initialTab="atlantis" />, { wrapper: WithBuiltinSlots });
        expect(screen.getByText(/panel: tenant/)).toBeInTheDocument();
    });
});

describe('ConfigurationTab — with nothing contributed', () => {
    afterEach(cleanup);

    it('shows its own tabs and works', () => {
        render(<ConfigurationTab />);
        expect(tabLabels()).toEqual(['Tenant', 'Search Configuration', 'Notifications', 'Appearance']);
        fireEvent.click(screen.getByRole('button', { name: 'Appearance' }));
        expect(screen.getByText('panel: appearance')).toBeInTheDocument();
    });

    it('a deep link to a tab that nothing contributes opens Tenant', () => {
        render(<ConfigurationTab initialTab="registry" />);
        expect(screen.getByText(/panel: tenant/)).toBeInTheDocument();
        expect(screen.queryByText('panel: registry')).not.toBeInTheDocument();
    });
});

// A tab that something contributes: a fake one, not the Enterprise
// extension's (those cases are under `enterprise/src/host/`).
describe('ConfigurationTab — with a fake tab contributed', () => {
    afterEach(cleanup);

    const fakeTab = (id: string, after?: string): TabSlotItem<void> => ({
        id,
        label: `Fake ${id}`,
        icon: () => null,
        after,
        render: () => <div key={id}>{`panel: fake ${id}`}</div>,
    });
    const renderWith = (tabs: TabSlotItem<void>[], props: React.ComponentProps<typeof ConfigurationTab> = {}) =>
        render(
            <SlotProvider slots={{ 'settings.tabs': tabs }}>
                <ConfigurationTab {...props} />
            </SlotProvider>,
        );

    it('places a contributed tab after the tab it names, and last when it names none; Tenant stays the tab it opens on', () => {
        renderWith([fakeTab('last'), fakeTab('second', 'tenant')]);
        expect(tabLabels()).toEqual(['Tenant', 'Fake second', 'Search Configuration', 'Notifications', 'Appearance', 'Fake last']);
        expect(screen.getByText(/panel: tenant/)).toBeInTheDocument();
    });

    it('a contributed tab shows what it renders, and none of the page\'s own panels', () => {
        renderWith([fakeTab('second', 'tenant')]);
        fireEvent.click(screen.getByRole('button', { name: 'Fake second' }));
        expect(screen.getByText('panel: fake second')).toBeInTheDocument();
        expect(screen.queryByText(/panel: tenant/)).not.toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Appearance' }));
        expect(screen.getByText('panel: appearance')).toBeInTheDocument();
        expect(screen.queryByText('panel: fake second')).not.toBeInTheDocument();
    });

    it('a deep link opens a contributed tab by its id, and the tenant sub-tab is passed on with one contributed', () => {
        const first = renderWith([fakeTab('second', 'tenant')], { initialTab: 'second' });
        expect(screen.getByText('panel: fake second')).toBeInTheDocument();
        first.unmount();

        renderWith([fakeTab('second', 'tenant')], { initialTab: 'tenant', initialTenantSubTab: 'evidence' });
        expect(screen.getByText('panel: tenant evidence')).toBeInTheDocument();
    });
});

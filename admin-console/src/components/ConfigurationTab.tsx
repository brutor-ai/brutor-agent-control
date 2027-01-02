/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useContext, useMemo, useState } from 'react';
import {
    Database,
    Search,
    Palette,
    Building2,
    Bell,
    KeyRound,
    Network,
    Plug,
} from 'lucide-react';

import SearchConfigurationTab from './configuration/SearchConfigurationTab.tsx';
import AppearanceSettings from './configuration/AppearanceSettings.tsx';
import TenantSettingsTab from './configuration/TenantSettingsTab.tsx';
import NotificationSettingsTab from './configuration/NotificationSettingsTab.tsx';
import KeysSettingsTab from './configuration/KeysSettingsTab.tsx';
import IntegrationSourcesPanel from './configuration/IntegrationSourcesPanel.tsx';
import IntegrationCredentialsPanel from './configuration/IntegrationCredentialsPanel.tsx';
import PrivateAddressesPage, { useHasPrivateAddresses } from './private-addresses/PrivateAddressesPage.tsx';
import { PRIVATE_ADDRESSES_TAB } from '../lib/allowedAddresses';
import { KEYRING_READ } from '../lib/keyring';
import { INTEGRATION_CREDENTIALS_READ } from '../lib/integrations';
import { useAuth } from '../hooks/useAuth';
import { mayUse } from '../app/access';
import { PlanContext } from '../app/plan';
import { mergeTabs, useSlot } from '../app/slots';

type ConfigSubTab = 'tenant' | 'search' | 'notifications' | 'integrations' | 'keys' | typeof PRIVATE_ADDRESSES_TAB | 'appearance';

interface ConfigurationTabProps {
    currentUser?: any;
    /**
     * Deep link `config:<tab>:<sub>` (App.tsx): the tenant tab's sub-tab, or
     * for `integrations` the credential to open (`config:integrations:<id>`,
     * an Inbox item's action), for `private-addresses` the address to allow.
     */
    initialTab?: string;
    initialTenantSubTab?: string;
}

// Each with the permission its first read asks for; a tab is not there without it.
const CONFIG_SUB_TABS: { id: ConfigSubTab; label: string; icon: React.FC<any>; requiresPermission?: string }[] = [
    { id: 'tenant', label: 'Tenant', icon: Building2, requiresPermission: 'ai:model:read' },
    { id: 'search', label: 'Search Configuration', icon: Search, requiresPermission: 'gateway:config:read' },
    { id: 'notifications', label: 'Notifications', icon: Bell, requiresPermission: 'notification:read' },
    // Partner integrations.
    { id: 'integrations', label: 'Integrations', icon: Plug, requiresPermission: INTEGRATION_CREDENTIALS_READ },
    // The installation keyring: for those who run the installation.
    { id: 'keys', label: 'Keys', icon: KeyRound, requiresPermission: KEYRING_READ },
    // How the installation reaches what is not on the internet: for whom a section of it is.
    { id: PRIVATE_ADDRESSES_TAB, label: 'Private addresses', icon: Network },
    { id: 'appearance', label: 'Appearance', icon: Palette },
];

const ConfigurationTab: React.FC<ConfigurationTabProps> = ({
                                                             currentUser,
                                                             initialTab,
                                                             initialTenantSubTab,
                                                           }) => {
    // A tab is one of this page's own or one contributed to the
    // `settings.tabs` slot (MCP Registry is contributed).
    const slotTabs = useSlot('settings.tabs');
    const { hasPermission } = useAuth();
    // The keyring is the installation's: not there for a tenant that has a plan, whose installation somebody else runs.
    const { plan } = useContext(PlanContext);
    const hasPrivateAddresses = useHasPrivateAddresses();
    const { tabs, contributed } = useMemo(() => {
        const own = CONFIG_SUB_TABS.filter((t) => (t.id !== 'keys' || plan === null) && (t.id !== PRIVATE_ADDRESSES_TAB || hasPrivateAddresses));
        const merged = mergeTabs(own, slotTabs);
        return { ...merged, tabs: merged.tabs.filter((t) => mayUse(t.requiresPermission, hasPermission)) };
    }, [plan, hasPermission, hasPrivateAddresses, slotTabs]);
    // A new credential may create a source: the sources panel reads again.
    const [integrationsVersion, setIntegrationsVersion] = useState(0);
    const [chosenTab, setActiveTab] = useState<string | undefined>(initialTab);
    // One that is not there for this person is the first that is.
    const activeTab = (tabs.find((t) => t.id === chosenTab) ?? tabs[0]).id;

    return (
        <div className="app-column h-full">
            {/* Header */}
            <div className="px-6 pt-6 pb-4">
                <div className="flex items-center space-x-3 mb-2">
                    <Database className="w-7 h-7 text-primary" />
                    <h1 className="text-2xl font-bold text-default">Settings</h1>
                </div>
                <p className="text-secondary">
                    Manage platform configuration — MCP registries, search providers, and system settings
                </p>
                {currentUser && (
                    <div className="flex items-center mt-3">
                        <span className="text-sm text-secondary">
                            Logged in as {currentUser.username}
                            {(currentUser.role_name || currentUser.role_id) && (
                                <> ({currentUser.role_name || currentUser.role_id})</>
                            )}
                        </span>
                    </div>
                )}
            </div>

            {/* Sub-Tab Navigation */}
            <div className="flex border-b border-default bg-surface px-6">
                {tabs.map(({ id, label, icon: Icon }) => (
                    <button
                        key={id}
                        onClick={() => setActiveTab(id)}
                        className={`flex items-center space-x-2 px-4 py-2.5 border-b-2 transition-colors text-sm font-medium ${
                            activeTab === id
                                ? 'border-primary-500 text-primary-600'
                                : 'border-transparent text-secondary hover:text-default hover:border-strong'
                        }`}
                    >
                        <Icon className="w-4 h-4" />
                        <span>{label}</span>
                    </button>
                ))}
            </div>

            {/* Tab Content */}
            <div className="scroll-region p-6">
                {activeTab === 'tenant' && <TenantSettingsTab initialSubTab={initialTenantSubTab} />}
                {activeTab === 'notifications' && <NotificationSettingsTab />}
                {activeTab === 'keys' && <KeysSettingsTab />}
                {activeTab === PRIVATE_ADDRESSES_TAB && (
                    <PrivateAddressesPage toAdd={initialTab === PRIVATE_ADDRESSES_TAB && initialTenantSubTab ? decodeURIComponent(initialTenantSubTab) : undefined} />
                )}
                {activeTab === 'integrations' && (
                    <div className="space-y-8" data-testid="settings-integrations">
                        <IntegrationSourcesPanel refreshKey={integrationsVersion} />
                        <IntegrationCredentialsPanel
                            focusCredentialId={initialTab === 'integrations' ? initialTenantSubTab : undefined}
                            onCreated={() => setIntegrationsVersion((n) => n + 1)}
                        />
                    </div>
                )}
                {contributed.get(activeTab)?.render()}
                {activeTab === 'search' && (
                    <SearchConfigurationTab />
                )}
                {activeTab === 'appearance' && (
                    <AppearanceSettings />
                )}
            </div>
        </div>
    );
};

export default ConfigurationTab;

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Private addresses: how this installation reaches what is not on
 * the internet. A list of sections, each with the rule for who sees it, so that
 * another way to reach a private address is another section here.
 *
 * * Allowed addresses: private addresses in the installation's own network,
 *   for whoever runs the installation.
 */

import React, { useContext } from 'react';

import { PlanContext } from '../../app/plan';
import { useAuth } from '../../hooks/useAuth';
import { ALLOWED_ADDRESS_READ } from '../../lib/allowedAddresses';
import AllowedAddressesSection from './AllowedAddressesSection';

interface Viewer {
    hasPermission: (permission: string) => boolean;
    /** The tenant has a plan: somebody else runs the installation. */
    hasPlan: boolean;
}

interface PrivateAddressSection {
    id: string;
    shown: (viewer: Viewer) => boolean;
    render: (toAdd?: string) => React.ReactNode;
}

const SECTIONS: readonly PrivateAddressSection[] = [
    {
        id: 'allowed-addresses',
        shown: ({ hasPermission, hasPlan }) => !hasPlan && hasPermission(ALLOWED_ADDRESS_READ),
        render: (toAdd) => <AllowedAddressesSection toAdd={toAdd} />,
    },
];

function useSections(): PrivateAddressSection[] {
    const { hasPermission } = useAuth();
    const hasPlan = useContext(PlanContext).plan !== null;
    return SECTIONS.filter((section) => section.shown({ hasPermission, hasPlan }));
}

/** Whether there is anything on the page for this person. */
// eslint-disable-next-line react-refresh/only-export-components -- the rule beside the page it is about
export function useHasPrivateAddresses(): boolean {
    return useSections().length > 0;
}

/** `toAdd`: an address that was refused somewhere, to be filled in. */
const PrivateAddressesPage: React.FC<{ toAdd?: string }> = ({ toAdd }) => (
    <div className="space-y-10 max-w-5xl" data-testid="private-addresses">
        {useSections().map((section) => (
            <React.Fragment key={section.id}>{section.render(toAdd)}</React.Fragment>
        ))}
    </div>
);

export default PrivateAddressesPage;

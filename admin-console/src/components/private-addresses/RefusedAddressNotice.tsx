/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A private address was refused, in whatever form or test: what to do about it.
 * To who may allow it, a button that opens the page with the address filled in;
 * to everybody else, whom to ask. The refusal itself is shown where it happened.
 */

import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';

import { useOpenTab } from '../../context/TabNavigationContext';
import { useAuth } from '../../hooks/useAuth';
import {
    ALLOWED_ADDRESS_MANAGE, PLATFORM_PRIVATE_ADDRESSES, PRIVATE_ADDRESSES_TAB, addressToAllow, onRefusedAddress, type RefusedAddress,
} from '../../lib/allowedAddresses';
import { MAIN } from '../users/PasskeyPieces';

/** `platform`: the page is a system administrator's own, and not a tab of Settings. */
const RefusedAddressNotice: React.FC<{ platform: boolean }> = ({ platform }) => {
    const [refused, setRefused] = useState<RefusedAddress | null>(null);
    const { hasPermission } = useAuth();
    const openTab = useOpenTab();
    useEffect(() => onRefusedAddress(setRefused), []);
    if (refused === null) return null;

    const page = platform ? PLATFORM_PRIVATE_ADDRESSES : `config:${PRIVATE_ADDRESSES_TAB}`;
    const host = <strong className="break-all">{refused.host}</strong>;
    const mayAllow = hasPermission(ALLOWED_ADDRESS_MANAGE);
    return (
        <aside aria-label="A private address was refused" data-testid="refused-address"
            className="fixed z-[70] bottom-4 left-4 right-4 sm:left-auto sm:w-96 p-4 rounded-lg border border-strong bg-surface shadow-lg text-sm text-secondary">
            <div className="flex items-start gap-3">
                <div role="status" className="flex-1 min-w-0">
                    <p className="font-semibold text-default">This address is private</p>
                    <p className="mt-1">
                        {refused.locked
                            ? <>The list of allowed addresses is locked here. Ask whoever runs this installation to add {host} to BRUTOR_OUTBOUND_ALLOW_HOSTS.</>
                            : mayAllow
                                ? <>If you trust the server, add {host} to the allowed addresses and try again after five seconds.</>
                                : <>Ask the administrator of this installation to add {host} under Private addresses.</>}
                    </p>
                </div>
                <button type="button" aria-label="Close" className="p-1 text-muted hover:text-default" onClick={() => setRefused(null)}><X className="w-4 h-4" aria-hidden="true" /></button>
            </div>
            {!refused.locked && mayAllow && openTab && (
                <button type="button" className={`${MAIN} mt-3`} onClick={() => { openTab(addressToAllow(page, refused.host)); setRefused(null); }}>
                    Open Private addresses
                </button>
            )}
        </aside>
    );
};

export default RefusedAddressNotice;

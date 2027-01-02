/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which way the addresses of a form are reached (slot `address.reach`), under
 * the fields they are typed in. Each scheme, host and port once: a path or a
 * credential is not passed on. Nothing where nobody contributes to the slot.
 */

import React from 'react';

import { useSlot } from '../../app/slots';

/** The scheme, host and port of an address; null for text that is none. */
function placeOf(url: string): string | null {
    try {
        const { origin } = new URL(url.trim());
        return origin === 'null' ? null : origin;
    } catch {
        return null;
    }
}

const AddressReach: React.FC<{ urls: readonly (string | null | undefined)[]; className?: string }> = ({ urls, className }) => {
    const items = useSlot('address.reach');
    if (items.length === 0) return null;
    const places = [...new Set(urls.flatMap((url) => (url ? placeOf(url) ?? [] : [])))];
    return (
        <div className={`space-y-2 empty:hidden ${className ?? ''}`}>
            {/* By its order: while an address is typed it stays the same one. */}
            {places.map((url, nth) => items.map((item) => <React.Fragment key={`${nth} ${item.id}`}>{item.render({ url })}</React.Fragment>))}
        </div>
    );
};

export default AddressReach;

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the console knows of private addresses: the permissions, and the
 * refusal of one, wherever it was met.
 *
 * An MCP server, a model, an agent or an identity provider at a private address
 * is refused by the Control Plane with a sentence, in an error or in the answer
 * of a connection test. Every form shows that sentence in its own way. The API
 * client tells this module of it, and one notice (`RefusedAddressNotice`) says
 * what to do, so that no form has to know.
 */

import { getString, isRecord } from './narrow';

export const ALLOWED_ADDRESS_READ = 'allowed_address:read';
export const ALLOWED_ADDRESS_MANAGE = 'allowed_address:manage';

/** The tab of Settings, and the page of a system administrator. */
export const PRIVATE_ADDRESSES_TAB = 'private-addresses';
export const PLATFORM_PRIVATE_ADDRESSES = 'platform-private-addresses';

export interface RefusedAddress {
    /** The host to allow. */
    host: string;
    /** The operator has locked the list. */
    locked: boolean;
}

/** `outbound_policy.way_out` says this of an address that somebody can allow, and of no other. */
const CAN_BE_ALLOWED = 'Private addresses are refused by default';
const LOCKED = 'is locked here';
/** The host of a URL as the Control Plane shows it, without a credential. */
const OF_A_URL = /^[a-z][a-z0-9+.-]*:\/\/(\[[^\]]+\]|[^:/?#]+)/i;
const REFUSED = /'([^']+)' (?:is )?refused by/;

/** The host that `text` says was refused and could be allowed; null for any other text. */
export function refusedAddressIn(text: string): RefusedAddress | null {
    if (!text.includes(CAN_BE_ALLOWED)) return null;
    const named = REFUSED.exec(text)?.[1];
    if (!named) return null;
    const host = OF_A_URL.exec(named)?.[1] ?? named;
    if (host.includes('/')) return null;
    return { host: host.replace(/^\[|\]$/g, ''), locked: text.includes(LOCKED) };
}

type Listener = (refused: RefusedAddress) => void;
const listeners = new Set<Listener>();

export function onRefusedAddress(listener: Listener): () => void {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
}

/** Told by the API client: the sentence of a refusal, or an answer that says a destination failed. */
export function reportRefusedAddress(said: unknown): void {
    if (listeners.size === 0) return;
    const text = typeof said === 'string' ? said : isRecord(said) && said.status === 'error' ? getString(said, 'message') : undefined;
    const refused = text ? refusedAddressIn(text) : null;
    if (refused) listeners.forEach((listener) => listener(refused));
}

/** The tab id that opens the page with `host` filled in. */
export function addressToAllow(page: string, host: string): string {
    return `${page}:${encodeURIComponent(host)}`;
}

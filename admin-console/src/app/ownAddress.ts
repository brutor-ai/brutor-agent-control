/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Whose the address is that the console was opened at.
 *
 * Only a console served at one address with its Control Plane asks
 * (`BRUTOR_CONTROL_PLANE_PUBLIC_URL` is `/`), once, before anything else. An
 * installation may give each tenant an address there, and then the address
 * says which tenant a sign-in is for. A console that was given the address of
 * its Control Plane is everybody's, and sends nothing.
 */

import { apiUrl, servedWithControlPlane } from '../env';
import { debugLog } from '../lib/debugLog';
import { errorKind, getRecord, getString, parseJson } from '../lib/narrow';

export type AddressOwner =
    /** Everybody's: the console asks which tenant to sign in to, where it has several. */
    | 'shared'
    /** One tenant's. */
    | 'tenant'
    /** The installation's: its own administrators sign in here and nobody else. */
    | 'staff'
    /** Nobody's. */
    | 'unknown'
    /** Not known now: nothing answers. */
    | 'unreachable';

const QUESTION = '/.well-known/brutor-address';

let owner: AddressOwner = 'shared';

/** What `askAddress` found out. */
export const addressIs = (): AddressOwner => owner;

async function ask(): Promise<AddressOwner> {
    try {
        const response = await fetch(apiUrl(QUESTION), { cache: 'no-store', credentials: 'omit' });
        if (response.status >= 500) return 'unreachable';
        const answer = parseJson(await response.text());
        if (!response.ok) return getString(getRecord(answer, 'detail'), 'code') === 'address_unknown' ? 'unknown' : 'shared';
        const status = getString(answer, 'status');
        return status === 'ready' ? 'tenant' : status === 'staff' ? 'staff' : 'shared';
    } catch (error) {
        debugLog('The address could not be asked whose it is:', errorKind(error));
        return 'unreachable';
    }
}

export async function askAddress(): Promise<AddressOwner> {
    owner = servedWithControlPlane ? await ask() : 'shared';
    return owner;
}

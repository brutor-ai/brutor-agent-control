/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** An end user's federation links, as the control plane answers them. */

import { getArray, getString } from '../../lib/narrow';

export interface FederationLink {
    id: string;
    idpServerId: string;
    idpSubject: string;
    linkedAt?: string;
    linkedBy: string;
    linkedByAdmin?: string;
}

/** The links of an end user record as the control plane answers it. */
export function federationLinksOf(user: unknown): FederationLink[] {
    return (getArray(user, 'federation_links') ?? []).flatMap((row): FederationLink[] => {
        const id = getString(row, 'id');
        const idpServerId = getString(row, 'idp_server_id');
        const idpSubject = getString(row, 'idp_subject');
        if (!id || !idpServerId || !idpSubject) return [];
        return [{
            id,
            idpServerId,
            idpSubject,
            linkedAt: getString(row, 'linked_at'),
            linkedBy: getString(row, 'linked_by') ?? 'person',
            linkedByAdmin: getString(row, 'linked_by_admin'),
        }];
    });
}

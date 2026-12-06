/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which resources of a kind a configuration stack owns (managed as code).
 *
 * Asked once per mount and kind, with the page's client (`useGateway().gatewayClient`).
 * The answer is advisory: where it cannot be read (the caller may not read
 * the kind, 403; a Control Plane without the route, 404; any other failure)
 * nothing is shown as managed and nothing is blocked. `failure` holds what
 * the read rejected with, and `forbidden` says whether that was the caller's
 * permission (403) or the route (404): expected, never a fault of the page.
 * A page that marks a resource managed as code says so before it changes
 * it; it never refuses.
 */

import { useCallback, useEffect, useState } from 'react';

import { ownershipIndex, type ConfigKind, type ConfigOwnershipList, type OwnedResource } from '../lib/configOwnership';

/** What the hook needs of the client: the one method (a test passes a fake). */
export interface OwnershipClient {
    fetchConfigOwnership: (kind?: ConfigKind) => Promise<ConfigOwnershipList>;
}

export interface ConfigOwnership {
    /** The stack that owns the resource of that id, or undefined. */
    ownerOf: (resourceId: string | null | undefined) => OwnedResource | undefined;
    /** Ask again (after an apply, say). */
    reload: () => void;
    /** What the last read rejected with, or null. */
    failure: unknown;
    /** The last read was refused for the caller (403) or the route is not served (404). */
    forbidden: boolean;
}

function statusOf(error: unknown): number | undefined {
    if (typeof error !== 'object' || error === null) return undefined;
    const status = (error as { status?: unknown }).status;
    return typeof status === 'number' ? status : undefined;
}

function hasOwnershipMethod(client: unknown): client is OwnershipClient {
    return (
        typeof client === 'object' &&
        client !== null &&
        typeof (client as Partial<OwnershipClient>).fetchConfigOwnership === 'function'
    );
}

export function useConfigOwnership(kind: ConfigKind, client: unknown): ConfigOwnership {
    const [index, setIndex] = useState<Map<string, OwnedResource>>(() => new Map());
    const [asked, setAsked] = useState(0);
    const [failure, setFailure] = useState<unknown>(null);

    useEffect(() => {
        if (!hasOwnershipMethod(client)) return;
        let cancelled = false;
        client.fetchConfigOwnership(kind).then(
            (list) => {
                if (cancelled) return;
                setIndex(ownershipIndex(list, kind));
                setFailure(null);
            },
            (error: unknown) => {
                // Advisory: an unread answer marks nothing and blocks nothing.
                if (cancelled) return;
                setIndex(new Map());
                setFailure(error);
            },
        );
        return () => {
            cancelled = true;
        };
    }, [client, kind, asked]);

    const ownerOf = useCallback(
        (resourceId: string | null | undefined) => (resourceId ? index.get(resourceId) : undefined),
        [index],
    );
    const reload = useCallback(() => setAsked((n) => n + 1), []);
    const status = statusOf(failure);
    return { ownerOf, reload, failure, forbidden: status === 403 || status === 404 };
}

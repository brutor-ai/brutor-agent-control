/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The end users a picker offers, searched on the server.
 *
 * `GET /v1/admin/end-users` is paged (`limit` 100 by default, at most 1000)
 * and takes `search` (a case-insensitive substring of the username, email or
 * display name). A picker that loads
 * one page and filters it in the browser silently hides every user past that
 * page; this asks the server for the users matching what was typed, so any
 * user can be found, and answers the server's `total` so the picker can say
 * when more match than it shows.
 *
 * Asked only while `enabled`; what is typed is debounced; an answer for a
 * search since changed is dropped.
 */

import { useCallback, useEffect, useState } from 'react';

import { useDebouncedValue } from './useDebouncedValue';

/** Users a picker shows for one search: the route's default page. */
export const END_USER_PICKER_LIMIT = 100;

export interface EndUserQuery {
    search?: string;
    active_only?: boolean;
    limit?: number;
}

/** The answer of `fetchEndUsers`, as much of it as a picker reads. */
export interface EndUserPage {
    users?: unknown[];
    pagination?: { total?: number };
}

export type EndUserFetcher = (params: EndUserQuery) => Promise<EndUserPage>;

export interface EndUserSearch {
    /** The users matching the search, at most `END_USER_PICKER_LIMIT`. */
    users: unknown[];
    /** How many users match on the server; more than `users.length` when the page is full. */
    total: number;
    /** A request is in flight. */
    loading: boolean;
    /** At least one answer has arrived (a failure counts). */
    loaded: boolean;
    /** Why the last request failed, or null. */
    error: unknown;
    /** Ask the same search again. */
    reload: () => void;
}

export function useEndUserSearch(
    /** Stable across renders (a `useCallback`, or the gateway hook's own). */
    fetchEndUsers: EndUserFetcher,
    { enabled, search, activeOnly = false }: { enabled: boolean; search: string; activeOnly?: boolean },
): EndUserSearch {
    const term = useDebouncedValue(search.trim(), 250);
    const [asked, setAsked] = useState(0);
    // The question on screen; an answer counts only for the question it answers.
    const key = enabled ? JSON.stringify([term, activeOnly, asked]) : null;
    const [answer, setAnswer] = useState<{ key: string; users: unknown[]; total: number; error: unknown } | null>(null);

    useEffect(() => {
        if (key === null) return;
        let current = true;
        const params: EndUserQuery = { limit: END_USER_PICKER_LIMIT };
        if (activeOnly) params.active_only = true;
        if (term) params.search = term;
        fetchEndUsers(params).then(
            (page) => {
                if (!current) return;
                const rows = page.users ?? [];
                setAnswer({ key, users: rows, total: page.pagination?.total ?? rows.length, error: null });
            },
            (err: unknown) => {
                if (current) setAnswer({ key, users: [], total: 0, error: err });
            },
        );
        return () => {
            current = false;
        };
    }, [key, term, activeOnly, fetchEndUsers]);

    const reload = useCallback(() => setAsked((n) => n + 1), []);
    return {
        users: answer?.users ?? NO_USERS,
        total: answer?.total ?? 0,
        loading: key !== null && answer?.key !== key,
        loaded: answer !== null,
        error: answer?.error ?? null,
        reload,
    };
}

const NO_USERS: unknown[] = [];

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The end-user groups a picker offers, searched on the server.
 *
 * `GET /v1/admin/end-user-groups` is paged and takes `search` (a
 * case-insensitive substring of the name or display name). A picker that
 * loads one page and filters it in the browser silently hides every group
 * past that page; this asks the server for the groups matching what was
 * typed, so any group can be found, and answers the server's `total` so the
 * picker can say when more match than it shows. The twin of
 * `useEndUserSearch`.
 *
 * Asked only while `enabled`; what is typed is debounced; an answer for a
 * search since changed is dropped.
 */

import { useCallback, useEffect, useState } from 'react';

import { useDebouncedValue } from './useDebouncedValue';

/** Groups a picker shows for one search. */
export const END_USER_GROUP_PICKER_LIMIT = 100;

export interface EndUserGroupQuery {
    search?: string;
    limit: number;
}

/** The answer of `fetchEndUserGroups`, as much of it as a picker reads. */
export interface EndUserGroupPage<G> {
    groups?: G[];
    pagination?: { total?: number };
}

export interface EndUserGroupSearch<G> {
    /** The groups matching the search, at most `END_USER_GROUP_PICKER_LIMIT`. */
    groups: G[];
    /** How many groups match on the server; more than `groups.length` when the page is full. */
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

export function useEndUserGroupSearch<G>(
    /** Stable across renders (a `useCallback`). */
    fetchEndUserGroups: (params: EndUserGroupQuery) => Promise<EndUserGroupPage<G>>,
    { enabled, search }: { enabled: boolean; search: string },
): EndUserGroupSearch<G> {
    const term = useDebouncedValue(search.trim(), 250);
    const [asked, setAsked] = useState(0);
    // The question on screen; an answer counts only for the question it answers.
    const key = enabled ? JSON.stringify([term, asked]) : null;
    const [answer, setAnswer] = useState<{ key: string; groups: G[]; total: number; error: unknown } | null>(null);

    useEffect(() => {
        if (key === null) return;
        let current = true;
        const params: EndUserGroupQuery = { limit: END_USER_GROUP_PICKER_LIMIT };
        if (term) params.search = term;
        fetchEndUserGroups(params).then(
            (page) => {
                if (!current) return;
                const rows = page.groups ?? [];
                setAnswer({ key, groups: rows, total: page.pagination?.total ?? rows.length, error: null });
            },
            (err: unknown) => {
                if (current) setAnswer({ key, groups: [], total: 0, error: err });
            },
        );
        return () => {
            current = false;
        };
    }, [key, term, fetchEndUserGroups]);

    const reload = useCallback(() => setAsked((n) => n + 1), []);
    return {
        groups: answer?.groups ?? (NO_GROUPS as G[]),
        total: answer?.total ?? 0,
        loading: key !== null && answer?.key !== key,
        loaded: answer !== null,
        error: answer?.error ?? null,
        reload,
    };
}

const NO_GROUPS: unknown[] = [];

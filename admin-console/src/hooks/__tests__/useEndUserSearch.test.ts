/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * useEndUserSearch: asks the server for the users matching what was typed
 * (never one page filtered in the browser), only while enabled, with the
 * route's own page size; answers the server's total; drops an answer for a
 * search since changed; reload asks again.
 */

import { describe, it, expect, vi } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';

import { END_USER_PICKER_LIMIT, useEndUserSearch, type EndUserFetcher } from '../useEndUserSearch';

describe('useEndUserSearch', () => {
    it('asks nothing until enabled, then the first page with the total', async () => {
        const fetcher = vi.fn<EndUserFetcher>().mockResolvedValue({ users: [{ id: 1 }], pagination: { total: 340 } });
        const { result, rerender } = renderHook(({ enabled }) => useEndUserSearch(fetcher, { enabled, search: '', activeOnly: true }), {
            initialProps: { enabled: false },
        });
        expect(fetcher).not.toHaveBeenCalled();
        rerender({ enabled: true });
        await waitFor(() => expect(result.current.loaded).toBe(true));
        expect(fetcher).toHaveBeenCalledWith({ limit: END_USER_PICKER_LIMIT, active_only: true });
        expect(result.current.users).toEqual([{ id: 1 }]);
        expect(result.current.total).toBe(340);
    });

    it('sends the trimmed search to the server and keeps only the answer to the latest one', async () => {
        let answerFirst: (v: { users: unknown[] }) => void = () => {};
        const fetcher = vi.fn<EndUserFetcher>()
            .mockImplementationOnce(() => new Promise((resolve) => { answerFirst = resolve; }))
            .mockResolvedValueOnce({ users: [{ id: 2 }], pagination: { total: 1 } });
        const { result, rerender } = renderHook(({ search }) => useEndUserSearch(fetcher, { enabled: true, search }), {
            initialProps: { search: '' },
        });
        await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
        rerender({ search: '  bob ' });
        await waitFor(() => expect(fetcher).toHaveBeenLastCalledWith({ limit: END_USER_PICKER_LIMIT, search: 'bob' }));
        await waitFor(() => expect(result.current.users).toEqual([{ id: 2 }]));
        answerFirst({ users: [{ id: 1 }] });
        await Promise.resolve();
        expect(result.current.users).toEqual([{ id: 2 }]);
    });

    it('answers a failure, counts the page when the total is missing, and reloads', async () => {
        const fetcher = vi.fn<EndUserFetcher>()
            .mockRejectedValueOnce(new Error('down'))
            .mockResolvedValueOnce({ users: [{ id: 1 }, { id: 2 }] });
        const { result } = renderHook(() => useEndUserSearch(fetcher, { enabled: true, search: '' }));
        await waitFor(() => expect(result.current.error).toBeInstanceOf(Error));
        expect(result.current.users).toEqual([]);
        result.current.reload();
        await waitFor(() => expect(result.current.users).toHaveLength(2));
        expect(result.current.total).toBe(2);
        expect(result.current.error).toBeNull();
    });
});

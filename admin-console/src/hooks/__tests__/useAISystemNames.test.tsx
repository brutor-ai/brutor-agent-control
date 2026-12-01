/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * useAISystemNames resolves every AI System's name, including the inactive
 * ones, on a fleet larger than one page of `GET /v1/admin/ai-systems`: an id
 * past the first page is never left as a bare id while the screen says the
 * names loaded.
 */

import { describe, it, expect, vi } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';

import { pagedFleet } from '../../test/aiSystemFleet';

const fetchAISystems = vi.fn(pagedFleet(1100));
vi.mock('../useGateway', () => ({ useGateway: () => ({ fetchAISystems }) }));

import { useAISystemNames } from '../useAISystemNames';

describe('useAISystemNames', () => {
    it('names every AI System of a fleet larger than one page', async () => {
        const { result } = renderHook(() => useAISystemNames(true));
        await waitFor(() => expect(result.current.names['sys-1099']).toBe('System 1099'));
        expect(Object.keys(result.current.names)).toHaveLength(1100);
        expect(result.current.failure).toBeNull();
        expect(fetchAISystems).toHaveBeenCalledWith(expect.objectContaining({ include_inactive: true, offset: 1000 }));
    });
});

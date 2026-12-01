/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The version the console shows is the control plane's, asked for after
 * sign-in (`GET /version` needs a signed-in administrator): not one built into
 * the bundle. A failed or malformed answer shows nothing, never a made-up
 * version.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';

const fetchServiceVersion = vi.fn();
vi.mock('../useAuth', () => ({ useAuth: () => ({ gatewayClient: { fetchServiceVersion } }) }));

import { useServiceVersion } from '../useServiceVersion';

describe('useServiceVersion', () => {
    beforeEach(() => {
        fetchServiceVersion.mockReset();
    });

    it('is the version the control plane answers once signed in', async () => {
        fetchServiceVersion.mockResolvedValue({ service: 'x', version: '7.8.9', edition: 'community' });
        const { result } = renderHook(() => useServiceVersion(true));
        await waitFor(() => expect(result.current.version).toBe('7.8.9'));
    });

    it('asks nothing before sign-in', () => {
        const { result } = renderHook(() => useServiceVersion(false));
        expect(fetchServiceVersion).not.toHaveBeenCalled();
        expect(result.current.version).toBeNull();
    });

    it('is nothing when the read fails', async () => {
        fetchServiceVersion.mockImplementation(() => Promise.reject(new Error('403')));
        const { result } = renderHook(() => useServiceVersion(true));
        await waitFor(() => expect(result.current.failure).toMatch(/Failed to read the version of the Control Plane.*403/));
        expect(result.current.version).toBeNull();
    });

    it('is nothing when the answer carries no version string', async () => {
        fetchServiceVersion.mockResolvedValue({ version: 42 });
        const { result } = renderHook(() => useServiceVersion(true));
        await waitFor(() => expect(fetchServiceVersion).toHaveBeenCalled());
        expect(result.current.version).toBeNull();
    });

    it('forgets the version when the session ends', async () => {
        fetchServiceVersion.mockResolvedValue({ version: '7.8.9' });
        const { result, rerender } = renderHook(({ on }) => useServiceVersion(on), { initialProps: { on: true } });
        await waitFor(() => expect(result.current.version).toBe('7.8.9'));
        rerender({ on: false });
        expect(result.current.version).toBeNull();
    });
});

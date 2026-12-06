/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the console says when the browser cannot reach the Control Plane at
 * all (the fetch itself fails): never "gateway server", always the Control
 * Plane and its address, and, when the console is open under another
 * loopback name than the Control Plane's (http://127.0.0.1:3002 against
 * http://localhost:5050), the address to open instead. 0.11.33 said
 * "Network error: Unable to connect to gateway server" for both.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

import { GatewayApiClient } from '../../gatewayApiClient';
import { controlPlaneUnreachableText, forgetSession, GatewayAPIError } from '../base';

describe('a Control Plane the browser cannot reach', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
        forgetSession();
    });

    it('names the Control Plane and its address, and the two causes', () => {
        const text = controlPlaneUnreachableText('http://localhost:5050', 'http://localhost:3002');
        expect(text).toContain('Control Plane');
        expect(text).toContain('http://localhost:5050');
        expect(text).toContain('BRUTOR_CORS_ORIGINS');
        expect(text).toContain('http://localhost:3002');
        expect(text).not.toMatch(/gateway server/i);
    });

    it.each([
        ['http://localhost:5050', 'http://127.0.0.1:3002', 'http://localhost:3002'],
        ['http://127.0.0.1:5050', 'http://localhost:3002', 'http://127.0.0.1:3002'],
        ['http://localhost:5050', 'http://[::1]:3002', 'http://localhost:3002'],
        ['http://localhost:5050/', 'http://127.0.0.1', 'http://localhost'],
    ])('the Control Plane at %s, the console open at %s: open %s instead', (controlPlane, page, open) => {
        const text = controlPlaneUnreachableText(controlPlane, page);
        expect(text).toContain(`Open ${open} instead`);
        expect(text).toContain(controlPlane.replace(/\/$/, ''));
        expect(text).not.toMatch(/gateway server/i);
    });

    it('does not guess another address for a console on the Control Plane’s own host name', () => {
        expect(controlPlaneUnreachableText('https://cp.example.com', 'https://admin.example.com')).not.toContain(
            'instead',
        );
        expect(controlPlaneUnreachableText('http://localhost:5050', 'http://localhost:3002')).not.toContain(
            'instead',
        );
    });

    // Each browser's own words for a fetch that got no answer: Chrome's,
    // Firefox's and Safari's (WebKit's "Load failed" has no "fetch" in it).
    it.each([
        ['Chrome', 'Failed to fetch'],
        ['Firefox', 'NetworkError when attempting to fetch resource.'],
        ['Safari', 'Load failed'],
    ])('is what a sign-in says when the fetch fails in %s', async (_browser, said) => {
        vi.stubGlobal(
            'fetch',
            vi.fn(async () => {
                throw new TypeError(said);
            }),
        );
        const refused = await new GatewayApiClient('http://localhost:5050')
            .login({ username: 'admin', password: 'x' })
            .catch((e: unknown) => e);
        expect(refused).toBeInstanceOf(GatewayAPIError);
        expect((refused as GatewayAPIError).code).toBe('NETWORK_ERROR');
        expect((refused as GatewayAPIError).message).toBe(
            controlPlaneUnreachableText('http://localhost:5050', window.location.origin),
        );
    });
});

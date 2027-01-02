/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * No credential of the console's session is ever where a script can read it.
 *
 * The session is the Control Plane's HttpOnly cookie (`lib/gatewayApi/base.ts`):
 * the console never stores a token in localStorage or sessionStorage, never
 * sets an `Authorization` header of its own on a request to the Control
 * Plane, and never calls `fetch` past the one transport that adds the cookie
 * and the CSRF token (`withSession`). This scans the source of the edition
 * under test for the three, outside the tests.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { enterpriseUnderTest, NOT_SOURCE_DIRS, scanRoots, sourceName } from '../test/sourceRoots';

/** A browser-storage call whose key names a credential. */
export const STORED_CREDENTIAL =
    /\b(?:localStorage|sessionStorage)\s*\.\s*(?:setItem|getItem)\s*\(\s*[A-Za-z_.]*(?:TOKEN|AUTH|SESSION|JWT|CSRF|CREDENTIAL)[A-Za-z_]*\s*[,)]|\b(?:localStorage|sessionStorage)\s*\.\s*(?:setItem|getItem)\s*\(\s*['"`][^'"`]*(?:token|auth|session|jwt|csrf|credential)[^'"`]*['"`]/i;
/** An Authorization header set by the page. */
export const AUTHORIZATION_HEADER = /(?:headers\s*\[\s*['"]Authorization['"]\s*\]\s*=|['"]?Authorization['"]?\s*:\s*`Bearer)/;
/** A `fetch` call, which only the session's transports make. */
export const FETCH_CALL = /(?<![.\w])fetch\s*\(/;

/** The files that are the session's transports: they call `fetch`, through `withSession`. */
const TRANSPORTS = new Set([
    'lib/gatewayApi/base.ts',
    'enterprise/src/features/mcp_registry/components/mcp/instance/lib/instanceBase.ts',
]);

function sources(root: string): string[] {
    const found: string[] = [];
    for (const name of readdirSync(root)) {
        const file = path.join(root, name);
        if (statSync(file).isDirectory()) {
            if (!NOT_SOURCE_DIRS.has(name) && name !== '__tests__' && name !== 'test' && name !== 'generated') found.push(...sources(file));
        } else if (/\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name) && !name.endsWith('.d.ts')) {
            found.push(file);
        }
    }
    return found;
}

/** The lines of `text` that match `pattern`, outside comments. */
export function offending(text: string, pattern: RegExp): string[] {
    return text
        .split('\n')
        .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
        .filter((line) => pattern.test(line));
}

describe('no credential of the session in the page', () => {
    const files = scanRoots(sources).map((file) => ({ name: sourceName(file), text: readFileSync(file, 'utf8') }));

    it('scans the source', () => {
        expect(files.length).toBeGreaterThan(100);
    });

    it('stores no credential in localStorage or sessionStorage', () => {
        expect(files.flatMap(({ name, text }) => offending(text, STORED_CREDENTIAL).map((line) => `${name}: ${line.trim()}`))).toEqual([]);
    });

    it('sets no Authorization header of its own', () => {
        expect(files.flatMap(({ name, text }) => offending(text, AUTHORIZATION_HEADER).map((line) => `${name}: ${line.trim()}`))).toEqual([]);
    });

    it('calls fetch only in the session transports', () => {
        const callers = files.filter(({ text }) => offending(text, FETCH_CALL).length > 0).map(({ name }) => name);
        // Asked before anybody has signed in, and without the cookie: whose the
        // address is, and what an invitation is.
        const visitors = ['app/ownAddress.ts', ...(enterpriseUnderTest() ? ['enterprise/src/features/multi_tenant/lib/invitation.ts'] : [])];
        expect(callers.filter((name) => !TRANSPORTS.has(name)).sort()).toEqual(visitors);
        for (const { text } of files.filter(({ name: file }) => visitors.includes(file))) expect(text).toContain("credentials: 'omit'");
    });

    it('the transports send the cookie and the CSRF token', () => {
        for (const { name, text } of files.filter(({ name }) => TRANSPORTS.has(name))) {
            expect({ name, withSession: /withSession\(/.test(text) }).toEqual({ name, withSession: true });
        }
    });
});

describe('the patterns see what they are for', () => {
    it.each([
        "localStorage.setItem('gateway_auth_token', token);",
        'const t = localStorage.getItem(GATEWAY_AUTH_TOKEN_KEY);',
        "sessionStorage.setItem('csrf', value)",
        "window.localStorage.getItem('portal_session')",
    ])('a stored credential: %s', (line) => {
        expect(offending(line, STORED_CREDENTIAL)).toHaveLength(1);
    });

    it.each(["localStorage.getItem('admin-theme')", "sessionStorage.setItem('policyScopeGroupId', id)"])(
        'not a credential: %s',
        (line) => {
            expect(offending(line, STORED_CREDENTIAL)).toHaveLength(0);
        },
    );

    it.each(["headers['Authorization'] = `Bearer ${token}`;", 'const h = { Authorization: `Bearer ${t}` };'])(
        'an Authorization header: %s',
        (line) => {
            expect(offending(line, AUTHORIZATION_HEADER)).toHaveLength(1);
        },
    );

    it('a fetch call, and not a method named so', () => {
        expect(offending('const r = await fetch(url);', FETCH_CALL)).toHaveLength(1);
        expect(offending('client.fetch(url)', FETCH_CALL)).toHaveLength(0);
    });
});

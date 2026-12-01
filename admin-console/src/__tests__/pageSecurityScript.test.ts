/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The first script of the page, `public/page-security.js`.
 *
 * - The nonce: every `<style>` element the console's code creates carries
 *   the nonce of the script (the response's), and `window.__nonce__` holds it
 *   for the toast library; other elements are left alone.
 * - The default Trusted Types policy: an HTML string of white space and a
 *   script URL of the page's origin pass; any other HTML, any other URL and
 *   any script are refused (null: the browser throws and reports).
 * - The theme before first paint: the stored preference of the theme
 *   provider (`{"theme":"dark","fontSize":"medium"}`) when it is one the
 *   console offers (`AVAILABLE_THEMES` in `hooks/useTheme.ts`), else dark.
 *
 * It runs before the bundle, so it cannot import anything; it is run here in
 * a context of the test's. The two editions serve the same file.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { runInNewContext } from 'node:vm';

import { describe, expect, it } from 'vitest';

import { AVAILABLE_THEMES } from '../hooks/useTheme';
import { REPO_ROOT } from '../test/sourceRoots';

const script = readFileSync(path.join(REPO_ROOT, 'public', 'page-security.js'), 'utf8');

interface Policy {
    createHTML: (html: string) => string | null;
    createScriptURL: (url: string) => string | null;
    createScript: (script: string) => string | null;
}

interface Run {
    theme: string | undefined;
    policies: Record<string, Policy>;
    window: Record<string, unknown>;
    create: (name: string) => { tag: string; nonce?: string };
}

/** Run the script with a storage holding `stored` and a script element of nonce `nonce`. */
function run(stored: string | null | Error = null, nonce = 'n0nce', trustedTypes = true): Run {
    const attributes: Record<string, string> = {};
    const policies: Record<string, Policy> = {};
    class Document {
        createElement(name: string): { tag: string; nonce?: string } {
            return { tag: name };
        }
    }
    const document = Object.assign(new Document(), {
        currentScript: { nonce },
        documentElement: { setAttribute: (name: string, value: string) => { attributes[name] = value; } },
    });
    const window: Record<string, unknown> = {
        location: { href: 'https://admin.example.test/settings', origin: 'https://admin.example.test' },
        localStorage: {
            getItem: (key: string) => {
                if (stored instanceof Error) throw stored;
                return key === 'admin-theme' ? stored : null;
            },
        },
        addEventListener: () => undefined,
        ...(trustedTypes ? { trustedTypes: { createPolicy: (name: string, rules: Policy) => { policies[name] = rules; return rules; } } } : {}),
    };
    runInNewContext(script, { window, document, Document, URL });
    return { theme: attributes['data-theme'], policies, window, create: (name) => document.createElement(name) };
}

describe('the nonce', () => {
    it('is on every <style> element the console creates, and on nothing else', () => {
        const { create, window } = run(null, 'abc123');
        expect(create('style').nonce).toBe('abc123');
        expect(create('STYLE').nonce).toBe('abc123');
        expect(create('div').nonce).toBeUndefined();
        expect(window.__nonce__).toBe('abc123');
    });
});

describe('the default Trusted Types policy', () => {
    const { policies } = run();
    const policy = policies.default;

    it('is created, under the name the header allows', () => {
        expect(Object.keys(policies)).toEqual(['default']);
    });

    it('lets white space through as HTML, and nothing else', () => {
        expect(policy.createHTML(' ')).toBe(' ');
        expect(policy.createHTML('')).toBe('');
        expect(policy.createHTML('<img src=x onerror=alert(1)>')).toBeNull();
        expect(policy.createHTML('<b>x</b>')).toBeNull();
    });

    it('lets a script URL of the page\'s origin through, and no other', () => {
        expect(policy.createScriptURL('/assets/editor.worker-abc.js')).toBe('https://admin.example.test/assets/editor.worker-abc.js');
        expect(policy.createScriptURL('https://admin.example.test/sw.js')).toBe('https://admin.example.test/sw.js');
        expect(policy.createScriptURL('https://cdn.evil.test/x.js')).toBeNull();
        expect(policy.createScriptURL('data:text/javascript,alert(1)')).toBeNull();
        expect(policy.createScriptURL('blob:https://elsewhere.test/1')).toBeNull();
    });

    it('lets no script through', () => {
        expect(policy.createScript('alert(1)')).toBeNull();
    });

    it('is not needed where the browser has no Trusted Types', () => {
        expect(() => run(null, 'n', false)).not.toThrow();
    });
});

describe('the theme', () => {
    it('knows the themes the console offers', () => {
        const named = [...script.matchAll(/theme !== '([a-z-]+)'/g)].map((m) => m[1]);
        expect(named.sort()).toEqual([...AVAILABLE_THEMES].sort());
    });

    it.each([
        ['{"theme":"light","fontSize":"medium"}', 'light'],
        ['{"theme":"dark","fontSize":"small"}', 'dark'],
    ])('applies the theme of the stored preference %s', (stored, theme) => {
        expect(run(stored).theme).toBe(theme);
    });

    it.each([
        ['nothing stored', null],
        ['a theme name on its own', 'light'],
        ['a quoted theme name', '"light"'],
        ['an object without a theme', '{"fontSize":"small"}'],
        ['a theme the console does not offer', '{"theme":"high-contrast"}'],
        ['a theme that does not exist', '{"theme":"sepia"}'],
        ['something that is not JSON', '{theme'],
        ['a JSON null', 'null'],
    ])('is dark for %s', (_what, stored) => {
        expect(run(stored).theme).toBe('dark');
    });

    it('is dark when storage cannot be read', () => {
        expect(run(new Error('blocked')).theme).toBe('dark');
    });
});

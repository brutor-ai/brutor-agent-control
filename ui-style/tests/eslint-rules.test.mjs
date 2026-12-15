/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { RuleTester } from 'eslint';

import noHardcodedColor from '../src/eslint/no-hardcoded-color.js';
import noStyleElement from '../src/eslint/no-style-element.js';
import preferLayoutPrimitives from '../src/eslint/prefer-layout-primitives.js';

const tester = new RuleTester({
    languageOptions: {
        ecmaVersion: 'latest',
        sourceType: 'module',
        parserOptions: { ecmaFeatures: { jsx: true } },
    },
});

/*
 * RuleTester registers its own `describe`/`it` blocks against vitest's
 * globals, so these calls belong at module top level — nesting them inside
 * a test function is rejected.
 */
tester.run('prefer-layout-primitives', preferLayoutPrimitives, {
            valid: [
                // Already migrated.
                { code: '<div className="app-column" />' },
                { code: '<div className="scroll-region -mx-6 px-6" />' },
                { code: '<div className="app-shell" />' },
                // A primitive plus leftover utilities is fine.
                { code: '<div className="app-column h-full flex flex-col" />' },
                // Unrelated layouts.
                { code: '<div className="flex items-center gap-2" />' },
                { code: '<div className="flex-1 min-w-0" />' },
                { code: '<div className="overflow-auto h-full" />' },
                { code: '<div className="overflow-auto max-h-96" />' },
                // An explicit min-h-0 is the declaration the rule asks for.
                { code: '<div className="flex-1 overflow-auto min-h-0" />' },
                // Dynamic class names cannot be judged statically.
                { code: '<div className={cls} />' },
            ],
            invalid: [
                {
                    code: '<div className="flex flex-col h-full" />',
                    errors: [{ messageId: 'app-column' }],
                },
                {
                    code: '<div className="h-full flex flex-col bg-surface" />',
                    errors: [{ messageId: 'app-column' }],
                },
                {
                    code: '<div className="flex h-screen bg-surface-raised" />',
                    errors: [{ messageId: 'app-shell' }],
                },
                {
                    code: '<div className="flex-1 overflow-y-auto p-6" />',
                    errors: [{ messageId: 'scroll-region' }],
                },
                {
                    code: '<div className="overflow-auto" />',
                    errors: [{ messageId: 'overflow-auto-height' }],
                },
                // Template literals: the static chunks are still checked.
                {
                    code: '<div className={`flex flex-col h-full ${extra}`} />',
                    errors: [{ messageId: 'app-column' }],
                },
            ],
});

tester.run('no-hardcoded-color', noHardcodedColor, {
            valid: [
                { code: '<div className="bg-surface text-default" />' },
                { code: '<div className="bg-primary-500" />' },
                // CSS variables are the sanctioned escape hatch.
                { code: '<div style={{ color: "var(--color-primary)" }} />' },
                { code: '<div style={{ background: "var(--color-surface-alt)" }} />' },
                // Non-colour styles.
                { code: '<div style={{ width: 240 }} />' },
                { code: '<div style={{ fontSize: "13px" }} />' },
            ],
            invalid: [
                {
                    code: '<div style={{ color: "#1BB5E8" }} />',
                    errors: [{ messageId: 'inStyle' }],
                },
                {
                    code: '<div style={{ background: "rgba(0, 0, 0, 0.5)" }} />',
                    errors: [{ messageId: 'inStyle' }],
                },
                {
                    code: '<div className="bg-[#1BB5E8]" />',
                    errors: [{ messageId: 'inClass' }],
                },
            ],
});

tester.run('no-style-element', noStyleElement, {
    valid: [
        { code: '<div style={{ width: 4 }} className="style" />' },
        { code: "document.createElement('div')" },
        { code: '<p>style</p>' },
        { code: "const css = '<style>'" },
    ],
    invalid: [
        { code: '<style>{`.x{}`}</style>', errors: [{ messageId: 'jsx' }] },
        { code: '<svg><defs><style>{`.y{}`}</style></defs></svg>', errors: [{ messageId: 'jsx' }] },
        { code: "React.createElement('style', null, '.x{}')", errors: [{ messageId: 'create' }] },
        { code: "document.createElement('style')", errors: [{ messageId: 'create' }] },
        { code: "document.createElementNS('http://www.w3.org/2000/svg', `style`)", errors: [{ messageId: 'create' }] },
    ],
});

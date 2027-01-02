/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * No component is defined inside another function.
 *
 * Such a component is a new one at every render: React takes its element out
 * of the page and puts another in. A field that is left renders the form, so
 * the button under the pointer was replaced between the press and the
 * release, and the browser reported no click: the first click on a section
 * of the model form was lost after typing. A field in such a component would
 * lose the focus with every key.
 */

import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import ts from 'typescript';
import { describe, expect, it } from 'vitest';

import { NOT_SOURCE_DIRS, scanRoots, sourceName } from '../test/sourceRoots';

/** The components a text defines inside a function and draws as an element. */
function nestedComponents(text: string): string[] {
    const file = ts.createSourceFile('x.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const drawn = new Set<string>();
    const defined: string[] = [];
    const makesFunction = (node: ts.Expression | undefined): boolean =>
        node !== undefined && (ts.isArrowFunction(node) || ts.isFunctionExpression(node)
            || (ts.isCallExpression(node) && node.arguments.some(makesFunction)));
    const visit = (node: ts.Node, inFunction: boolean): void => {
        if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) && ts.isIdentifier(node.tagName)) drawn.add(node.tagName.text);
        if (inFunction && ts.isFunctionDeclaration(node) && node.name) defined.push(node.name.text);
        if (inFunction && ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && makesFunction(node.initializer)) defined.push(node.name.text);
        const below = inFunction || ts.isFunctionLike(node);
        ts.forEachChild(node, (child) => { visit(child, below); });
    };
    visit(file, false);
    return defined.filter((name) => /^[A-Z]/.test(name) && drawn.has(name));
}

const isTest = (file: string): boolean => /\.(?:test|spec)\.tsx$|[\\/]__tests__[\\/]|[\\/]src[\\/]test[\\/]/.test(file);

function components(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return NOT_SOURCE_DIRS.has(entry.name) ? [] : components(full);
        return entry.name.endsWith('.tsx') && !isTest(full) ? [full] : [];
    });
}

describe('a component defined inside another function', () => {
    it('is seen', () => {
        const page = (inside: string) => `const Page = () => { ${inside} return <Item />; };`;
        expect(nestedComponents(page('const Item = () => <b />;'))).toEqual(['Item']);
        expect(nestedComponents(page('const Item: React.FC<{ a: string }> = React.memo(({ a }) => <b>{a}</b>);'))).toEqual(['Item']);
        expect(nestedComponents(page('function Item() { return <b />; }'))).toEqual(['Item']);
        expect(nestedComponents(`const Item = () => <b />; ${page('')}`)).toEqual([]);
        expect(nestedComponents(page('const Item = icons[name];'))).toEqual([]);
    });

    it('is nowhere', () => {
        const files = scanRoots(components);
        expect(files.length).toBeGreaterThan(300);
        expect(files.flatMap((file) => nestedComponents(readFileSync(file, 'utf8')).map((name) => `${sourceName(file)}: ${name}`))).toEqual([]);
    });
});

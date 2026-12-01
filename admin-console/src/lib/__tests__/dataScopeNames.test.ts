/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect } from 'vitest';

import { dataScopeNameParts, namesItsServer } from '../dataScopeNames';

describe('data-scope names', () => {
    it('an MCP name names its server and one tool', () => {
        for (const good of ['mcp-01/get_customer', 'skills-default/skills__load', 'MCP-1/Get.Customer_v2']) {
            expect(namesItsServer(good)).toBe(true);
        }
        for (const bad of [
            'get_customer', '/get_customer', 'mcp-01/', '/', '', 'mcp-01//x', 'mcp-01/a/b', ' mcp-01/x',
            'mcp-01/x ', 'mcp 01/x', 'mcp-01/\tx', 'mcp-01/\u0000x', '*/x', 'mcp-01/*', 'mcp-01/x*', 'mcp-?/x',
            'mcp:01/x', 'mcp-01/x:y',
        ]) {
            expect(namesItsServer(bad)).toBe(false);
        }
    });

    it('a surface name is read by its prefix', () => {
        expect(dataScopeNameParts('skill:report')).toEqual({ kind: 'skill', rest: 'report' });
        expect(dataScopeNameParts('a2a:billing agent')).toEqual({ kind: 'a2a', rest: 'billing agent' });
        expect(dataScopeNameParts('model:write_file')).toEqual({ kind: 'model', rest: 'write_file' });
        expect(dataScopeNameParts('mcp-01/get_customer')).toEqual({ kind: 'mcp', rest: 'mcp-01/get_customer' });
    });
});

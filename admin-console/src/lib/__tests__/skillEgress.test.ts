/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The egress allow-list rows as the Control Plane takes them: an
 * internationalised host in its `xn--` form, ports 443 by default, and a
 * sentence for a row that cannot be a rule. The Control Plane validates the
 * rules themselves.
 */

import { describe, it, expect } from 'vitest';

import { asciiHost, rowsToRules } from '../skillEgress';

describe('asciiHost', () => {
    it('lowercases and keeps an ASCII name', () => {
        expect(asciiHost(' API.Example.COM ')).toBe('api.example.com');
    });

    it('turns an internationalised name into its xn-- form, wildcard included', () => {
        expect(asciiHost('bücher.example')).toBe('xn--bcher-kva.example');
        expect(asciiHost('*.bücher.example')).toBe('*.xn--bcher-kva.example');
    });
});

describe('rowsToRules', () => {
    it('makes rules, with port 443 when none is given', () => {
        expect(rowsToRules([
            { kind: 'host', value: 'api.example.com', ports: '' },
            { kind: 'cidr', value: ' 10.0.0.0/8 ', ports: '5432 6432' },
        ])).toEqual({ rules: [
            { host: 'api.example.com', ports: [443] },
            { cidr: '10.0.0.0/8', ports: [5432, 6432] },
        ] });
    });

    it('says which row is empty or has a bad port', () => {
        expect(rowsToRules([{ kind: 'host', value: '', ports: '443' }])).toEqual({ error: 'Row 1: enter a host name' });
        expect(rowsToRules([{ kind: 'cidr', value: '10.0.0.0/8', ports: '0' }]))
            .toEqual({ error: 'Row 1: ports are numbers from 1 to 65535' });
    });
});

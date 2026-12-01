/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A skill version's egress allow-list rows (the Network tab) and the rules
 * the Control Plane takes: an internationalised host in its `xn--` form,
 * ports 443 by default, and a sentence for a row that cannot be a rule. The
 * Control Plane validates the rules themselves and stores them canonical.
 */

import type { SkillEgressRule } from './agentSkillTypes';

export interface EgressRow {
    kind: 'host' | 'cidr';
    value: string;
    ports: string;
}

export const toRows = (rules: SkillEgressRule[] | undefined): EgressRow[] =>
    (rules ?? []).map((r) => ('host' in r
        ? { kind: 'host', value: r.host, ports: r.ports.join(', ') }
        : { kind: 'cidr', value: r.cidr, ports: r.ports.join(', ') }));

/** A host as the Control Plane takes it: lowercase ASCII, an IDN as `xn--`. */
export const asciiHost = (raw: string): string => {
    const value = raw.trim().toLowerCase();
    if (!value || /^[\x20-\x7e]*$/.test(value)) return value;
    const wildcard = value.startsWith('*.');
    const url = `http://${wildcard ? value.slice(2) : value}`;
    // Not a host at all: sent as typed, and the Control Plane says why.
    if (!URL.canParse(url)) return value;
    const host = new URL(url).hostname;
    return wildcard ? `*.${host}` : host;
};

/** The rows as rules, or a sentence naming the first row that cannot be one. */
export const rowsToRules = (rows: EgressRow[]): { rules: SkillEgressRule[] } | { error: string } => {
    const rules: SkillEgressRule[] = [];
    for (const [i, row] of rows.entries()) {
        const value = row.kind === 'host' ? asciiHost(row.value) : row.value.trim();
        if (!value) return { error: `Row ${i + 1}: enter a ${row.kind === 'host' ? 'host name' : 'network'}` };
        const portText = row.ports.trim();
        const ports = portText ? portText.split(/[\s,]+/).filter(Boolean).map(Number) : [443];
        if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
            return { error: `Row ${i + 1}: ports are numbers from 1 to 65535` };
        }
        rules.push(row.kind === 'host' ? { host: value, ports } : { cidr: value, ports });
    }
    return { rules };
};

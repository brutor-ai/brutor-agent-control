/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The tenant's maximum price per call: decimal US dollars, compared exactly. */

/** A decimal of US dollars with at most six decimal places. */
export const USD_AMOUNT = /^\d+(\.\d{1,6})?$/;

/** `a` compared with `b`, two decimal strings of `USD_AMOUNT`'s shape: -1, 0 or 1. */
export function compareUsd(a: string, b: string): number {
    const micros = (v: string) => {
        const [whole, frac = ''] = v.split('.');
        return BigInt(whole) * 1_000_000n + BigInt((frac + '000000').slice(0, 6));
    };
    const d = micros(a) - micros(b);
    return d === 0n ? 0 : d > 0n ? 1 : -1;
}

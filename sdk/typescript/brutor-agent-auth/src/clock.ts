/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The wall clock, in epoch seconds: token lifetimes, DPoP `iat`, the AWS signing date. */

let override: (() => number) | null = null;

export function now(): number {
  return override === null ? Date.now() / 1000 : override();
}

/** Tests move the clock; `null` restores the wall clock. Not part of the package's API. */
export function setClock(clock: (() => number) | null): void {
  override = clock;
}

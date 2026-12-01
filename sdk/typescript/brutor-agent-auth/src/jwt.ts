/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Reading a JWT's claims without verifying it: the helper is a client, the gateway verifies. */

import { WorkloadTokenError } from "./errors.js";

const B64URL = /^[A-Za-z0-9_-]+$/;

/** The payload of a compact JWT. `what` names the token in the error, never its value. */
export function claims(token: string, what: string): Record<string, unknown> {
  const parts = token.split(".");
  const body = parts[1];
  if (parts.length !== 3 || !body || !B64URL.test(body)) throw new WorkloadTokenError(`the ${what} is not a JWT`);
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    throw new WorkloadTokenError(`the ${what} is not a JWT`);
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) throw new WorkloadTokenError(`the ${what} is not a JWT`);
  return payload as Record<string, unknown>;
}

/** The `exp` claim, in epoch seconds. */
export function expiry(payload: Record<string, unknown>, what: string): number {
  const exp = payload["exp"];
  if (typeof exp !== "number" || !Number.isFinite(exp)) throw new WorkloadTokenError(`the ${what} has no exp claim`);
  return exp;
}

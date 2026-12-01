/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The server side of the DPoP dialogue as a client reads it: headers, nonces, challenges. */

/**
 * The headers of an answer, in any of the shapes a caller has at hand: a fetch `Headers`, a `Map`,
 * Node's `IncomingHttpHeaders` (or any record of names to values), or `[name, value]` pairs.
 */
export type HeaderSource =
  | Headers
  | ReadonlyMap<string, string | readonly string[]>
  | Readonly<Record<string, string | readonly string[] | number | undefined>>
  | Iterable<readonly [string, string]>;

/** Every value of a header, case-insensitively. */
export function headerValues(headers: HeaderSource, name: string): string[] {
  const wanted = name.toLowerCase();
  if (headers instanceof Headers) {
    const value = headers.get(name);
    return value === null ? [] : [value];
  }
  const out: string[] = [];
  const add = (key: string, value: unknown): void => {
    if (key.toLowerCase() !== wanted || value === undefined || value === null) return;
    for (const v of Array.isArray(value) ? (value as unknown[]) : [value]) {
      if (typeof v === "string") out.push(v);
      else if (typeof v === "number") out.push(String(v));
    }
  };
  if (headers instanceof Map) {
    for (const [k, v] of headers as ReadonlyMap<string, unknown>) add(k, v);
  } else if (typeof (headers as Iterable<unknown>)[Symbol.iterator] === "function") {
    for (const pair of headers as Iterable<readonly [string, string]>) add(pair[0], pair[1]);
  } else {
    for (const [k, v] of Object.entries(headers)) add(k, v);
  }
  return out;
}

// A nonce longer than this is not one the gateway issues; it is never kept.
export const MAX_NONCE_CHARS = 1024;
// RFC 9449: nonce = 1*NQCHAR; NQCHAR = %x21 / %x23-5B / %x5D-7E
const NONCE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

/** The nonce when it is one RFC 9449 allows (1*NQCHAR) and of a sane size; else undefined. */
export function usableNonce(value: string | undefined): string | undefined {
  if (value === undefined || value.length > MAX_NONCE_CHARS || !NONCE.test(value)) return undefined;
  return value;
}

/** The last `DPoP-Nonce` of an answer, when it is a usable one. */
export function freshNonce(headers: HeaderSource): string | undefined {
  const values = headerValues(headers, "DPoP-Nonce");
  const last = values[values.length - 1];
  return last === undefined ? undefined : usableNonce(last.trim());
}

const TCHAR = new Set("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

function skip(value: string, i: number, chars: string): number {
  let j = i;
  while (j < value.length && chars.includes(value[j] ?? "")) j += 1;
  return j;
}

function paramValue(value: string, start: number): [string, number] {
  let i = start;
  const n = value.length;
  if (i < n && value[i] === '"') {
    i += 1;
    let out = "";
    while (i < n && value[i] !== '"') {
      if (value[i] === "\\" && i + 1 < n) i += 1;
      out += value[i] ?? "";
      i += 1;
    }
    return [out, i + 1];
  }
  const from = i;
  while (i < n && !" \t,".includes(value[i] ?? "")) i += 1;
  return [value.slice(from, i), i];
}

/** The challenges of one `WWW-Authenticate` value: [scheme lower-cased, auth-params] (RFC 9110 11.6.1). */
export function challenges(value: string): [string, Record<string, string>][] {
  const out: [string, Record<string, string>][] = [];
  let i = 0;
  const n = value.length;
  while (i < n) {
    i = skip(value, i, " \t,");
    const start = i;
    while (i < n && TCHAR.has(value[i] ?? "")) i += 1;
    const token = value.slice(start, i);
    if (!token) {
      i += 1;
      continue;
    }
    const j = skip(value, i, " \t");
    if (j < n && value[j] === "=") {
      const [param, next] = paramValue(value, skip(value, j + 1, " \t"));
      i = next;
      const last = out[out.length - 1];
      if (last !== undefined && !Object.hasOwn(last[1], token.toLowerCase())) last[1][token.toLowerCase()] = param;
    } else {
      out.push([token.toLowerCase(), {}]);
      i = j;
    }
  }
  return out;
}

/** The parameters of the `DPoP` challenge among `WWW-Authenticate` values, if there is one. */
export function dpopChallenge(values: Iterable<string>): Record<string, string> | undefined {
  for (const value of values) {
    for (const [scheme, params] of challenges(value)) if (scheme === "dpop") return params;
  }
  return undefined;
}

export type Audience = "token" | "resource";

/**
 * The reason when the answer is `use_dpop_nonce` for that audience, else undefined.
 *
 * At the token exchange: 400 with a JSON body whose `error` is `use_dpop_nonce` (RFC 9449 section
 * 8). On a governed route: 401 whose `WWW-Authenticate` holds a DPoP challenge with
 * `error="use_dpop_nonce"` (RFC 9449 section 9). The reason is the gateway's `brutor_code` or
 * `error_description` (`unknown` when it names none).
 */
export function nonceChallenge(audience: Audience, status: number, headers: HeaderSource, body: Uint8Array | string | undefined): string | undefined {
  if (audience === "token") return tokenChallenge(status, body);
  if (status !== 401) return undefined;
  const params = dpopChallenge(headerValues(headers, "WWW-Authenticate"));
  if (params?.["error"] !== "use_dpop_nonce") return undefined;
  const description = params["error_description"];
  return description !== undefined && description !== "" ? description : "unknown";
}

function tokenChallenge(status: number, body: Uint8Array | string | undefined): string | undefined {
  if (status !== 400 || body === undefined || body.length === 0) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(typeof body === "string" ? body : Buffer.from(body).toString("utf8"));
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== "object" || (parsed as Record<string, unknown>)["error"] !== "use_dpop_nonce") return undefined;
  const code = (parsed as Record<string, unknown>)["brutor_code"];
  return typeof code === "string" && code ? code : "unknown";
}

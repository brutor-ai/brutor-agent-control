/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** URLs as DPoP compares them (RFC 3986 normalisation), and which URLs are the gateway's. */

export const EXCHANGE_PATH = "/v1/auth/token";

const UNRESERVED = new Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~");
const SUB_DELIMS = new Set("!$&'()*+,;=");
const PATH_CHARS = new Set([...UNRESERVED, ...SUB_DELIMS, ":", "@", "/"]);
const HOST_CHARS = new Set([...UNRESERVED, ...SUB_DELIMS]);
const URL_PARTS = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/;
const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 };
const HEX = /^[0-9A-Fa-f]{2}$/;

export type HtuErrorCode = "query" | "fragment" | "userinfo" | "scheme" | "unparseable";

/** A URL that cannot be an `htu`. */
export class HtuError extends RangeError {
  constructor(
    readonly code: HtuErrorCode,
    readonly url: string,
  ) {
    super(`not a DPoP htu (${code})`);
    this.name = "HtuError";
  }
}

export interface SplitUrl {
  scheme: string;
  netloc: string;
  path: string;
  query: string | undefined;
  fragment: string | undefined;
}

/** A URL in its five parts, without any normalisation (no dot-segment removal, no re-encoding). */
export function splitUrl(url: string): SplitUrl {
  const m = /^(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#([\s\S]*))?$/.exec(url);
  return {
    scheme: (m?.[1] ?? "").toLowerCase(),
    netloc: m?.[2] ?? "",
    path: m?.[3] ?? "",
    query: m?.[4],
    fragment: m?.[5],
  };
}

/**
 * The URL as RFC 3986 sections 6.2.2 and 6.2.3 normalise it, as the gateway compares an `htu`.
 *
 * Scheme and host lower-cased, the default port removed, percent-escapes of unreserved characters
 * decoded and the others' hex upper-cased, an empty path made `/`. No dot-segment removal, no case
 * folding of the path. A query, a fragment, userinfo or a scheme other than http and https is refused.
 */
export function normaliseHtu(url: unknown): string {
  const match = typeof url === "string" ? URL_PARTS.exec(url) : null;
  if (typeof url !== "string" || match === null) throw new HtuError("unparseable", String(url));
  const scheme = (match[1] ?? "").toLowerCase();
  const authority = match[2] ?? "";
  const defaultPort = DEFAULT_PORTS[scheme];
  if (defaultPort === undefined) throw new HtuError("scheme", url);
  if (match[4] !== undefined) throw new HtuError("query", url);
  if (match[5] !== undefined) throw new HtuError("fragment", url);
  if (authority.includes("@")) throw new HtuError("userinfo", url);
  const [name, port] = splitAuthority(authority, url);
  const host = port !== undefined && port !== defaultPort ? `${name}:${port}` : name;
  return `${scheme}://${host}${normalisePath(match[3] ?? "", url) || "/"}`;
}

function splitAuthority(authority: string, url: string): [string, number | undefined] {
  let host: string;
  let rest: string;
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    const literal = end < 0 ? "" : authority.slice(1, end);
    rest = end < 0 ? "" : authority.slice(end + 1);
    if (end < 0 || !literal || !/^[0-9A-Fa-f:.]+$/.test(literal) || !literal.includes(":")) throw new HtuError("unparseable", url);
    host = `[${literal.toLowerCase()}]`;
  } else {
    const colon = authority.indexOf(":");
    host = colon < 0 ? authority : authority.slice(0, colon);
    rest = colon < 0 ? "" : authority.slice(colon);
    if (!host || !allIn(HOST_CHARS, host)) throw new HtuError("unparseable", url);
    host = host.toLowerCase();
  }
  if (!rest || rest === ":") return [host, undefined];
  if (!rest.startsWith(":") || !/^[0-9]+$/.test(rest.slice(1))) throw new HtuError("unparseable", url);
  const port = Number(rest.slice(1));
  if (port > 65535) throw new HtuError("unparseable", url);
  return [host, port];
}

function allIn(chars: ReadonlySet<string>, text: string): boolean {
  for (let i = 0; i < text.length; i++) if (!chars.has(text.charAt(i))) return false;
  return true;
}

function normalisePath(path: string, url: string): string {
  let out = "";
  for (let i = 0; i < path.length; ) {
    const ch = path[i] ?? "";
    if (ch === "%") {
      const hex = path.slice(i + 1, i + 3);
      if (!HEX.test(hex)) throw new HtuError("unparseable", url);
      const decoded = String.fromCharCode(parseInt(hex, 16));
      out += UNRESERVED.has(decoded) ? decoded : "%" + hex.toUpperCase();
      i += 3;
      continue;
    }
    if (!PATH_CHARS.has(ch)) throw new HtuError("unparseable", url);
    out += ch;
    i += 1;
  }
  return out;
}

/** `scheme://host[:port]` of an http(s) URL, normalised; RangeError for anything else. */
export function origin(url: string): string {
  const parts = splitUrl(url);
  try {
    return normaliseHtu(`${parts.scheme}://${parts.netloc}`).slice(0, -1);
  } catch {
    throw new RangeError("the URL is not an http or https URL with a host");
  }
}

/** Which URLs are the gateway's: its origin, and below its path when it has one. */
export class Gateway {
  readonly origin: string;
  readonly path: string;

  constructor(gatewayUrl: string) {
    this.origin = origin(gatewayUrl);
    this.path = splitUrl(gatewayUrl).path.replace(/\/+$/, "");
  }

  /** The request path below the gateway's own path; a TypeError when the URL is not on the gateway. */
  relativePath(url: string): string {
    let same: boolean;
    try {
      same = origin(url) === this.origin;
    } catch {
      same = false;
    }
    const path = splitUrl(url).path || "/";
    if (!same || (this.path && path !== this.path && !path.startsWith(this.path + "/"))) {
      throw new TypeError("the URL is not on the gateway (gatewayUrl): the helper signs requests to the gateway only");
    }
    return path.slice(this.path.length) || "/";
  }

  isExchange(url: string): boolean {
    try {
      return this.relativePath(url) === EXCHANGE_PATH;
    } catch {
      return false;
    }
  }
}

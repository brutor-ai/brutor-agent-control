/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The helper's own requests, through Node's http and https: no redirects, a size cap, a timeout. */

import http from "node:http";
import https from "node:https";

import { WorkloadTokenError } from "./errors.js";

// No answer the helper reads is anywhere near this.
export const MAX_BODY = 1024 * 1024;

// Link-local metadata servers are reached directly, never through a proxy a global agent may use.
const directHttp = new http.Agent({ keepAlive: false });
const directHttps = new https.Agent({ keepAlive: false });

export interface Answer {
  status: number;
  body: Buffer;
  /** The answer's headers as [name, value] pairs, in order (a repeated header stays repeated). */
  headers: [string, string][];
}

export interface RequestOptions {
  what: string;
  timeoutMs: number;
  headers?: Record<string, string>;
  body?: Buffer;
  /** Skip any proxy (link-local metadata servers). */
  direct?: boolean;
  /** The agent of an https request (the SVID's, over mTLS). */
  agent?: https.Agent;
}

/** One request. Any status is returned; a transport failure throws. `what` names the endpoint in errors. */
export async function request(method: string, url: string, opts: RequestOptions): Promise<Answer> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new WorkloadTokenError(`the ${opts.what} URL is not http or https`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new WorkloadTokenError(`the ${opts.what} URL is not http or https`);
  const secure = parsed.protocol === "https:";
  const agent = secure ? (opts.agent ?? (opts.direct ? directHttps : undefined)) : opts.direct ? directHttp : undefined;
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.body !== undefined) headers["Content-Length"] = String(opts.body.length);
  return new Promise<Answer>((resolve, reject) => {
    const req = (secure ? https : http).request(parsed, { method, headers, ...(agent ? { agent } : {}) }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY) {
          res.destroy();
          reject(new WorkloadTokenError(`the ${opts.what}'s answer is too large`));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const pairs: [string, string][] = [];
        for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) pairs.push([res.rawHeaders[i] ?? "", res.rawHeaders[i + 1] ?? ""]);
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks), headers: pairs });
      });
      res.on("error", (e) => { reject(unreachable(opts.what, e)); });
    });
    req.setTimeout(opts.timeoutMs, () => req.destroy(Object.assign(new Error("timeout"), { code: "timeout" })));
    req.on("error", (e) => { reject(unreachable(opts.what, e)); });
    req.end(opts.body);
  });
}

function unreachable(what: string, e: unknown): WorkloadTokenError {
  if (e instanceof WorkloadTokenError) return e;
  const code = (e as { code?: unknown }).code;
  const why = typeof code === "string" && /^[A-Za-z0-9_]+$/.test(code) ? code : e instanceof Error ? e.name : "Error";
  return new WorkloadTokenError(`the ${what} is unreachable (${why})`);
}

/** The first value of a header among [name, value] pairs, case-insensitively. */
export function headerOf(headers: readonly (readonly [string, string])[], name: string): string | undefined {
  const wanted = name.toLowerCase();
  return headers.find(([k]) => k.toLowerCase() === wanted)?.[1];
}

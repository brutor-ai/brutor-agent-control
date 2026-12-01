/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * `WorkloadAuth.fetch`: the fetch API, every request signed with the instance's headers for its
 * method and URL and sent through Node's http and https (so mutual TLS can present the SVID).
 *
 * With DPoP, every answer's `DPoP-Nonce` is kept, and a `use_dpop_nonce` answer is sent again once,
 * with that answer's nonce and a new proof; a second one throws `WorkloadTokenError`. A body that is
 * a stream cannot be sent twice: then the first `use_dpop_nonce` throws instead, and the nonce is
 * kept, so sending the request again succeeds at once. A redirect is returned as it is, never
 * followed with the gateway's credentials.
 */

import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

import { WorkloadTokenError } from "./errors.js";

export interface Signer {
  readonly dpop: boolean;
  signedHeaders(method: string, url: string, nonce: string | undefined): Promise<Record<string, string>>;
  /** Keep the answer's nonce; the reason when it is a `use_dpop_nonce` challenge. */
  observeAnswer(url: string, status: number, headers: [string, string][]): string | undefined;
  freshNonceOf(headers: [string, string][]): string | undefined;
  agentFor(url: string): Promise<https.Agent | undefined>;
}

const NULL_BODY = new Set([101, 204, 205, 304]);

export function nonceError(reason: string, status: number, kind: "second" | "no_nonce" | "stream"): WorkloadTokenError {
  let message: string;
  if (kind === "second") message = `the gateway asked for a new DPoP nonce twice in a row: HTTP ${status} use_dpop_nonce, ${reason}`;
  else if (kind === "no_nonce") message = `the gateway asked for a new DPoP nonce without sending one: HTTP ${status} use_dpop_nonce, ${reason}`;
  else {
    message =
      `the gateway asked for a new DPoP nonce (HTTP ${status} use_dpop_nonce, ${reason}) and the request body is a stream, ` +
      "which cannot be sent twice; the nonce is kept, so sending the request again succeeds";
  }
  return new WorkloadTokenError(message, { error: "use_dpop_nonce", brutorCode: reason, status });
}

interface Sent {
  res: http.IncomingMessage;
  pairs: [string, string][];
}

function isStream(body: unknown): boolean {
  if (body === null || body === undefined) return false;
  if (body instanceof ReadableStream) return true;
  return typeof body === "object" && Symbol.asyncIterator in body && !(body instanceof Uint8Array);
}

export async function signedFetch(signer: Signer, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const request = new Request(input, init);
  const url = request.url;
  const method = request.method;
  const streamed = isStream(init?.body);
  const body = request.body === null || streamed ? undefined : Buffer.from(await request.arrayBuffer());
  const base = new Map<string, string>();
  request.headers.forEach((value, name) => base.set(name, value));
  const agent = await signer.agentFor(url);

  const send = async (nonce: string | undefined): Promise<Sent> => {
    const signed = await signer.signedHeaders(method, url, nonce);
    const headers: Record<string, string> = {};
    const replaced = new Set(Object.keys(signed).map((k) => k.toLowerCase()));
    for (const [name, value] of base) if (!replaced.has(name)) headers[name] = value;
    Object.assign(headers, signed);
    if (body !== undefined) headers["content-length"] = String(body.length);
    const target = new URL(url);
    const lib = target.protocol === "https:" ? https : http;
    return new Promise<Sent>((resolve, reject) => {
      const req = lib.request(target, { method, headers, signal: request.signal, ...(agent ? { agent } : {}) }, (res) => {
        const pairs: [string, string][] = [];
        for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) pairs.push([res.rawHeaders[i] ?? "", res.rawHeaders[i + 1] ?? ""]);
        resolve({ res, pairs });
      });
      req.on("error", reject);
      if (streamed && request.body !== null) {
        pipeline(Readable.fromWeb(request.body as import("node:stream/web").ReadableStream<Uint8Array>), req).catch(reject);
      } else {
        req.end(body);
      }
    });
  };

  let sent = await send(undefined);
  if (signer.dpop) {
    const reason = signer.observeAnswer(url, sent.res.statusCode ?? 0, sent.pairs);
    if (reason !== undefined) {
      const status = sent.res.statusCode ?? 0;
      sent.res.resume();
      const nonce = signer.freshNonceOf(sent.pairs);
      if (nonce === undefined) throw nonceError(reason, status, "no_nonce");
      if (streamed) throw nonceError(reason, status, "stream");
      sent = await send(nonce);
      const again = signer.observeAnswer(url, sent.res.statusCode ?? 0, sent.pairs);
      if (again !== undefined) {
        sent.res.resume();
        throw nonceError(again, sent.res.statusCode ?? 0, "second");
      }
    }
  }
  return toResponse(sent, method);
}

function toResponse(sent: Sent, method: string): Response {
  const status = sent.res.statusCode ?? 0;
  const headers = new Headers();
  for (const [name, value] of sent.pairs) headers.append(name, value);
  const empty = NULL_BODY.has(status) || method === "HEAD";
  if (empty) sent.res.resume();
  const body = empty ? null : (Readable.toWeb(sent.res) as unknown as ReadableStream<Uint8Array>);
  return new Response(body, { status, statusText: sent.res.statusMessage ?? "", headers });
}

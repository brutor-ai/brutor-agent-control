/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Fakes for the helper's tests: a local HTTP server, JWT builders, an injected clock, the shared
 * cases. Nothing here talks to a real network service: every endpoint the helper calls is a route
 * on the local server, and the clock is a value the test moves.
 */

import { readFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

import { setClock } from "../src/clock.js";

const FIXTURES = fileURLToPath(new URL("./fixtures/", import.meta.url));

// The shared cases, byte copies of the gateway's (tests/fixtures/), read as JSON.
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = Record<string, Json>;

export function loadFixture(name: "token_exchange_cases.json" | "dpop_proof_cases.json"): JsonObject {
  return JSON.parse(readFileSync(FIXTURES + name, "utf8")) as JsonObject;
}

export function obj(value: Json | undefined): JsonObject {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`not an object: ${JSON.stringify(value)}`);
  }
  return value;
}

export function arr(value: Json | undefined): Json[] {
  if (!Array.isArray(value)) throw new Error(`not an array: ${JSON.stringify(value)}`);
  return value;
}

export function str(value: Json | undefined): string {
  if (typeof value !== "string") throw new Error(`not a string: ${JSON.stringify(value)}`);
  return value;
}

export function num(value: Json | undefined): number {
  if (typeof value !== "number") throw new Error(`not a number: ${JSON.stringify(value)}`);
  return value;
}

export function b64url(data: Uint8Array | string): string {
  return Buffer.from(data).toString("base64url");
}

export function b64urlDecode(text: string): Buffer {
  return Buffer.from(text, "base64url");
}

/** A compact JWT with a fake signature: the helper is a client and never verifies one. */
export function makeJwt(claims: Record<string, unknown>, header?: Record<string, unknown>): string {
  const head = header ?? { alg: "ES256", typ: "JWT", kid: "k1" };
  return [b64url(JSON.stringify(head)), b64url(JSON.stringify(claims)), b64url("fake-signature")].join(".");
}

export function decodeJws(compact: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const [head, body] = compact.split(".");
  return {
    header: JSON.parse(b64urlDecode(head ?? "").toString("utf8")) as Record<string, unknown>,
    payload: JSON.parse(b64urlDecode(body ?? "").toString("utf8")) as Record<string, unknown>,
  };
}

/** The helper's wall clock, moved by the test. */
export class Clock {
  now: number;
  constructor(now = 1_795_003_200) {
    this.now = now;
    setClock(() => this.now);
  }
  advance(seconds: number): void {
    this.now += seconds;
  }
}

export function useClock(now?: number): Clock {
  return new Clock(now);
}

export interface Recorded {
  method: string;
  path: string;
  query: Record<string, string>;
  headers: http.IncomingHttpHeaders;
  rawHeaders: string[];
  body: Buffer;
  target: string;
}

export interface Reply {
  status: number;
  headers?: Record<string, string>;
  body?: string | Buffer;
}

export type Route = (r: Recorded) => Reply | Promise<Reply>;

/** One local HTTP server; each test adds the routes it plays. */
export class FakeServer {
  url = "";
  readonly routes = new Map<string, Route>();
  readonly requests: Recorded[] = [];
  private server: http.Server | undefined;

  async start(): Promise<this> {
    this.server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        void this.serve(req, Buffer.concat(chunks), res);
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(0, "127.0.0.1", resolve));
    const { port } = this.server.address() as AddressInfo;
    this.url = `http://127.0.0.1:${port}`;
    return this;
  }

  private async serve(req: http.IncomingMessage, body: Buffer, res: http.ServerResponse): Promise<void> {
    const target = req.url ?? "/";
    const q = target.indexOf("?");
    const path = q < 0 ? target : target.slice(0, q);
    const query = Object.fromEntries(new URLSearchParams(q < 0 ? "" : target.slice(q + 1)));
    const rec: Recorded = {
      method: req.method ?? "GET",
      path,
      query,
      headers: req.headers,
      rawHeaders: req.rawHeaders,
      body,
      target,
    };
    this.requests.push(rec);
    const route = this.routes.get(`${rec.method} ${path}`);
    let reply: Reply;
    try {
      reply = route ? await route(rec) : { status: 404, body: "no route" };
    } catch (e) {
      reply = { status: 599, body: `the fake route failed: ${String(e)}` };
    }
    const payload = typeof reply.body === "string" ? Buffer.from(reply.body) : (reply.body ?? Buffer.alloc(0));
    res.writeHead(reply.status, { ...(reply.headers ?? {}), "Content-Length": String(payload.length) });
    res.end(payload);
  }

  route(method: string, path: string, reply: Route): void {
    this.routes.set(`${method} ${path}`, reply);
  }

  json(method: string, path: string, status: number, body: unknown, headers: Record<string, string> = {}): void {
    const payload = JSON.stringify(body);
    this.route(method, path, () => ({ status, headers: { "Content-Type": "application/json", ...headers }, body: payload }));
  }

  text(method: string, path: string, status: number, body: string): void {
    this.route(method, path, () => ({ status, headers: { "Content-Type": "text/plain" }, body }));
  }

  to(path: string): Recorded[] {
    return this.requests.filter((r) => r.path === path);
  }

  async close(): Promise<void> {
    const server = this.server;
    if (!server) return;
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => { resolve(); }));
  }
}

export function form(r: Recorded): [string, string][] {
  return [...new URLSearchParams(r.body.toString("utf8")).entries()];
}

export function exchangeReply(accessToken: string, expiresIn = 900): Route {
  const body = JSON.stringify({
    access_token: accessToken,
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
    token_type: "Bearer",
    expires_in: expiresIn,
  });
  return () => ({ status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }, body });
}

export function header(r: Recorded, name: string): string | undefined {
  const value = r.headers[name.toLowerCase()];
  return Array.isArray(value) ? value.join(", ") : value;
}

/** Every value of a header, as sent (a repeated header stays repeated). */
export function headerAll(r: Recorded, name: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < r.rawHeaders.length; i += 2) {
    if (r.rawHeaders[i]?.toLowerCase() === name.toLowerCase()) out.push(r.rawHeaders[i + 1] ?? "");
  }
  return out;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

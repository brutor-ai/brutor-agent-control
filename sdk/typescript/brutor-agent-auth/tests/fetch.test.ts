/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** `auth.fetch`: every request to the gateway signed, the one nonce retry, bodies, redirects. */

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { ath, EXCHANGE_PATH, Gateway, tokenFile } from "./fake-gateway.js";
import { type Clock, decodeJws, FakeServer, header, headerAll, makeJwt, useClock } from "./helpers.js";

const PUBLIC = "https://gw.example.com";

let server: FakeServer;
let gateway: Gateway;
let dir: string;
let clock: Clock;
let auth: WorkloadAuth;

beforeEach(async () => {
  server = await new FakeServer().start();
  clock = useClock();
  gateway = new Gateway(server, clock);
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
  auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: server.url, publicUrl: PUBLIC });
});

afterEach(async () => {
  await server.close();
});

const chat = (): string => server.url + "/v1/chat/completions";

describe("with DPoP", () => {
  it("signs, retries once on use_dpop_nonce, then reuses the nonce", async () => {
    const first = await auth.fetch(chat(), { method: "POST", body: '{"model": "m"}', headers: { "Content-Type": "application/json" } });
    expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({ ok: true, body: '{"model": "m"}' });
    const resource = server.to("/v1/chat/completions");
    expect(resource).toHaveLength(2);
    expect(header(resource[0]!, "content-type")).toBe("application/json");
    const second = await auth.fetch(chat(), { method: "POST", body: "{}" });
    expect(second.status).toBe(200);
    await second.text();
    expect(server.to("/v1/chat/completions"), "the cached nonce: no challenge the second time").toHaveLength(3);
    const last = server.to("/v1/chat/completions")[2]!;
    const proof = decodeJws(header(last, "dpop") ?? "").payload;
    const token = (header(last, "authorization") ?? "").replace(/^DPoP /, "");
    expect(proof["ath"]).toBe(ath(token));
    expect(proof["htu"]).toBe(PUBLIC + "/v1/chat/completions");
  });

  it("a second challenge raises and sends no third request", async () => {
    gateway.rotateEveryAnswer.resource = true;
    const err = (await auth.fetch(chat(), { method: "POST", body: "{}" }).catch((e: unknown) => e)) as WorkloadTokenError;
    expect(err).toBeInstanceOf(WorkloadTokenError);
    expect(err.error).toBe("use_dpop_nonce");
    expect(err.brutorCode).toBe("dpop_nonce_stale");
    expect(err.status).toBe(401);
    expect(err.message).toMatch(/twice in a row/);
    expect(server.to("/v1/chat/completions")).toHaveLength(2);
  });

  it("other refusals are returned, not retried", async () => {
    server.route("GET", "/v1/proxy/llm/models", () => ({
      status: 401,
      headers: { "WWW-Authenticate": 'DPoP error="invalid_dpop_proof", error_description="dpop_htu"', "DPoP-Nonce": "n1.kept" },
      body: "{}",
    }));
    const response = await auth.fetch(server.url + "/v1/proxy/llm/models");
    expect(response.status).toBe(401);
    expect(server.to("/v1/proxy/llm/models")).toHaveLength(1);
    const forbidden = await auth.fetch(server.url + "/v1/upload", { method: "PUT", body: "x" });
    expect(forbidden.status).toBe(200);
  });

  it("a stream body is not sent twice: the nonce is kept and the next send succeeds", async () => {
    const stream = (): ReadableStream<Uint8Array> =>
      new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode("chunk-1,"));
          c.enqueue(new TextEncoder().encode("chunk-2"));
          c.close();
        },
      });
    const err = (await auth
      .fetch(server.url + "/v1/upload", { method: "POST", body: stream(), duplex: "half" })
      .catch((e: unknown) => e)) as WorkloadTokenError;
    expect(err).toBeInstanceOf(WorkloadTokenError);
    expect(err.message).toMatch(/is a stream, which cannot be sent twice/);
    expect(server.to("/v1/upload")).toHaveLength(1);
    const again = await auth.fetch(server.url + "/v1/upload", { method: "POST", body: stream(), duplex: "half" });
    expect(again.status).toBe(200);
    expect(await again.json()).toMatchObject({ body: "chunk-1,chunk-2" });
  });

  it.each([
    ["a string", () => "plain text"],
    ["bytes", () => new TextEncoder().encode("bytes")],
    ["URLSearchParams", () => new URLSearchParams({ a: "1", b: "two" })],
    ["a Blob", () => new Blob(["blob"])],
    ["FormData", () => new FormData()],
  ])("%s is sent again byte for byte on the retry", async (_name, body) => {
    const b = body();
    if (b instanceof FormData) b.append("field", "value");
    const response = await auth.fetch(server.url + "/v1/upload", { method: "POST", body: b });
    expect(response.status).toBe(200);
    await response.text();
    const [first, second] = server.to("/v1/upload");
    expect(second?.body).toEqual(first?.body);
    expect(header(second!, "content-type")).toBe(header(first!, "content-type"));
  });

  it("a Request object works, its headers kept", async () => {
    const req = new Request(chat(), { method: "POST", body: "{}", headers: { "X-Custom": "1" } });
    const response = await auth.fetch(req);
    expect(response.status).toBe(200);
    await response.text();
    expect(header(server.to("/v1/chat/completions")[1]!, "x-custom")).toBe("1");
  });

  it("the caller cannot replace the credential headers", async () => {
    const response = await auth.fetch(chat(), { method: "POST", body: "{}", headers: { Authorization: "Bearer stolen", DPoP: "forged" } });
    expect(response.status).toBe(200);
    await response.text();
    for (const r of server.to("/v1/chat/completions")) {
      expect(headerAll(r, "authorization")).toHaveLength(1);
      expect(header(r, "authorization")).toMatch(/^DPoP /);
      expect(headerAll(r, "dpop")).toHaveLength(1);
    }
  });

  it("a request off the gateway is refused and nothing is sent", async () => {
    await expect(auth.fetch("https://elsewhere.example.com/v1/x")).rejects.toThrow(/gateway/);
    await expect(auth.fetch(server.url.replace("127.0.0.1", "localhost") + "/v1/x")).rejects.toThrow(/gateway/);
  });

  it("the exchange is not sent through fetch", async () => {
    await expect(auth.fetch(server.url + EXCHANGE_PATH, { method: "POST" })).rejects.toThrow(/exchange/);
  });

  it("a redirect is returned, never followed with the credentials", async () => {
    server.route("GET", "/v1/proxy/llm/models", () => ({ status: 307, headers: { Location: "https://elsewhere.example.com/steal", "DPoP-Nonce": "n1.r" } }));
    const response = await auth.fetch(server.url + "/v1/proxy/llm/models");
    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe("https://elsewhere.example.com/steal");
  });

  it("an abort signal cancels the request", async () => {
    server.route("GET", "/v1/slow", () => new Promise(() => undefined));
    const controller = new AbortController();
    const pending = auth.fetch(server.url + "/v1/slow", { signal: controller.signal });
    setTimeout(() => { controller.abort(); }, 100);
    await expect(pending).rejects.toThrow(/abort/i);
  });

  it("a 204 answer has no body", async () => {
    server.route("GET", "/v1/proxy/llm/models", () => ({ status: 204, headers: { "DPoP-Nonce": gateway.nonces.resource } }));
    await (await auth.fetch(chat(), { method: "POST", body: "{}" })).text();
    const r = await auth.fetch(server.url + "/v1/proxy/llm/models");
    expect(r.status).toBe(204);
    expect(r.body).toBeNull();
  });
});

describe("with a bearer token", () => {
  it("sends the bearer token, the tenant and the group", async () => {
    const f = join(dir, "bearer");
    const token = makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 });
    writeFileSync(f, token);
    server.json("GET", "/v1/models", 200, { ok: true });
    const bearer = new WorkloadAuth({ source: "file", tokenFile: f, tenantId: "default", resourceGroup: "rg-loans" });
    const response = await bearer.fetch(server.url + "/v1/models");
    expect(await response.json()).toEqual({ ok: true });
    const sent = server.to("/v1/models")[0]!;
    expect(header(sent, "authorization")).toBe(`Bearer ${token}`);
    expect(header(sent, "x-tenant-id")).toBe("default");
    expect(header(sent, "x-resource-group")).toBe("rg-loans");
    expect(header(sent, "dpop")).toBeUndefined();
  });

  it("stays on the gateway when one is set", async () => {
    const f = join(dir, "bearer");
    writeFileSync(f, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    const bearer = new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url + "/base" });
    await expect(bearer.fetch(server.url + "/other/v1/models")).rejects.toThrow(/gateway/);
    server.json("GET", "/base/v1/models", 200, {});
    expect((await bearer.fetch(server.url + "/base/v1/models")).status).toBe(200);
  });

  it("a 401 is returned as it is (no retry without DPoP)", async () => {
    const f = join(dir, "bearer");
    writeFileSync(f, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    server.json("GET", "/v1/models", 401, {}, { "WWW-Authenticate": 'DPoP error="use_dpop_nonce"', "DPoP-Nonce": "n1.x" });
    const bearer = new WorkloadAuth({ source: "file", tokenFile: f });
    expect((await bearer.fetch(server.url + "/v1/models")).status).toBe(401);
    expect(server.to("/v1/models")).toHaveLength(1);
  });
});

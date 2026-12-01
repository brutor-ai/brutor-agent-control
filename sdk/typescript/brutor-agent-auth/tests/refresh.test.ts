/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** When a token is reused, refreshed, kept after a failed refresh, or refused; edge cases. */

import { mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { readEnv } from "../src/env.js";
import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { claims, expiry } from "../src/jwt.js";
import { request } from "../src/http.js";
import { type Clock, FakeServer, makeJwt, sleep, useClock } from "./helpers.js";
import { logs } from "./setup.js";

const GITHUB_PATH = "/_apis/token";
const EXCHANGE_PATH = "/v1/auth/token";

let server: FakeServer;
let dir: string;
let clock: Clock;
let file: string;

beforeEach(async () => {
  server = await new FakeServer().start();
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
  file = join(dir, "token");
  clock = useClock();
});

afterEach(async () => {
  await server.close();
});

function write(lifetime: number, sub = "w"): string {
  const token = makeJwt({ sub, iat: Math.trunc(clock.now), exp: Math.trunc(clock.now) + lifetime });
  writeFileSync(file, token + "\n");
  return token;
}

describe("refresh", () => {
  it("a token is reused until half its lifetime", async () => {
    const first = write(600);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    expect(await auth.token()).toBe(first);
    const second = write(600, "w2");
    clock.advance(299);
    expect(await auth.token()).toBe(first);
    clock.advance(1);
    expect(await auth.token()).toBe(second);
  });

  it("a short token is refreshed when 60 s remain", async () => {
    const first = write(100);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    expect(await auth.token()).toBe(first);
    const second = write(100, "w2");
    clock.advance(39);
    expect(await auth.token()).toBe(first);
    clock.advance(1);
    expect(await auth.token()).toBe(second);
  });

  it("the projected file is read again after the kubelet rotates it", async () => {
    write(3600);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    await auth.token();
    clock.advance(1800);
    const rotated = write(3600, "rotated");
    expect(await auth.token()).toBe(rotated);
    expect(auth.expiresAt).toBe(clock.now + 3600);
  });

  it("a failed refresh keeps a token with 30 s left, and says so without the token", async () => {
    const first = write(100);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    expect(await auth.token()).toBe(first);
    unlinkSync(file);
    clock.advance(70); // 30 s left: due, the refresh fails, the current token stands
    expect(await auth.token()).toBe(first);
    expect(logs.some((l) => l.level === "warn" && l.message.includes('refreshing the file token failed (no code); the current one has 30 s left'))).toBe(true);
    const second = write(100, "w2");
    expect(await auth.token()).toBe(second); // the next call retried
  });

  it("a failed refresh under 30 s left fails closed", async () => {
    write(100);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    await auth.token();
    unlinkSync(file);
    clock.advance(71);
    await expect(auth.token()).rejects.toBeInstanceOf(WorkloadTokenError);
    expect(auth.expiresAt).toBe(0);
  });

  it("an expired token is never returned", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) - 1 }));
    await expect(new WorkloadAuth({ source: "file", tokenFile: file }).token()).rejects.toThrow(/expired/);
  });

  it("a token that expires this second is refused", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) }));
    await expect(new WorkloadAuth({ source: "file", tokenFile: file }).token()).rejects.toThrow(/expired/);
  });

  it("a token without an expiry is refused", async () => {
    writeFileSync(file, makeJwt({ sub: "w" }));
    await expect(new WorkloadAuth({ source: "file", tokenFile: file }).token()).rejects.toThrow(/exp/);
  });

  it("a value that is not a JWT is refused", async () => {
    writeFileSync(file, "not-a-jwt");
    await expect(new WorkloadAuth({ source: "file", tokenFile: file }).token()).rejects.toBeInstanceOf(WorkloadTokenError);
  });

  it("invalidate drops the cached token", async () => {
    const first = write(600);
    const auth = new WorkloadAuth({ source: "file", tokenFile: file });
    expect(await auth.token()).toBe(first);
    const second = write(600, "w2");
    auth.invalidate();
    expect(auth.expiresAt).toBe(0);
    expect(await auth.token()).toBe(second);
  });

  it("sixteen concurrent calls cause one fetch", async () => {
    process.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = `${server.url}${GITHUB_PATH}?api-version=2.0`;
    process.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "request-token";
    const token = makeJwt({ sub: "repo:o/r", exp: Math.trunc(clock.now) + 300 });
    server.route("GET", GITHUB_PATH, async () => {
      await sleep(200);
      return { status: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value: token }) };
    });
    const auth = new WorkloadAuth({ source: "github_actions" });
    const results = await Promise.all(Array.from({ length: 16 }, () => auth.token()));
    expect(results).toEqual(Array(16).fill(token));
    expect(server.to(GITHUB_PATH)).toHaveLength(1);
  });

  it("sixteen concurrent calls that fail all fail, after one fetch", async () => {
    process.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = `${server.url}${GITHUB_PATH}`;
    process.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "request-token";
    server.route("GET", GITHUB_PATH, async () => {
      await sleep(100);
      return { status: 500, body: "{}" };
    });
    const auth = new WorkloadAuth({ source: "github_actions" });
    const results = await Promise.allSettled(Array.from({ length: 16 }, () => auth.token()));
    expect(results.every((r) => r.status === "rejected")).toBe(true);
    expect(server.to(GITHUB_PATH)).toHaveLength(1);
  });

  it("an invalidate during a fetch does not let the stale token in", async () => {
    const f = file;
    writeFileSync(f, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    let calls = 0;
    server.route("POST", EXCHANGE_PATH, async () => {
      calls += 1;
      await sleep(150);
      return { status: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ access_token: makeJwt({ n: calls, exp: Math.trunc(clock.now) + 900 }) }) };
    });
    const auth = new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url, exchange: true });
    const first = auth.token();
    await sleep(20);
    auth.invalidate();
    const second = await auth.token();
    await first;
    expect((JSON.parse(Buffer.from(second.split(".")[1] ?? "", "base64url").toString()) as { n: number }).n).toBe(2);
    expect(await auth.token()).toBe(second);
  });
});

describe("edges", () => {
  it("an empty audience is refused", () => {
    expect(() => new WorkloadAuth({ audience: "", source: "file", tokenFile: file })).toThrow(/audience/);
  });

  it("spiffe needs a socket", () => {
    expect(() => new WorkloadAuth({ source: "spiffe" })).toThrow(/SPIFFE_ENDPOINT_SOCKET/);
  });

  it("an empty token file is refused", async () => {
    writeFileSync(file, "\n");
    await expect(new WorkloadAuth({ source: "file", tokenFile: file }).token()).rejects.toThrow(/empty/);
  });

  it("an unreadable token file names the error, not the path's content", async () => {
    await expect(new WorkloadAuth({ source: "file", tokenFile: join(dir, "missing") }).token()).rejects.toThrow(/the token file cannot be read \(ENOENT\)/);
  });

  it("an exchange answer without a token", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    server.json("POST", EXCHANGE_PATH, 200, { token_type: "Bearer" });
    await expect(new WorkloadAuth({ source: "file", tokenFile: file, exchange: true, gatewayUrl: server.url }).token()).rejects.toThrow(/without an access_token/);
  });

  it("an issued token already expired is refused", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    server.json("POST", EXCHANGE_PATH, 200, { access_token: makeJwt({ exp: Math.trunc(clock.now) }) });
    await expect(new WorkloadAuth({ source: "file", tokenFile: file, exchange: true, gatewayUrl: server.url }).token()).rejects.toThrow(/issued token has expired/);
  });

  it("a long or foreign description is left out", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    server.json("POST", EXCHANGE_PATH, 400, { error: "invalid_request", error_description: "something else", brutor_code: "request_invalid" });
    const err = (await new WorkloadAuth({ source: "file", tokenFile: file, exchange: true, gatewayUrl: server.url }).token().catch((e: unknown) => e)) as Error;
    expect(err.message).toBe("the token exchange refused the request: HTTP 400 invalid_request, request_invalid");
  });

  it("a description that repeats the subject token is left out", async () => {
    const subject = makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 });
    writeFileSync(file, subject);
    server.json("POST", EXCHANGE_PATH, 401, { error: "invalid_grant", error_description: `subject_token_invalid: ${subject}`, brutor_code: "subject_token_invalid" });
    const err = (await new WorkloadAuth({ source: "file", tokenFile: file, exchange: true, gatewayUrl: server.url }).token().catch((e: unknown) => e)) as Error;
    expect(err.message).toBe("the token exchange refused the request: HTTP 401 invalid_grant, subject_token_invalid");
  });

  it("a described refusal keeps its sentence", async () => {
    writeFileSync(file, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
    server.json("POST", EXCHANGE_PATH, 403, {
      error: "access_denied",
      error_description: "resource_group_required: name the group in X-Resource-Group.",
      brutor_code: "resource_group_required",
    });
    await expect(new WorkloadAuth({ source: "file", tokenFile: file, exchange: true, gatewayUrl: server.url }).token()).rejects.toThrow(
      /\(name the group in X-Resource-Group\.\)$/,
    );
  });

  it("only http and https URLs are requested", async () => {
    await expect(request("GET", "file:///etc/passwd", { what: "thing", timeoutMs: 1000 })).rejects.toThrow(/not http or https/);
  });

  it.each(["a.b", "a.!!!.c", "a.W10.c", "a..c", "a.bnVsbA.c"])("a malformed JWT: %s", (token) => {
    expect(() => claims(token, "token")).toThrow(/not a JWT/);
  });

  it.each([true, "1795003200", null, undefined, Number.NaN, Number.POSITIVE_INFINITY])("an exp that is not a number: %j", (exp) => {
    expect(() => expiry({ exp }, "token")).toThrow(/no exp/);
  });

  it("the environment registry is closed", () => {
    expect(() => readEnv("HOME" as never)).toThrow(/not a variable of this helper/);
  });

  it("the mtls and dpop options are refused where they do not apply", () => {
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, gatewayCaFile: "/x" })).toThrow(/mtls/);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, gatewaySpiffeId: "spiffe://x/y" })).toThrow(/mtls/);
  });

  it("an unknown option is refused (a misspelt option is not ignored)", () => {
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, gatewayURL: "x" } as never)).toThrow(/unknown option gatewayURL/);
  });

  it("timeoutMs must be a positive number", () => {
    for (const timeoutMs of [0, -1, Number.NaN, "10" as unknown as number]) {
      expect(() => new WorkloadAuth({ source: "file", tokenFile: file, timeoutMs })).toThrow(/timeoutMs/);
    }
  });
});

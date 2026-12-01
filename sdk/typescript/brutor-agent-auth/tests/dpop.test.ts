/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** DPoP end to end against the fake gateway: binding, nonces, the key pair, refusals. */

import { mkdtempSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { proverOf } from "../src/auth.js";
import { challenges, headerValues } from "../src/challenge.js";
import { DpopKey, privateKeyOf } from "../src/dpop.js";
import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { Gateway as GatewayUrls, HtuError, normaliseHtu, origin } from "../src/urls.js";
import { ath, EXCHANGE_PATH, Gateway, jkt, tokenFile, verify } from "./fake-gateway.js";
import { b64urlDecode, type Clock, decodeJws, FakeServer, form, header, headerAll, makeJwt, useClock } from "./helpers.js";

const PUBLIC = "https://gw.example.com";

let server: FakeServer;
let gateway: Gateway;
let dir: string;
let clock: Clock;

beforeEach(async () => {
  server = await new FakeServer().start();
  clock = useClock();
  gateway = new Gateway(server, clock);
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
});

afterEach(async () => {
  await server.close();
});

async function dpopAuth(extra: Partial<ConstructorParameters<typeof WorkloadAuth>[0]> = {}): Promise<WorkloadAuth> {
  return new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: server.url, publicUrl: PUBLIC, ...extra });
}

function claims(token: string): Record<string, unknown> {
  return decodeJws(token).payload;
}

async function thrown(p: Promise<unknown> | (() => unknown)): Promise<unknown> {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e;
  }
  throw new Error("expected a throw");
}

describe("construction", () => {
  it("dpop implies the exchange", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: PUBLIC });
    expect(auth.exchange).toBe(true);
    expect(auth.dpop).toBe(true);
  });

  it("dpop with the exchange turned off is a TypeError", async () => {
    const file = await tokenFile(dir, clock);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, dpop: true, exchange: false })).toThrow(TypeError);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, dpop: true, exchange: false })).toThrow(/exchange/);
  });

  it("dpop needs the gateway", async () => {
    const file = await tokenFile(dir, clock);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, dpop: true })).toThrow(WorkloadTokenError);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, dpop: true })).toThrow(/BRUTOR_GATEWAY_URL/);
  });

  it("the public URL defaults to the gateway and reads its variable", async () => {
    const file = await tokenFile(dir, clock);
    expect(new WorkloadAuth({ source: "file", tokenFile: file, dpop: true, gatewayUrl: "http://core:8100/" }).publicUrl).toBe("http://core:8100");
    process.env["BRUTOR_GATEWAY_PUBLIC_URL"] = "https://GW.example.com:443/";
    expect(new WorkloadAuth({ source: "file", tokenFile: file, dpop: true, gatewayUrl: "http://core:8100" }).publicUrl).toBe("https://gw.example.com");
    // Without dpop the variable is not read (the gateway's own variable may be in the environment).
    expect(new WorkloadAuth({ source: "file", tokenFile: file }).publicUrl).toBeUndefined();
  });

  it("a public URL without dpop is a TypeError", async () => {
    const file = await tokenFile(dir, clock);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: file, publicUrl: PUBLIC })).toThrow(/publicUrl/);
  });

  it.each(["https://gw.example.com/?a=1", "https://u:p@gw.example.com", "ftp://gw.example.com", "gw.example.com", "x"])(
    "a public URL that cannot be an htu base is refused: %s",
    async (bad) => {
      const file = await tokenFile(dir, clock);
      expect(() => new WorkloadAuth({ source: "file", tokenFile: file, dpop: true, gatewayUrl: PUBLIC, publicUrl: bad })).toThrow(/publicUrl/);
    },
  );
});

describe("the exchange", () => {
  it("binds the token after one nonce round trip", async () => {
    const auth = await dpopAuth();
    const token = await auth.token();
    expect((claims(token)["cnf"] as Record<string, unknown>)["jkt"]).toBe(await auth.dpopJkt());
    const sent = server.to(EXCHANGE_PATH);
    expect(sent, "the first proof has no nonce; the gateway answers use_dpop_nonce once").toHaveLength(2);
    const [first, second] = sent.map((r) => decodeJws(header(r, "dpop") ?? "").payload);
    expect(first).not.toHaveProperty("nonce");
    expect(second?.["nonce"]).toBe("n1.token-0");
    expect(first?.["jti"]).not.toBe(second?.["jti"]);
    expect(second?.["htu"]).toBe(PUBLIC + EXCHANGE_PATH);
    expect(second?.["htm"]).toBe("POST");
    expect(second).not.toHaveProperty("ath");
    expect(header(sent[1]!, "authorization")).toBeUndefined();
    expect(Object.fromEntries(form(sent[1]!))["grant_type"]).toBe("urn:ietf:params:oauth:grant-type:token-exchange");
    // A refresh reuses the cached nonce: one request, the same key.
    clock.advance(450);
    const again = await auth.token();
    expect(again).not.toBe(token);
    expect(server.to(EXCHANGE_PATH)).toHaveLength(3);
    expect((claims(again)["cnf"] as Record<string, unknown>)["jkt"]).toBe(await auth.dpopJkt());
  });

  it("an unbound answer is refused", async () => {
    gateway.tokenType = "Bearer";
    const err = (await thrown((await dpopAuth()).token())) as WorkloadTokenError;
    expect(err).toBeInstanceOf(WorkloadTokenError);
    expect(err.message).toMatch(/token_type/);
    expect(err.status).toBe(200);
  });

  it("a token bound to another key is refused", async () => {
    gateway.bind = false;
    expect(await thrown((await dpopAuth()).token())).toHaveProperty("message", expect.stringMatching(/cnf\.jkt/) as unknown);
  });

  it("a token whose cnf.jkt names a foreign key is refused", async () => {
    const foreign = await DpopKey.generate();
    server.route("POST", EXCHANGE_PATH, () => ({
      status: 200,
      headers: { "Content-Type": "application/json", "DPoP-Nonce": "n1.x" },
      body: JSON.stringify({ access_token: makeJwt({ exp: Math.trunc(clock.now) + 900, cnf: { jkt: foreign.jkt } }), token_type: "DPoP" }),
    }));
    const err = (await thrown((await dpopAuth()).token())) as WorkloadTokenError;
    expect(err.message).toMatch(/cnf\.jkt is not this key's thumbprint/);
  });

  it("the token type is case insensitive", async () => {
    gateway.tokenType = "dpop";
    expect(await (await dpopAuth()).token()).toBeTruthy();
  });

  it("a second nonce challenge at the exchange raises", async () => {
    gateway.rotateEveryAnswer.token = true;
    const err = (await thrown((await dpopAuth()).token())) as WorkloadTokenError;
    expect(err.error).toBe("use_dpop_nonce");
    expect(err.brutorCode).toBe("dpop_nonce_stale");
    expect(err.status).toBe(400);
    expect(server.to(EXCHANGE_PATH)).toHaveLength(2);
  });

  it("a nonce challenge without a nonce is not retried", async () => {
    server.json("POST", EXCHANGE_PATH, 400, { error: "use_dpop_nonce", error_description: "use_dpop_nonce: dpop_nonce_missing: x", brutor_code: "dpop_nonce_missing" });
    const err = (await thrown((await dpopAuth()).token())) as WorkloadTokenError;
    expect(err.brutorCode).toBe("dpop_nonce_missing");
    expect(server.to(EXCHANGE_PATH)).toHaveLength(1);
  });

  it("an invalid proof answer is not retried", async () => {
    server.json(
      "POST",
      EXCHANGE_PATH,
      400,
      { error: "invalid_dpop_proof", error_description: "dpop_htu: the proof's htu must be https://x/v1/auth/token", brutor_code: "dpop_htu" },
      { "DPoP-Nonce": "n1.a" },
    );
    const err = (await thrown((await dpopAuth()).token())) as WorkloadTokenError;
    expect([err.error, err.brutorCode, err.status]).toEqual(["invalid_dpop_proof", "dpop_htu", 400]);
    expect(err.message).toContain("https://x/v1/auth/token");
    expect(server.to(EXCHANGE_PATH)).toHaveLength(1);
  });

  it("an exchange answer without token_type is refused", async () => {
    server.json("POST", EXCHANGE_PATH, 200, { access_token: makeJwt({ exp: Math.trunc(clock.now) + 900 }) });
    expect(await thrown((await dpopAuth()).token())).toHaveProperty("message", expect.stringMatching(/token_type/) as unknown);
  });

  it("no ath member is ever sent to the exchange", async () => {
    await (await dpopAuth()).token();
    expect(gateway.proofs.filter((p) => p.audience === "token").every((p) => !("ath" in p.payload))).toBe(true);
  });
});

describe("resource requests", () => {
  it("headers carry a DPoP token and a proof", async () => {
    const auth = await dpopAuth({ tenantId: "default", resourceGroup: "rg-loans" });
    const url = server.url + "/v1/chat/completions?stream=false";
    const headers = await auth.headers({ method: "POST", url });
    const token = await auth.token();
    expect(Object.keys(headers).sort()).toEqual(["Authorization", "DPoP", "X-Resource-Group", "X-Tenant-ID"]);
    expect(headers["Authorization"]).toBe(`DPoP ${token}`);
    const { header: h, payload } = await verify(headers["DPoP"] ?? "");
    expect(jkt(h["jwk"] as Record<string, unknown>)).toBe(await auth.dpopJkt());
    expect((claims(token)["cnf"] as Record<string, unknown>)["jkt"]).toBe(await auth.dpopJkt());
    expect(payload["htu"]).toBe(PUBLIC + "/v1/chat/completions");
    expect(payload["htm"]).toBe("POST");
    expect(payload["ath"]).toBe(ath(token));
    expect(payload, "no resource nonce yet").not.toHaveProperty("nonce");
  });

  it("the manual flow: observe, then retry once", async () => {
    const auth = await dpopAuth();
    const url = server.url + "/v1/chat/completions";
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = await auth.headers({ method: "POST", url });
      const answer = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
        const req = http.request(url, { method: "POST", headers }, (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => { resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }); });
        });
        req.on("error", reject);
        req.end("{}");
      });
      statuses.push(answer.status);
      if (!auth.observe(url, answer.status, answer.headers, answer.body)) break;
    }
    expect(statuses).toEqual([401, 200]);
    // The next request carries the nonce of the last answer at once.
    expect(decodeJws(await auth.dpopProof("GET", url)).payload["nonce"]).toBe(gateway.nonces.resource);
  });

  it("observe takes a fetch Response's Headers", async () => {
    const auth = await dpopAuth();
    const headers = new Headers({ "DPoP-Nonce": "n1.from-headers", "WWW-Authenticate": 'DPoP error="use_dpop_nonce"' });
    expect(auth.observe(server.url + "/v1/x", 401, headers)).toBe(true);
    expect(proverOf(auth)?.cachedNonce(server.url + "/v1/x")).toBe("n1.from-headers");
  });

  it("DPoP headers need the method and the URL", async () => {
    const auth = await dpopAuth();
    await expect(auth.headers()).rejects.toThrow(/method and url/);
    await expect(auth.headers({ method: "GET" })).rejects.toThrow(/method and url/);
    await expect(auth.headers({ url: server.url + "/v1/x" })).rejects.toThrow(TypeError);
  });

  it("a URL off the gateway is never signed", async () => {
    const auth = await dpopAuth();
    for (const url of ["https://elsewhere.example.com/v1/x", server.url.replace("127.0.0.1", "localhost") + "/v1/x", "not a url"]) {
      await expect(auth.headers({ method: "GET", url })).rejects.toThrow(/gateway/);
      await expect(auth.dpopProof("GET", url)).rejects.toThrow(/gateway/);
    }
    expect(server.requests).toHaveLength(0);
  });

  it("the exchange is not signed for callers", async () => {
    const auth = await dpopAuth();
    await expect(auth.headers({ method: "POST", url: server.url + EXCHANGE_PATH })).rejects.toThrow(/exchange/);
  });

  it("a gateway behind a path prefix", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: "https://proxy.example.com/brutor/" });
    const prover = proverOf(auth)!;
    const proof = await prover.proof("GET", "https://proxy.example.com/brutor/v1/models?x=1", { accessToken: "t" });
    expect(decodeJws(proof).payload["htu"]).toBe("https://proxy.example.com/brutor/v1/models");
    expect(prover.audience("https://proxy.example.com/brutor/v1/auth/token")).toBe("token");
    expect(prover.audience("https://proxy.example.com/v1/auth/token")).toBe("resource");
    await expect(prover.proof("GET", "https://proxy.example.com/other/v1/models", { accessToken: "t" })).rejects.toThrow(/gateway/);
  });

  it("an empty path is the root", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: "http://core:8100" });
    expect(decodeJws(await proverOf(auth)!.proof("GET", "http://core:8100", { accessToken: "t" })).payload["htu"]).toBe("http://core:8100/");
  });

  it("dpopProof signs resource requests with ath and the exchange without", async () => {
    const auth = await dpopAuth();
    const resource = decodeJws(await auth.dpopProof("DELETE", server.url + "/v1/x#frag")).payload;
    expect(resource["ath"]).toBe(ath(await auth.token()));
    expect(resource["htu"]).toBe(PUBLIC + "/v1/x");
    expect(resource["htm"]).toBe("DELETE");
    const exchange = decodeJws(await auth.dpopProof("POST", server.url + EXCHANGE_PATH)).payload;
    expect(exchange).not.toHaveProperty("ath");
    expect(exchange["nonce"]).toBe(gateway.nonces.token);
  });

  it("the method is sent as given", async () => {
    const auth = await dpopAuth();
    expect(decodeJws(await auth.dpopProof("post", server.url + "/v1/x")).payload["htm"]).toBe("post");
    await expect(auth.dpopProof("", server.url + "/v1/x")).rejects.toThrow(/method/);
  });
});

describe("nonces", () => {
  it.each(['n1."quoted"', "n1 space", "n1\x7f", "", "é", "x".repeat(1025)])("a nonce outside the RFC grammar is never kept: %j", async (value) => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: PUBLIC });
    auth.observe(PUBLIC + "/v1/x", 200, { "DPoP-Nonce": value });
    expect(proverOf(auth)?.cachedNonce(PUBLIC + "/v1/x")).toBeUndefined();
  });

  it("nonces are kept per origin and audience", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: PUBLIC });
    const prover = proverOf(auth)!;
    auth.observe(PUBLIC + "/v1/a", 200, { "dpop-nonce": "n1.r" });
    auth.observe(PUBLIC + EXCHANGE_PATH, 400, [["DPoP-Nonce", "n1.t"]]);
    expect(prover.cachedNonce("HTTPS://GW.EXAMPLE.COM:443/v1/b")).toBe("n1.r");
    expect(prover.cachedNonce(PUBLIC + EXCHANGE_PATH)).toBe("n1.t");
    expect(prover.cachedNonce("https://gw.example.com:8443/v1/b")).toBeUndefined();
  });

  it("the last DPoP-Nonce of an answer is the one kept", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: PUBLIC });
    auth.observe(PUBLIC + "/v1/a", 200, [["DPoP-Nonce", "n1.first"], ["dpop-nonce", " n1.second "]]);
    expect(proverOf(auth)?.cachedNonce(PUBLIC + "/v1/a")).toBe("n1.second");
  });

  it.each([
    ["/v1/x", 401, { "WWW-Authenticate": 'DPoP error="use_dpop_nonce", error_description="dpop_nonce_stale"' }, "", true],
    ["/v1/x", 401, { "WWW-Authenticate": 'Bearer realm="x", DPoP algs="ES256", error="use_dpop_nonce"' }, "", true],
    ["/v1/x", 401, { "WWW-Authenticate": 'DPoP error="invalid_dpop_proof", error_description="dpop_htu"' }, "", false],
    ["/v1/x", 401, { "WWW-Authenticate": 'Bearer error="use_dpop_nonce"' }, "", false],
    ["/v1/x", 400, {}, '{"error": "use_dpop_nonce"}', false],
    ["/v1/x", 200, { "WWW-Authenticate": 'DPoP error="use_dpop_nonce"' }, "", false],
    [EXCHANGE_PATH, 400, {}, '{"error": "use_dpop_nonce", "brutor_code": "dpop_nonce_missing"}', true],
    [EXCHANGE_PATH, 400, {}, '{"error": "invalid_dpop_proof"}', false],
    [EXCHANGE_PATH, 400, {}, "not json", false],
    [EXCHANGE_PATH, 400, {}, undefined, false],
    [EXCHANGE_PATH, 401, { "WWW-Authenticate": 'DPoP error="use_dpop_nonce"' }, "", false],
  ] as const)("what counts as a nonce challenge: %s %i %j %j", async (path, status, headers, body, expected) => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: PUBLIC });
    expect(auth.observe(PUBLIC + path, status, headers, body === undefined ? undefined : Buffer.from(body))).toBe(expected);
  });

  it("observe and dpopProof without dpop are TypeErrors", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock) });
    expect(() => auth.observe(PUBLIC, 200, {})).toThrow(/dpop/);
    await expect(auth.dpopProof("GET", PUBLIC)).rejects.toThrow(/dpop/);
  });
});

describe("the key pair", () => {
  it("invalidate drops the token and the key pair", async () => {
    const auth = await dpopAuth();
    const token = await auth.token();
    const key = await auth.dpopJkt();
    auth.invalidate();
    const again = await auth.token();
    expect(again).not.toBe(token);
    expect(await auth.dpopJkt()).not.toBe(key);
    expect((claims(again)["cnf"] as Record<string, unknown>)["jkt"]).toBe(await auth.dpopJkt());
  });

  it("the private key is a non-extractable CryptoKey", async () => {
    const key = await DpopKey.generate();
    const privateKey = privateKeyOf(key);
    expect(privateKey.extractable).toBe(false);
    expect(privateKey.type).toBe("private");
    await expect(crypto.subtle.exportKey("jwk", privateKey)).rejects.toThrow();
  });

  it("the key pair is never serialised or shown", async () => {
    const auth = await dpopAuth();
    await auth.token();
    const key = await DpopKey.generate();
    expect(inspect(key)).toBe(`DpopKey { jkt: '${key.jkt}' }`);
    expect(() => JSON.stringify(key)).toThrow(/serialised/);
    // The private key is not a member of the object: a copy holds the public key only.
    expect(Object.keys(structuredClone(key)).sort()).toEqual(["jkt", "jwk"]);
    expect(() => JSON.stringify(proverOf(auth))).toThrow(/serialised/);
  });

  it("one key and one exchange under concurrent use", async () => {
    const auth = await dpopAuth();
    const url = server.url + "/v1/chat/completions";
    const proofs = (await Promise.all(Array.from({ length: 160 }, () => auth.headers({ method: "POST", url })))).map((h) => h["DPoP"] ?? "");
    expect(server.to(EXCHANGE_PATH)).toHaveLength(2);
    expect(new Set(proofs.map((p) => decodeJws(p).payload["jti"])).size).toBe(160);
    expect(new Set(proofs.map((p) => JSON.stringify(decodeJws(p).header["jwk"]))).size).toBe(1);
  });

  it("the proof signature is ES256 raw r || s", async () => {
    const key = await DpopKey.generate();
    const proof = await key.proof("GET", "https://gw.example.com/v1/x", { iat: 1, accessToken: null, nonce: null });
    const [, , sig] = proof.split(".");
    expect(proof).not.toContain("=");
    expect(b64urlDecode(sig ?? "")).toHaveLength(64);
    await verify(proof);
    expect(decodeJws(proof).header).toEqual({ typ: "dpop+jwt", alg: "ES256", jwk: key.jwk });
  });

  it("a key proof refuses a bad htu", async () => {
    const key = await DpopKey.generate();
    await expect(key.proof("GET", "https://gw.example.com/v1/x?q", { iat: 1, accessToken: null, nonce: null })).rejects.toBeInstanceOf(HtuError);
  });
});

describe("the small parts", () => {
  it.each([
    "https://[::1/x",
    "https://[]/x",
    "https://[zz::1]/x",
    "https://[1.2.3.4]/x",
    "https://[::1]x/x",
    "https://gw.example.com:80a/x",
    "https://gw.example.com:99999/x",
    "https://gw.example.com:٣/x",
    "https://gw example.com/x",
    "https://gw.example.com/a b",
    "https://gw.example.com/a\x00",
    "https://gw.example.com/é",
  ])("not an htu: %j", (url) => {
    let caught: unknown;
    try {
      normaliseHtu(url);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(HtuError);
    expect((caught as HtuError).code).toBe("unparseable");
    expect((caught as HtuError).url).toBe(url);
  });

  it("a non-string is not an htu", () => {
    expect(() => normaliseHtu(42)).toThrow(HtuError);
  });

  it.each(["mailto:x@example.com", "https://", "/v1/x", ""])("an origin needs an http URL with a host: %j", (url) => {
    expect(() => origin(url)).toThrow(/host/);
  });

  it("the gateway knows its URLs", () => {
    const g = new GatewayUrls("https://GW.example.com:443/base/");
    expect(g.origin).toBe("https://gw.example.com");
    expect(g.relativePath("https://gw.example.com/base")).toBe("/");
    expect(g.relativePath("https://gw.example.com/base/v1/x?y#z")).toBe("/v1/x");
    expect(g.isExchange("https://gw.example.com/base/v1/auth/token")).toBe(true);
    expect(g.isExchange("https://gw.example.com/basement/v1/auth/token")).toBe(false);
    expect(g.isExchange("not a url")).toBe(false);
    expect(() => g.relativePath("not a url")).toThrow(/gateway/);
  });

  it.each([
    ['DPoP error="use_dpop_nonce"', [["dpop", { error: "use_dpop_nonce" }]]],
    ["DPoP error=use_dpop_nonce, algs=ES256", [["dpop", { error: "use_dpop_nonce", algs: "ES256" }]]],
    ['DPoP error_description="a \\"quoted\\" \\\\ value"', [["dpop", { error_description: 'a "quoted" \\ value' }]]],
    ['Basic abc==, DPoP algs = "ES256"', [["basic", { abc: "=" }], ["dpop", { algs: "ES256" }]]],
    ['error="x"', []],
    ["Negotiate", [["negotiate", {}]]],
    ['DPoP error="use_dpop_nonce", error="other"', [["dpop", { error: "use_dpop_nonce" }]]],
    ["@@@ DPoP", [["dpop", {}]]],
    ['DPoP error="unterminated', [["dpop", { error: "unterminated" }]]],
  ])("WWW-Authenticate challenges: %s", (value, expected) => {
    expect(challenges(value)).toEqual(expected);
  });

  it("header values from every shape", () => {
    const h = new Headers();
    h.append("DPoP-Nonce", "a");
    h.append("DPoP-Nonce", "b");
    expect(headerValues(h, "dpop-nonce")).toEqual(["a, b"]);
    expect(headerValues({ "dpop-nonce": ["a", "b"] }, "DPoP-Nonce")).toEqual(["a", "b"]);
    expect(headerValues({ "DPoP-Nonce": "d" }, "dpop-nonce")).toEqual(["d"]);
    expect(headerValues([["DPoP-Nonce", "e"]], "dpop-nonce")).toEqual(["e"]);
    expect(headerValues(new Map([["DPoP-Nonce", "f"]]), "dpop-nonce")).toEqual(["f"]);
    expect(headerValues({}, "DPoP-Nonce")).toEqual([]);
    expect(headerValues({ other: undefined }, "DPoP-Nonce")).toEqual([]);
  });

  it("the prover is shown without its key", async () => {
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: "https://gw.example.com" });
    const prover = proverOf(auth)!;
    expect(inspect(prover)).toBe("Prover { publicUrl: 'https://gw.example.com', jkt: undefined }");
    const jktValue = await auth.dpopJkt();
    expect(inspect(prover)).toBe(`Prover { publicUrl: 'https://gw.example.com', jkt: '${jktValue}' }`);
  });

  it("the fake gateway refuses a repeated proof header (sanity of the fake)", () => {
    expect(headerAll({ rawHeaders: ["DPoP", "a", "dpop", "b"] } as never, "DPoP")).toEqual(["a", "b"]);
  });
});

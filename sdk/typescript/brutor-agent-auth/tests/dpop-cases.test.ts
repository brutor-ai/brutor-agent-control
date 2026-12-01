/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The gateway's DPoP proof cases, the parts a client runs. The same file drives the gateway's own
 * verifier, so the proofs this helper makes and the proofs the gateway accepts are held together by
 * one fixture:
 *
 * - every `proof_shape` row: the decoded header and payload the helper produces;
 * - every `nonce_dialogue` row: the helper's requests against the recorded answers, through the
 *   token exchange or through `auth.fetch`;
 * - the thumbprint vectors (RFC 7638) and the `htu` normaliser vectors.
 */

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { proverOf } from "../src/auth.js";
import { DpopKey, thumbprint, thumbprintInput } from "../src/dpop.js";
import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { HtuError, normaliseHtu } from "../src/urls.js";
import { jkt, tokenFile, verify } from "./fake-gateway.js";
import { arr, type Clock, decodeJws, FakeServer, headerAll, type JsonObject, loadFixture, makeJwt, obj, type Recorded, type Reply, str, useClock } from "./helpers.js";

const CASES = loadFixture("dpop_proof_cases.json");
const SDK_CASES = arr(CASES["sdk_cases"]).map(obj);
const SHAPES = SDK_CASES.filter((c) => c["kind"] === "proof_shape");
const DIALOGUES = SDK_CASES.filter((c) => c["kind"] === "nonce_dialogue");
const EXCHANGE_PATH = "/v1/auth/token";

let server: FakeServer;
let dir: string;
let clock: Clock;

beforeEach(async () => {
  server = await new FakeServer().start();
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
  clock = useClock();
});

afterEach(async () => {
  await server.close();
});

it("the fixture is the schema this helper reads", () => {
  expect(CASES["schema"]).toBe("brutor/dpop-proof-cases/1");
  expect(SHAPES).toHaveLength(8);
  expect(DIALOGUES).toHaveLength(4);
  expect(new Set(SDK_CASES.map((c) => c["kind"]))).toEqual(new Set(["proof_shape", "nonce_dialogue"]));
});

// --- thumbprints -------------------------------------------------------------------------------

describe("thumbprints", () => {
  it.each(Object.keys(obj(CASES["keys"])).sort())("the thumbprint of fixture key %s", (name) => {
    const key = obj(obj(CASES["keys"])[name]);
    expect(thumbprintInput(obj(key["jwk"]))).toBe(key["thumbprint_input"]);
    expect(thumbprint(obj(key["jwk"]))).toBe(key["jkt"]);
  });

  it.each(arr(CASES["thumbprint_cases"]).map(obj).map((c) => [str(c["name"]), c] as const))("vector: %s", (_n, c) => {
    expect(thumbprint(obj(c["jwk"]))).toBe(c["jkt"]);
  });

  it.each([[{ kty: "RSA", n: "x", e: "AQAB" }], [{ kty: "EC", crv: "P-256", x: "a" }], [{}], [{ kty: "EC", crv: "P-256", x: 1, y: "b" }]])(
    "a key the thumbprint does not know is refused: %j",
    (jwk) => {
      expect(() => thumbprint(jwk as never)).toThrow(/thumbprint/);
    },
  );

  it("the helper's key thumbprint is RFC 7638", async () => {
    const key = await DpopKey.generate();
    expect(key.jkt).toBe(jkt({ ...key.jwk }));
    expect(Object.keys(key.jwk).sort()).toEqual(["crv", "kty", "x", "y"]);
  });
});

// --- htu ---------------------------------------------------------------------------------------

describe("htu normaliser vectors", () => {
  it.each(arr(CASES["htu_cases"]).map(obj).map((c) => [str(c["input"]), c] as const))("%s", (input, c) => {
    if ("normalised" in c) {
      expect(normaliseHtu(input)).toBe(c["normalised"]);
      // Normalising is idempotent.
      expect(normaliseHtu(str(c["normalised"]))).toBe(c["normalised"]);
    } else {
      let caught: unknown;
      try {
        normaliseHtu(input);
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(HtuError);
      expect((caught as HtuError).code).toBe(c["error"]);
    }
  });
});

// --- proof shapes ------------------------------------------------------------------------------

function originOf(url: string): string {
  const m = /^([a-z]+:\/\/[^/?#]*)/i.exec(url);
  return m?.[1] ?? url;
}

async function authFor(c: JsonObject): Promise<WorkloadAuth> {
  return new WorkloadAuth({
    source: "file",
    tokenFile: await tokenFile(dir, clock),
    dpop: true,
    gatewayUrl: originOf(str(c["url"])),
    publicUrl: str(c["public_url"]),
  });
}

describe.each(SHAPES.map((c) => [str(c["name"]), c] as const))("proof shape: %s", (_name, c) => {
  it("is the decoded header and payload the gateway expects, with a new jti each time", async () => {
    const auth = await authFor(c);
    const prover = proverOf(auth);
    if (prover === undefined) throw new Error("no prover");
    if (c["cached_nonce"] !== null) {
      const nonceUrl = originOf(str(c["url"])) + (c["audience"] === "token" ? EXCHANGE_PATH : "/v1/x");
      expect(auth.observe(nonceUrl, 200, { "DPoP-Nonce": str(c["cached_nonce"]) })).toBe(false);
    }
    expect(prover.audience(str(c["url"]))).toBe(c["audience"]);
    const accessToken = c["access_token"] === null ? null : str(c["access_token"]);
    const proofs = await Promise.all([1, 2, 3].map(() => prover.proof(str(c["method"]), str(c["url"]), { accessToken })));
    const e = obj(c["expect"]);
    const eh = obj(e["header"]);
    const ep = obj(e["payload"]);
    const jtis = new Set<string>();
    for (const proof of proofs) {
      const { header, payload } = await verify(proof);
      expect(header["typ"]).toBe(eh["typ"]);
      expect(header["alg"]).toBe(eh["alg"]);
      expect(Object.keys(header).sort()).toEqual(eh["members"]);
      expect(Object.keys(header["jwk"] as object).sort()).toEqual(eh["jwk_members"]);
      expect(Object.keys(payload).sort()).toEqual(ep["members"]);
      for (const member of ["htm", "htu", "ath", "nonce"]) {
        if (member in ep) expect(payload[member], member).toBe(ep[member]);
      }
      expect(payload["iat"]).toBe(Math.trunc(clock.now));
      expect(Number.isInteger(payload["iat"])).toBe(true);
      const jti = str(payload["jti"] as string);
      const bounds = obj(e["jti"]);
      expect(jti.length).toBeGreaterThanOrEqual(Number(bounds["min_chars"]));
      expect(jti.length).toBeLessThanOrEqual(Number(bounds["max_chars"]));
      jtis.add(jti);
    }
    expect(jtis.size, "a new jti for every proof").toBe(proofs.length);
  });
});

it("a thousand proofs never repeat a jti", async () => {
  const c = SHAPES[0]!;
  const auth = await authFor(c);
  const prover = proverOf(auth)!;
  const seen = new Set<unknown>();
  for (let i = 0; i < 1000; i++) {
    seen.add(decodeJws(await prover.proof("POST", str(c["url"]), { accessToken: "t" })).payload["jti"]);
  }
  expect(seen.size).toBe(1000);
});

// --- the nonce dialogue ------------------------------------------------------------------------

interface ScriptedProof {
  payload: Record<string, unknown>;
  jwk: unknown;
  body: Buffer;
}

/** A route that plays a case's recorded answers in order and records each proof. */
class Script {
  readonly proofs: ScriptedProof[] = [];
  calls = 0;
  private readonly answers: JsonObject[];
  constructor(answers: JsonObject[]) {
    this.answers = [...answers];
  }
  route = async (r: Recorded): Promise<Reply> => {
    this.calls += 1;
    const { header, payload } = await verify(headerAll(r, "DPoP")[0] ?? "");
    this.proofs.push({ payload, jwk: header["jwk"], body: r.body });
    const answer = this.answers.shift();
    if (answer === undefined) {
      return { status: 500, body: '{"error": "no more answers: the helper sent a request too many"}' };
    }
    let body: unknown = answer["body"];
    if (answer["status"] === 200 && r.path === EXCHANGE_PATH) {
      body = {
        access_token: makeJwt({ sub: "agent-1", exp: Math.trunc(clock.now) + 900, cnf: { jkt: jkt(header["jwk"] as Record<string, unknown>) } }),
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        token_type: "DPoP",
        expires_in: 900,
      };
    }
    const headers = { "Content-Type": "application/json", ...(answer["headers"] as Record<string, string>) };
    return { status: Number(answer["status"]), headers, body: JSON.stringify(body) };
  };
}

/** An exchange that always issues a bound token and sends no DPoP-Nonce (the case sets the cache). */
function boundExchange(): (r: Recorded) => Promise<Reply> {
  return async (r) => {
    const { header } = await verify(headerAll(r, "DPoP")[0] ?? "");
    const token = makeJwt({ sub: "agent-1", exp: Math.trunc(clock.now) + 900, cnf: { jkt: jkt(header["jwk"] as Record<string, unknown>) } });
    return { status: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ access_token: token, token_type: "DPoP", expires_in: 900 }) };
  };
}

function seed(auth: WorkloadAuth, gateway: string, cached: JsonObject[]): void {
  for (const entry of cached) {
    if (entry["nonce"] !== null) {
      const path = entry["audience"] === "token" ? EXCHANGE_PATH : "/v1/seed";
      auth.observe(gateway + path, 200, { "DPoP-Nonce": str(entry["nonce"]) });
    }
  }
}

function cachedOf(auth: WorkloadAuth, gateway: string): unknown[] {
  const prover = proverOf(auth)!;
  return [
    { audience: "token", nonce: prover.cachedNonce(gateway + EXCHANGE_PATH) ?? null },
    { audience: "resource", nonce: prover.cachedNonce(gateway + "/v1/seed") ?? null },
  ];
}

async function send(how: "token" | "fetch", auth: WorkloadAuth, method: string, url: string): Promise<number> {
  if (how === "token") {
    await auth.token();
    return 200;
  }
  // The fetch API sends no body with GET or HEAD.
  const body = method === "GET" || method === "HEAD" ? {} : { body: '{"model": "m"}', headers: { "Content-Type": "application/json" } };
  const response = await auth.fetch(url, { method, ...body });
  await response.arrayBuffer();
  return response.status;
}

const RUNS = DIALOGUES.map((c) => {
  const path = new URL(str(obj(c["request"])["url"])).pathname;
  return [str(c["name"]), c, path === EXCHANGE_PATH ? ("token" as const) : ("fetch" as const)] as const;
});

describe.each(RUNS)("nonce dialogue: %s", (_name, c, how) => {
  it(`through ${how}`, async () => {
    const request = obj(c["request"]);
    const path = new URL(str(request["url"])).pathname;
    const method = str(request["method"]);
    const script = new Script(arr(c["answers"]).map(obj));
    const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: server.url });
    if (how === "fetch") {
      server.route("POST", EXCHANGE_PATH, boundExchange());
      await auth.token();
    }
    seed(auth, server.url, arr(c["cached_nonces"]).map(obj));
    server.route(method, path, script.route);
    const e = obj(c["expect"]);
    if (e["error"] === null) {
      expect(await send(how, auth, method, server.url + path)).toBe(200);
    } else {
      const err = (await send(how, auth, method, server.url + path).catch((x: unknown) => x)) as WorkloadTokenError;
      const expected = obj(e["error"]);
      expect(err).toBeInstanceOf(WorkloadTokenError);
      expect(err.name).toBe(expected["type"]);
      expect(err.error).toBe(expected["code"]);
      expect(err.brutorCode).toBe(expected["reason"]);
      for (const proof of script.proofs) expect(err.message).not.toContain(JSON.stringify(proof.payload));
    }
    expect(script.calls).toBe(e["requests"]);
    expect(script.proofs.map((p) => p.payload["nonce"] ?? null)).toEqual(e["proof_nonces"]);
    if (e["new_jti_on_retry"] === true) {
      expect(script.proofs[0]?.payload["jti"]).not.toBe(script.proofs[1]?.payload["jti"]);
      // The same key signs the retry, and the same body is sent again.
      expect(script.proofs[0]?.jwk).toEqual(script.proofs[1]?.jwk);
      expect(script.proofs[0]?.body).toEqual(script.proofs[1]?.body);
    }
    expect(cachedOf(auth, server.url)).toEqual(e["cached_nonces_after"]);
  });
});

it("the dialogue rows cover the three rules", () => {
  const names = DIALOGUES.map((c) => str(c["name"])).join(" ");
  expect(names).toContain("400 use_dpop_nonce");
  expect(names).toContain("401 use_dpop_nonce");
  expect(names).toContain("second use_dpop_nonce");
  expect(names).toContain("replaces the cached nonce of its audience only");
});

it("iat is the wall clock in whole seconds", async () => {
  const { setClock } = await import("../src/clock.js");
  setClock(null);
  const { writeFileSync } = await import("node:fs");
  const path = join(dir, "t");
  writeFileSync(path, makeJwt({ sub: "w", exp: Math.trunc(Date.now() / 1000) + 600 }));
  const auth = new WorkloadAuth({ source: "file", tokenFile: path, dpop: true, gatewayUrl: "https://gw.example.com" });
  const before = Math.trunc(Date.now() / 1000);
  const iat = decodeJws(await proverOf(auth)!.proof("GET", "https://gw.example.com/v1/x", { accessToken: "t" })).payload["iat"];
  expect(iat).toBeGreaterThanOrEqual(before);
  expect(iat).toBeLessThanOrEqual(Math.trunc(Date.now() / 1000));
});

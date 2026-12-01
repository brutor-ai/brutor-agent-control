/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The helper's proofs through a running Core Gateway's verifier. Runs only against a live gateway;
 * skips otherwise, and fails instead of skipping where `BRUTOR_TEST_LIVE_CORE=required` (the
 * integration job):
 *
 *     BRUTOR_TEST_LIVE_CORE=required \
 *     BRUTOR_TEST_LIVE_CORE_URL=http://localhost:8100 \
 *     BRUTOR_TEST_LIVE_CORE_PUBLIC_URL=http://localhost:8100 \
 *     BRUTOR_TEST_LIVE_CORE_TOKEN_FILE=/path/to/workload.jwt \
 *     BRUTOR_TEST_LIVE_CORE_AUDIENCE=brutor \
 *     BRUTOR_TEST_LIVE_CORE_TENANT=default \
 *     npx vitest run tests/live-core.test.ts
 *
 * The token file holds a workload JWT of an identity provider the gateway's tenant trusts, for an
 * agent whose `credential_binding` admits a DPoP proof (`pop` or `any`).
 * `BRUTOR_TEST_LIVE_CORE_PATH` names the governed route the requests go to (default
 * `/v1/proxy/llm/models`); an answer other than 401 means the gateway authenticated the request.
 */

import { describe, expect, it } from "vitest";

import { WorkloadAuth } from "../src/index.js";
import { decodeJws } from "./helpers.js";

const env = (name: string): string | undefined => {
  const value = process.env[`BRUTOR_TEST_LIVE_CORE_${name}`];
  return value === "" ? undefined : value;
};
const REQUIRED = process.env["BRUTOR_TEST_LIVE_CORE"] === "required";
const missing = ["URL", "TOKEN_FILE"].filter((n) => !env(n)).map((n) => `BRUTOR_TEST_LIVE_CORE_${n}`);

if (missing.length && REQUIRED) {
  it("needs a live Core Gateway", () => {
    throw new Error(`no live Core Gateway: set ${missing.join(", ")} (BRUTOR_TEST_LIVE_CORE=required)`);
  });
}

describe.skipIf(missing.length > 0)("a live Core Gateway", () => {
  const url = (env("URL") ?? "").replace(/\/+$/, "");
  const target = url + (env("PATH") ?? "/v1/proxy/llm/models");
  const make = (): WorkloadAuth =>
    new WorkloadAuth({
      audience: env("AUDIENCE") ?? "brutor",
      source: "file",
      tokenFile: env("TOKEN_FILE") ?? "",
      dpop: true,
      gatewayUrl: url,
      ...(env("PUBLIC_URL") ? { publicUrl: env("PUBLIC_URL") ?? "" } : {}),
      tenantId: env("TENANT") ?? "default",
    });

  it("three proofs through the core", async () => {
    const auth = make();
    const token = await auth.token();
    expect((decodeJws(token).payload["cnf"] as Record<string, unknown>)["jkt"]).toBe(await auth.dpopJkt());
    const first = await auth.fetch(target);
    expect(first.status, await first.text()).not.toBe(401);
    expect(first.headers.get("DPoP-Nonce")).toBeTruthy();
    const second = await auth.fetch(target);
    expect(second.status, await second.text()).not.toBe(401);
    const headers = await auth.headers({ method: "GET", url: target });
    const third = await fetch(target, { headers });
    auth.observe(target, third.status, third.headers, Buffer.from(await third.arrayBuffer()));
    expect(third.status).not.toBe(401);
  });

  it("the core refuses a replayed proof and a bound token as a bearer", async () => {
    const auth = make();
    await (await auth.fetch(target)).text();
    const headers = await auth.headers({ method: "GET", url: target });
    expect((await fetch(target, { headers })).status).not.toBe(401);
    const replayed = await fetch(target, { headers });
    expect(replayed.status).toBe(401);
    expect(replayed.headers.get("WWW-Authenticate") ?? "").toContain("dpop_replayed");
    const bearer: Record<string, string> = { ...headers, Authorization: `Bearer ${await auth.token()}` };
    delete bearer["DPoP"];
    const refused = await fetch(target, { headers: bearer });
    expect(refused.status).toBe(401);
    expect(await refused.text()).toContain("dpop_bound_token_as_bearer");
  });

  it("a stale nonce costs exactly one round trip", async () => {
    const auth = make();
    await auth.token();
    auth.observe(target, 200, { "DPoP-Nonce": "n1.AAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" });
    const response = await auth.fetch(target);
    expect(response.status).not.toBe(401);
  });

  it("the exchange passes after its one missing-nonce round trip", async () => {
    await expect(make().token()).resolves.toBeTruthy();
  });
});

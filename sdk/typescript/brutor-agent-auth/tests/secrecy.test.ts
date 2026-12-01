/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * No token, proof, private key or AWS credential ever reaches a log line, an `inspect`, a
 * `JSON.stringify` or an error. Each secret carries a marker; the test drives success and failure
 * paths and searches everything the helper wrote for the markers.
 */

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { format, inspect } from "node:util";

import { afterEach, beforeEach, expect, it } from "vitest";

import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { EXCHANGE_PATH as DPOP_EXCHANGE, Gateway, tokenFile } from "./fake-gateway.js";
import { type Clock, exchangeReply, FakeServer, makeJwt, useClock } from "./helpers.js";
import { logs } from "./setup.js";

const EXCHANGE_PATH = "/v1/auth/token";
const SUBJECT_MARKER = "MARKERSUBJECTq7Zx";
const ISSUED_MARKER = "MARKERISSUEDk3Vw";
const AWS_SECRET_MARKER = "marker-aws-signing-value";
const AWS_SESSION_MARKER = "marker-aws-session-value";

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

function payloadOf(token: string): string {
  return token.split(".")[1] ?? "";
}

function everything(...more: unknown[]): string {
  return [...logs.map((l) => l.message), ...more.map((m) => (typeof m === "string" ? m : format("%O %j", m, safeJson(m))))].join("\n");
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch (e) {
    return String(e);
  }
}

function assertClean(text: string, ...secrets: string[]): void {
  for (const marker of [SUBJECT_MARKER, ISSUED_MARKER, AWS_SECRET_MARKER, AWS_SESSION_MARKER]) expect(text).not.toContain(marker);
  for (const secret of secrets) {
    expect(text).not.toContain(secret);
    if (secret.includes(".")) expect(text).not.toContain(payloadOf(secret));
  }
}

it("success and refresh log no token, and the instance shows none", async () => {
  const f = join(dir, "token");
  const subject = makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600, m: SUBJECT_MARKER });
  const issued = makeJwt({ sub: "agent-1", exp: Math.trunc(clock.now) + 900, m: ISSUED_MARKER });
  writeFileSync(f, subject);
  server.route("POST", EXCHANGE_PATH, exchangeReply(issued));
  const auth = new WorkloadAuth({ source: "file", tokenFile: f, exchange: true, gatewayUrl: server.url });
  expect(await auth.token()).toBe(issued);
  clock.advance(500);
  await auth.token();
  expect(logs.length).toBeGreaterThan(0);
  const shown = everything(auth, inspect(auth, { showHidden: true, depth: 10 }), String(auth), JSON.stringify(auth));
  assertClean(shown, subject, issued);
  expect(inspect(auth)).toContain("subject: 'agent-1'");
  expect(JSON.parse(JSON.stringify(auth))).toMatchObject({ source: "file", subject: "agent-1", dpop: false, mtls: false });
});

it("failures log and throw no token", async () => {
  const f = join(dir, "token");
  const subject = makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600, m: SUBJECT_MARKER });
  writeFileSync(f, subject);
  server.json("POST", EXCHANGE_PATH, 401, { error: "invalid_grant", error_description: `subject_token_invalid: ${subject}`, brutor_code: "subject_token_invalid" });
  const auth = new WorkloadAuth({ source: "file", tokenFile: f, exchange: true, gatewayUrl: server.url });
  const err = (await auth.token().catch((e: unknown) => e)) as WorkloadTokenError;
  expect(err).toBeInstanceOf(WorkloadTokenError);
  assertClean(everything(err.message, err.stack ?? "", inspect(err), JSON.stringify(err), String(err)), subject);
});

it("AWS logs no signed request or credential", async () => {
  process.env["AWS_ACCESS_KEY_ID"] = "AKIDFAKEFORTESTS";
  process.env["AWS_SECRET_ACCESS_KEY"] = AWS_SECRET_MARKER;
  process.env["AWS_SESSION_TOKEN"] = AWS_SESSION_MARKER;
  server.json("POST", EXCHANGE_PATH, 403, { error: "access_denied", error_description: "aws_identity_unknown: no.", brutor_code: "aws_identity_unknown" });
  const auth = new WorkloadAuth({ source: "aws", gatewayUrl: server.url, awsServerId: "brutor:default:1", awsRegion: "eu-west-1" });
  const err = (await auth.token().catch((e: unknown) => e)) as WorkloadTokenError;
  expect(err.brutorCode).toBe("aws_identity_unknown");
  const subjectToken = new URLSearchParams(server.to(EXCHANGE_PATH)[0]?.body.toString() ?? "").get("subject_token") ?? "";
  expect(subjectToken).not.toBe("");
  assertClean(everything(err.message, inspect(err), inspect(auth, { showHidden: true })), subjectToken);
});

it("DPoP logs and shows no key, token or proof", async () => {
  new Gateway(server, clock);
  const auth = new WorkloadAuth({ source: "file", tokenFile: await tokenFile(dir, clock), dpop: true, gatewayUrl: server.url, publicUrl: "https://gw.example.com" });
  const token = await auth.token();
  const headers = await auth.headers({ method: "POST", url: server.url + "/v1/chat/completions" });
  const response = await auth.fetch(server.url + "/v1/chat/completions", { method: "POST", body: "{}" });
  await response.text();
  const proof = headers["DPoP"] ?? "";
  const shown = everything(auth, inspect(auth, { showHidden: true, depth: 20 }), JSON.stringify(auth), String(auth));
  assertClean(shown, token, proof);
  expect(shown).not.toMatch(/"d"\s*:/);
  expect(server.to(DPOP_EXCHANGE).length).toBeGreaterThan(0);
});

it("a WorkloadTokenError carries its code and never more", () => {
  const e = new WorkloadTokenError("the token exchange refused the request", { brutorCode: "subject_token_invalid", error: "invalid_grant", status: 401 });
  expect(e.name).toBe("WorkloadTokenError");
  expect(e).toBeInstanceOf(Error);
  expect(JSON.parse(JSON.stringify(e))).toEqual({
    name: "WorkloadTokenError",
    message: "the token exchange refused the request",
    brutorCode: "subject_token_invalid",
    error: "invalid_grant",
    status: 401,
  });
});

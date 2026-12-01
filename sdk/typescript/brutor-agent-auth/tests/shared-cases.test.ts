/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The gateway's token exchange cases, the parts a client can run. The same file drives the
 * gateway's own tests, so the requests this helper builds and the requests the gateway accepts are
 * held together by one fixture:
 *
 * - every AWS case marked `sdk_produces` is produced exactly by the helper, with the case's static
 *   fake credentials and its clock;
 * - every AWS case's `subject_token` is the helper's encoding of its `request`;
 * - the exchange form the helper posts is an accepted form case, for each subject token type;
 * - every error code of the exchange reaches the caller as its `brutorCode`;
 * - every Brutor token case's expiry is what the helper reads from the issued token.
 */

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { encodeSubjectToken, signedGetCallerIdentity } from "../src/aws.js";
import { form as exchangeForm, SUBJECT_TOKEN_TYPES } from "../src/exchange.js";
import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import {
  arr,
  b64urlDecode,
  exchangeReply,
  FakeServer,
  form,
  header,
  type Json,
  type JsonObject,
  loadFixture,
  makeJwt,
  num,
  obj,
  str,
  useClock,
} from "./helpers.js";

const CASES = loadFixture("token_exchange_cases.json");
const AWS_CASES = arr(CASES["aws_request_cases"]).map(obj);
const PRODUCED = AWS_CASES.filter((c) => c["sdk_produces"] === true);
const REQUEST_CASES = AWS_CASES.filter((c) => "request" in c);
const EXCHANGE_PATH = "/v1/auth/token";

let server: FakeServer;
let dir: string;

beforeEach(async () => {
  server = await new FakeServer().start();
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
});

afterEach(async () => {
  await server.close();
});

function awsEnv(c: JsonObject): void {
  const creds = obj(c["credentials"]);
  process.env["AWS_ACCESS_KEY_ID"] = str(creds["access_key_id"]);
  process.env["AWS_SECRET_ACCESS_KEY"] = str(creds["secret_access_key"]);
  process.env["AWS_SESSION_TOKEN"] = str(creds["session_token"]);
}

function clockOf(c: JsonObject): number {
  return Date.parse(str(c["clock"])) / 1000;
}

function serverIdOf(c: JsonObject): string {
  return str(obj(obj(c["request"])["headers"])["X-Brutor-Server-Id"]);
}

function regionOf(c: JsonObject): string | undefined {
  const region = c["region"];
  return region === null || region === undefined ? undefined : str(region);
}

it("the fixture is the schema this helper reads", () => {
  expect(CASES["schema"]).toBe("brutor/token-exchange-cases/1");
  expect(PRODUCED).toHaveLength(3);
});

describe.each(PRODUCED.map((c) => [str(c["name"]), c] as const))("aws case %s", (_name, c) => {
  it("is produced exactly by the helper", async () => {
    awsEnv(c);
    useClock(clockOf(c));
    const request = await signedGetCallerIdentity({ serverId: serverIdOf(c), region: regionOf(c), fips: false });
    expect(request).toEqual(c["request"]);
    // The members in the order the gateway reads them, and the headers in theirs.
    expect(Object.keys(request)).toEqual(Object.keys(obj(c["request"])));
    expect(Object.keys(request.headers)).toEqual(Object.keys(obj(obj(c["request"])["headers"])));
    expect(JSON.parse(b64urlDecode(encodeSubjectToken(request)).toString("utf8"))).toEqual(c["request"]);
  });

  it("is exchanged by the aws source", async () => {
    awsEnv(c);
    const clock = useClock(clockOf(c));
    const issued = makeJwt({ sub: "agent-1", exp: Math.trunc(clock.now) + 900 });
    server.route("POST", EXCHANGE_PATH, exchangeReply(issued));
    const region = regionOf(c);
    const auth = new WorkloadAuth({
      source: "aws",
      gatewayUrl: server.url,
      tenantId: "default",
      awsServerId: serverIdOf(c),
      ...(region === undefined ? { awsRegion: "" } : { awsRegion: region }),
    });
    expect(await auth.token()).toBe(issued);
    const sent = Object.fromEntries(form(server.to(EXCHANGE_PATH)[0]!));
    expect(sent["subject_token_type"]).toBe("urn:brutor:aws-sts-signed-request");
    expect(JSON.parse(b64urlDecode(sent["subject_token"] ?? "").toString("utf8"))).toEqual(c["request"]);
  });
});

it.each(REQUEST_CASES.map((c) => [str(c["name"]), c] as const))(
  "the subject token of %s is the helper's encoding of its request",
  (_name, c) => {
    const encoded = encodeSubjectToken(c["request"] as never);
    expect(encoded).not.toContain("=");
    expect(JSON.parse(b64urlDecode(encoded).toString("utf8"))).toEqual(
      JSON.parse(b64urlDecode(str(c["subject_token"])).toString("utf8")),
    );
  },
);

function okForm(name: string): JsonObject {
  const c = arr(CASES["form_cases"]).map(obj).find((x) => x["name"] === name);
  if (!c) throw new Error(`no form case ${name}`);
  expect(c["expect"]).toBe("ok");
  return obj(c["request"]);
}

const FORM_BY_SOURCE = [
  ["file", "a_jwt_subject"],
  ["github_actions", "a_jwt_subject"],
  ["spiffe", "a_jwt_subject"],
  ["gcp", "an_id_token_subject"],
  ["entra", "an_access_token_subject"],
  ["aws", "an_aws_signed_request_subject"],
] as const;

it.each(FORM_BY_SOURCE)("the %s exchange form is the accepted form case %s", (source, caseName) => {
  const accepted = okForm(caseName);
  const subject = source === "aws" ? "e30" : "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJ4In0.c2ln";
  const { contentType, params } = exchangeForm(subject, SUBJECT_TOKEN_TYPES[source]);
  expect(contentType).toBe(accepted["content_type"]);
  expect(params).toEqual(arr(accepted["params"]).map((p) => arr(p).map(str)));
});

it("the exchange sends no authorization and names the group", async () => {
  const refused = arr(CASES["form_cases"]).map(obj).find((c) => c["name"] === "an_authorization_header");
  expect(obj(refused?.["expect"])["brutor_code"]).toBe("request_invalid");
  const group = str(obj(okForm("an_x_resource_group_header")["headers"])["X-Resource-Group"]);
  const clock = useClock();
  const tokenFile = join(dir, "token");
  writeFileSync(tokenFile, makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 }));
  server.route("POST", EXCHANGE_PATH, exchangeReply(makeJwt({ exp: Math.trunc(clock.now) + 900 })));
  const auth = new WorkloadAuth({ source: "file", tokenFile, exchange: true, gatewayUrl: server.url, resourceGroup: group });
  await auth.token();
  const sent = server.to(EXCHANGE_PATH)[0]!;
  expect(header(sent, "authorization")).toBeUndefined();
  expect(header(sent, "x-resource-group")).toBe(group);
  expect(header(sent, "content-type")).toBe("application/x-www-form-urlencoded");
});

const ERROR_ROWS = arr(CASES["error_codes"]).map(obj);

it.each(ERROR_ROWS.map((r) => [str(r["brutor_code"]), r] as const))("the exchange error %s reaches the caller", async (_c, row) => {
  const members = arr(obj(CASES["error_envelope"])["members"]).map(str);
  const values: Json[] = [row["error"] ?? null, `${str(row["brutor_code"])}: the gateway's sentence.`, row["brutor_code"] ?? null];
  const envelope = Object.fromEntries(members.map((m, i) => [m, values[i] ?? null]));
  server.json("POST", EXCHANGE_PATH, num(row["status"]), envelope);
  const clock = useClock();
  const tokenFile = join(dir, "token");
  const subject = makeJwt({ sub: "w", exp: Math.trunc(clock.now) + 600 });
  writeFileSync(tokenFile, subject);
  const auth = new WorkloadAuth({ source: "file", tokenFile, exchange: true, gatewayUrl: server.url });
  const err = await auth.token().catch((e: unknown) => e);
  expect(err).toBeInstanceOf(WorkloadTokenError);
  const e = err as WorkloadTokenError;
  expect(e.brutorCode).toBe(row["brutor_code"]);
  expect(e.status).toBe(row["status"]);
  expect(e.error).toBe(row["error"]);
  expect(e.message).not.toContain(subject);
});

const BRUTOR_TOKEN_CASES = arr(CASES["brutor_token_cases"]).map(obj).filter((c) => "claims" in obj(c["expect"]));

it("brutor token cases are read", () => {
  expect(BRUTOR_TOKEN_CASES.length).toBeGreaterThan(0);
});

it.each(BRUTOR_TOKEN_CASES.map((c) => [str(c["name"]), c] as const))("the helper reads the issued token expiry of %s", async (_n, c) => {
  const clock = useClock(num(c["now"]));
  const expect_ = obj(c["expect"]);
  const claims = obj(expect_["claims"]);
  const issued = makeJwt(claims, obj(expect_["header"]));
  server.route("POST", EXCHANGE_PATH, exchangeReply(issued, num(expect_["expires_in"])));
  const tokenFile = join(dir, "token");
  // An AWS parent has no exp; the helper's JWT subject always has one.
  const parentExp = c["parent_exp"] === null ? num(c["now"]) + 3600 : num(c["parent_exp"]);
  writeFileSync(tokenFile, makeJwt({ sub: c["parent_subject"], exp: parentExp }));
  const auth = new WorkloadAuth({ source: "file", tokenFile, exchange: true, gatewayUrl: server.url });
  expect(await auth.token()).toBe(issued);
  expect(auth.expiresAt).toBe(num(claims["exp"]));
  const lifetime = num(claims["exp"]) - num(c["now"]);
  expect(lifetime).toBe(expect_["expires_in"]);
  // Reused until half the lifetime has passed or 60 s remain, whichever is earlier.
  const refreshIn = Math.min(lifetime / 2, lifetime - 60);
  if (refreshIn > 0) {
    clock.advance(refreshIn - 1);
    await auth.token();
    expect(server.to(EXCHANGE_PATH)).toHaveLength(1);
    clock.advance(1);
  }
  // A token with 60 s or less to live is due at once: the next call fetches again.
  await auth.token();
  expect(server.to(EXCHANGE_PATH)).toHaveLength(2);
});

const REFUSED_TOKEN_CASES = arr(CASES["brutor_token_cases"]).map(obj).filter((c) => "brutor_code" in obj(c["expect"]));
const STATUS_OF = new Map(ERROR_ROWS.map((r) => [str(r["brutor_code"]), r]));

it.each(REFUSED_TOKEN_CASES.map((c) => [str(c["name"]), c] as const))("a refused mint reaches the caller: %s", async (_n, c) => {
  const clock = useClock(num(c["now"]));
  const row = STATUS_OF.get(str(obj(c["expect"])["brutor_code"]))!;
  server.json("POST", EXCHANGE_PATH, num(row["status"]), {
    error: row["error"],
    error_description: `${str(row["brutor_code"])}: refused.`,
    brutor_code: row["brutor_code"],
  });
  const tokenFile = join(dir, "token");
  const parentExp = typeof c["parent_exp"] === "number" ? c["parent_exp"] : Math.trunc(clock.now) + 60;
  writeFileSync(tokenFile, makeJwt({ sub: c["parent_subject"], exp: parentExp }));
  const auth = new WorkloadAuth({ source: "file", tokenFile, exchange: true, gatewayUrl: server.url });
  const err = (await auth.token().catch((e: unknown) => e)) as WorkloadTokenError;
  expect(err).toBeInstanceOf(WorkloadTokenError);
  expect(err.brutorCode).toBe(obj(c["expect"])["brutor_code"]);
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Where a workload token comes from: detection, each source against its fake, the exchange. */

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as grpc from "@grpc/grpc-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { signedGetCallerIdentity, stsHost } from "../src/aws.js";
import * as pkg from "../src/index.js";
import { VERSION, WorkloadAuth, WorkloadTokenError, workloadToken } from "../src/index.js";
import { endpoints } from "../src/sources.js";
import { type Clock, exchangeReply, FakeServer, form, header, makeJwt, useClock } from "./helpers.js";
import { FakeWorkloadApi } from "./workload-api.js";

const EXCHANGE_PATH = "/v1/auth/token";
const GITHUB_PATH = "/_apis/token";

let server: FakeServer;
let dir: string;
let clock: Clock;
const saved = { ...endpoints };

beforeEach(async () => {
  server = await new FakeServer().start();
  dir = mkdtempSync(join(tmpdir(), "brutor-auth-"));
  clock = useClock();
});

afterEach(async () => {
  Object.assign(endpoints, saved);
  await server.close();
  vi.doUnmock("@grpc/grpc-js");
  vi.doUnmock("@smithy/signature-v4");
  vi.doUnmock("@aws-sdk/credential-providers");
});

function jwt(lifetime = 600, claims: Record<string, unknown> = {}): string {
  return makeJwt({ sub: "w", exp: Math.trunc(clock.now) + lifetime, ...claims });
}

function github(path = `${GITHUB_PATH}?api-version=2.0`): void {
  process.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = `${server.url}${path}`;
  process.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "request-token";
}

describe("detection", () => {
  it("nothing in the environment is an error", () => {
    expect(() => new WorkloadAuth()).toThrow(/no workload identity source found/);
  });

  it("the order is spiffe, then a token file, then GitHub Actions", () => {
    github();
    expect(new WorkloadAuth().source).toBe("github_actions");
    process.env["BRUTOR_WORKLOAD_TOKEN_FILE"] = join(dir, "t");
    expect(new WorkloadAuth().source).toBe("file");
    process.env["SPIFFE_ENDPOINT_SOCKET"] = "unix:///tmp/agent.sock";
    expect(new WorkloadAuth().source).toBe("spiffe");
  });

  it("GitHub Actions needs both of its variables", () => {
    process.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://x";
    expect(() => new WorkloadAuth()).toThrow(/no workload identity source/);
    delete process.env["ACTIONS_ID_TOKEN_REQUEST_URL"];
    process.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "t";
    expect(() => new WorkloadAuth()).toThrow(/no workload identity source/);
  });

  it.each([{ IDENTITY_ENDPOINT: "http://x", IDENTITY_HEADER: "h" }, { AWS_REGION: "eu-west-1" }, { BRUTOR_ENTRA_RESOURCE: "api://b" }])(
    "cloud sources are never detected: %j",
    (env) => {
      Object.assign(process.env, env);
      expect(() => new WorkloadAuth()).toThrow(/no workload identity source/);
    },
  );

  it("the source variable chooses a cloud source", () => {
    process.env["BRUTOR_WORKLOAD_SOURCE"] = "gcp";
    expect(new WorkloadAuth().source).toBe("gcp");
  });

  it("an unknown source is an error", () => {
    expect(() => new WorkloadAuth({ source: "kerberos" as never })).toThrow(/unknown source "kerberos"; one of spiffe, file, github_actions, gcp, entra, aws/);
  });

  it("the file source needs a file", () => {
    expect(() => new WorkloadAuth({ source: "file" })).toThrow(/tokenFile or BRUTOR_WORKLOAD_TOKEN_FILE/);
  });

  it("an empty argument means none and does not fall back to the variable", () => {
    process.env["BRUTOR_WORKLOAD_TOKEN_FILE"] = join(dir, "t");
    expect(() => new WorkloadAuth({ source: "file", tokenFile: "" })).toThrow(/BRUTOR_WORKLOAD_TOKEN_FILE/);
  });
});

describe("spiffe", () => {
  let api: FakeWorkloadApi;
  beforeEach(async () => {
    api = await new FakeWorkloadApi().start();
  });
  afterEach(async () => {
    await api.close();
  });

  it("fetches a JWT-SVID for the audience, with the security header", async () => {
    const token = jwt(600, { sub: "spiffe://example.org/agent" });
    api.jwt = [{ spiffeId: "spiffe://example.org/agent", token }];
    const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, audience: "brutor" });
    expect(await auth.token()).toBe(token);
    expect(api.jwtCalls).toHaveLength(1);
    expect(api.jwtCalls[0]?.audience).toEqual(["brutor"]);
    expect(api.jwtCalls[0]?.spiffeId).toBe("");
    expect(api.jwtCalls[0]?.metadata["workload.spiffe.io"]).toBe("true");
  });

  it("reads the socket variable", async () => {
    const token = jwt();
    api.jwt = [{ spiffeId: "spiffe://example.org/agent", token }];
    process.env["SPIFFE_ENDPOINT_SOCKET"] = api.endpoint;
    expect(await new WorkloadAuth().token()).toBe(token);
  });

  it("the unix:/path form of the socket", async () => {
    const token = jwt();
    api.jwt = [{ spiffeId: "spiffe://example.org/agent", token }];
    expect(await new WorkloadAuth({ source: "spiffe", spiffeSocket: `unix:${api.socketPath}` }).token()).toBe(token);
  });

  it.each(["/tmp/agent.sock", "http://127.0.0.1:1", "unix://relative/path", "tcp://example.org:80"])("a socket address the Workload API does not use is refused: %s", (bad) => {
    expect(() => new WorkloadAuth({ source: "spiffe", spiffeSocket: bad })).toThrow(/SPIFFE Workload API socket/);
  });

  it.each([
    ["an error status", grpc.status.PERMISSION_DENIED],
    ["no SVID", []],
    ["an empty SVID", [{ spiffeId: "spiffe://example.org/agent", token: "" }]],
  ] as const)("%s gives no token", async (_name, answer) => {
    api.jwt = answer as never;
    await expect(new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint }).token()).rejects.toThrow(/no JWT-SVID/);
  });

  it("an agent that is not running is an error within the timeout", async () => {
    const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: `unix://${join(dir, "none.sock")}`, timeoutMs: 500 });
    const started = Date.now();
    await expect(auth.token()).rejects.toThrow(/no JWT-SVID/);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("without @grpc/grpc-js it says how to install it", async () => {
    vi.doMock("@grpc/grpc-js", () => {
      throw new Error("Cannot find package '@grpc/grpc-js'");
    });
    await expect(new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint }).token()).rejects.toThrow(/npm install @grpc\/grpc-js/);
  });
});

describe("GitHub Actions", () => {
  it("asks for the audience", async () => {
    const token = jwt(600, { sub: "repo:o/r:environment:prod" });
    server.json("GET", GITHUB_PATH, 200, { value: token });
    github();
    expect(await new WorkloadAuth({ audience: "brutor gw" }).token()).toBe(token);
    const sent = server.to(GITHUB_PATH)[0]!;
    expect(sent.query).toEqual({ "api-version": "2.0", audience: "brutor gw" });
    expect(sent.target).toContain("audience=brutor%20gw");
    expect(header(sent, "authorization")).toBe("bearer request-token");
  });

  it("a URL without a query gets one", async () => {
    const token = jwt();
    server.json("GET", GITHUB_PATH, 200, { value: token });
    github(GITHUB_PATH);
    expect(await new WorkloadAuth().token()).toBe(token);
    expect(server.to(GITHUB_PATH)[0]?.query).toEqual({ audience: "brutor" });
  });

  it("chosen explicitly it needs its variables", async () => {
    await expect(new WorkloadAuth({ source: "github_actions" }).token()).rejects.toThrow(/id-token: write/);
  });

  it("a redirect is never followed", async () => {
    server.route("GET", GITHUB_PATH, () => ({ status: 302, headers: { Location: `${server.url}/elsewhere` } }));
    github();
    await expect(new WorkloadAuth().token()).rejects.toThrow(/302/);
    expect(server.to("/elsewhere")).toHaveLength(0);
  });

  it("an oversized answer is refused", async () => {
    server.text("GET", GITHUB_PATH, 200, "x".repeat(2 * 1024 * 1024));
    github();
    await expect(new WorkloadAuth().token()).rejects.toThrow(/too large/);
  });

  it.each([
    [500, "{}", /HTTP 500/],
    [200, "not json", /not JSON/],
    [200, "[]", /no value/],
    [200, '{"value": ""}', /no value/],
    [200, '{"value": 7}', /no value/],
  ] as const)("an answer that gives no token: %i %s", async (status, body, match) => {
    server.route("GET", GITHUB_PATH, () => ({ status, body }));
    github();
    await expect(new WorkloadAuth().token()).rejects.toThrow(match);
  });
});

describe("GCP and Entra", () => {
  it("GCP asks the metadata server", async () => {
    const path = "/computeMetadata/v1/instance/service-accounts/default/identity";
    const token = jwt(600, { sub: "1234567890" });
    server.text("GET", path, 200, token);
    endpoints.gcpIdentityUrl = `${server.url}${path}`;
    expect(await new WorkloadAuth({ source: "gcp", audience: "brutor" }).token()).toBe(token);
    const sent = server.to(path)[0]!;
    expect(sent.query).toEqual({ audience: "brutor", format: "full" });
    expect(header(sent, "metadata-flavor")).toBe("Google");
  });

  it("the metadata server is never reached through a proxy", async () => {
    const path = "/identity";
    server.text("GET", path, 200, jwt());
    endpoints.gcpIdentityUrl = `${server.url}${path}`;
    process.env["HTTP_PROXY"] = "http://127.0.0.1:9";
    process.env["NODE_USE_ENV_PROXY"] = "1";
    await new WorkloadAuth({ source: "gcp" }).token();
    expect(server.to(path)).toHaveLength(1);
  });

  it.each([
    [404, "nope"],
    [200, "  "],
  ] as const)("GCP answers that give no token: %i", async (status, body) => {
    server.text("GET", "/identity", status, body);
    endpoints.gcpIdentityUrl = `${server.url}/identity`;
    await expect(new WorkloadAuth({ source: "gcp" }).token()).rejects.toThrow(/GCP metadata server/);
  });

  it("the default endpoints are the metadata servers", () => {
    expect(saved.gcpIdentityUrl).toBe("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity");
    expect(saved.entraImdsUrl).toBe("http://169.254.169.254/metadata/identity/oauth2/token");
  });

  it("Entra on App Service, then the exchange", async () => {
    const subject = jwt(600, { sub: "entra-object-id" });
    const issued = jwt(900, { sub: "agent-1" });
    server.json("GET", "/msi/token", 200, { access_token: subject, expires_on: String(Math.trunc(clock.now) + 600) });
    server.route("POST", EXCHANGE_PATH, exchangeReply(issued));
    process.env["IDENTITY_ENDPOINT"] = `${server.url}/msi/token`;
    process.env["IDENTITY_HEADER"] = "identity-header";
    const auth = new WorkloadAuth({ source: "entra", entraResource: "api://brutor", gatewayUrl: server.url + "/", tenantId: "default" });
    expect(await auth.token()).toBe(issued);
    const sent = server.to("/msi/token")[0]!;
    expect(sent.query).toEqual({ resource: "api://brutor", "api-version": "2019-08-01" });
    expect(header(sent, "x-identity-header")).toBe("identity-header");
    const f = Object.fromEntries(form(server.to(EXCHANGE_PATH)[0]!));
    expect(f["subject_token"]).toBe(subject);
    expect(f["subject_token_type"]).toBe("urn:ietf:params:oauth:token-type:access_token");
    expect(header(server.to(EXCHANGE_PATH)[0]!, "x-tenant-id")).toBe("default");
  });

  it("Entra through IMDS", async () => {
    const subject = jwt();
    const issued = jwt(900, { sub: "agent-1" });
    server.json("GET", "/metadata/identity/oauth2/token", 200, { access_token: subject });
    server.route("POST", EXCHANGE_PATH, exchangeReply(issued));
    endpoints.entraImdsUrl = `${server.url}/metadata/identity/oauth2/token`;
    process.env["BRUTOR_ENTRA_RESOURCE"] = "api://brutor";
    process.env["BRUTOR_GATEWAY_URL"] = server.url;
    expect(await new WorkloadAuth({ source: "entra" }).token()).toBe(issued);
    const sent = server.to("/metadata/identity/oauth2/token")[0]!;
    expect(sent.query).toEqual({ "api-version": "2018-02-01", resource: "api://brutor" });
    expect(header(sent, "metadata")).toBe("true");
  });

  it("Entra needs its resource", () => {
    expect(() => new WorkloadAuth({ source: "entra", gatewayUrl: server.url })).toThrow(/BRUTOR_ENTRA_RESOURCE/);
  });

  it.each(["entra", "aws"] as const)("%s cannot turn the exchange off", (source) => {
    expect(
      () => new WorkloadAuth({ source, exchange: false, gatewayUrl: "http://127.0.0.1:9", entraResource: "api://b", awsServerId: "brutor:default:1" }),
    ).toThrow(/exchange/);
  });

  it.each(["entra", "aws"] as const)("%s needs the gateway", (source) => {
    expect(() => new WorkloadAuth({ source, entraResource: "api://b", awsServerId: "brutor:default:1" })).toThrow(/BRUTOR_GATEWAY_URL/);
  });
});

describe("AWS", () => {
  it("needs the server id", () => {
    expect(() => new WorkloadAuth({ source: "aws", gatewayUrl: "http://127.0.0.1:9" })).toThrow(/BRUTOR_AWS_SERVER_ID/);
  });

  it("without credentials it is an error", async () => {
    const auth = new WorkloadAuth({ source: "aws", gatewayUrl: "http://127.0.0.1:9", awsServerId: "brutor:default:1" });
    await expect(auth.token()).rejects.toThrow(/no AWS credentials/);
  });

  it("without the AWS packages it says how to install them", async () => {
    vi.doMock("@smithy/signature-v4", () => {
      throw new Error("Cannot find package '@smithy/signature-v4'");
    });
    const auth = new WorkloadAuth({ source: "aws", gatewayUrl: "http://127.0.0.1:9", awsServerId: "brutor:default:1" });
    await expect(auth.token()).rejects.toThrow(/npm install @aws-sdk\/credential-providers @smithy\/signature-v4/);
  });

  it("the region comes from the environment", () => {
    process.env["AWS_REGION"] = "eu-west-1";
    expect(new WorkloadAuth({ source: "aws", gatewayUrl: "http://127.0.0.1:9", awsServerId: "brutor:default:1" }).awsRegion).toBe("eu-west-1");
  });

  it.each([
    [undefined, "sts.amazonaws.com"],
    ["eu-west-1", "sts.eu-west-1.amazonaws.com"],
    ["us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"],
    ["cn-north-1", "sts.cn-north-1.amazonaws.com.cn"],
    ["cn-northwest-1", "sts.cn-northwest-1.amazonaws.com.cn"],
  ])("the STS host of %s is its partition's", (region, host) => {
    expect(stsHost(region, false)).toBe(host);
  });

  it.each([
    ["us-east-1", "sts-fips.us-east-1.amazonaws.com"],
    ["us-east-2", "sts-fips.us-east-2.amazonaws.com"],
    ["us-west-1", "sts-fips.us-west-1.amazonaws.com"],
    ["us-west-2", "sts-fips.us-west-2.amazonaws.com"],
    ["us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"],
    ["us-gov-east-1", "sts.us-gov-east-1.amazonaws.com"],
  ])("FIPS signs for %s's FIPS endpoint", (region, host) => {
    expect(stsHost(region, true)).toBe(host);
  });

  it.each([
    [undefined, /needs AWS_REGION/],
    ["eu-west-1", /no FIPS STS endpoint in eu-west-1/],
    ["ca-central-1", /no FIPS STS endpoint in ca-central-1/],
    ["cn-north-1", /no FIPS STS endpoint in cn-north-1/],
  ])("FIPS is refused where AWS has none: %s", (region, why) => {
    expect(() => stsHost(region, true)).toThrow(why);
  });

  it("FIPS comes from its variable and is refused at construction", () => {
    const common = { source: "aws", gatewayUrl: "http://127.0.0.1:9", awsServerId: "brutor:default:1" } as const;
    process.env["BRUTOR_AWS_STS_FIPS_ENABLED"] = "true";
    process.env["AWS_REGION"] = "us-east-1";
    expect(new WorkloadAuth(common).awsStsFips).toBe(true);
    process.env["AWS_REGION"] = "eu-west-1";
    expect(() => new WorkloadAuth(common)).toThrow(/BRUTOR_AWS_STS_FIPS_ENABLED.*eu-west-1/);
    process.env["BRUTOR_AWS_STS_FIPS_ENABLED"] = "yes";
    expect(() => new WorkloadAuth(common)).toThrow(/BRUTOR_AWS_STS_FIPS_ENABLED must be true or false/);
    delete process.env["BRUTOR_AWS_STS_FIPS_ENABLED"];
    expect(new WorkloadAuth(common).awsStsFips).toBe(false);
    process.env["AWS_REGION"] = "us-gov-west-1";
    expect(new WorkloadAuth({ ...common, awsStsFips: true }).awsStsFips).toBe(true);
  });

  it("a FIPS request is signed for the FIPS host and its region; no session token, no header", async () => {
    process.env["AWS_ACCESS_KEY_ID"] = "AKIDFAKEFORTESTS";
    process.env["AWS_SECRET_ACCESS_KEY"] = "not-a-secret";
    const req = await signedGetCallerIdentity({ serverId: "brutor:default:1", region: "us-east-2", fips: true });
    expect(req.url).toBe("https://sts-fips.us-east-2.amazonaws.com/");
    expect(req.headers["Host"]).toBe("sts-fips.us-east-2.amazonaws.com");
    expect(req.headers["Authorization"]).toContain("/us-east-2/sts/aws4_request");
    expect(Object.keys(req.headers)).toEqual(["Content-Type", "Host", "X-Brutor-Server-Id", "X-Amz-Date", "Authorization"]);
  });
});

describe("the exchange and the headers", () => {
  it("no exchange by default for a direct source", async () => {
    const f = join(dir, "token");
    const subject = jwt();
    writeFileSync(f, subject);
    expect(await new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url }).token()).toBe(subject);
    expect(server.requests).toHaveLength(0);
  });

  it("exchange: true exchanges a direct source", async () => {
    const f = join(dir, "token");
    writeFileSync(f, jwt(3600));
    const issued = jwt(900, { sub: "agent-1" });
    server.route("POST", EXCHANGE_PATH, exchangeReply(issued));
    const auth = new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url, exchange: true });
    expect(await auth.token()).toBe(issued);
    expect(auth.expiresAt).toBe(clock.now + 900);
  });

  it("an expired subject is not sent", async () => {
    const f = join(dir, "token");
    writeFileSync(f, makeJwt({ sub: "w", exp: Math.trunc(clock.now) - 5 }));
    await expect(new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url, exchange: true }).token()).rejects.toThrow(/expired/);
    expect(server.requests).toHaveLength(0);
  });

  it("an unreadable exchange answer is an error", async () => {
    const f = join(dir, "token");
    writeFileSync(f, jwt());
    server.text("POST", EXCHANGE_PATH, 502, "<html>bad gateway</html>");
    const err = (await new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url, exchange: true }).token().catch((e: unknown) => e)) as WorkloadTokenError;
    expect(err.status).toBe(502);
    expect(err.brutorCode).toBeUndefined();
  });

  it("an unreachable gateway is an error", async () => {
    const f = join(dir, "token");
    writeFileSync(f, jwt());
    await expect(new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: "http://127.0.0.1:9", exchange: true, timeoutMs: 1000 }).token()).rejects.toThrow(/unreachable/);
  });

  it("a gateway that does not answer in time is an error", async () => {
    const f = join(dir, "token");
    writeFileSync(f, jwt());
    server.route("POST", EXCHANGE_PATH, () => new Promise(() => undefined));
    const started = Date.now();
    await expect(new WorkloadAuth({ source: "file", tokenFile: f, gatewayUrl: server.url, exchange: true, timeoutMs: 300 }).token()).rejects.toThrow(/unreachable \(timeout\)/);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("headers name the tenant and the group", async () => {
    const f = join(dir, "token");
    const token = jwt();
    writeFileSync(f, token);
    process.env["BRUTOR_WORKLOAD_TOKEN_FILE"] = f;
    process.env["BRUTOR_TENANT_ID"] = "default";
    process.env["BRUTOR_RESOURCE_GROUP"] = "rg-loans";
    expect(await new WorkloadAuth().headers()).toEqual({ Authorization: `Bearer ${token}`, "X-Tenant-ID": "default", "X-Resource-Group": "rg-loans" });
    expect(await new WorkloadAuth({ tenantId: "other", resourceGroup: "" }).headers()).toEqual({ Authorization: `Bearer ${token}`, "X-Tenant-ID": "other" });
  });

  it("workloadToken shares one instance per arguments", async () => {
    const a = join(dir, "a");
    const b = join(dir, "b");
    const ta = jwt(600, { sub: "a" });
    const tb = jwt(600, { sub: "b" });
    writeFileSync(a, ta);
    writeFileSync(b, tb);
    expect(await workloadToken({ source: "file", tokenFile: a })).toBe(ta);
    expect(await workloadToken({ tokenFile: b, source: "file" })).toBe(tb);
    writeFileSync(a, jwt(600, { sub: "a2" }));
    // The same arguments, in any order, reuse the same instance and so its cached token.
    expect(await workloadToken({ tokenFile: a, source: "file" })).toBe(ta);
  });

  it("the package exports its API and nothing else", () => {
    expect(Object.keys(pkg).sort()).toEqual(["VERSION", "WorkloadAuth", "WorkloadTokenError", "workloadToken"]);
    expect(VERSION).toBe("0.2.0");
  });
});

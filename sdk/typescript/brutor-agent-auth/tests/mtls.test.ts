/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Mutual TLS with the X.509-SVID of the SPIFFE Workload API: real TLS handshakes on loopback with
 * test-minted certificates, against the fake Workload API's stream.
 */

import { writeFileSync } from "node:fs";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { inspect } from "node:util";

import * as grpc from "@grpc/grpc-js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { type Authority, authority, type Leaf, leaf, pemFile } from "./certs.js";
import { makeJwt, sleep } from "./helpers.js";
import { logs } from "./setup.js";
import { type FakeX509Response, FakeWorkloadApi } from "./workload-api.js";

const AGENT = "spiffe://example.org/agent";
const GATEWAY_ID = "spiffe://example.org/gateway";

let caA: Authority; // the agent's own trust domain
let caB: Authority; // a federated trust domain
let caOther: Authority; // trusted by nobody
let svid1: Leaf;
let svid2: Leaf;
let gatewayA: Leaf;
let gatewayB: Leaf;
let gatewayOther: Leaf;
let gatewayWrongHost: Leaf;
let gatewayTwoUris: Leaf;
let gatewayNoUri: Leaf;
let gatewayOtherId: Leaf;

beforeAll(() => {
  caA = authority("example.org");
  caB = authority("partner.example");
  caOther = authority("nobody.example");
  svid1 = leaf(caA, { uris: [AGENT] });
  svid2 = leaf(caA, { uris: [AGENT] });
  const host = { dns: ["localhost"], ips: ["127.0.0.1"], server: true };
  gatewayA = leaf(caA, { uris: [GATEWAY_ID], ...host });
  gatewayB = leaf(caB, { uris: ["spiffe://partner.example/gateway"], ...host });
  gatewayOther = leaf(caOther, { uris: [GATEWAY_ID], ...host });
  gatewayWrongHost = leaf(caA, { uris: [GATEWAY_ID], dns: ["gateway.elsewhere.example"], server: true });
  gatewayTwoUris = leaf(caA, { uris: [GATEWAY_ID, "spiffe://example.org/other"], ...host });
  gatewayNoUri = leaf(caA, host);
  gatewayOtherId = leaf(caA, { uris: ["spiffe://example.org/not-the-gateway"], ...host });
});

function context(svid: Leaf, opts: { bundle?: Authority[]; federated?: Record<string, Authority[]>; key?: Buffer } = {}): FakeX509Response {
  return {
    svids: [{ spiffeId: AGENT, chain: [svid.der], key: opts.key ?? svid.keyDer, bundle: (opts.bundle ?? [caA]).map((a) => a.der) }],
    federated: Object.fromEntries(Object.entries(opts.federated ?? {}).map(([td, cas]) => [td, cas.map((a) => a.der)])),
  };
}

/** An HTTPS server that asks for a client certificate signed by the agent's trust domain. */
class TlsServer {
  url = "";
  readonly seen: { clientCert: Buffer | undefined; authorization: string | undefined; path: string; reused: boolean }[] = [];
  private server: https.Server | undefined;
  constructor(
    private readonly cert: Leaf,
    private readonly opts: { maxVersion?: "TLSv1.2" | "TLSv1.3"; answer?: (path: string) => { status: number; body: string } } = {},
  ) {}
  async start(): Promise<this> {
    this.server = https.createServer(
      {
        cert: this.cert.certPem,
        key: this.cert.keyPem,
        ca: [caA.certPem],
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        maxVersion: this.opts.maxVersion ?? "TLSv1.3",
      },
      (req, res) => {
        const socket = req.socket as unknown as TLSSocket;
        const peer = socket.getPeerCertificate();
        this.seen.push({ clientCert: peer.raw, authorization: req.headers.authorization, path: req.url ?? "", reused: socket.isSessionReused() });
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const answer = this.opts.answer?.(req.url ?? "") ?? { status: 200, body: JSON.stringify({ ok: true }) };
          res.writeHead(answer.status, { "Content-Type": "application/json" });
          res.end(answer.body);
        });
      },
    );
    await new Promise<void>((resolve) => this.server?.listen(0, "127.0.0.1", resolve));
    this.url = `https://localhost:${(this.server.address() as AddressInfo).port}`;
    return this;
  }
  async close(): Promise<void> {
    this.server?.closeAllConnections();
    await new Promise<void>((resolve) => this.server?.close(() => { resolve(); }));
  }
}

let api: FakeWorkloadApi;
const open: { close(): Promise<void> }[] = [];

beforeEach(async () => {
  api = await new FakeWorkloadApi().start();
  api.x509 = context(svid1);
});

afterEach(async () => {
  for (const o of open.splice(0)) await o.close();
  await api.close();
  vi.doUnmock("@grpc/grpc-js");
});

afterAll(() => undefined);

async function serve(cert: Leaf, opts?: ConstructorParameters<typeof TlsServer>[1]): Promise<TlsServer> {
  const s = await new TlsServer(cert, opts).start();
  open.push(s);
  return s;
}

function mtlsAuth(gatewayUrl: string, extra: Partial<ConstructorParameters<typeof WorkloadAuth>[0]> = {}): WorkloadAuth {
  const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, mtls: true, gatewayUrl, ...extra });
  open.push(auth);
  return auth;
}

async function get(auth: WorkloadAuth, url: string): Promise<Response> {
  const response = await auth.fetch(url);
  await response.arrayBuffer();
  return response;
}

async function until(check: () => boolean, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await sleep(20);
  }
}

describe("the material", () => {
  it("tlsOptions: the SVID, the bundles, TLS 1.3, all in memory", async () => {
    const auth = mtlsAuth("https://localhost:1");
    const options = await auth.tlsOptions();
    expect(options.minVersion).toBe("TLSv1.3");
    expect(options.cert).toContain("BEGIN CERTIFICATE");
    expect(options.key).toContain("BEGIN PRIVATE KEY");
    expect(options.ca).toEqual([caA.certPem.trim() + "\n"].map((p) => p.replace(/\r/g, "")));
    expect(api.x509Calls).toBe(1);
    // One stream for the life of the instance.
    await auth.tlsOptions();
    expect(api.x509Calls).toBe(1);
  });

  it("the federated bundles are trusted too, each authority once", async () => {
    api.x509 = context(svid1, { federated: { "spiffe://partner.example": [caB, caA] } });
    const options = await mtlsAuth("https://localhost:1").tlsOptions();
    expect(options.ca).toHaveLength(2);
  });

  it("the source gets the socket and gives up after the timeout", async () => {
    api.x509 = null;
    const auth = mtlsAuth("https://localhost:1", { timeoutMs: 300 });
    await expect(auth.tlsOptions()).rejects.toThrow(/gave no X.509-SVID/);
  });

  it("a Workload API refusal is an error", async () => {
    api.x509 = grpc.status.PERMISSION_DENIED;
    await expect(mtlsAuth("https://localhost:1").tlsOptions()).rejects.toThrow(/gave no X.509-SVID/);
  });

  it("an answer without any trust bundle is refused", async () => {
    api.x509 = context(svid1, { bundle: [] });
    await expect(mtlsAuth("https://localhost:1").tlsOptions()).rejects.toThrow(/no trust bundle to verify the gateway/);
  });

  it("an SVID whose key does not match is refused", async () => {
    api.x509 = context(svid1, { key: svid2.keyDer });
    await expect(mtlsAuth("https://localhost:1").tlsOptions()).rejects.toThrow(WorkloadTokenError);
  });

  it("inspect names no key", async () => {
    const auth = mtlsAuth("https://localhost:1");
    const options = await auth.tlsOptions();
    const shown = inspect(auth, { showHidden: true, depth: 20 }) + JSON.stringify(auth);
    expect(shown).not.toContain("PRIVATE KEY");
    expect(shown).not.toContain(options.key.split("\n")[1] ?? "x");
    expect(shown).toContain("mtls: true");
  });

  it("the helper writes no file (the key stays in memory)", async () => {
    const { readFileSync } = await import("node:fs");
    const source = readFileSync(new URL("../src/mtls.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/writeFile|mkdtemp|createWriteStream|appendFile/);
  });
});

describe("handshakes", () => {
  it("present the SVID and verify the server against the bundles; mTLS alone sends no Authorization", async () => {
    const gw = await serve(gatewayA);
    const auth = mtlsAuth(gw.url);
    expect((await get(auth, gw.url + "/v1/models")).status).toBe(200);
    expect(gw.seen[0]?.clientCert).toEqual(svid1.der);
    expect(gw.seen[0]?.authorization).toBeUndefined();
    expect(await auth.headers({ method: "GET", url: gw.url + "/v1/models" })).toEqual({});
  });

  it("a server of a federated trust domain is trusted", async () => {
    api.x509 = context(svid1, { federated: { "spiffe://partner.example": [caB] } });
    const gw = await serve(gatewayB);
    expect((await get(mtlsAuth(gw.url), gw.url + "/v1/models")).status).toBe(200);
  });

  it("a server outside the bundles is refused", async () => {
    const gw = await serve(gatewayOther);
    await expect(get(mtlsAuth(gw.url), gw.url + "/v1/models")).rejects.toThrow();
    expect(gw.seen).toHaveLength(0);
  });

  it("the hostname is checked", async () => {
    const gw = await serve(gatewayWrongHost);
    await expect(get(mtlsAuth(gw.url), gw.url + "/v1/models")).rejects.toThrow(/altnames|Hostname|host/i);
    expect(gw.seen).toHaveLength(0);
  });

  it("TLS below 1.3 is refused", async () => {
    const gw = await serve(gatewayA, { maxVersion: "TLSv1.2" });
    await expect(get(mtlsAuth(gw.url), gw.url + "/v1/models")).rejects.toThrow();
    expect(gw.seen).toHaveLength(0);
  });

  it("a gateway CA file replaces the bundles", async () => {
    const gw = await serve(gatewayOther);
    const caFile = pemFile("other-ca.pem", caOther.certPem);
    expect((await get(mtlsAuth(gw.url, { gatewayCaFile: caFile }), gw.url + "/v1/models")).status).toBe(200);
    const gwA = await serve(gatewayA);
    await expect(get(mtlsAuth(gwA.url, { gatewayCaFile: caFile }), gwA.url + "/v1/models")).rejects.toThrow();
  });

  it("the CA file variable is read with mtls", async () => {
    const gw = await serve(gatewayOther);
    process.env["BRUTOR_GATEWAY_CA_FILE"] = pemFile("other-ca-2.pem", caOther.certPem);
    const auth = mtlsAuth(gw.url);
    expect(auth.gatewayCaFile).toBe(process.env["BRUTOR_GATEWAY_CA_FILE"]);
    expect((await get(auth, gw.url + "/v1/models")).status).toBe(200);
  });

  it("an unreadable CA file is an error", async () => {
    await expect(mtlsAuth("https://localhost:1", { gatewayCaFile: join(tmpdir(), "no-such-ca.pem") }).tlsOptions()).rejects.toThrow(/the gateway CA file cannot be read/);
    const bad = pemFile("bad-ca.pem", "not a certificate");
    await expect(mtlsAuth("https://localhost:1", { gatewayCaFile: bad }).tlsOptions()).rejects.toThrow(/the gateway CA file/);
  });

  it("the gateway SPIFFE ID matches", async () => {
    const gw = await serve(gatewayA);
    expect((await get(mtlsAuth(gw.url, { gatewaySpiffeId: GATEWAY_ID }), gw.url + "/v1/x")).status).toBe(200);
  });

  it.each([
    ["another SPIFFE ID", () => gatewayOtherId, /names spiffe:\/\/example.org\/not-the-gateway, not the expected SPIFFE ID/],
    ["a second URI SAN", () => gatewayTwoUris, /not the expected SPIFFE ID/],
    ["no URI SAN", () => gatewayNoUri, /names no SPIFFE ID, not the expected/],
  ])("%s is refused before any byte of the request", async (_name, cert, why) => {
    const gw = await serve(cert());
    await expect(get(mtlsAuth(gw.url, { gatewaySpiffeId: GATEWAY_ID }), gw.url + "/v1/x")).rejects.toThrow(why);
    expect(gw.seen).toHaveLength(0);
  });

  it.each(["spiffe://Example.org/x", "https://example.org/x", "spiffe://example.org/a b", "spiffe://"])("a malformed gateway SPIFFE ID is refused: %s", (bad) => {
    expect(() => new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, mtls: true, gatewayUrl: "https://localhost:1", gatewaySpiffeId: bad })).toThrow(/must be a SPIFFE ID/);
  });

  it("the agent cannot be weakened by the caller", async () => {
    const gw = await serve(gatewayOther);
    const auth = mtlsAuth(gw.url);
    const agent = await auth.agent();
    const status = await new Promise<number | Error>((resolve) => {
      const req = https.request(gw.url + "/v1/x", { agent, rejectUnauthorized: false, ca: [caOther.certPem], minVersion: "TLSv1.2" }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on("error", resolve);
      req.end();
    });
    expect(status).toBeInstanceOf(Error);
    expect(gw.seen).toHaveLength(0);
  });

  it("the exchange runs over mTLS", async () => {
    api.jwt = [{ spiffeId: AGENT, token: makeJwt({ sub: AGENT, exp: Math.trunc(Date.now() / 1000) + 600 }) }];
    const issued = makeJwt({ sub: "agent-1", exp: Math.trunc(Date.now() / 1000) + 900 });
    const gw = await serve(gatewayA, {
      answer: (path) =>
        path === "/v1/auth/token" ? { status: 200, body: JSON.stringify({ access_token: issued, token_type: "Bearer" }) } : { status: 200, body: "{}" },
    });
    const auth = mtlsAuth(gw.url, { exchange: true });
    expect(await auth.token()).toBe(issued);
    expect(gw.seen[0]?.path).toBe("/v1/auth/token");
    expect(gw.seen[0]?.clientCert).toEqual(svid1.der);
    await get(auth, gw.url + "/v1/models");
    expect(gw.seen[1]?.authorization).toBe(`Bearer ${issued}`);
  });
});

let latest: string | undefined;
let caCount: number | undefined;

describe("rotation", () => {
  beforeEach(() => {
    latest = undefined;
    caCount = undefined;
  });

  it("a rotated SVID is presented on the next connection", async () => {
    const gw = await serve(gatewayA);
    const auth = mtlsAuth(gw.url);
    await get(auth, gw.url + "/v1/a");
    expect(gw.seen[0]?.clientCert).toEqual(svid1.der);
    api.push(context(svid2));
    await until(() => {
      void auth.tlsOptions().then((o) => (latest = o.cert));
      return latest === svid2.certPem.replace(/\r/g, "");
    });
    await get(auth, gw.url + "/v1/b");
    expect(gw.seen[1]?.clientCert).toEqual(svid2.der);
  });

  it("a rotated bundle is trusted and a removed authority is not", async () => {
    api.x509 = context(svid1, { federated: { "spiffe://partner.example": [caB] } });
    const gwB = await serve(gatewayB);
    const auth = mtlsAuth(gwB.url);
    expect((await get(auth, gwB.url + "/v1/a")).status).toBe(200);
    api.push(context(svid1));
    await until(() => {
      void auth.tlsOptions().then((o) => (caCount = o.ca.length));
      return caCount === 1;
    });
    await expect(get(auth, gwB.url + "/v1/b")).rejects.toThrow();
  });

  it("a failed rotation keeps the last good material and says so", async () => {
    const gw = await serve(gatewayA);
    const auth = mtlsAuth(gw.url);
    await get(auth, gw.url + "/v1/a");
    api.push(context(svid2, { key: Buffer.from("not a key") }));
    await until(() => logs.some((l) => l.level === "warn" && l.message.includes('update was not applied')));
    await get(auth, gw.url + "/v1/b");
    expect(gw.seen[1]?.clientCert).toEqual(svid1.der);
  });

  it("a broken stream is opened again and its next update is applied", async () => {
    const gw = await serve(gatewayA);
    const auth = mtlsAuth(gw.url);
    await get(auth, gw.url + "/v1/a");
    api.x509 = context(svid2);
    api.breakStreams();
    await until(() => api.x509Calls >= 2, 10_000);
    await until(() => {
      void auth.tlsOptions().then((o) => (latest = o.cert));
      return latest === svid2.certPem.replace(/\r/g, "");
    });
    // Until then the last good material stayed in use; now the new SVID is presented.
    await get(auth, gw.url + "/v1/b");
    expect(gw.seen[1]?.clientCert).toEqual(svid2.der);
  });

  it("an unchanged update rebuilds nothing", async () => {
    const auth = mtlsAuth("https://localhost:1");
    const agent = await auth.agent();
    const before = await auth.tlsOptions();
    api.push(context(svid1));
    await sleep(200);
    expect(await auth.tlsOptions()).toBe(before);
    expect(await auth.agent()).toBe(agent);
  });
});


describe("configuration and lifecycle", () => {
  it("mtls needs the Workload API socket", () => {
    expect(() => new WorkloadAuth({ source: "file", tokenFile: "/x", mtls: true })).toThrow(/spiffeSocket or SPIFFE_ENDPOINT_SOCKET/);
  });

  it("the mtls options without mtls are TypeErrors", () => {
    expect(() => new WorkloadAuth({ source: "file", tokenFile: "/x", gatewayCaFile: "/ca" })).toThrow(TypeError);
    expect(() => new WorkloadAuth({ source: "file", tokenFile: "/x", gatewaySpiffeId: GATEWAY_ID })).toThrow(TypeError);
  });

  it("the mtls variables are read only with mtls", () => {
    process.env["BRUTOR_GATEWAY_CA_FILE"] = "/ca";
    process.env["BRUTOR_GATEWAY_SPIFFE_ID"] = "not a spiffe id";
    const auth = new WorkloadAuth({ source: "file", tokenFile: "/x" });
    expect(auth.gatewayCaFile).toBeUndefined();
    expect(auth.gatewaySpiffeId).toBeUndefined();
  });

  it("mtls needs an https gateway", () => {
    expect(() => new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, mtls: true, gatewayUrl: "http://localhost:8100" })).toThrow(/https gatewayUrl/);
  });

  it("tlsOptions and agent without mtls are TypeErrors", async () => {
    const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint });
    await expect(auth.tlsOptions()).rejects.toThrow(/mtls: true/);
    await expect(auth.agent()).rejects.toThrow(/mtls: true/);
  });

  it("without @grpc/grpc-js it says how to install it", async () => {
    vi.doMock("@grpc/grpc-js", () => {
      throw new Error("Cannot find package '@grpc/grpc-js'");
    });
    await expect(mtlsAuth("https://localhost:1").tlsOptions()).rejects.toThrow(/npm install @grpc\/grpc-js/);
  });

  it("close stops the stream, and the instance is unusable afterwards", async () => {
    const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, mtls: true, gatewayUrl: "https://localhost:1" });
    await auth.tlsOptions();
    await until(() => api.openStreams === 1);
    await auth.close();
    await until(() => api.openStreams === 0);
    await expect(auth.tlsOptions()).rejects.toThrow(/closed/);
    await expect(auth.fetch("https://localhost:1/v1/x")).rejects.toThrow(/closed/);
    await auth.close();
  });

  it("await using closes", async () => {
    {
      await using auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: api.endpoint, mtls: true, gatewayUrl: "https://localhost:1" });
      await auth.tlsOptions();
      await until(() => api.openStreams === 1);
    }
    await until(() => api.openStreams === 0);
  });

  it("after close the process exits: nothing of the Workload API stream is left", async () => {
    const { execFile, execFileSync } = await import("node:child_process");
    const { promisify } = await import("node:util");
    const root = new URL("../", import.meta.url).pathname;
    const out = join(root, "node_modules", ".cache", "brutor-exit-test");
    execFileSync(process.execPath, [join(root, "node_modules", "typescript", "bin", "tsc"), "-p", join(root, "tsconfig.build.json"), "--outDir", out], { stdio: "pipe" });
    const script = join(out, "exit.mjs");
    writeFileSync(
      script,
      `import { WorkloadAuth } from "./index.js";\n` +
        `const auth = new WorkloadAuth({ source: "spiffe", spiffeSocket: ${JSON.stringify(api.endpoint)}, mtls: true, gatewayUrl: "https://localhost:1" });\n` +
        `await auth.tlsOptions();\nawait auth.close();\nconsole.log("ok");\n`,
    );
    const started = Date.now();
    // Asynchronously: the fake Workload API runs in this process.
    const { stdout } = await promisify(execFile)(process.execPath, [script], { timeout: 15_000 });
    expect(stdout.trim()).toBe("ok");
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 60_000);
});

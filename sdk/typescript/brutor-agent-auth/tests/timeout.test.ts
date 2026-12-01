/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The request timeout: the option, else BRUTOR_WORKLOAD_TIMEOUT_SECS (seconds), else 10 s; refused when not positive and finite. */

import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { WorkloadAuth, WorkloadTokenError } from "../src/index.js";
import { request } from "../src/http.js";

function auth(options: Record<string, unknown> = {}): WorkloadAuth {
  const file = join(mkdtempSync(join(tmpdir(), "brutor-auth-")), "t");
  writeFileSync(file, "x");
  return new WorkloadAuth({ source: "file", tokenFile: file, ...options });
}

describe("the timeout", () => {
  it("defaults to ten seconds", () => {
    expect(auth().timeoutMs).toBe(10_000);
  });

  it("is set by the variable, in seconds", () => {
    process.env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = "2.5";
    expect(auth().timeoutMs).toBe(2500);
  });

  it("the option wins over the variable", () => {
    process.env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = "2.5";
    expect(auth({ timeoutMs: 4000 }).timeoutMs).toBe(4000);
  });

  it.each(["0", "-3", "inf", "nan", "ten", "1e999", "5s", "0x10"])("refuses the variable %s, naming it", (raw) => {
    process.env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = raw;
    expect(() => auth()).toThrow(WorkloadTokenError);
    expect(() => auth()).toThrow(/BRUTOR_WORKLOAD_TIMEOUT_SECS/);
  });

  it.each([0, -1, Infinity, NaN])("refuses the option %s", (bad) => {
    expect(() => auth({ timeoutMs: bad })).toThrow(/timeoutMs/);
  });

  it("is applied to the request: a silent server is cut at the deadline", async () => {
    const sockets: import("node:net").Socket[] = [];
    const srv: Server = createServer((s) => { sockets.push(s); });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    try {
      process.env["BRUTOR_WORKLOAD_TIMEOUT_SECS"] = "0.3";
      const a = auth();
      const started = Date.now();
      await expect(request("GET", `http://127.0.0.1:${(srv.address() as { port: number }).port}/token`, { what: "test endpoint", timeoutMs: a.timeoutMs })).rejects.toThrow(/test endpoint/);
      expect(Date.now() - started).toBeLessThan(1500);
    } finally {
      for (const s of sockets) s.destroy();
      srv.close();
    }
  });
});

afterEach(() => { delete process.env["BRUTOR_WORKLOAD_TIMEOUT_SECS"]; });

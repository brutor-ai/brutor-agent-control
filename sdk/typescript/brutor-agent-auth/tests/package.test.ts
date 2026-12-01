/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The package as a whole: its environment registry, its protobuf codec against the vendored
 * workload.proto, the shared fixtures as byte copies of the gateway's, and the guards that keep
 * secrets out of logs.
 */

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { readEnv, registryJson, VARIABLES } from "../src/env.js";
import { decodeJwtSvidResponse, decodeX509SvidResponse, encodeJwtSvidRequest, FIELDS } from "../src/spiffe/codec.js";
import { encodeJwtResponse, encodeX509Response } from "./workload-api.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const REPO = join(ROOT, "..", "..", "..");

describe("the supported Node lines", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { engines: { node: string }; devDependencies: Record<string, string> };
  const workflow = readFileSync(join(REPO, ".github", "workflows", "sdk-typescript.yml"), "utf8");

  it("the package supports Node 22 and later", () => {
    expect(manifest.engines.node).toBe(">=22");
  });

  it("the types are Node 22's, so no newer API is used by accident", () => {
    expect(manifest.devDependencies["@types/node"]).toMatch(/^22\./);
  });

  it("CI tests every supported line below the pinned one, each tarball pinned by sha256", () => {
    const lines = [...workflow.matchAll(/- node: "(\d+)\.\d+\.\d+"\n\s+sha256: [0-9a-f]{64}/g)].map((m) => Number(m[1]));
    expect(lines).toEqual([22, 24]);
    expect(workflow).not.toMatch(/node: "20\./);
  });
});

describe("the environment registry", () => {
  it("env_registry.json is generated from the registry", () => {
    expect(readFileSync(join(ROOT, "env_registry.json"), "utf8")).toBe(registryJson());
  });

  it("names the same variables as the Python helper, in the same order", () => {
    const python = JSON.parse(readFileSync(join(REPO, "sdk", "python", "brutor-agent-auth", "env_registry.json"), "utf8")) as { variables: { name: string }[] };
    expect(Object.keys(VARIABLES)).toEqual(python.variables.map((v) => v.name));
  });

  it("an empty value counts as unset", () => {
    process.env["BRUTOR_TENANT_ID"] = "";
    expect(readEnv("BRUTOR_TENANT_ID")).toBeUndefined();
  });

  it("every process.env read in src goes through the registry", () => {
    for (const file of sources()) {
      const text = readFileSync(file, "utf8");
      if (file.endsWith(join("src", "env.ts"))) continue;
      expect(text, file).not.toMatch(/process\.env/);
    }
  });
});

describe("the Workload API codec", () => {
  const proto = readFileSync(join(ROOT, "proto", "workload.proto"), "utf8");

  function protoFields(message: string): Record<string, number> {
    const body = new RegExp(`message ${message} \\{([^}]*)\\}`).exec(proto)?.[1] ?? "";
    const out: Record<string, number> = {};
    for (const m of body.matchAll(/(?:repeated\s+)?(?:map<[^>]+>|\w+)\s+(\w+)\s*=\s*(\d+);/g)) out[m[1] ?? ""] = Number(m[2]);
    return out;
  }

  it("uses the field numbers of the vendored workload.proto", () => {
    for (const [message, fields] of Object.entries(FIELDS)) {
      const declared = protoFields(message);
      for (const [name, num] of Object.entries(fields)) expect(declared[name], `${message}.${name}`).toBe(num);
    }
  });

  it("the vendored proto is the recorded upstream file", () => {
    const vendored = readFileSync(join(ROOT, "proto", "VENDORED.md"), "utf8");
    const digest = createHash("sha256").update(readFileSync(join(ROOT, "proto", "workload.proto"))).digest("hex");
    expect(vendored).toContain(digest);
  });

  it("reads what the fake Workload API writes", () => {
    const x509 = decodeX509SvidResponse(
      encodeX509Response({
        svids: [{ spiffeId: "spiffe://td/a", chain: [Buffer.from("c1"), Buffer.from("c2")], key: Buffer.from("k"), bundle: [Buffer.from("b")], hint: "internal" }],
        federated: { "spiffe://other": [Buffer.from("f")] },
      }),
    );
    expect(x509.svids[0]?.spiffeId).toBe("spiffe://td/a");
    expect(Buffer.from(x509.svids[0]?.x509Svid ?? [])).toEqual(Buffer.from("c1c2"));
    expect(x509.svids[0]?.hint).toBe("internal");
    expect([...x509.federatedBundles.keys()]).toEqual(["spiffe://other"]);
    const jwt = decodeJwtSvidResponse(encodeJwtResponse([{ spiffeId: "spiffe://td/a", token: "t.o.k" }]));
    expect(jwt.svids[0]?.svid).toBe("t.o.k");
    expect(Buffer.from(encodeJwtSvidRequest(["a", "b"]))).toEqual(Buffer.from([0x0a, 0x01, 0x61, 0x0a, 0x01, 0x62]));
  });

  it.each([
    ["a truncated varint", Buffer.from([0x0a, 0xff])],
    ["a length past the end", Buffer.from([0x0a, 0x05, 0x01])],
    ["an unsupported wire type", Buffer.from([0x0b])],
  ])("refuses %s", (_name, bytes) => {
    expect(() => decodeX509SvidResponse(bytes)).toThrow(/malformed/);
  });

  it("skips unknown fields of every wire type", () => {
    const unknown = Buffer.from([0x38, 0x01, 0x41, 1, 2, 3, 4, 5, 6, 7, 8, 0x4d, 1, 2, 3, 4, 0x52, 0x00]);
    expect(decodeJwtSvidResponse(unknown).svids).toEqual([]);
  });
});

describe("the shared fixtures", () => {
  for (const name of ["token_exchange_cases.json", "dpop_proof_cases.json"]) {
    it(`${name} is a byte copy of the gateway's`, () => {
      const gateway = join(REPO, "core-gateway", "tests", "fixtures", name);
      // The gateway's file is in every checkout of the repository; CI compares the two as well.
      expect(existsSync(gateway), `${gateway} is missing`).toBe(true);
      expect(readFileSync(join(ROOT, "tests", "fixtures", name))).toEqual(readFileSync(gateway));
    });
  }
});

describe("guards", () => {
  it("no source logs or prints anything but through the log module", () => {
    for (const file of sources()) {
      const text = readFileSync(file, "utf8");
      expect(text, file).not.toMatch(/console\.(log|debug|info|warn|error|trace)/);
      if (!file.endsWith(join("src", "log.ts"))) expect(text, file).not.toMatch(/debuglog|emitWarning|process\.std(out|err)/);
    }
  });

  it("no log call names a token, a proof, a key or a header map", () => {
    for (const file of sources()) {
      const text = readFileSync(file, "utf8");
      const calls = [...text.matchAll(/\blog\.(debug|warn)\(/g)];
      for (const call of calls) {
        // Each call's one argument is a template literal of literal text and non-secret values.
        const rest = text.slice(call.index + call[0].length);
        const literal = /^\s*(`(?:[^`\\]|\\.)*`)\s*,?\s*\)/.exec(rest);
        expect(literal, `${file}: a log call whose argument is not one template literal`).not.toBeNull();
        for (const v of (literal?.[1] ?? "").matchAll(/\$\{([^}]*)\}/g)) {
          expect(v[1], file).not.toMatch(/token|proof|key|header|credential|secret|svid|jwt/i);
        }
      }
    }
  });

  it("every class that holds a secret defines how it is shown and refuses JSON", () => {
    const holders = ["auth.ts", "dpop.ts", "mtls.ts"];
    for (const name of holders) {
      const text = readFileSync(join(ROOT, "src", name), "utf8");
      expect(text, name).toMatch(/inspect\.custom/);
      expect(text, name).toMatch(/toJSON\(\)/);
    }
  });
});

function sources(dir = join(ROOT, "src")): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sources(path));
    else if (entry.name.endsWith(".ts")) out.push(path);
  }
  return out;
}

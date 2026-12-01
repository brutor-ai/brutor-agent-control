/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A gateway that speaks DPoP (RFC 9449) as the real one does, on the local fake server.
 *
 * It verifies every proof the helper sends (the signature with the header's key, `typ`, `alg`,
 * `htm`, `htu` against the public URL, `iat`, `ath`, the key's thumbprint against the token's
 * `cnf.jkt`, `jti` reuse) and plays the server nonce dialogue: a proof without the current nonce of
 * its audience is answered `use_dpop_nonce` (400 with a JSON `error` at the token exchange, 401 with
 * `WWW-Authenticate: DPoP error="use_dpop_nonce"` on a governed route); every answer carries
 * `DPoP-Nonce`. Its own crypto is written here, independently of the helper's.
 */

import { createHash, webcrypto } from "node:crypto";

import { expect } from "vitest";

import { b64url, b64urlDecode, type Clock, decodeJws, type FakeServer, headerAll, makeJwt, type Recorded, type Reply } from "./helpers.js";

export const EXCHANGE_PATH = "/v1/auth/token";
export const RESOURCE_PATHS = ["/v1/chat/completions", "/v1/proxy/llm/models", "/v1/upload"];

export interface VerifiedProof {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/** The header and payload of an ES256 proof whose signature verifies with its own `jwk`. */
export async function verify(proof: string): Promise<VerifiedProof> {
  const [head, body, sig] = proof.split(".");
  const { header, payload } = decodeJws(proof);
  expect(header["typ"]).toBe("dpop+jwt");
  expect(header["alg"]).toBe("ES256");
  const jwk = header["jwk"] as Record<string, string>;
  expect(Object.keys(jwk).sort()).toEqual(["crv", "kty", "x", "y"]);
  const key = await webcrypto.subtle.importKey("jwk", { ...jwk }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const raw = b64urlDecode(sig ?? "");
  expect(raw.length).toBe(64);
  const ok = await webcrypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    raw,
    Buffer.from(`${head ?? ""}.${body ?? ""}`, "ascii"),
  );
  expect(ok, "the proof's signature verifies with its jwk").toBe(true);
  return { header, payload };
}

/** RFC 7638: SHA-256 of the required members, sorted, no white space. */
export function jkt(jwk: Record<string, unknown>): string {
  const required = jwk["kty"] === "EC" ? ["crv", "kty", "x", "y"] : ["crv", "kty", "x"];
  const canonical = "{" + required.map((k) => `${JSON.stringify(k)}:${JSON.stringify(jwk[k])}`).join(",") + "}";
  return b64url(createHash("sha256").update(canonical, "utf8").digest());
}

export function ath(token: string): string {
  return b64url(createHash("sha256").update(token, "ascii").digest());
}

const WWW_NONCE = (reason: string): string =>
  `DPoP error="use_dpop_nonce", error_description="${reason}", algs="ES256 EdDSA"`;

export class Gateway {
  publicUrl = "https://gw.example.com";
  nonces: Record<"token" | "resource", string> = { token: "n1.token-0", resource: "n1.resource-0" };
  rotateEveryAnswer: Record<"token" | "resource", boolean> = { token: false, resource: false };
  readonly seenJti = new Set<string>();
  readonly proofs: (VerifiedProof & { audience: string; path: string; method: string })[] = [];
  readonly issued: string[] = [];
  tokenType = "DPoP";
  bind = true;
  counter = 0;

  constructor(
    readonly server: FakeServer,
    readonly clock: Clock,
  ) {
    server.route("POST", EXCHANGE_PATH, (r) => this.exchange(r));
    for (const path of RESOURCE_PATHS) {
      for (const method of ["GET", "POST", "PUT", "PATCH", "DELETE"]) {
        server.route(method, path, (r) => this.resource(r));
      }
    }
  }

  rotate(audience: "token" | "resource"): string {
    this.counter += 1;
    this.nonces[audience] = `n1.${audience}-${this.counter}`;
    return this.nonces[audience];
  }

  private async check(r: Recorded, audience: "token" | "resource", token: string | null): Promise<string | null> {
    if (this.rotateEveryAnswer[audience]) this.rotate(audience);
    const fields = headerAll(r, "DPoP");
    if (fields.length !== 1) return fields.length === 0 ? "dpop_proof_missing" : "dpop_proof_multiple";
    const proof = await verify(fields[0] ?? "");
    this.proofs.push({ ...proof, audience, path: r.path, method: r.method });
    const p = proof.payload;
    const checks: [boolean, string][] = [
      [p["htm"] !== r.method, "dpop_htm"],
      [p["htu"] !== this.publicUrl + r.path, "dpop_htu"],
      [Math.abs(this.clock.now - Number(p["iat"])) > 60, "dpop_iat"],
      [p["nonce"] === undefined, "use_dpop_nonce:dpop_nonce_missing"],
      [p["nonce"] !== this.nonces[audience], "use_dpop_nonce:dpop_nonce_stale"],
    ];
    if (token !== null) {
      const claims = decodeJws(token).payload;
      const cnf = claims["cnf"] as Record<string, unknown>;
      checks.push([p["ath"] !== ath(token), "dpop_ath"]);
      checks.push([cnf["jkt"] !== jkt(proof.header["jwk"] as Record<string, unknown>), "dpop_key_mismatch"]);
    } else if ("ath" in p) {
      checks.push([true, "dpop_ath_at_exchange"]);
    }
    checks.push([this.seenJti.has(String(p["jti"])), "dpop_replayed"]);
    for (const [failed, reason] of checks) if (failed) return reason;
    this.seenJti.add(String(p["jti"]));
    return null;
  }

  private after(audience: "token" | "resource"): Record<string, string> {
    return { "DPoP-Nonce": this.nonces[audience] };
  }

  private async exchange(r: Recorded): Promise<Reply> {
    const reason = await this.check(r, "token", null);
    const headers = { "Content-Type": "application/json", "Cache-Control": "no-store", ...this.after("token") };
    if (reason !== null) {
      const [error, code] = reason.startsWith("use_dpop_nonce:")
        ? ["use_dpop_nonce", reason.slice("use_dpop_nonce:".length)]
        : ["invalid_dpop_proof", reason];
      return { status: 400, headers, body: JSON.stringify({ error, error_description: `${error}: ${code}: refused.`, brutor_code: code }) };
    }
    const last = this.proofs[this.proofs.length - 1];
    const claims: Record<string, unknown> = { sub: "agent-1", exp: Math.trunc(this.clock.now) + 900, jti: `t${this.issued.length}` };
    if (this.bind && last) claims["cnf"] = { jkt: jkt(last.header["jwk"] as Record<string, unknown>) };
    const token = makeJwt(claims);
    this.issued.push(token);
    return {
      status: 200,
      headers,
      body: JSON.stringify({
        access_token: token,
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        token_type: this.tokenType,
        expires_in: 900,
      }),
    };
  }

  private async resource(r: Recorded): Promise<Reply> {
    const authorization = r.headers.authorization ?? "";
    const space = authorization.indexOf(" ");
    const scheme = space < 0 ? authorization : authorization.slice(0, space);
    const token = space < 0 ? "" : authorization.slice(space + 1);
    if (scheme !== "DPoP" || !this.issued.includes(token)) {
      return { status: 401, headers: { "WWW-Authenticate": 'DPoP algs="ES256 EdDSA", error="invalid_token"' }, body: "{}" };
    }
    const reason = await this.check(r, "resource", token);
    if (reason === null) {
      return {
        status: 200,
        headers: { "Content-Type": "application/json", ...this.after("resource") },
        body: JSON.stringify({ ok: true, path: r.path, body: r.body.toString("utf8") }),
      };
    }
    let www: string;
    let body: Record<string, string>;
    if (reason.startsWith("use_dpop_nonce:")) {
      const code = reason.slice("use_dpop_nonce:".length);
      www = WWW_NONCE(code);
      body = { code: "use_dpop_nonce", reason: code };
    } else {
      www = `DPoP algs="ES256 EdDSA", error="invalid_dpop_proof", error_description="${reason}"`;
      body = { code: "invalid_dpop_proof", reason };
    }
    return {
      status: 401,
      headers: { "Content-Type": "application/json", "WWW-Authenticate": www, ...this.after("resource") },
      body: JSON.stringify(body),
    };
  }
}

/** A projected token file holding a workload JWT valid for ten minutes. */
export async function tokenFile(dir: string, clock: Clock): Promise<string> {
  const { writeFile } = await import("node:fs/promises");
  const path = `${dir}/workload-token`;
  await writeFile(path, makeJwt({ sub: "system:serviceaccount:agents:screener", exp: Math.trunc(clock.now) + 600 }));
  return path;
}

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * DPoP (RFC 9449): the key pair, its proofs, the `htu` rule and the server nonces.
 *
 * One ES256 key pair per `WorkloadAuth`, generated with WebCrypto and held in memory only: the
 * private key is a non-extractable `CryptoKey`, it is not a member of any object a caller can read,
 * copy or serialise, and the key pair is shown by its RFC 7638 thumbprint alone.
 */

import { createHash, randomBytes, webcrypto } from "node:crypto";
import { inspect } from "node:util";

import { type Audience, freshNonce, type HeaderSource, nonceChallenge } from "./challenge.js";
import { EXCHANGE_PATH, Gateway, normaliseHtu, origin } from "./urls.js";

export const TOKEN: Audience = "token";
export const RESOURCE: Audience = "resource";

const THUMBPRINT_MEMBERS: Record<string, readonly string[]> = { EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"] };

export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

function b64url(data: Uint8Array | ArrayBuffer): string {
  return Buffer.from(data instanceof ArrayBuffer ? new Uint8Array(data) : data).toString("base64url");
}

/** A JSON string as Python's `json.dumps` writes it by default (non-ASCII escaped), for RFC 7638. */
function asciiJson(value: string): string {
  return JSON.stringify(value).replace(/[\u0080-￿]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

/** RFC 7638: the required members of the key, sorted, without white space. */
export function thumbprintInput(jwk: Readonly<Record<string, unknown>>): string {
  const members = THUMBPRINT_MEMBERS[String(jwk["kty"])];
  if (members === undefined || members.some((m) => typeof jwk[m] !== "string")) {
    throw new TypeError("no RFC 7638 thumbprint for this key: an EC or OKP public key is needed");
  }
  return "{" + members.map((m) => `${asciiJson(m)}:${asciiJson(jwk[m] as string)}`).join(",") + "}";
}

/** RFC 7638 thumbprint (SHA-256, base64url): the `jkt` a bound token names in `cnf`. */
export function thumbprint(jwk: Readonly<Record<string, unknown>>): string {
  return b64url(createHash("sha256").update(thumbprintInput(jwk), "utf8").digest());
}

/** base64url(SHA-256(ASCII of the access token)), the `ath` of a resource request's proof. */
export function ath(accessToken: string): string {
  return b64url(createHash("sha256").update(accessToken, "ascii").digest());
}

function neverSerialised(what: string): never {
  throw new TypeError(`${what} holds a private key in memory only; it is never serialised or copied`);
}

const privateKeys = new WeakMap<DpopKey, webcrypto.CryptoKey>();

/** The private key of a key pair. Not part of the package's API (tests check it is not extractable). */
export function privateKeyOf(key: DpopKey): webcrypto.CryptoKey {
  const k = privateKeys.get(key);
  if (k === undefined) throw new TypeError("not a DpopKey");
  return k;
}

export interface ProofClaims {
  iat: number;
  accessToken: string | null;
  nonce: string | null;
}

/** An ES256 (P-256) key pair, in memory only. */
export class DpopKey {
  readonly jwk: PublicJwk;
  readonly jkt: string;

  private constructor(privateKey: webcrypto.CryptoKey, jwk: PublicJwk) {
    privateKeys.set(this, privateKey);
    this.jwk = Object.freeze(jwk);
    this.jkt = thumbprint(jwk as unknown as Record<string, unknown>);
    Object.freeze(this);
  }

  static async generate(): Promise<DpopKey> {
    const pair = (await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]));
    const exported = await webcrypto.subtle.exportKey("jwk", pair.publicKey);
    if (typeof exported.x !== "string" || typeof exported.y !== "string") throw new TypeError("WebCrypto exported no EC public key");
    return new DpopKey(pair.privateKey, { kty: "EC", crv: "P-256", x: exported.x, y: exported.y });
  }

  /**
   * A compact JWS: `typ: dpop+jwt`, the public `jwk`, a new `jti`, `htm`, `htu`, `iat`, `ath` when an
   * access token is presented and `nonce` when one is held.
   */
  async proof(method: string, htu: string, claims: ProofClaims): Promise<string> {
    if (!method) throw new TypeError("a DPoP proof needs the request method");
    const header = { typ: "dpop+jwt", alg: "ES256", jwk: this.jwk };
    const payload: Record<string, unknown> = {
      jti: randomBytes(24).toString("base64url"),
      htm: method,
      htu: normaliseHtu(htu),
      iat: Math.trunc(claims.iat),
    };
    if (claims.accessToken !== null) payload["ath"] = ath(claims.accessToken);
    if (claims.nonce !== null) payload["nonce"] = claims.nonce;
    const signingInput = `${b64url(Buffer.from(JSON.stringify(header)))}.${b64url(Buffer.from(JSON.stringify(payload)))}`;
    // WebCrypto's ECDSA signature is r || s (IEEE P1363), 32 bytes each: the JWS ES256 form.
    const signature = await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKeyOf(this), Buffer.from(signingInput, "ascii"));
    return `${signingInput}.${b64url(signature)}`;
  }

  [inspect.custom](): string {
    return `DpopKey { jkt: ${inspect(this.jkt)} }`;
  }

  toJSON(): never {
    neverSerialised("DpopKey");
  }
}

/** The DPoP state of one `WorkloadAuth`: its key pair, its nonces, its `htu` rule. */
export class Prover {
  readonly publicUrl: string;
  readonly gateway: Gateway;
  #key: Promise<DpopKey> | undefined;
  #current: DpopKey | undefined;
  readonly #nonces = new Map<string, string>();

  constructor(
    publicUrl: string,
    gatewayUrl: string,
    private readonly clock: () => number,
  ) {
    this.publicUrl = normaliseHtu(publicUrl).replace(/\/$/, "");
    this.gateway = new Gateway(gatewayUrl);
  }

  // The key pair: one, made on first use; a second caller waits for the same one.

  key(): Promise<DpopKey> {
    if (this.#key === undefined) {
      const made = DpopKey.generate().then((k) => {
        if (this.#key === made) this.#current = k;
        return k;
      });
      made.catch(() => {
        if (this.#key === made) this.#key = undefined;
      });
      this.#key = made;
    }
    return this.#key;
  }

  /** Whether `key` is the key pair in use (not dropped since). */
  isCurrent(key: DpopKey): boolean {
    return this.#current === key;
  }

  get jkt(): string | undefined {
    return this.#current?.jkt;
  }

  dropKey(): void {
    this.#key = undefined;
    this.#current = undefined;
  }

  // Which request is which.

  /** `token` for the token exchange, `resource` for every other request. */
  audience(url: string): Audience {
    let path: string;
    try {
      path = this.gateway.relativePath(url);
    } catch {
      return RESOURCE; // the exchange is on the gateway; nothing else is
    }
    return path === EXCHANGE_PATH ? TOKEN : RESOURCE;
  }

  /** The public URL followed by the request path (query and fragment removed), normalised. */
  htu(url: string): string {
    return normaliseHtu(this.publicUrl + this.gateway.relativePath(url));
  }

  // Nonces, per (origin, audience).

  private slot(url: string): string {
    return `${origin(url)} ${this.audience(url)}`;
  }

  cachedNonce(url: string): string | undefined {
    return this.#nonces.get(this.slot(url));
  }

  /** Keep the answer's `DPoP-Nonce` for the request's (origin, audience), when it is a valid one. */
  remember(url: string, headers: HeaderSource): void {
    const nonce = freshNonce(headers);
    if (nonce !== undefined) this.#nonces.set(this.slot(url), nonce);
  }

  /** Remember the answer's nonce; the reason when the answer is `use_dpop_nonce`. */
  observe(url: string, status: number, headers: HeaderSource, body: Uint8Array | string | undefined): string | undefined {
    this.remember(url, headers);
    return nonceChallenge(this.audience(url), status, headers, body);
  }

  // Proofs.

  /** A proof for this request: the cached nonce of its audience unless `nonce` is given. */
  async proof(method: string, url: string, opts: { accessToken: string | null; key?: DpopKey; nonce?: string | undefined }): Promise<string> {
    const htu = this.htu(url);
    const nonce = opts.nonce ?? this.cachedNonce(url) ?? null;
    const signer = opts.key ?? (await this.key());
    return signer.proof(method, htu, { iat: this.clock(), accessToken: opts.accessToken, nonce });
  }

  [inspect.custom](): string {
    return `Prover { publicUrl: ${inspect(this.publicUrl)}, jkt: ${inspect(this.jkt)} }`;
  }

  toJSON(): never {
    neverSerialised("Prover");
  }
}

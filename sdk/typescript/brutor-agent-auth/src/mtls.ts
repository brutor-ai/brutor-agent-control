/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Mutual TLS with the X.509-SVID of the SPIFFE Workload API.
 *
 * The SVID chain, its private key and the trust bundles arrive on the Workload API's
 * `FetchX509SVID` stream and are held in memory only: Node's TLS takes PEM text, so nothing is ever
 * written to disk. Every message of the stream is a rotation: the new material is checked (the key
 * matches the leaf, the bundles load) and replaces the old one, or is refused with a warning while
 * the last good material stays in use.
 *
 * `agent()` is one long-lived `https.Agent` whose every connection is made with the current
 * material: a client that keeps it presents the new SVID and trusts the new bundle set on its next
 * connection, and an authority removed from the bundles is no longer trusted (idle pooled
 * connections are closed at each rotation). Its trust, certificate and TLS floor cannot be changed
 * by a caller's request options.
 *
 * The server is verified against `gatewayCaFile` when one is set, otherwise against every trust
 * bundle the Workload API returns (the agent's own trust domain and the federated ones), with
 * standard hostname checking. With `gatewaySpiffeId`, the server leaf's URI SAN must be exactly that
 * SPIFFE ID: the check is part of the handshake, before any byte of the request.
 */

import { createPrivateKey, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import type { Duplex } from "node:stream";
import tls, { type PeerCertificate } from "node:tls";
import { inspect } from "node:util";

import { WorkloadTokenError } from "./errors.js";
import { log } from "./log.js";
import type { X509SvidResponse } from "./spiffe/codec.js";
import { X509Stream } from "./spiffe/client.js";

// The SPIFFE ID grammar: a lower-case trust domain, then path segments of the allowed characters.
const SPIFFE_ID = /^spiffe:\/\/[a-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

export function checkSpiffeId(value: string): string {
  if (!SPIFFE_ID.test(value)) throw new TypeError(`gatewaySpiffeId must be a SPIFFE ID (spiffe://<trust domain>/<path>), not ${JSON.stringify(value)}`);
  return value;
}

/** The TLS options of the current X.509-SVID: in memory, TLS 1.3, the gateway verified. */
export interface TlsOptions {
  readonly cert: string;
  readonly key: string;
  readonly ca: readonly string[];
  readonly minVersion: "TLSv1.3";
  readonly rejectUnauthorized: true;
  readonly checkServerIdentity: (host: string, cert: PeerCertificate) => Error | undefined;
}

/** The certificates of a DER concatenation (an X.509-SVID chain or a bundle), each as DER. */
export function splitDer(data: Uint8Array): Buffer[] {
  const out: Buffer[] = [];
  const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  let i = 0;
  while (i < buf.length) {
    if (buf[i] !== 0x30 || i + 2 > buf.length) throw new WorkloadTokenError("the SPIFFE Workload API sent a certificate that is not DER");
    const first = buf[i + 1] ?? 0;
    let len = first;
    let header = 2;
    if (first & 0x80) {
      const n = first & 0x7f;
      if (n < 1 || n > 4 || i + 2 + n > buf.length) throw new WorkloadTokenError("the SPIFFE Workload API sent a certificate that is not DER");
      len = buf.readUIntBE(i + 2, n);
      header = 2 + n;
    }
    if (i + header + len > buf.length) throw new WorkloadTokenError("the SPIFFE Workload API sent a truncated certificate");
    out.push(buf.subarray(i, i + header + len));
    i += header + len;
  }
  return out;
}

function pem(der: Buffer): string {
  return new X509Certificate(der).toString().replace(/\r/g, "");
}

/** The URI SANs of a peer certificate, as Node reports them in `subjectaltname`. */
export function uriSans(cert: PeerCertificate): string[] {
  const out: string[] = [];
  for (const m of (cert.subjectaltname ?? "").matchAll(/(?:^|, )URI:("(?:[^"\\]|\\.)*"|[^,]*)/g)) {
    const raw = m[1] ?? "";
    out.push(raw.startsWith('"') ? String(JSON.parse(raw)) : raw);
  }
  return out;
}

function pemBlocks(text: string): string[] {
  return [...text.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)].map((m) => m[0]);
}

class RotatingAgent extends https.Agent {
  constructor(private readonly material: Material) {
    // No TLS session resumption: a resumed session would skip the new SVID and the new trust.
    super({ keepAlive: true, maxCachedSessions: 0 });
  }

  override createConnection(options: https.RequestOptions, callback?: (err: Error | null, stream: Duplex) => void): Duplex | null | undefined {
    const current = this.material.current();
    // The caller's options cannot weaken the connection: certificate, trust and floor are the material's.
    return super.createConnection({ ...options, ...current, ca: [...current.ca] }, callback);
  }

  dropIdle(): void {
    for (const sockets of Object.values(this.freeSockets)) for (const s of sockets ?? []) s.destroy();
  }
}

/** The SVID and trust of one `WorkloadAuth`, from the Workload API, kept current. */
export class Material {
  #stream: X509Stream | undefined;
  #started: Promise<void> | undefined;
  #options: TlsOptions | undefined;
  #agent: RotatingAgent | undefined;
  #closed = false;
  #spiffeIdShown: string | undefined;

  constructor(
    private readonly socketPath: string,
    private readonly timeoutMs: number,
    private readonly caFile: string | undefined,
    private readonly spiffeId: string | undefined,
  ) {}

  /** The current material, starting the stream on first use. */
  async options(): Promise<TlsOptions> {
    await this.start();
    return this.current();
  }

  async agent(): Promise<https.Agent> {
    await this.start();
    this.current();
    this.#agent ??= new RotatingAgent(this);
    return this.#agent;
  }

  current(): TlsOptions {
    if (this.#closed || this.#options === undefined) throw new WorkloadTokenError("this WorkloadAuth is closed: its mTLS material was dropped");
    return this.#options;
  }

  private start(): Promise<void> {
    if (this.#closed) return Promise.reject(new WorkloadTokenError("this WorkloadAuth is closed: its mTLS material was dropped"));
    this.#started ??= (async () => {
      const stream = new X509Stream(this.socketPath, this.timeoutMs, (update) => { this.onUpdate(update); });
      this.#stream = stream;
      const first = await stream.first();
      try {
        this.apply(first);
      } catch (e) {
        stream.close();
        throw e;
      }
    })().catch((e: unknown) => {
      this.#started = undefined;
      throw e;
    });
    return this.#started;
  }

  private onUpdate(update: X509SvidResponse): void {
    if (this.#closed) return;
    try {
      this.apply(update);
    } catch (e) {
      const why = e instanceof WorkloadTokenError ? e.message : e instanceof Error ? e.name : "Error";
      log.warn(`brutor-auth: an X.509-SVID or trust bundle update was not applied (${why}); the last good material stays in use`);
    }
  }

  /** Check a message's material and make it current; the last good material stays until it passes. */
  private apply(update: X509SvidResponse): void {
    const svid = update.svids[0];
    if (svid === undefined) throw new WorkloadTokenError("the SPIFFE Workload API gave no X.509-SVID");
    const chainDer = splitDer(svid.x509Svid);
    const leafDer = chainDer[0];
    if (leafDer === undefined) throw new WorkloadTokenError("the SPIFFE Workload API gave an X.509-SVID without a certificate");
    let cert: string;
    let key: string;
    try {
      cert = chainDer.map(pem).join("");
      const keyObject = createPrivateKey({ key: Buffer.from(svid.x509SvidKey), format: "der", type: "pkcs8" });
      if (!new X509Certificate(leafDer).checkPrivateKey(keyObject)) throw new WorkloadTokenError("the X.509-SVID's private key does not match its certificate");
      key = keyObject.export({ format: "pem", type: "pkcs8" }).toString();
    } catch (e) {
      if (e instanceof WorkloadTokenError) throw e;
      throw new WorkloadTokenError(`the SPIFFE Workload API gave an X.509-SVID that does not load (${e instanceof Error ? e.name : "Error"})`);
    }
    const ca = this.caFile !== undefined ? this.caFromFile(this.caFile) : this.caFromBundles(update, svid.bundle);
    const previous = this.#options;
    if (previous?.cert === cert && previous.ca.join("") === ca.join("")) return;
    try {
      tls.createSecureContext({ cert, key, ca, minVersion: "TLSv1.3" });
    } catch (e) {
      throw new WorkloadTokenError(`the mTLS material does not load (${e instanceof Error ? e.name : "Error"})`);
    }
    const expected = this.spiffeId;
    this.#options = Object.freeze({
      cert,
      key,
      ca: Object.freeze(ca),
      minVersion: "TLSv1.3",
      rejectUnauthorized: true,
      checkServerIdentity: (host: string, peer: PeerCertificate): Error | undefined => {
        const standard = tls.checkServerIdentity(host, peer);
        if (standard !== undefined || expected === undefined) return standard;
        const found = uriSans(peer);
        if (found.length === 1 && found[0] === expected) return undefined;
        const names = found.length ? found.join(", ") : "no SPIFFE ID";
        return Object.assign(new Error(`the gateway's certificate names ${names}, not the expected SPIFFE ID ${expected}`), { code: "ERR_BRUTOR_SPIFFE_ID_MISMATCH" });
      },
    } as const);
    const identity = svid.spiffeId;
    this.#spiffeIdShown = identity;
    this.#agent?.dropIdle();
    log.debug(`brutor-auth: mTLS material loaded for ${identity}`);
  }

  private caFromFile(file: string): string[] {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (e) {
      const code = (e as { code?: unknown }).code;
      throw new WorkloadTokenError(`the gateway CA file cannot be read (${typeof code === "string" ? code : "Error"})`);
    }
    const blocks = pemBlocks(text);
    try {
      for (const b of blocks) new X509Certificate(b);
    } catch {
      throw new WorkloadTokenError("the gateway CA file holds a certificate that does not load");
    }
    if (blocks.length === 0) throw new WorkloadTokenError("the gateway CA file holds no certificate");
    return blocks.map((b) => b + "\n");
  }

  private caFromBundles(update: X509SvidResponse, own: Uint8Array): string[] {
    const authorities = new Map<string, Buffer>();
    for (const bundle of [own, ...update.federatedBundles.values()]) {
      for (const der of splitDer(bundle)) authorities.set(der.toString("hex"), der);
    }
    if (authorities.size === 0) throw new WorkloadTokenError("the SPIFFE Workload API returned no trust bundle to verify the gateway");
    return [...authorities.keys()].sort().map((hex) => pem(authorities.get(hex) ?? Buffer.alloc(0)));
  }

  close(): void {
    this.#closed = true;
    this.#stream?.close();
    this.#stream = undefined;
    this.#options = undefined;
    this.#agent?.destroy();
    this.#agent = undefined;
  }

  [inspect.custom](): string {
    return `Material { spiffeId: ${inspect(this.#spiffeIdShown)}, closed: ${this.#closed} }`;
  }

  toJSON(): never {
    throw new TypeError("the mTLS material holds a private key in memory only; it is never serialised or copied");
  }
}

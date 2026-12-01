/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The few SPIFFE Workload API messages the helper exchanges, in the protobuf wire format, with the
 * field numbers of the SPIFFE `workload.proto` (vendored under `proto/`, Apache-2.0). A small,
 * strict codec instead of a protobuf runtime: the requests are written, the answers are read, every
 * unknown field is skipped and a malformed message is refused.
 */

export const FIELDS = {
  X509SVIDResponse: { svids: 1, crl: 2, federated_bundles: 3 },
  X509SVID: { spiffe_id: 1, x509_svid: 2, x509_svid_key: 3, bundle: 4, hint: 5 },
  JWTSVIDRequest: { audience: 1, spiffe_id: 2 },
  JWTSVIDResponse: { svids: 1 },
  JWTSVID: { spiffe_id: 1, svid: 2, hint: 3 },
} as const;

export interface X509Svid {
  spiffeId: string;
  x509Svid: Uint8Array;
  x509SvidKey: Uint8Array;
  bundle: Uint8Array;
  hint: string;
}

export interface X509SvidResponse {
  svids: X509Svid[];
  federatedBundles: Map<string, Uint8Array>;
}

export interface JwtSvid {
  spiffeId: string;
  svid: string;
  hint: string;
}

export class MalformedMessage extends Error {
  constructor(what: string) {
    super(`a malformed Workload API message (${what})`);
    this.name = "MalformedMessage";
  }
}

const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();

/** Each field of a message: [number, wire type, value] (the value's bytes for length-delimited fields). */
function* fields(buf: Uint8Array): Generator<[number, number, Uint8Array]> {
  let i = 0;
  const varint = (): number => {
    let result = 0;
    let mul = 1;
    for (let n = 0; n < 10; n++) {
      const b = buf[i++];
      if (b === undefined) throw new MalformedMessage("truncated varint");
      result += (b & 0x7f) * mul;
      if ((b & 0x80) === 0) {
        if (!Number.isSafeInteger(result)) throw new MalformedMessage("varint out of range");
        return result;
      }
      mul *= 128;
    }
    throw new MalformedMessage("varint too long");
  };
  while (i < buf.length) {
    const key = varint();
    const num = Math.floor(key / 8);
    const wire = key % 8;
    if (num === 0) throw new MalformedMessage("field number 0");
    let value: Uint8Array;
    switch (wire) {
      case 0:
        varint();
        value = new Uint8Array(0);
        break;
      case 1:
        if (i + 8 > buf.length) throw new MalformedMessage("truncated fixed64");
        value = buf.subarray(i, i + 8);
        i += 8;
        break;
      case 2: {
        const len = varint();
        if (i + len > buf.length) throw new MalformedMessage("length past the end");
        value = buf.subarray(i, i + len);
        i += len;
        break;
      }
      case 5:
        if (i + 4 > buf.length) throw new MalformedMessage("truncated fixed32");
        value = buf.subarray(i, i + 4);
        i += 4;
        break;
      default:
        throw new MalformedMessage(`unsupported wire type ${wire}`);
    }
    yield [num, wire, value];
  }
}

function text(value: Uint8Array): string {
  try {
    return decoder.decode(value);
  } catch {
    throw new MalformedMessage("a string that is not UTF-8");
  }
}

/** The bytes of a length-delimited field; any other wire type for it is malformed. */
function ld(wire: number, value: Uint8Array, what: string): Uint8Array {
  if (wire !== 2) throw new MalformedMessage(`${what} has the wrong wire type`);
  return value;
}

function decodeX509Svid(buf: Uint8Array): X509Svid {
  const empty: Uint8Array = new Uint8Array(0);
  const out: X509Svid = { spiffeId: "", x509Svid: empty, x509SvidKey: empty, bundle: empty, hint: "" };
  const f = FIELDS.X509SVID;
  for (const [num, wire, value] of fields(buf)) {
    if (num === f.spiffe_id) out.spiffeId = text(ld(wire, value, "spiffe_id"));
    else if (num === f.x509_svid) out.x509Svid = ld(wire, value, "x509_svid");
    else if (num === f.x509_svid_key) out.x509SvidKey = ld(wire, value, "x509_svid_key");
    else if (num === f.bundle) out.bundle = ld(wire, value, "bundle");
    else if (num === f.hint) out.hint = text(ld(wire, value, "hint"));
  }
  return out;
}

export function decodeX509SvidResponse(buf: Uint8Array): X509SvidResponse {
  const out: X509SvidResponse = { svids: [], federatedBundles: new Map() };
  const f = FIELDS.X509SVIDResponse;
  for (const [num, wire, value] of fields(buf)) {
    if (num === f.svids) {
      out.svids.push(decodeX509Svid(ld(wire, value, "svids")));
    } else if (num === f.federated_bundles) {
      // A map entry: key = 1 (string), value = 2 (bytes).
      let key = "";
      let bundle: Uint8Array = new Uint8Array(0);
      for (const [n, w, v] of fields(ld(wire, value, "federated_bundles"))) {
        if (n === 1) key = text(ld(w, v, "map key"));
        else if (n === 2) bundle = ld(w, v, "map value");
      }
      out.federatedBundles.set(key, bundle);
    }
  }
  return out;
}

export function decodeJwtSvidResponse(buf: Uint8Array): { svids: JwtSvid[] } {
  const svids: JwtSvid[] = [];
  for (const [num, wire, value] of fields(buf)) {
    if (num !== FIELDS.JWTSVIDResponse.svids) continue;
    const svid: JwtSvid = { spiffeId: "", svid: "", hint: "" };
    for (const [n, w, v] of fields(ld(wire, value, "svids"))) {
      if (n === FIELDS.JWTSVID.spiffe_id) svid.spiffeId = text(ld(w, v, "spiffe_id"));
      else if (n === FIELDS.JWTSVID.svid) svid.svid = text(ld(w, v, "svid"));
      else if (n === FIELDS.JWTSVID.hint) svid.hint = text(ld(w, v, "hint"));
    }
    svids.push(svid);
  }
  return { svids };
}

function varintBytes(n: number): number[] {
  const out: number[] = [];
  let v = n;
  while (v > 0x7f) {
    out.push((v % 128) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return out;
}

function stringField(num: number, value: string): Uint8Array {
  const data = encoder.encode(value);
  return Uint8Array.from([...varintBytes(num * 8 + 2), ...varintBytes(data.length), ...data]);
}

/** JWTSVIDRequest { audience } (no spiffe_id: the workload's default identity). */
export function encodeJwtSvidRequest(audience: readonly string[]): Uint8Array {
  const parts = audience.map((a) => stringField(FIELDS.JWTSVIDRequest.audience, a));
  return new Uint8Array(Buffer.concat(parts));
}

/** X509SVIDRequest {} has no fields. */
export const X509_SVID_REQUEST = new Uint8Array(0);

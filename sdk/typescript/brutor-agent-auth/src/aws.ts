/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * AWS: a SigV4-signed `sts:GetCallerIdentity` request the gateway sends to STS on the agent's
 * behalf. The request is signed with the AWS SDK's default Node credential chain and never sent by
 * the helper. The issuer's server id travels in `X-Brutor-Server-Id`, inside the signature, so a
 * request signed for one Brutor issuer cannot be replayed at another. Needs the optional peers
 * `@aws-sdk/credential-providers` and `@smithy/signature-v4`.
 */

import { createHash, createHmac } from "node:crypto";

import { now } from "./clock.js";
import { WorkloadTokenError } from "./errors.js";
import { loadPeer } from "./peers.js";

export const BODY = "Action=GetCallerIdentity&Version=2011-06-15";
export const CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8";
export const GLOBAL_SIGNING_REGION = "us-east-1";
const HEADER_ORDER = ["Content-Type", "Host", "X-Brutor-Server-Id", "X-Amz-Date", "X-Amz-Security-Token", "Authorization"] as const;

// AWS's FIPS STS endpoints: the commercial partition's US regions (`sts-fips.<region>.amazonaws.com`)
// and GovCloud, whose regional STS endpoints are its FIPS endpoints. Elsewhere, and without a
// region, there is none.
const COMMERCIAL_US = /^us-(east|west)-[0-9]+$/;
const GOVCLOUD = /^us-gov-(east|west)-[0-9]+$/;

export interface SignedRequest {
  method: "POST";
  url: string;
  headers: Record<string, string>;
  body: string;
}

/**
 * The STS endpoint of `region`'s partition: China's regions are under `amazonaws.com.cn`, every other
 * region (GovCloud included) under `amazonaws.com`; no region is the global endpoint. With `fips`,
 * the region's FIPS endpoint, refused where AWS has none.
 */
export function stsHost(region: string | undefined, fips: boolean): string {
  if (fips) {
    if (!region) throw new WorkloadTokenError("BRUTOR_AWS_STS_FIPS_ENABLED needs AWS_REGION: the global STS endpoint has no FIPS endpoint");
    if (COMMERCIAL_US.test(region)) return `sts-fips.${region}.amazonaws.com`;
    if (GOVCLOUD.test(region)) return `sts.${region}.amazonaws.com`;
    throw new WorkloadTokenError(
      `BRUTOR_AWS_STS_FIPS_ENABLED: AWS has no FIPS STS endpoint in ${region} (only in the US regions of the commercial partition and in GovCloud)`,
    );
  }
  if (!region) return "sts.amazonaws.com";
  return `sts.${region}.${region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com"}`;
}

function bytes(data: string | ArrayBuffer | ArrayBufferView): Buffer {
  if (typeof data === "string") return Buffer.from(data, "utf8");
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

/** SHA-256 and HMAC-SHA256 for the signer, from node:crypto (the signer's `Checksum` interface). */
class Sha256 {
  private readonly h: ReturnType<typeof createHash> | ReturnType<typeof createHmac>;
  constructor(secret?: string | ArrayBuffer | ArrayBufferView) {
    this.h = secret === undefined ? createHash("sha256") : createHmac("sha256", bytes(secret));
  }
  update(data: string | ArrayBuffer | ArrayBufferView): void {
    this.h.update(bytes(data));
  }
  digest(): Promise<Uint8Array> {
    return Promise.resolve(new Uint8Array(this.h.digest()));
  }
  reset(): void {
    throw new TypeError("not reused");
  }
}

/** The signed request as `{method, url, headers, body}`, signed at the helper's clock. */
export async function signedGetCallerIdentity(opts: { serverId: string; region: string | undefined; fips: boolean }): Promise<SignedRequest> {
  const install = "@aws-sdk/credential-providers @smithy/signature-v4";
  const { SignatureV4 } = await loadPeer(() => import("@smithy/signature-v4"), "the aws source needs the AWS SDK", install);
  const { fromNodeProviderChain } = await loadPeer(() => import("@aws-sdk/credential-providers"), "the aws source needs the AWS SDK", install);
  let credentials: { accessKeyId: string; secretAccessKey: string; sessionToken?: string | undefined } | undefined;
  try {
    credentials = await fromNodeProviderChain()();
  } catch (e) {
    const name = e instanceof Error ? e.name : "Error";
    if (name === "CredentialsProviderError") throw new WorkloadTokenError("no AWS credentials found in the AWS SDK's default credential chain");
    throw new WorkloadTokenError(`AWS credentials could not be loaded (${name})`);
  }
  if (!credentials.accessKeyId || !credentials.secretAccessKey) {
    throw new WorkloadTokenError("no AWS credentials found in the AWS SDK's default credential chain");
  }
  const host = stsHost(opts.region, opts.fips);
  const signer = new SignatureV4({
    service: "sts",
    region: opts.region ?? GLOBAL_SIGNING_REGION,
    sha256: Sha256,
    credentials: {
      accessKeyId: credentials.accessKeyId,
      secretAccessKey: credentials.secretAccessKey,
      ...(credentials.sessionToken ? { sessionToken: credentials.sessionToken } : {}),
    },
    // The gateway's STS request has no x-amz-content-sha256: nothing but these headers is signed.
    applyChecksum: false,
  });
  const signed = await signer.sign(
    {
      method: "POST",
      protocol: "https:",
      hostname: host,
      path: "/",
      query: {},
      headers: { "Content-Type": CONTENT_TYPE, Host: host, "X-Brutor-Server-Id": opts.serverId },
      body: BODY,
    },
    { signingDate: new Date(Math.trunc(now()) * 1000) },
  );
  const byName = new Map(Object.entries(signed.headers).map(([k, v]) => [k.toLowerCase(), v]));
  const headers: Record<string, string> = {};
  for (const name of HEADER_ORDER) {
    const value = byName.get(name.toLowerCase());
    if (value !== undefined) headers[name] = value;
  }
  return { method: "POST", url: `https://${host}/`, headers, body: BODY };
}

/** base64url, without padding, of the request as compact UTF-8 JSON. */
export function encodeSubjectToken(request: SignedRequest): string {
  return Buffer.from(JSON.stringify(request), "utf8").toString("base64url");
}

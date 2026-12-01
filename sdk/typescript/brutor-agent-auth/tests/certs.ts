/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Test certificates, minted with the openssl command line in a temporary directory: trust domain
 * authorities, X.509-SVIDs (a URI SAN, EC P-256 keys) and a gateway server certificate. Nothing
 * here is a real credential.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface Authority {
  name: string;
  certPem: string;
  der: Buffer;
  keyPath: string;
  certPath: string;
}

export interface Leaf {
  certPem: string;
  keyPem: string;
  der: Buffer;
  /** PKCS#8 DER, as the Workload API sends it. */
  keyDer: Buffer;
  serial: string;
}

const dir = mkdtempSync(join(tmpdir(), "brutor-certs-"));
let counter = 0;

function openssl(args: string[]): void {
  execFileSync("openssl", args, { stdio: ["ignore", "ignore", "pipe"] });
}

function toDer(certPath: string): Buffer {
  return execFileSync("openssl", ["x509", "-in", certPath, "-outform", "DER"]);
}

export function authority(name: string): Authority {
  const keyPath = join(dir, `${name}.key`);
  const certPath = join(dir, `${name}.pem`);
  const ext = join(dir, `${name}.ext`);
  writeFileSync(
    ext,
    [
      "[req]",
      "distinguished_name=dn",
      "x509_extensions=v3",
      "prompt=no",
      "[dn]",
      `CN=${name}`,
      "[v3]",
      "basicConstraints=critical,CA:TRUE",
      "keyUsage=critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier=hash",
      `subjectAltName=URI:spiffe://${name}`,
    ].join("\n"),
  );
  openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "2", "-config", ext]);
  return { name, certPem: readFileSync(certPath, "utf8"), der: toDer(certPath), keyPath, certPath };
}

export function leaf(ca: Authority, opts: { uris?: string[]; dns?: string[]; ips?: string[]; server?: boolean }): Leaf {
  counter += 1;
  const base = join(dir, `leaf-${counter}`);
  const sans = [...(opts.uris ?? []).map((u) => `URI:${u}`), ...(opts.dns ?? []).map((d) => `DNS:${d}`), ...(opts.ips ?? []).map((i) => `IP:${i}`)];
  writeFileSync(
    `${base}.ext`,
    [
      "basicConstraints=critical,CA:FALSE",
      "keyUsage=critical,digitalSignature",
      `extendedKeyUsage=${opts.server ? "serverAuth,clientAuth" : "clientAuth,serverAuth"}`,
      ...(sans.length ? [`subjectAltName=${sans.join(",")}`] : []),
    ].join("\n"),
  );
  openssl(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `${base}.key`, "-out", `${base}.csr`, "-subj", `/CN=leaf-${counter}`]);
  openssl(["x509", "-req", "-in", `${base}.csr`, "-CA", ca.certPath, "-CAkey", ca.keyPath, "-set_serial", String(1000 + counter), "-out", `${base}.pem`, "-days", "1", "-extfile", `${base}.ext`]);
  const keyDer = execFileSync("openssl", ["pkcs8", "-topk8", "-nocrypt", "-in", `${base}.key`, "-outform", "DER"]);
  return {
    certPem: readFileSync(`${base}.pem`, "utf8"),
    keyPem: readFileSync(`${base}.key`, "utf8"),
    der: toDer(`${base}.pem`),
    keyDer,
    serial: (1000 + counter).toString(16).toUpperCase(),
  };
}

export function pemFile(name: string, pem: string): string {
  const path = join(dir, name);
  writeFileSync(path, pem);
  return path;
}

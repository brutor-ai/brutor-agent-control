/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The licences of everything a user installs with the package: its dependencies (none) and the
// optional peers each source needs, with every package they pull in, as package-lock.json resolves
// them. Every package must be Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause or ISC; an SPDX
// expression passes when one OR branch passes and every AND term does. A package under another
// permissive licence passes only when EXCEPTIONS names it with the exact licence it declares, so a
// change of licence fails here. The package itself must be Apache-2.0. Exits 1 on any failure.

import { readFileSync } from "node:fs";

const ALLOWED = new Set(["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"]);
// name -> the licence it declares, accepted after review.
const EXCEPTIONS = {
  tslib: "0BSD", // Microsoft's TypeScript runtime helpers: the zero-clause BSD licence, no conditions at all
};

const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const packages = lock.packages;

function passes(expression) {
  const text = expression.replace(/^\(|\)$/g, "").trim();
  return text.split(/\s+OR\s+/).some((branch) => branch.replace(/[()]/g, "").split(/\s+AND\s+/).every((term) => ALLOWED.has(term.trim())));
}

/** The lock entry a package `name` required from `from` resolves to (Node's lookup, nearest first). */
function resolve(from, name) {
  let dir = from;
  for (;;) {
    const candidate = `${dir ? dir + "/" : ""}node_modules/${name}`;
    if (packages[candidate]) return candidate;
    if (!dir) return undefined;
    const cut = dir.lastIndexOf("/node_modules/");
    dir = cut < 0 ? "" : dir.slice(0, cut);
  }
}

const problems = [];
if (manifest.license !== "Apache-2.0") problems.push(`${manifest.name}: ${manifest.license}, not Apache-2.0`);
if (Object.keys(manifest.dependencies ?? {}).length) problems.push(`${manifest.name}: has runtime dependencies; the helper has none`);

const seen = new Map();
const queue = Object.keys(manifest.peerDependencies ?? {}).map((name) => [resolve("", name), name]);
while (queue.length) {
  const [path, name] = queue.shift();
  if (path === undefined) {
    problems.push(`${name}: not in package-lock.json`);
    continue;
  }
  if (seen.has(path)) continue;
  const entry = packages[path];
  seen.set(path, entry);
  for (const dep of Object.keys({ ...(entry.dependencies ?? {}), ...(entry.optionalDependencies ?? {}) })) queue.push([resolve(path, dep), dep]);
}

for (const [path, entry] of [...seen].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
  const licence = typeof entry.license === "string" ? entry.license : undefined;
  if (licence === undefined) problems.push(`${name}@${entry.version}: declares no licence`);
  else if (!passes(licence) && EXCEPTIONS[name] !== licence) problems.push(`${name}@${entry.version}: ${licence}`);
}

if (problems.length) {
  process.stderr.write(problems.join("\n") + "\n");
  process.exit(1);
}
process.stdout.write(`${seen.size} packages of the optional peers: every licence is allowed\n`);

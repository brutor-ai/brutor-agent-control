/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// What the npm tarball holds: the built module and its declarations, LICENSE, NOTICE, README.md and
// package.json, and nothing else (no source map, no test, no fixture). Run after `npm run build`.

import { execFileSync } from "node:child_process";

const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const [report] = JSON.parse(execFileSync(npm, ["pack", "--dry-run", "--json", "--ignore-scripts"], { encoding: "utf8" }));
const files = report.files.map((f) => f.path).sort();
const fixed = new Set(["LICENSE", "NOTICE", "README.md", "package.json"]);
const problems = [];
for (const file of files) {
  if (fixed.has(file)) continue;
  if (!/^dist\/[A-Za-z0-9/_-]+\.(js|d\.ts)$/.test(file)) problems.push(`${file}: not part of the package`);
}
for (const required of [...fixed, "dist/index.js", "dist/index.d.ts"]) {
  if (!files.includes(required)) problems.push(`${required}: missing`);
}
if (problems.length) {
  process.stderr.write(problems.join("\n") + "\n");
  process.exit(1);
}
process.stdout.write(`${report.filename}: ${files.length} files, ${report.size} bytes packed\n${files.join("\n")}\n`);

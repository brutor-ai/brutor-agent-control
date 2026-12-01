/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Writes env_registry.json from the helper's registry (src/env.ts, as built in dist/), or with
// --check fails when the committed file differs. Run `npm run build` first.

import { readFileSync, writeFileSync } from "node:fs";

const { registryJson } = await import(new URL("../dist/env.js", import.meta.url).href);
const path = new URL("../env_registry.json", import.meta.url);
const expected = registryJson();
if (process.argv.includes("--check")) {
  if (readFileSync(path, "utf8") !== expected) {
    process.stderr.write("env_registry.json is not the registry: run node scripts/env-registry.mjs\n");
    process.exit(1);
  }
} else {
  writeFileSync(path, expected);
}

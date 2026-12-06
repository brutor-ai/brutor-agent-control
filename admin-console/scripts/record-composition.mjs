/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Record the console's composition: `node scripts/record-composition.mjs community|enterprise`
// (`npm run record:composition`, `npm run enterprise:record:composition`).
//
// Runs the composition tests of one package (scripts/composition-records.mjs)
// alone, with the recording switch on, so that they write that package's
// records instead of failing on a difference. Every other test, snapshot and
// record is left alone. It then says which records it rewrote: review that
// diff and commit it with the change that caused it. A test that still fails
// while recording (a record of the other package that no longer agrees, say)
// fails the command.

import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

import { COMPOSITION_RECORDS, RECORD_SWITCH } from './composition-records.mjs';
import { REPO_ROOT, toolEnvironmentWith } from './tool-env.mjs';

/** @param {string} file */
const contents = (file) => (existsSync(resolve(REPO_ROOT, file)) ? readFileSync(resolve(REPO_ROOT, file), 'utf8') : null);

function main() {
  const edition = process.argv[2];
  if (edition !== 'community' && edition !== 'enterprise') {
    console.error('usage: node scripts/record-composition.mjs community|enterprise');
    return 2;
  }
  const set = COMPOSITION_RECORDS[edition];
  const packageDir = resolve(REPO_ROOT, set.packageDir);
  if (!existsSync(join(packageDir, 'package.json'))) {
    console.error(`record-composition: the ${edition} package is not in this tree (${set.packageDir})`);
    return 2;
  }

  const before = new Map(set.records.map((file) => [file, contents(file)]));
  const vitest = join(dirname(createRequire(join(packageDir, 'package.json')).resolve('vitest/package.json')), 'vitest.mjs');
  // Each package's vitest root is the console's root, so the test files are named from there.
  const run = spawnSync(process.execPath, [vitest, 'run', ...set.tests], {
    cwd: packageDir,
    stdio: 'inherit',
    env: toolEnvironmentWith([RECORD_SWITCH]),
  });

  console.log(`\nComposition records of the ${edition} package:`);
  for (const file of set.records) {
    const was = before.get(file);
    const now = contents(file);
    const state = now === null ? 'missing' : was === null ? 'written (new)' : was === now ? 'unchanged' : 'rewritten';
    console.log(`  ${state.padEnd(13)} ${file}`);
  }
  if (run.error) {
    console.error(`record-composition: vitest did not run: ${run.error.message}`);
    return 1;
  }
  if (run.status !== 0) {
    console.error('record-composition: the composition tests failed while recording; fix what they report before committing any record.');
    return run.status ?? 1;
  }
  console.log('Review the diff (git diff -- the files above) and commit it with the change that caused it.');
  return 0;
}

process.exitCode = main();

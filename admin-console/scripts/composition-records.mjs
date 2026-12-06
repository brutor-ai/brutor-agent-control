/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The composition records of the console, and the tests that hold the console to them.
//
// A record is the console's composition written down as JSON: the navigation
// tree, the screens and what each claims, the screen that answers every tab
// id, the slot items in order, and the API client's modules and methods. The
// tests compare what the console composes with the record and fail on any
// difference; they never write a record unless asked to.
//
// Each package records its own files: `npm run record:composition` the
// Community records, `npm run enterprise:record:composition` the Enterprise
// ones (scripts/record-composition.mjs). Those commands run the tests below
// alone, with the build-tool switch RECORD_SWITCH turned on; in that mode a
// test writes the records its package owns and still compares every other
// record it reads. No other file is ever written: a write to a path that is
// not listed here is refused.
//
// Paths are from the console's root (the directory that holds src/ and enterprise/).

/** The build-tool switch of the registry (src/envRegistry.json) that turns recording on. */
export const RECORD_SWITCH = 'BRUTOR_UPDATE_COMPOSITION_RECORDS';

/**
 * What one package records.
 * @typedef {object} RecordSet
 * @property {string} command The npm command, from the console's root, that records this package's files.
 * @property {string} packageDir The package's directory, from the console's root ('.' for the Community package).
 * @property {readonly string[]} tests The test files that read the records: they compare the console with them (and, recording, write the package's own), or check what the records say.
 * @property {readonly string[]} records The record files this package writes.
 */

/** @type {Readonly<Record<'community' | 'enterprise', RecordSet>>} */
export const COMPOSITION_RECORDS = Object.freeze({
  community: Object.freeze({
    command: 'npm run record:composition',
    packageDir: '.',
    tests: Object.freeze([
      'src/app/__tests__/composition.community.test.tsx',
      'src/app/__tests__/composition.recorded.test.tsx',
    ]),
    records: Object.freeze([
      'src/app/__tests__/recorded/composition.community.json',
      'src/app/__tests__/recorded/apiClient.community.json',
    ]),
  }),
  enterprise: Object.freeze({
    command: 'npm run enterprise:record:composition',
    packageDir: 'enterprise',
    tests: Object.freeze([
      'enterprise/src/host/app/__tests__/composition.recorded.test.tsx',
      'enterprise/src/host/app/__tests__/composition.community.test.tsx',
    ]),
    records: Object.freeze([
      'enterprise/src/host/app/__tests__/recorded/composition.shipped.json',
      'enterprise/src/host/app/__tests__/recorded/apiClient.shipped.json',
    ]),
  }),
});

/**
 * The package that records `file` (a path from the console's root), or undefined for a file that is no composition record.
 * @param {string} file
 * @returns {'community' | 'enterprise' | undefined}
 */
export function recordOwner(file) {
  for (const [edition, set] of /** @type {Array<['community' | 'enterprise', RecordSet]>} */ (Object.entries(COMPOSITION_RECORDS))) {
    if (set.records.includes(file)) return edition;
  }
  return undefined;
}

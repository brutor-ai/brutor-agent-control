/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Where a sibling component is: the one place a test or a script of the
// console looks for the Control Plane or the gateway core.
//
// The console is `admin-console/` of its repository, and each sibling is the
// directory of its own name beside it: `../control-plane`, `../core-gateway`.
// Where that is not a directory (a tree that holds the console alone), a test
// that reads the sibling is skipped, and a script that needs it refuses; both
// say where it was looked for (`missingSibling`). Where the run says every
// sibling is there (`BRUTOR_TEST_SIBLINGS=required`, the private repository's
// CI), the test fails instead (`skipped`), so no guard reads nothing and passes.
//
// A variable that names another place for what is read (the Control Plane's
// documents: BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR) is used alone where it is
// set; the caller reads it, and looks here only where it is not.

import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

import { REPO_ROOT, toolEnv } from './tool-env.mjs';

/**
 * Each sibling: what it is called in a message, and its directory beside the console.
 * @type {Readonly<Record<'control-plane' | 'core-gateway', Readonly<{ label: string, directory: string }>>>}
 */
export const SIBLINGS = Object.freeze({
  'control-plane': Object.freeze({ label: 'the Control Plane', directory: 'control-plane' }),
  'core-gateway': Object.freeze({ label: 'the gateway core', directory: 'core-gateway' }),
});

/** @typedef {keyof typeof SIBLINGS} SiblingName */

/**
 * @param {string} name
 * @returns {(typeof SIBLINGS)[SiblingName]}
 */
function sibling(name) {
  if (!Object.hasOwn(SIBLINGS, name)) throw new Error(`No sibling is called ${JSON.stringify(name)}: one of ${Object.keys(SIBLINGS).join(', ')}.`);
  return SIBLINGS[/** @type {SiblingName} */ (name)];
}

/** @param {string} path */
const isDirectory = (path) => {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
};

/**
 * Where the sibling `name` is beside `consoleRoot` (this console by default):
 * `place`, where it is looked for, and `root`, that place where it is a
 * directory, or null.
 * @param {SiblingName} name
 * @param {string} [consoleRoot]
 * @returns {{ root: string | null, place: string }}
 */
export function siblingRepository(name, consoleRoot = REPO_ROOT) {
  const place = resolve(consoleRoot, '..', sibling(name).directory);
  return { root: isDirectory(place) ? place : null, place };
}

/**
 * Where the sibling `name` is looked for, from the console: `../control-plane`.
 * @param {SiblingName} name
 * @returns {string}
 */
export function siblingPlace(name) {
  return `../${sibling(name).directory}`;
}

/**
 * What a skipped test or a refusing script says where the sibling `name` is not there.
 * @param {SiblingName} name
 * @returns {string}
 */
export function missingSibling(name) {
  return `${sibling(name).label} is not beside the console: it was looked for at ${siblingPlace(name)}`;
}

/**
 * For a test that reads the sibling `name`: its root, or null after a
 * `SKIPPED:` line on stderr that names the test and the place.
 * @param {SiblingName} name
 * @param {string} test What is skipped without it.
 * @returns {string | null}
 */
export function siblingForTest(name, test) {
  const { root } = siblingRepository(name);
  if (root === null) skipped(test, missingSibling(name));
  return root;
}

/**
 * Whether the run says every sibling is there: `BRUTOR_TEST_SIBLINGS=required`.
 * Unset or `optional`, an absent sibling skips the test; any other value is an error.
 * @param {Record<string, string | undefined>} [environment] The build tools' environment by default.
 * @returns {boolean}
 */
export function siblingsRequired(environment) {
  const given = environment === undefined ? toolEnv('BRUTOR_TEST_SIBLINGS') : toolEnv('BRUTOR_TEST_SIBLINGS', environment);
  const value = (given ?? '').trim();
  if (!['', 'optional', 'required'].includes(value)) throw new Error(`BRUTOR_TEST_SIBLINGS=${value} is neither optional nor required`);
  return value === 'required';
}

/**
 * Record that `test` is skipped, and why: a line on stderr that starts with `SKIPPED:`.
 * Where every sibling is required it throws instead: the test file that asked does not load, and fails.
 * @param {string} test
 * @param {string} why
 * @param {Record<string, string | undefined>} [environment]
 */
export function skipped(test, why, environment) {
  if (siblingsRequired(environment)) {
    throw new Error(`${test}: ${why} (BRUTOR_TEST_SIBLINGS=required: everything a test reads must be there)`);
  }
  console.warn(`SKIPPED: ${test}: ${why}`);
}

/**
 * For a test that reads what a build wrote (`dist/`): whether `file` is there. Not there, the test
 * is skipped after a `SKIPPED:` line, or, where the run says every input is there
 * (`BRUTOR_TEST_SIBLINGS=required`: the CI builds before it tests), `skipped` throws.
 * @param {string} file
 * @param {string} test What is skipped without it.
 * @param {Record<string, string | undefined>} [environment]
 * @returns {boolean}
 */
export function builtForTest(file, test, environment) {
  if (existsSync(file)) return true;
  skipped(test, `there is no build: ${file} does not exist (npm run build)`, environment);
  return false;
}

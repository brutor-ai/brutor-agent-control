#!/usr/bin/env node
/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Writes scripts/control-plane-permissions.json: the values of every
// administrator permission the Control Plane registers, per edition.
//
//   node scripts/gen-control-plane-permissions.mjs
//
// The console shows an action to an administrator who holds a permission and
// hides it from one who does not. A permission string the Control Plane does
// not register is held by nobody, so what it guards is never shown.
// src/__tests__/permissionStrings.test.ts holds every permission string the
// console checks to this list, and the list to the Control Plane of the same
// tree.
//
// The two files are read as source text, never by running anything of the
// Control Plane:
//
//   app/core/admin_user/permissions.py           class Permission
//   enterprise/brutor_enterprise/permissions.py  class EnterprisePermission
//
// They are read from the Control Plane beside the console (`../control-plane`,
// scripts/sibling-repositories.mjs), as they are on disk: the console and the
// Control Plane are directories of one repository, and the list must equal
// what the Control Plane next to it registers. Where
// BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR is set, they are read from that
// directory instead, each at the path above.
//
// A tree without the Enterprise Control Plane (the Community repository)
// cannot change the Enterprise list: there the Enterprise list and its hash
// are kept as the file holds them.
//
// The file records the SHA-256 of each module's source. Run this again after
// a permission is added to or renamed in the Control Plane.

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { siblingRepository } from './sibling-repositories.mjs';
import { REPO_ROOT, toolEnv } from './tool-env.mjs';

export const PERMISSIONS_FILE = 'scripts/control-plane-permissions.json';

/** Where each edition's permissions are defined: the file, and the enum class in it. */
export const SOURCES = Object.freeze({
  community: { file: 'app/core/admin_user/permissions.py', enum: 'Permission' },
  enterprise: { file: 'enterprise/brutor_enterprise/permissions.py', enum: 'EnterprisePermission' },
});

/**
 * The values of the string enum `name` in the Python source `source`, in source order.
 * @param {string} source
 * @param {string} name
 * @returns {string[]}
 */
export function enumValues(source, name) {
  const lines = source.split('\n');
  const start = lines.findIndex((line) => new RegExp(`^class ${name}\\(`).test(line));
  if (start < 0) throw new Error(`no class ${name}`);
  /** @type {string[]} */
  const values = [];
  for (const line of lines.slice(start + 1)) {
    // The class ends at the next line that is not indented.
    if (/^\S/.test(line)) break;
    const member = /^ {4}[A-Z][A-Z0-9_]*\s*=\s*(["'])([^"']+)\1\s*(?:#.*)?$/.exec(line);
    if (member) values.push(member[2]);
  }
  if (values.length === 0) throw new Error(`class ${name} has no members`);
  return values;
}

/**
 * The SHA-256 of a module's source text, in hex.
 * @param {string} source
 * @returns {string}
 */
export function sourceHash(source) {
  return createHash('sha256').update(source).digest('hex');
}

/**
 * Where the two permission modules are read from: the directory
 * BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR names, else the Control Plane beside the
 * console. `root` is null where that is not there; `place` says where it is
 * looked for, for a message.
 * @param {Record<string, string | undefined>} [environment] The build tools' environment by default.
 * @returns {{ root: string | null, place: string }}
 */
export function permissionModulesRoot(environment) {
  const documentsDir = environment === undefined ? toolEnv('BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR') : toolEnv('BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR', environment);
  if (documentsDir) {
    const root = resolve(documentsDir);
    return { root: existsSync(root) ? root : null, place: `BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR (${root})` };
  }
  const { root, place } = siblingRepository('control-plane');
  return { root, place: `the Control Plane beside the console (${place})` };
}

/**
 * The source text of each edition's permission module, from `root`; null for one that is not there.
 * @param {string | null} root
 * @returns {{ community: string | null, enterprise: string | null }}
 */
export function readPermissionModules(root) {
  /** @param {string} file */
  const read = (file) => {
    const full = root === null ? null : resolve(root, file);
    return full !== null && existsSync(full) ? readFileSync(full, 'utf8') : null;
  };
  return { community: read(SOURCES.community.file), enterprise: read(SOURCES.enterprise.file) };
}

/**
 * The part of the document one edition's module gives: its values, and the hash of its source.
 * @param {string} source
 * @param {'community' | 'enterprise'} edition
 */
export function editionEntry(source, edition) {
  return { values: enumValues(source, SOURCES[edition].enum), sha256: sourceHash(source) };
}

/**
 * The document written to scripts/control-plane-permissions.json.
 * @param {{ community: { values: string[], sha256: string }, enterprise: { values: string[], sha256: string } }} entries
 */
export function permissionsDocument(entries) {
  return {
    $comment:
      'The administrator permissions the Control Plane registers, per edition. Generated by scripts/gen-control-plane-permissions.mjs from the two permission modules of the Control Plane beside the console (../control-plane) or of BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR. source_sha256 is the SHA-256 of each module read. Do not edit it by hand. src/__tests__/permissionStrings.test.ts holds every permission string the console checks to it, and it to the Control Plane of the same tree.',
    sources: Object.fromEntries(Object.entries(SOURCES).map(([edition, { file, enum: name }]) => [edition, `${file} (class ${name})`])),
    source_sha256: { community: entries.community.sha256, enterprise: entries.enterprise.sha256 },
    community: entries.community.values,
    enterprise: entries.enterprise.values,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  if (process.argv.length > 2) {
    console.error('gen-control-plane-permissions.mjs takes no argument: it reads the Control Plane beside the console, or BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR.');
    process.exit(2);
  }
  const { root, place } = permissionModulesRoot();
  const modules = readPermissionModules(root);
  if (modules.community === null) {
    console.error(`No ${SOURCES.community.file} in ${place}.`);
    process.exit(1);
  }
  const target = resolve(REPO_ROOT, PERMISSIONS_FILE);
  /** @type {{ values: string[], sha256: string }} */
  let enterprise;
  if (modules.enterprise !== null) {
    enterprise = editionEntry(modules.enterprise, 'enterprise');
  } else {
    // A tree without the Enterprise Control Plane keeps the Enterprise list it was given.
    const kept = existsSync(target) ? /** @type {{ enterprise?: string[], source_sha256?: { enterprise?: string } }} */ (JSON.parse(readFileSync(target, 'utf8'))) : {};
    if (!kept.enterprise || !kept.source_sha256?.enterprise) {
      console.error(`No ${SOURCES.enterprise.file} in ${place}, and ${PERMISSIONS_FILE} holds no Enterprise list to keep.`);
      process.exit(1);
    }
    enterprise = { values: kept.enterprise, sha256: kept.source_sha256.enterprise };
    console.log(`No ${SOURCES.enterprise.file} in ${place}: the Enterprise list is kept as ${PERMISSIONS_FILE} holds it.`);
  }
  const document = permissionsDocument({ community: editionEntry(modules.community, 'community'), enterprise });
  writeFileSync(target, `${JSON.stringify(document, null, 2)}\n`);
  console.log(`Wrote ${PERMISSIONS_FILE}: ${document.community.length} Community and ${document.enterprise.length} Enterprise permissions, from ${place}`);
}

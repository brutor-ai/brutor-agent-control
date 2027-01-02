/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Every permission string the console checks is one the Control Plane
 * registers.
 *
 * The console shows an action or a sidebar entry to an administrator who
 * holds a permission (`hasPermission(...)`, `requiresPermission: ...`,
 * `needs="..."`). A
 * string the Control Plane does not register is in nobody's session, so
 * what it guards is shown to nobody but an administrator who holds every
 * permission: a misspelt permission hides a feature without an error.
 *
 * `scripts/control-plane-permissions.json` lists what the Control Plane
 * registers, per edition, with the SHA-256 of each permission module's
 * source (`node scripts/gen-control-plane-permissions.mjs` writes it). The
 * console and the Control Plane are directories of one repository, so the
 * list is held to the two modules of the Control Plane beside the console
 * (`../control-plane`), as they are in this tree, or to the ones in
 * BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR where that is set.
 * A Community file may check a Community permission only: a Community
 * Control Plane registers no other. An Enterprise file may check either.
 *
 * The Community package holds this to the Community tree. The Enterprise
 * package runs it again over both.
 */

import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
    PERMISSIONS_FILE,
    SOURCES,
    editionEntry,
    enumValues,
    permissionModulesRoot,
    permissionsDocument,
    readPermissionModules,
    sourceHash,
} from '../../scripts/gen-control-plane-permissions.mjs';
import { skipped } from '../../scripts/sibling-repositories.mjs';
import { PENDING_PERMISSIONS } from '../lib/api/pendingControlPlane';
import { NOT_SOURCE_DIRS, REPO_ROOT, enterpriseUnderTest, isEnterprisePath, scanRoots } from '../test/sourceRoots';

interface Registered {
    /** The SHA-256 of each module's source text. */
    source_sha256: { community: string; enterprise: string };
    community: string[];
    enterprise: string[];
}

const registered = JSON.parse(readFileSync(path.join(REPO_ROOT, PERMISSIONS_FILE), 'utf8')) as Registered;

const isTest = (file: string): boolean => /\.(?:test|spec)\.tsx?$|[\\/]__tests__[\\/]|[\\/]src[\\/]test[\\/]|[\\/]generated[\\/]/.test(file);

function sourceFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return NOT_SOURCE_DIRS.has(entry.name) ? [] : sourceFiles(full);
        return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') && !isTest(full) ? [full] : [];
    });
}

/** The text without its comments: what a comment says of a permission is not a check. */
const code = (text: string): string => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

/**
 * What is passed on, not checked: the sidebar hands an entry's own
 * `requiresPermission` to `hasPermission`, and the types say `string`.
 */
const PASSED_ON: ReadonlySet<string> = new Set(['item.requiresPermission', 'child.requiresPermission', 'leaf.requiresPermission', 'permission', 'string', 'required', 'RequiredPermission', 's.permission']);

interface Check {
    file: string;
    /** As written: a string literal, or the name of a constant. */
    written: string;
    /** The permission strings it stands for; empty when it could not be read. */
    values: string[];
}

/** Every permission check of the trees under test. */
function checks(): Check[] {
    const files = scanRoots((root) => sourceFiles(root));
    const texts = new Map(files.map((file) => [file, code(readFileSync(file, 'utf8'))]));
    // The string constants of the trees, by name: a check may name one.
    const constants = new Map<string, Set<string>>();
    for (const text of texts.values()) {
        // A list of which one is enough (`RequiredPermission`): its strings; the constants in it are checks of their own.
        for (const match of text.matchAll(/\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*readonly string\[\]\s*=\s*\[([^\]]*)\]/g)) {
            const listed = [...match[2].matchAll(/'([^']+)'/g)].map((one) => one[1]);
            constants.set(match[1], new Set([...(constants.get(match[1]) ?? []), ...listed]));
        }
        for (const match of text.matchAll(/\bconst\s+([A-Z][A-Z0-9_]*)\s*(?::\s*string\s*)?=\s*(['"])([^'"]*)\2/g)) {
            constants.set(match[1], (constants.get(match[1]) ?? new Set()).add(match[3]));
        }
    }
    const found: Check[] = [];
    for (const [file, text] of texts) {
        const written = [
            ...[...text.matchAll(/\bhasPermission\(\s*([^)]*?)\s*\)/g)].map((match) => match[1]),
            ...[...text.matchAll(/\brequiresPermission\??\s*:\s*([^,;}\n]+)/g)].map((match) => match[1].trim()),
            // What a `RoleButton` or `RoleFields` needs: one string, or an expression that names them.
            ...[...text.matchAll(/\bneeds="([^"]+)"/g)].map((match) => `'${match[1]}'`),
            ...[...text.matchAll(/\bneeds=\{([^}]*)\}|\buseRoleReason\(([^)]*)\)/g)].flatMap((match) => [...(match[1] ?? match[2]).matchAll(/'[^']*:[^']*'/g)].map((one) => one[0])),
        ];
        for (const argument of written) {
            if (PASSED_ON.has(argument)) continue;
            const literal = /^(['"])([^'"]*)\1$/.exec(argument);
            const values = literal ? [literal[2]] : [...(constants.get(argument) ?? [])];
            found.push({ file: path.relative(REPO_ROOT, file).split(path.sep).join('/'), written: argument, values });
        }
    }
    return found;
}

describe('the permission strings the console checks', () => {
    const all = checks();

    it('are found: in the sidebar, on the screens and through named constants', () => {
        expect(all.length).toBeGreaterThanOrEqual(20);
        const written = all.map((check) => check.written);
        expect(written).toContain("'system:read'");
        expect(written).toContain('ADMIN_USER_UPDATE');
        expect(written).toContain('TOOL_APPROVAL_MANAGE');
        // A button that is held for a role without it.
        expect(written).toContain("'ai:model:create'");
        // The Enterprise package's run reads the Enterprise tree too.
        expect(all.some((check) => check.file.startsWith('enterprise/'))).toBe(enterpriseUnderTest());
    });

    it('can each be read: a string, or a constant that holds one', () => {
        expect(all.filter((check) => check.values.length === 0).map((check) => `${check.file}: ${check.written}`)).toEqual([]);
    });

    it('are all registered by the Control Plane of the file\'s edition', () => {
        // A permission the next Control Plane registers and the recorded list
        // does not hold yet (`lib/api/pendingControlPlane.ts`) counts as
        // registered until the list holds it; the test below fails from then on.
        const community = new Set([...registered.community, ...PENDING_PERMISSIONS]);
        const either = new Set([...registered.community, ...registered.enterprise, ...PENDING_PERMISSIONS]);
        const unknown = all.flatMap((check) => {
            const allowed = isEnterprisePath(path.join(REPO_ROOT, check.file)) ? either : community;
            return check.values.filter((value) => !allowed.has(value)).map((value) => `${check.file}: ${value}`);
        });
        expect(
            unknown,
            `The Control Plane registers no such permission (${PERMISSIONS_FILE}), so nobody holds it and what it guards is never shown.`,
        ).toEqual([]);
    });

    it('holds no pending permission the Control Plane already registers, and none the console does not check', () => {
        const listed = new Set([...registered.community, ...registered.enterprise]);
        expect(PENDING_PERMISSIONS.filter((p) => listed.has(p)), 'The list holds these now: delete them from lib/api/pendingControlPlane.ts').toEqual([]);
        const checked = new Set(all.flatMap((check) => check.values));
        expect(PENDING_PERMISSIONS.filter((p) => !checked.has(p)), 'No file checks these: delete them from lib/api/pendingControlPlane.ts').toEqual([]);
    });

    it('clearing a tenant administrator\'s failed sign-ins asks for the permission that manages administrators', async () => {
        const { ADMIN_USER_UPDATE } = await import('../lib/accountLock');
        expect(ADMIN_USER_UPDATE).toBe('admin:user:update');
        expect(registered.community).toContain(ADMIN_USER_UPDATE);
    });
});

describe('the list of what the Control Plane registers', () => {
    it('records the hash of each module, and holds both editions\' permissions once each', () => {
        expect(registered.source_sha256.community).toMatch(/^[0-9a-f]{64}$/);
        expect(registered.source_sha256.enterprise).toMatch(/^[0-9a-f]{64}$/);
        expect(registered.community.length).toBeGreaterThan(100);
        expect(registered.enterprise.length).toBeGreaterThan(10);
        const every = [...registered.community, ...registered.enterprise];
        expect(new Set(every).size).toBe(every.length);
        for (const value of every) expect(value).toMatch(/^[a-z0-9_]+(?::[a-z0-9_]+)+$/);
    });

    it('is built from the two modules\' source, and records the hash of each', () => {
        const community = 'class Permission(str, Enum):\n    A_READ = "a:read"\n';
        const enterprise = 'class EnterprisePermission(str, Enum):\n    B_READ = "b:read"\n';
        const document = permissionsDocument({ community: editionEntry(community, 'community'), enterprise: editionEntry(enterprise, 'enterprise') });
        expect(document.community).toEqual(['a:read']);
        expect(document.enterprise).toEqual(['b:read']);
        expect(document.source_sha256).toEqual({ community: sourceHash(community), enterprise: sourceHash(enterprise) });
        expect(sourceHash('x')).toBe('2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881');
    });

    it('is read from a Python enum by its members, to the end of the class', () => {
        const source = [
            'import enum',
            'class Other(enum.Enum):',
            '    X = "other:x"',
            'class Permission(enum.Enum):',
            '    """Doc."""',
            '    # A comment',
            '    A_READ = "a:read"',
            "    A_WRITE = 'a:write'  # why",
            '',
            '    B_READ = "b:read"',
            'DESCRIPTIONS = {',
            '    "not": "a:member",',
            '}',
        ].join('\n');
        expect(enumValues(source, 'Permission')).toEqual(['a:read', 'a:write', 'b:read']);
        expect(() => enumValues(source, 'Missing')).toThrow('no class Missing');
    });

    // The Control Plane of this tree (scripts/sibling-repositories.mjs), or
    // the directory BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR names: the list is
    // what its two modules hold now. Without the Community module there is
    // nothing to compare with: the test is skipped, or fails where every
    // sibling is required. The Enterprise module is compared wherever it is
    // there, and must be there for the Enterprise package's run; a
    // Community tree has no Enterprise Control Plane.
    const { root, place } = permissionModulesRoot();
    const modules = readPermissionModules(root);
    const holdsCommunity = 'the permission list is what the Community permission module of the Control Plane holds';
    const holdsEnterprise = 'the permission list is what the Enterprise permission module of the Control Plane holds';
    if (modules.community === null) skipped(holdsCommunity, `there is no ${SOURCES.community.file} in ${place}`);
    if (modules.enterprise === null && enterpriseUnderTest()) skipped(holdsEnterprise, `there is no ${SOURCES.enterprise.file} in ${place}`);

    it.skipIf(modules.community === null)('is what the Community permission module of the Control Plane holds', () => {
        const entry = editionEntry(modules.community ?? '', 'community');
        expect(registered.community, `${PERMISSIONS_FILE} is not what ${place} registers: node scripts/gen-control-plane-permissions.mjs`).toEqual(entry.values);
        expect(registered.source_sha256.community).toBe(entry.sha256);
    });

    it.skipIf(modules.enterprise === null)('is what the Enterprise permission module of the Control Plane holds', () => {
        const entry = editionEntry(modules.enterprise ?? '', 'enterprise');
        expect(registered.enterprise, `${PERMISSIONS_FILE} is not what ${place} registers: node scripts/gen-control-plane-permissions.mjs`).toEqual(entry.values);
        expect(registered.source_sha256.enterprise).toBe(entry.sha256);
    });

    it('reads the modules from the directory of documents where it is named, at their Control Plane paths', () => {
        const named = permissionModulesRoot({ BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR: REPO_ROOT });
        expect(named.root).toBe(REPO_ROOT);
        expect(named.place).toContain('BRUTOR_CONTROL_PLANE_DOCUMENTS_DIR');
        expect(readPermissionModules(path.join(REPO_ROOT, 'no-such-directory'))).toEqual({ community: null, enterprise: null });
        expect(readPermissionModules(null)).toEqual({ community: null, enterprise: null });
        const beside = permissionModulesRoot({});
        expect(beside.place).toContain(path.resolve(REPO_ROOT, '..', 'control-plane'));
    });
});

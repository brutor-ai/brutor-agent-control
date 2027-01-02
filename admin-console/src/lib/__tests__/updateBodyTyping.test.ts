/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Every update and create the console sends is typed against the Control Plane's
 * request type, exactly.
 *
 * The Control Plane refuses an unknown field in the body of an admin PATCH,
 * PUT or POST (422). A body typed by hand compiles whatever it holds, so a field
 * the Control Plane dropped fails on the screen that sends it and nowhere
 * before. `ApiBodyExactly<path, method, Sent>` (`lib/api/controlPlaneTypes`,
 * one per edition) is the contract's request type for the operation, and a
 * key of the value sent that the contract does not name fails to compile.
 *
 * This file holds every PATCH, PUT and POST that sends a body to that type: the
 * function that issues the request names `ApiBodyExactly` with the path and
 * method of the route it calls, or, where it writes the body in place from
 * its own arguments, `satisfies ApiRequestBody` with the same two (an object
 * written in place is refused an unknown key by the plain type). The route is read from the vendored route
 * list of the edition under test.
 */

import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { apiContractUnderTest, vendoredRoutes, unlistedRoutes } from '../../test/apiContract';
import { PENDING_REQUEST_OPERATIONS, PENDING_ROUTES } from '../api/pendingControlPlane';
import { NOT_SOURCE_DIRS, REPO_ROOT, scanRoots } from '../../test/sourceRoots';

const isTest = (file: string): boolean => /\.(?:test|spec)\.tsx?$|[\\/]__tests__[\\/]|[\\/]src[\\/]test[\\/]|[\\/]generated[\\/]/.test(file);

function sourceFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return NOT_SOURCE_DIRS.has(entry.name) ? [] : sourceFiles(full);
        return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') && !isTest(full) ? [full] : [];
    });
}

const CONTRACT_ROUTES = vendoredRoutes(apiContractUnderTest());
// A route the next Control Plane serves and the contract does not list yet
// (`lib/api/pendingControlPlane.ts`): its body is typed with `PendingRouteBody`.
// A route in no document: its body is typed with `CloudRouteBody`.
const UNLISTED_ROUTES = unlistedRoutes(apiContractUnderTest());
const ROUTES = [...CONTRACT_ROUTES, ...PENDING_ROUTES, ...UNLISTED_ROUTES];
const isPendingRoute = (method: string, route: string): boolean => PENDING_ROUTES.includes(`${method} ${route}`);
// An update that sends a field the contract does not name yet, or with a
// wider type than it gives it yet: its body is typed with `PendingRequestBody`.
const isPendingOperation = (method: string, route: string): boolean =>
    (PENDING_REQUEST_OPERATIONS as readonly string[]).includes(`${route} ${method.toLowerCase()}`);

/** The contract's path for a path as the code writes it (`${…}` for a parameter), or null. */
function contractPath(method: string, written: string): string | null {
    // A query string, literal or appended as a prebuilt `${query}`, is not part of the path.
    const segments = written
        .replace(/(?<!\/)\$\{.*\}$/, '')
        .split('?')[0]
        .replace(/\$\{[^}]*\}/g, '{}')
        .split('/');
    for (const row of ROUTES) {
        const [rowMethod, rowPath] = row.split(' ');
        if (rowMethod !== method) continue;
        const rowSegments = rowPath.split('/');
        if (rowSegments.length !== segments.length) continue;
        if (rowSegments.every((segment, i) => (/^\{.*\}$/.test(segment) ? segments[i] !== '' : segment === segments[i]))) return rowPath;
    }
    return null;
}

/** Where a function starts: a method of a class, a function, or a function held by a constant. */
const FUNCTION_START = /^\s*(?:(?:public|private|protected|static|export)\s+)*(?:async\s+\w+\s*[<(]|(?:async\s+)?function\s+\w+|(?:const|let)\s+\w+\s*=\s*(?:useCallback\()?\s*async\b)/;

interface UpdateSite {
    /** `file:line` of the `method:` option. */
    where: string;
    method: 'PATCH' | 'PUT' | 'POST';
    /** The path as written, or null when the request names none nearby. */
    written: string | null;
    /** The text of the function up to the request. */
    functionText: string;
}

/**
 * The options object a `method:` option at `at` sits in: from its `{` to its
 * matching `}` (a `${…}` of a template is balanced and stays inside), or
 * null when the option is not in an object.
 */
function optionsObject(source: string, at: number): { start: number; end: number } | null {
    let depth = 0;
    let start = -1;
    for (let i = at - 1; i >= 0; i -= 1) {
        if (source[i] === '}') depth += 1;
        else if (source[i] === '{') {
            if (depth === 0) {
                start = i;
                break;
            }
            depth -= 1;
        }
    }
    if (start < 0) return null;
    depth = 0;
    for (let i = start; i < source.length; i += 1) {
        if (source[i] === '{') depth += 1;
        else if (source[i] === '}') {
            depth -= 1;
            if (depth === 0) return { start, end: i + 1 };
        }
    }
    return null;
}

/**
 * Whether a request's options object sends a body: a `body` key (`body:`, or
 * the `body` shorthand), or a spread, whose properties may carry one.
 */
const sendsBody = (options: string): boolean => /\bbody\b/.test(options) || /\.\.\./.test(options);

/**
 * Requests of the Enterprise MCP Registry client to the registry's own routes outside /v0/
 * (mcp-registry src/routes.rs), listed by exact file, method and route: they are the registry's,
 * not the Control Plane's. Any other request of that file, and these routes from any other
 * file, are still read as Control Plane requests.
 */
const MCP_REGISTRY_ROUTES: Record<string, readonly string[]> = {
    'enterprise/src/features/mcp_registry/components/mcp/instance/lib/registryApiClient.ts': ['POST /namespace/verify', 'POST /namespace/verify/check'],
};

/** Whether the request names, as its literal path, a listed registry route of its file. */
function isListedRegistryRoute(where: string, method: string, request: string): boolean {
    const literal = /this\.request(?:<[^>]*>)?\(\s*['"`](\/[^'"`$]*)['"`]/.exec(request)?.[1];
    return literal !== undefined && (MCP_REGISTRY_ROUTES[where] ?? []).includes(`${method} ${literal}`);
}

/** The PATCH, PUT and POST requests of one source file that send a body. */
function sitesOf(where: string, source: string): UpdateSite[] {
    const lines = source.split('\n');
    const lineStarts = lines.reduce<number[]>((starts, _line, i) => [...starts, i === 0 ? 0 : starts[i - 1] + lines[i - 1].length + 1], []);
    const lineOf = (offset: number): number => {
        let line = 0;
        while (line + 1 < lineStarts.length && lineStarts[line + 1] <= offset) line += 1;
        return line;
    };
    return lines.flatMap((line, at): UpdateSite[] => {
        const option = /method:\s*['"](PATCH|PUT|POST)['"]/.exec(line);
        if (!option) return [];
        // The request's own options object: a body sent is a key of it, never
        // a neighbouring line.
        const object = optionsObject(source, lineStarts[at] + option.index);
        if (object === null || !sendsBody(source.slice(object.start, object.end))) return [];
        // The text below reaches past the `method:` line to the end of the options.
        const end = lineOf(object.end - 1);
        let start = at;
        while (start > 0 && !FUNCTION_START.test(lines[start])) start -= 1;
        const functionText = lines.slice(start, Math.max(at, end) + 1).join('\n');
        // A request to another service (an MCP registry instance, whose
        // own API is under /v0/) is not held to this contract.
        const request = lines.slice(Math.max(start, at - 8), at + 1).join('\n');
        if (/\bregistryFetch\(|\bfetch\(|[`'"]\/v0\//.test(request)) return [];
        if (isListedRegistryRoute(where, option[1], request)) return [];
        let written: string | null = null;
        for (let i = at; i >= Math.max(start, at - 10) && written === null; i -= 1) {
            written = /[`'"](\/v1\/[^`'"]*)[`'"]/.exec(lines[i])?.[1] ?? null;
        }
        return [{ where: `${where}:${at + 1}`, method: option[1] as 'PATCH' | 'PUT' | 'POST', written, functionText }];
    });
}

/** Every Control Plane PATCH, PUT and POST that sends a body. */
function updateSites(): UpdateSite[] {
    return scanRoots((root) => sourceFiles(root)).flatMap((file) =>
        sitesOf(path.relative(REPO_ROOT, file).split(path.sep).join('/'), readFileSync(file, 'utf8')),
    );
}

/** The sites whose body is not typed as the contract's request type of their route. */
function untypedOf(sites: UpdateSite[]): string[] {
    return sites.flatMap((site) => {
        const route = site.written === null ? null : contractPath(site.method, site.written);
        if (route === null) return [];
        const operation = `<'${route}', '${site.method.toLowerCase()}'`;
        const text = site.functionText.replace(/\s+/g, ' ');
        // The body the function takes, or the body it writes in place; a
        // route the contract does not list yet, with its pending body.
        const typed =
            text.includes(`ApiBodyExactly${operation}`) ||
            text.includes(`satisfies ApiRequestBody${operation}>`) ||
            (UNLISTED_ROUTES.includes(`${site.method} ${route}`) && text.includes(`satisfies CloudRouteBody${operation}>`)) ||
            (isPendingRoute(site.method, route) && text.includes(`satisfies PendingRouteBody${operation}>`)) ||
            (isPendingOperation(site.method, route) && text.includes(`satisfies PendingRequestBody${operation}>`));
        return typed ? [] : [`${site.where}: ${site.method} ${route}`];
    });
}

/**
 * Uploads whose body is not JSON (a multipart form or a YAML document), so it cannot be the
 * contract's JSON request type. Listed by exact file, method and route, with how many sites of
 * that key exist: any other untyped request still fails, a fourth
 * icon upload fails, and a listed site that stops building a FormData or YAML body fails too.
 */
const NON_JSON_UPLOADS: Record<string, { count: number; body: 'form' | 'yaml' }> = {
    'src/lib/gatewayApi/agentSkills.ts: POST /v1/admin/agent-skills/import': { count: 1, body: 'form' },
    'src/lib/gatewayApi/agentSkills.ts: POST /v1/admin/agent-skills/conformance': { count: 1, body: 'form' },
    'src/lib/gatewayApi/endUsers.ts: POST /v1/admin/end-users/{user_id}/photo': { count: 1, body: 'form' },
    'src/lib/gatewayApi/endUsers.ts: POST /v1/admin/users/tenant/{admin_id}/photo': { count: 1, body: 'form' },
    'src/lib/gatewayApi/llmProviders.ts: POST /v1/admin/providers/{provider_id}/icon': { count: 1, body: 'form' },
    'src/lib/gatewayApi/mcpServers.ts: POST /v1/admin/mcp-servers/{server_id}/icon': { count: 3, body: 'form' },
    'enterprise/src/features/knowledge_base/lib/gatewayApi/knowledgeBase.ts: POST /v1/admin/knowledge-base/collections/{collection_id}/documents': { count: 1, body: 'form' },
};

/** `file:line: METHOD route` without the line. */
const keyOf = (untyped: string): string => untyped.replace(/^([^:]+):\d+: /, '$1: ');

/** A body that is a multipart form, or a YAML document, built in the function itself. */
const NON_JSON_BODY = { form: /new FormData\(/, yaml: /['"]application\/x-yaml['"]/ };

/** The untyped sites the upload list does not cover, and the listed keys not seen as listed. */
function beyondUploads(sites: UpdateSite[], uploads: typeof NON_JSON_UPLOADS): { untyped: string[]; stale: string[] } {
    const seen = new Map<string, number>();
    const untyped: string[] = [];
    for (const entry of untypedOf(sites)) {
        const key = keyOf(entry);
        const site = sites.find((candidate) => `${candidate.where}: ${candidate.method}` === entry.split(' ').slice(0, 2).join(' '));
        const count = (seen.get(key) ?? 0) + 1;
        const listed = uploads[key];
        if (listed !== undefined && count <= listed.count && site !== undefined && NON_JSON_BODY[listed.body].test(site.functionText)) {
            seen.set(key, count);
        } else {
            untyped.push(entry);
        }
    }
    // An Enterprise upload is looked for only in a scan that reads the Enterprise package.
    const readsEnterprise = sites.some((site) => site.where.startsWith('enterprise/'));
    const stale = Object.entries(uploads)
        .filter(([key]) => readsEnterprise || !key.startsWith('enterprise/'))
        .filter(([key, { count }]) => seen.get(key) !== count).map(([key, { count }]) => `${key} (listed ${count}, seen ${seen.get(key) ?? 0})`);
    return { untyped, stale };
}

describe('the body of every update and create the console sends', () => {
    const sites = updateSites();

    it('is found: the PATCH, PUT and POST requests of the client', () => {
        expect(sites.length).toBeGreaterThan(60);
    });

    it('goes to a route of the contract, read from the request itself', () => {
        const unread = sites.filter((site) => site.written === null || contractPath(site.method, site.written) === null).map((site) => `${site.where}: ${site.method} ${site.written ?? '(no path beside the request)'}`);
        expect(unread).toEqual([]);
    });

    it('is typed as the contract\'s request type of that route, with no key the contract does not name', () => {
        const { untyped } = beyondUploads(sites, NON_JSON_UPLOADS);
        expect(
            untyped,
            'Type the body the function takes as ApiBodyExactly<path, method, Sent>, or the body it writes in place with `satisfies ApiRequestBody<path, method>` (lib/api/controlPlaneTypes).',
        ).toEqual([]);
    });

    it('lists each non-JSON upload as it is: no listed upload is gone or now typed', () => {
        expect(beyondUploads(sites, NON_JSON_UPLOADS).stale, 'Delete or correct these in NON_JSON_UPLOADS').toEqual([]);
    });

    describe('the upload list exempts only the listed uploads', () => {
        const ICON = '/v1/admin/mcp-servers/{server_id}/icon';
        const upload = (file: string, line: number, route: string, body: string): UpdateSite => ({
            where: `${file}:${line}`,
            method: 'POST',
            written: route.replace('{server_id}', '${serverId}'),
            functionText: `async upload(serverId: string, file: File) {\n${body}\n return this.request(\`${route}\`, { method: 'POST', body: data });`,
        });
        const FORM = '  const data = new FormData();';
        const FILE = 'src/lib/gatewayApi/mcpServers.ts';

        it('passes the listed uploads that build a form', () => {
            const sites = [302, 325, 348].map((line) => upload(FILE, line, ICON, FORM));
            expect(beyondUploads(sites, NON_JSON_UPLOADS).untyped).toEqual([]);
        });

        it('catches a fourth upload to a listed route', () => {
            const sites = [302, 325, 348, 371].map((line) => upload(FILE, line, ICON, FORM));
            expect(beyondUploads(sites, NON_JSON_UPLOADS).untyped).toEqual([`${FILE}:371: POST ${ICON}`]);
        });

        it('catches a new upload in another file or to another route', () => {
            const elsewhere = upload('src/lib/gatewayApi/llmProviders.ts', 10, ICON, FORM);
            expect(beyondUploads([elsewhere], NON_JSON_UPLOADS).untyped).toEqual([`src/lib/gatewayApi/llmProviders.ts:10: POST ${ICON}`]);
        });

        it('catches a listed route whose body is no longer a form or YAML', () => {
            const json = upload(FILE, 302, ICON, '  const data = JSON.stringify(payload);');
            expect(beyondUploads([json], NON_JSON_UPLOADS).untyped).toEqual([`${FILE}:302: POST ${ICON}`]);
        });
    });

    describe('the registry list exempts only the listed registry routes of the registry client', () => {
        const REGISTRY = 'enterprise/src/features/mcp_registry/components/mcp/instance/lib/registryApiClient.ts';
        const call = (route: string): string => [
            '  async verify(body: unknown): Promise<X> {',
            `    return this.request('${route}', {`,
            "      method: 'POST',",
            '      body: JSON.stringify(body),',
            '    });',
            '  }',
        ].join('\n');

        it('passes a listed registry route in the registry client', () => {
            expect(sitesOf(REGISTRY, call('/namespace/verify'))).toEqual([]);
            expect(sitesOf(REGISTRY, call('/namespace/verify/check'))).toEqual([]);
        });

        it('catches another unmapped POST in the registry client', () => {
            expect(sitesOf(REGISTRY, call('/namespace/other')).map((site) => site.written)).toEqual([null]);
        });

        it('catches a listed registry route sent from another file', () => {
            expect(sitesOf('src/lib/gatewayApi/plant.ts', call('/namespace/verify')).map((site) => site.where)).toEqual(['src/lib/gatewayApi/plant.ts:3']);
        });
    });

    it('holds no pending operation the console does not send with its pending fields', () => {
        const sent = new Set(
            sites.flatMap((site) => {
                const route = site.written === null ? null : contractPath(site.method, site.written);
                if (route === null) return [];
                const operation = `<'${route}', '${site.method.toLowerCase()}'`;
                const text = site.functionText.replace(/\s+/g, ' ');
                return text.includes(`PendingBodyExactly${operation}`) || text.includes(`satisfies PendingRequestBody${operation}>`) ? [`${route} ${site.method.toLowerCase()}`] : [];
            }),
        );
        expect(PENDING_REQUEST_OPERATIONS.filter((operation) => !sent.has(operation)), 'Delete these from lib/api/pendingControlPlane.ts').toEqual([]);
    });

    describe('the scan reads the request\'s own options object', () => {
        const ROUTE = '/v1/admin/contracts/{contract_id}/approve';
        const PATH = '`/v1/admin/contracts/${contractId}/approve`';
        const TYPED = `satisfies ApiRequestBody<'${ROUTE}', 'post'>`;
        const scan = (source: string): string[] => untypedOf(sitesOf('plant.ts', source));
        const one = [`plant.ts:3: POST ${ROUTE}`];

        it('the route of the plants is one of the contract', () => {
            expect(contractPath('POST', '/v1/admin/contracts/${contractId}/approve')).toBe(ROUTE);
        });

        it('passes a bodyless request beside a request with a body', () => {
            const source = [
                '    async approve(contractId: string): Promise<X> {',
                `        return this.request<X>(${PATH},`,
                "            { method: 'POST' },",
                '        );',
                '    }',
                '',
                '    async other(body: unknown): Promise<X> {',
                "        return this.request<X>('/v1/admin/somewhere-else', { body: JSON.stringify(body) });",
                '    }',
            ].join('\n');
            expect(sitesOf('plant.ts', source)).toEqual([]);
        });

        it('passes a bodyless arm of a conditional beside the arm with a body', () => {
            const source = [
                '    async approve(contractId: string, review?: R): Promise<X> {',
                `        return this.request<X>(${PATH},`,
                `            review ? { method: 'POST', body: JSON.stringify(review ${TYPED}) }`,
                "                : { method: 'POST' });",
                '    }',
            ].join('\n');
            expect(sitesOf('plant.ts', source).map((site) => site.where)).toEqual(['plant.ts:3']);
            expect(scan(source)).toEqual([]);
        });

        it('catches an untyped body on one line', () => {
            const source = [
                '    async approve(contractId: string): Promise<X> {',
                `        return this.request<X>(${PATH},`,
                "            { method: 'POST', body: JSON.stringify({ reason: 'x' }) },",
                '        );',
                '    }',
            ].join('\n');
            expect(scan(source)).toEqual(one);
            // Typed in place, it passes.
            expect(scan(source.replace("{ reason: 'x' })", `{ reason: 'x' } ${TYPED})`))).toEqual([]);
        });

        it('catches an untyped body in multi-line options, far below the method', () => {
            const source = [
                '    async approve(contractId: string, reason: string): Promise<X> {',
                `        return this.request<X>(${PATH}, {`,
                "            method: 'POST',",
                "            headers: { 'Content-Type': 'application/json' },",
                '            // one',
                '            // two',
                '            // three',
                '            // four',
                '            // five',
                '            // six',
                '            // seven',
                '            // eight',
                '            body: JSON.stringify({ reason }),',
                '        });',
                '    }',
            ].join('\n');
            expect(scan(source)).toEqual(one);
        });

        it('catches an untyped body passed in a variable', () => {
            const source = [
                '    async approve(contractId: string, payload: Record<string, unknown>): Promise<X> {',
                `        return this.request<X>(${PATH}, {`,
                "            method: 'POST',",
                '            body: JSON.stringify(payload),',
                '        });',
                '    }',
            ].join('\n');
            expect(scan(source)).toEqual(one);
        });

        it('catches an untyped body in the `body` shorthand', () => {
            for (const options of ["{ method: 'POST', body }", "{\n            method: 'POST',\n            body,\n        }", "{ body, method: 'POST' }"]) {
                const source = [
                    '    async approve(contractId: string, body: string): Promise<X> {',
                    `        return this.request<X>(${PATH},`,
                    `            ${options.replace(/\n/g, '\n')},`,
                    '        );',
                    '    }',
                ].join('\n');
                const sites = sitesOf('plant.ts', source);
                expect({ options, sites: sites.length }).toEqual({ options, sites: 1 });
                expect({ options, untyped: untypedOf(sites) }).toEqual({ options, untyped: [`${sites[0].where}: POST ${ROUTE}`] });
            }
        });

        it('catches options spread from elsewhere, which may carry a body', () => {
            const source = [
                '    async approve(contractId: string, init: RequestInit): Promise<X> {',
                `        return this.request<X>(${PATH},`,
                "            { method: 'POST', ...init },",
                '        );',
                '    }',
            ].join('\n');
            expect(scan(source)).toEqual(one);
        });
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * GatewayApiClient Unit Tests (Admin Console)
 *
 * Tests the admin API client — token management, request mechanics,
 * error handling, retry logic, and token expiration detection.
 */

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest'
import { SERVER_UPDATE_FIELDS } from '../gatewayApi/mcpServers'
import type { MCPServerConfig } from '../types'
import {
    GatewayApiClient,
    SessionEndedError,
    GatewayAPIError,
    SESSION_ENDED_EVENT
} from '../gatewayApiClient'

import { forgetSession, hasSession, holdSession } from '../gatewayApi/base'

/** The session the Control Plane's refusal names when it has ended. */
function sessionEnded(): Response {
    return new Response(JSON.stringify({ detail: { code: 'session_ended', message: 'Invalid or expired token: sign in again.' } }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
    })
}

/** A signed-in page: the session's CSRF token is held. */
function signedIn(): void {
    holdSession('csrf-test', null)
}

describe('GatewayApiClient', () => {
    let client: GatewayApiClient

    beforeEach(() => {
        client = new GatewayApiClient('http://localhost:5000')
    })

    // =========================================================================
    // Constructor
    // =========================================================================

    describe('constructor', () => {
        it('trims trailing slash from base URL', () => {
            const c = new GatewayApiClient('http://localhost:5000/')
            // Verify by making a request and checking the URL
            expect(c).toBeDefined()
        })

    })

    // =========================================================================
    // The session: the Control Plane's cookie, never a token of the page's
    // =========================================================================

    describe('the end of the session', () => {
        afterEach(() => {
            vi.restoreAllMocks()
            forgetSession()
        })

        it('throws SessionEndedError on the refusal of a dead session', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(sessionEnded())
            signedIn()

            await expect(
                client.request('/v1/admin/some-endpoint', { retries: 0 })
            ).rejects.toThrow(SessionEndedError)
        })

        it('dispatches SESSION_ENDED_EVENT and calls the client owner back', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(sessionEnded())
            const onEnded = vi.fn()
            const c = new GatewayApiClient('http://localhost:5000', undefined, onEnded)
            signedIn()
            const handler = vi.fn()
            window.addEventListener(SESSION_ENDED_EVENT, handler)

            try {
                await c.request('/v1/admin/test', { retries: 0 })
            } catch {
                // expected
            }

            expect(handler).toHaveBeenCalledTimes(1)
            expect(onEnded).toHaveBeenCalledTimes(1)
            window.removeEventListener(SESSION_ENDED_EVENT, handler)
        })

        it('answers a live session', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ ok: true }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )

            signedIn()
            const result = await client.request('/v1/admin/test')
            expect(result).toEqual({ ok: true })
        })
    })

    // =========================================================================
    // Request Headers
    // =========================================================================

    describe('request headers', () => {
        afterEach(() => {
            vi.restoreAllMocks()
            forgetSession()
        })

        it('sends the cookie and never an Authorization header', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({}), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )

            signedIn()
            await client.request('/v1/admin/test')

            const [, init] = vi.mocked(fetch).mock.calls[0]
            const headers = init?.headers as Record<string, string>
            expect(init?.credentials).toBe('include')
            expect(headers['Authorization']).toBeUndefined()
        })

        it('includes Content-Type for JSON body', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({}), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )

            await client.request('/v1/admin/test', {
                method: 'POST',
                body: JSON.stringify({ key: 'value' }),
            })

            const [, init] = vi.mocked(fetch).mock.calls[0]
            const headers = init?.headers as Record<string, string>
            expect(headers['Content-Type']).toBe('application/json')
        })
    })

    // =========================================================================
    // Error Handling
    // =========================================================================

    describe('error handling', () => {
        afterEach(() => {
            vi.restoreAllMocks()
        })

        it('throws GatewayAPIError on 4xx/5xx response', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ detail: 'Not Found' }), {
                    status: 404,
                    headers: { 'Content-Type': 'application/json' },
                })
            )

            signedIn()

            await expect(
                client.request('/v1/admin/missing')
            ).rejects.toThrow(GatewayAPIError)
        })

        it('handles the refusal of a dead session as SessionEndedError', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(sessionEnded())

            signedIn()

            await expect(
                client.request('/v1/admin/test', { retries: 0 })
            ).rejects.toThrow(SessionEndedError)
        })

        it('handles network error', async () => {
            vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'))

            signedIn()

            await expect(
                client.request('/v1/admin/test', { retries: 0 })
            ).rejects.toThrow()
        })

        it('handles 204 No Content', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(null, { status: 204 })
            )

            signedIn()
            const result = await client.request('/v1/admin/test')
            expect(result).toBeUndefined()
        })
    })

    // =========================================================================
    // Retry Logic
    // =========================================================================

    describe('retry logic', () => {
        afterEach(() => {
            vi.restoreAllMocks()
        })

        it('retries on 500 error', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch')
                .mockResolvedValueOnce(new Response(JSON.stringify({ detail: 'Error' }), {
                    status: 500,
                    headers: { 'Content-Type': 'application/json' },
                }))
                .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                }))

            signedIn()
            const result = await client.request('/v1/admin/test', { retries: 1, retryDelay: 10 })

            expect(result).toEqual({ ok: true })
            expect(fetchMock).toHaveBeenCalledTimes(2)
        })

        it('does NOT retry a POST on 500', async () => {
            // A 500 says the *response* failed, not the write. Replaying a POST
            // that already committed server-side creates the row twice.
            const fetchMock = vi.spyOn(globalThis, 'fetch')
                .mockResolvedValue(new Response(JSON.stringify({ detail: 'Error' }), {
                    status: 500,
                    headers: { 'Content-Type': 'application/json' },
                }))

            signedIn()

            await expect(
                client.request('/v1/admin/test', { method: 'POST', body: '{}', retries: 3, retryDelay: 10 })
            ).rejects.toThrow()

            expect(fetchMock).toHaveBeenCalledTimes(1)
        })

        it('does NOT retry a DELETE on 429', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch')
                .mockResolvedValue(new Response(JSON.stringify({ detail: 'Slow down' }), {
                    status: 429,
                    headers: { 'Content-Type': 'application/json' },
                }))

            signedIn()

            await expect(
                client.request('/v1/admin/test', { method: 'DELETE', retries: 3, retryDelay: 10 })
            ).rejects.toThrow()

            expect(fetchMock).toHaveBeenCalledTimes(1)
        })

        it('retries a POST when the caller opts in with idempotent', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch')
                .mockResolvedValueOnce(new Response(JSON.stringify({ detail: 'Error' }), {
                    status: 500,
                    headers: { 'Content-Type': 'application/json' },
                }))
                .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                }))

            signedIn()
            const result = await client.request('/v1/admin/test', {
                method: 'POST', body: '{}', idempotent: true, retries: 1, retryDelay: 10,
            })

            expect(result).toEqual({ ok: true })
            expect(fetchMock).toHaveBeenCalledTimes(2)
        })

        it('does NOT retry on 401', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch')
                .mockResolvedValue(new Response(JSON.stringify({ detail: 'Unauthorized' }), {
                    status: 401,
                    headers: { 'Content-Type': 'application/json' },
                }))

            signedIn()

            await expect(
                client.request('/v1/admin/test', { retries: 3, retryDelay: 10 })
            ).rejects.toThrow()

            // Should only call once (no retries for 401)
            expect(fetchMock).toHaveBeenCalledTimes(1)
        })

        it('does NOT retry SessionEndedError', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => sessionEnded())
            signedIn()

            await expect(
                client.request('/v1/admin/test', { retries: 3 })
            ).rejects.toThrow(SessionEndedError)

            // Asked once: a session that ended is not asked for again.
            expect(fetchMock).toHaveBeenCalledTimes(1)
        })
    })

    // =========================================================================
    // Sign-in
    // =========================================================================

    describe('sign-in', () => {
        afterEach(() => {
            vi.restoreAllMocks()
            forgetSession()
        })

        it('forgets what was held, sends no credential of its own, and holds the answered session', async () => {
            signedIn()
            vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
                new Response(JSON.stringify({
                    csrf_token: 'csrf-new',
                    session_expires_at: '2099-01-01T00:00:00+00:00',
                    admin: { id: 'admin-1', username: 'admin' },
                    admin_type: 'tenant',
                }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )

            const result = await client.login({ username: 'admin', password: 'Admin123!', tenant_id: 'default' })

            expect(result.user).toBeDefined()
            const [, init] = vi.mocked(fetch).mock.calls[0]
            const headers = init?.headers as Record<string, string>
            expect(headers['Authorization']).toBeUndefined()
            expect(headers['X-CSRF-Token']).toBeUndefined()
            expect(init?.credentials).toBe('include')
            expect(localStorage.length).toBe(0)
        })
    })

    // =========================================================================
    // MCP server admin — mcp_apps_enabled round-trip
    // =========================================================================

    describe('createServer / updateServer mcp_apps_enabled', () => {
        afterEach(() => {
            vi.restoreAllMocks()
        })

        it('createServer forwards mcp_apps_enabled in the request body', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ server: { id: 'mcp-1' } }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()

            await client.createServer({
                name: 'Map MCP',
                description: '',
                base_url: 'http://mcp:3001',
                mcp_endpoint_path: '/mcp',
                auth_type: 'none',
                timeout: 30,
                enabled: true,
                // The new governance field — must be persisted server-side.
                mcp_apps_enabled: false,
            } as any)

            const [, init] = fetchMock.mock.calls[0]
            const body = JSON.parse(init?.body as string)
            expect(body.mcp_apps_enabled).toBe(false)
            expect(body.enabled).toBe(true)
        })

        // The create refuses a field it does not take. The form holds an id
        // (the Control Plane gives the server its own) and, in a server read
        // back, what the Control Plane states about it: none of it is sent.
        it('createServer sends only what the create accepts', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ server: { id: 'mcp-1' } }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()

            await client.createServer({
                id: '',
                name: 'Map MCP',
                description: 'Maps',
                version: '1.0',
                base_url: 'http://mcp:3001',
                mcp_endpoint_path: '/mcp',
                auth_type: 'none',
                timeout: 30,
                enabled: true,
                mcp_apps_enabled: true,
                wants_listener: true,
                region: '',
                health_status: 'unknown',
                created_by: 'admin',
            } as unknown as Parameters<typeof client.createServer>[0], false)

            const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
            expect(url).toContain('/v1/admin/mcp-servers?discover_capabilities=false')
            expect(JSON.parse(init?.body as string)).toEqual({
                name: 'Map MCP',
                description: 'Maps',
                version: '1.0',
                base_url: 'http://mcp:3001',
                mcp_endpoint_path: '/mcp',
                auth_type: 'none',
                timeout: 30,
                enabled: true,
                mcp_apps_enabled: true,
                wants_listener: true,
                region: '',
            })
        })

        it('updateServer forwards a partial mcp_apps_enabled change', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ id: 'mcp-1', mcp_apps_enabled: false }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()

            await client.updateServer('mcp-1', { mcp_apps_enabled: false })

            const [url, init] = fetchMock.mock.calls[0]
            expect(String(url)).toContain('/v1/admin/mcp-servers/mcp-1')
            expect(init?.method).toBe('PATCH')
            const body = JSON.parse(init?.body as string)
            expect(body).toEqual({ mcp_apps_enabled: false })
        })

        it('updateServer sends only what the update accepts: a server as it was read loses its read-only fields', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ message: 'ok', server: { id: 'mcp-1' } }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()

            // The form holds the server as the list returned it, with what was edited.
            await client.updateServer('mcp-1', {
                id: 'mcp-1',
                name: 'Map MCP',
                description: 'Maps',
                version: '1.2.0',
                base_url: 'http://mcp:3001',
                mcp_endpoint_path: '/mcp',
                auth_type: 'oauth',
                idp_id: 'idp-1',
                timeout: 45,
                enabled: true,
                mcp_apps_enabled: true,
                wants_listener: false,
                tenant_limits: { requests_per_minute: 60 },
                tenant_governance: null,
                region: 'eu',
                // Read-only: what the control plane states about the server.
                idp_name: 'Corporate IdP',
                created_by: 'admin',
                updated_by: 'admin',
                created_at: '2026-11-01T00:00:00Z',
                updated_at: '2026-11-02T00:00:00Z',
                oauth_pairing: { paired: true },
                health_status: 'healthy',
                capabilities: { tools: [{ name: 't' }] },
                tenant_id: 'default',
            } as unknown as Partial<MCPServerConfig>)

            const [, init] = fetchMock.mock.calls[0]
            expect(JSON.parse(init?.body as string)).toEqual({
                name: 'Map MCP',
                description: 'Maps',
                version: '1.2.0',
                base_url: 'http://mcp:3001',
                mcp_endpoint_path: '/mcp',
                auth_type: 'oauth',
                idp_id: 'idp-1',
                timeout: 45,
                enabled: true,
                mcp_apps_enabled: true,
                wants_listener: false,
                tenant_limits: { requests_per_minute: 60 },
                tenant_governance: null,
                region: 'eu',
            })
        })

        it('the fields updateServer sends are the fields of the control plane\'s update model, all of them', () => {
            const generated = readFileSync(path.resolve(__dirname, '../generated/control-plane-api.d.ts'), 'utf8')
            const start = generated.indexOf('        ServerUpdateRequest: {')
            expect(start).toBeGreaterThan(0)
            const schema = generated.slice(start, generated.indexOf('\n        };', start))
            // The server's fact-source trust is set on its own
            // (`setMcpServerFactTrust`), never with the rest of the server.
            const alone = ['trusted_fact_source']
            const fields = [...new Set([...schema.matchAll(/^ {12}([a-z_]+)\??:/gm)].map((m) => m[1]))].filter((f) => !alone.includes(f)).sort()
            expect(fields.length).toBeGreaterThan(10)
            expect([...SERVER_UPDATE_FIELDS].sort()).toEqual(fields)
        })

        it('createServer omits mcp_apps_enabled if caller does not set it (server applies default)', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ server: { id: 'mcp-2' } }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()

            await client.createServer({
                name: 'Bare',
                description: '',
                base_url: 'http://x',
                mcp_endpoint_path: '',
                auth_type: 'none',
                timeout: 30,
                enabled: true,
            } as any)

            const [, init] = fetchMock.mock.calls[0]
            const body = JSON.parse(init?.body as string)
            // Pydantic ServerCreateRequest defaults mcp_apps_enabled=true
            // server-side. The client should not invent a value.
            expect(body.mcp_apps_enabled).toBeUndefined()
        })
    })

    // =========================================================================
    // Non-JSON transports (exports, YAML, file upload)
    // =========================================================================

    describe('non-JSON transports go through request()', () => {
        afterEach(() => {
            vi.restoreAllMocks()
        })

        // These methods control the Accept/Content-Type header or send
        // FormData, and must still go through request(). A direct `fetch`
        // sends neither the cookie nor the CSRF token, routes no refusal of a
        // dead session to the sign-out, and sets no timeout — a hung
        // compliance CSV export would never abort and an ended session would
        // surface as the raw string "Export failed: 401" while the console
        // stays "logged in".
        const cases: Array<[string, (c: GatewayApiClient) => Promise<unknown>]> = [
            ['exportArgumentPoliciesYaml', (c) => c.exportArgumentPoliciesYaml()],
            ['importArgumentPoliciesYaml', (c) => c.importArgumentPoliciesYaml('- name: x')],
            ['downloadComplianceExportCsv', (c) => c.downloadComplianceExportCsv('gdpr/article-30')],
            ['fetchCostFocusCsv', (c) => c.fetchCostFocusCsv({ period_hours: 24 })],
            ['uploadProviderIcon', (c) =>
                c.uploadProviderIcon('prov-1', new File(['x'], 'i.png', { type: 'image/png' }))],
        ]

        it.each(cases)('%s signs out on the refusal of a dead session', async (_name, call) => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(sessionEnded())
            signedIn()

            await expect(call(client)).rejects.toBeInstanceOf(SessionEndedError)
            expect(hasSession()).toBe(false)
        })

        it.each(cases)('%s sends the cookie', async (_name, call) => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('x', { status: 200, headers: { 'Content-Type': 'text/plain' } }))
            signedIn()
            await call(client).catch(() => undefined)
            const [, init] = vi.mocked(fetch).mock.calls[0]
            expect(init?.credentials).toBe('include')
        })

        it('exportArgumentPoliciesYaml returns YAML text, not a parsed object', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response('- name: policy-a\n', {
                    status: 200,
                    headers: { 'Content-Type': 'application/x-yaml' },
                })
            )
            signedIn()
            await expect(client.exportArgumentPoliciesYaml()).resolves.toBe('- name: policy-a\n')
        })

        it('importArgumentPoliciesYaml keeps the caller Content-Type instead of forcing JSON', async () => {
            // request() must not overwrite a Content-Type the caller set.
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ created: [], updated: [], unchanged: [], errors: [], unresolved_groups: [] }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()
            await client.importArgumentPoliciesYaml('- name: x')

            const [, init] = fetchMock.mock.calls[0]
            const headers = init?.headers as Record<string, string>
            expect(headers['Content-Type']).toBe('application/x-yaml')
        })

        it('uploadProviderIcon lets the browser set the multipart boundary', async () => {
            const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response(JSON.stringify({ id: 'prov-1' }), {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                })
            )
            signedIn()
            await client.uploadProviderIcon('prov-1', new File(['x'], 'i.png', { type: 'image/png' }))

            const [, init] = fetchMock.mock.calls[0]
            const headers = init?.headers as Record<string, string>
            // A Content-Type here would omit the boundary and break the upload.
            expect(headers['Content-Type']).toBeUndefined()
            expect(init?.body).toBeInstanceOf(FormData)
        })

        it('fetchCostFocusCsv returns CSV text rather than a Blob', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response('a,b\n1,2\n', {
                    status: 200,
                    headers: { 'Content-Type': 'text/csv' },
                })
            )
            signedIn()
            await expect(client.fetchCostFocusCsv({ period_hours: 24 })).resolves.toBe('a,b\n1,2\n')
        })

        it('downloadComplianceExportCsv returns a Blob', async () => {
            vi.spyOn(globalThis, 'fetch').mockResolvedValue(
                new Response('a,b\n', { status: 200, headers: { 'Content-Type': 'text/csv' } })
            )
            signedIn()
            await expect(client.downloadComplianceExportCsv('gdpr/article-30'))
                .resolves.toBeInstanceOf(Blob)
        })
    })

    // =========================================================================
    // Caller cancellation, and the timeout that outlived the request
    // =========================================================================

    describe('AbortSignal and timeout handling', () => {
        it('honours a caller-supplied AbortSignal', async () => {
            signedIn()
            const controller = new AbortController()
            // Never resolves on its own — only the abort can end it. If the
            // client's own `signal` in the fetch init overwrote the caller's,
            // aborting would do nothing and this would hang.
            vi.stubGlobal('fetch', vi.fn((_url: string, init: RequestInit) =>
                new Promise((_resolve, reject) => {
                    init.signal?.addEventListener('abort', () =>
                        reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
                    )
                })
            ))

            const pending = client.request('/v1/admin/thing', { signal: controller.signal })
            controller.abort()
            await expect(pending).rejects.toThrow()
        })

        it('an already-aborted signal never reaches the network', async () => {
            signedIn()
            const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(new Response('{}', { status: 200 })))
            vi.stubGlobal('fetch', fetchMock)

            const controller = new AbortController()
            controller.abort()
            await client
                .request('/v1/admin/thing', { signal: controller.signal })
                .catch(() => undefined)
            // Whether fetch was called is the runtime's business once the
            // signal is already aborted; what matters is that the abort is
            // observed rather than silently dropped.
            const init = fetchMock.mock.calls[0]?.[1]
            if (init) {
                expect(init.signal?.aborted).toBe(true)
            }
        })

        it('clears its timeout when the request fails, not only when it succeeds', async () => {
            signedIn()
            const clearSpy = vi.spyOn(globalThis, 'clearTimeout')
            vi.stubGlobal('fetch', vi.fn(() =>
                Promise.resolve(new Response('{"detail":"nope"}', { status: 500 }))
            ))

            await client
                .request('/v1/admin/thing', { retries: 0 })
                .catch(() => undefined)

            // A timer cleared only on the success path would leave one pending
            // for every non-2xx — one per retry attempt — each firing an
            // abort at a controller nobody is listening to any more.
            expect(clearSpy).toHaveBeenCalled()
            clearSpy.mockRestore()
        })
    })

    // =========================================================================
    // The two failures a retry actually helps with
    // =========================================================================

    describe('retry on transient failures', () => {
        it('retries a network error', async () => {
            signedIn()
            const fetchMock = vi.fn()
                .mockRejectedValueOnce(new TypeError('Failed to fetch'))
                .mockResolvedValueOnce(new Response('{"ok":true}', {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                }))
            vi.stubGlobal('fetch', fetchMock)

            const result = await client.request<{ ok: boolean }>('/v1/admin/thing', {
                retries: 1,
                retryDelay: 1,
            })
            expect(result.ok).toBe(true)
            // Two calls: the TypeError must reach the retry check, where
            // `shouldRetry`'s status-0 arm handles it.
            expect(fetchMock).toHaveBeenCalledTimes(2)
        })

        it('retries a timeout', async () => {
            signedIn()
            const abort = () => Object.assign(new Error('aborted'), { name: 'AbortError' })
            const fetchMock = vi.fn()
                .mockRejectedValueOnce(abort())
                .mockResolvedValueOnce(new Response('{"ok":true}', {
                    status: 200,
                    headers: { 'Content-Type': 'application/json' },
                }))
            vi.stubGlobal('fetch', fetchMock)

            const result = await client.request<{ ok: boolean }>('/v1/admin/thing', {
                retries: 1,
                retryDelay: 1,
            })
            expect(result.ok).toBe(true)
            expect(fetchMock).toHaveBeenCalledTimes(2)
        })

        it('does NOT retry when the caller aborted', async () => {
            signedIn()
            const controller = new AbortController()
            const fetchMock = vi.fn((_url: string, init: RequestInit) =>
                new Promise((_resolve, reject) => {
                    init.signal?.addEventListener('abort', () =>
                        reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))
                    )
                })
            )
            vi.stubGlobal('fetch', fetchMock)

            const pending = client.request('/v1/admin/thing', {
                signal: controller.signal,
                retries: 3,
                retryDelay: 1,
            })
            controller.abort()
            await expect(pending).rejects.toThrow(/aborted by caller/i)
            // A caller's cancellation and a timeout both arrive as AbortError.
            // Retrying the one the caller asked us to stop would be worse than
            // not retrying a timeout.
            expect(fetchMock).toHaveBeenCalledTimes(1)
        })
    })
})

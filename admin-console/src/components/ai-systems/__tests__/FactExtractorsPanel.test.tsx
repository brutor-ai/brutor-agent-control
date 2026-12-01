/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ list: vi.fn(), test: vi.fn(), create: vi.fn(), update: vi.fn(), del: vi.fn(), group: vi.fn() }));
const auth = vi.hoisted(() => ({
    permissions: new Set<string>(['run_policy:read', 'run_policy:manage']),
    gatewayClient: {
        listFactExtractors: (...a: unknown[]): unknown => mocks.list(...a),
        testFactExtractor: (...a: unknown[]): unknown => mocks.test(...a),
        createFactExtractor: (...a: unknown[]): unknown => mocks.create(...a),
        updateFactExtractor: (...a: unknown[]): unknown => mocks.update(...a),
        deleteFactExtractor: (...a: unknown[]): unknown => mocks.del(...a),
        fetchResourceGroup: (...a: unknown[]): unknown => mocks.group(...a),
        fetchProxyLogs: vi.fn().mockResolvedValue({ logs: [] }),
    },
    hasPermission: (p: string): boolean => auth.permissions.has(p),
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));

import FactExtractorsPanel from '../FactExtractorsPanel';

const EXT = { id: 'e1', action: 'mcp:bureau/verify', phase: 'response', version: 1, facts: [{ name: 'verified', path: '/structuredContent/verified', type: 'boolean', sensitive: false }, { name: 'applicant_id', path: '/structuredContent/applicant_id', type: 'string', sensitive: true }] };

describe('FactExtractorsPanel', () => {
    beforeEach(() => {
        mocks.list.mockResolvedValue({ extractors: [EXT], maxExtractors: 32 });
        mocks.group.mockResolvedValue({ server_configs: [] });
        mocks.test.mockReset(); mocks.create.mockReset(); mocks.del.mockReset();
        auth.permissions = new Set(['run_policy:read', 'run_policy:manage']);
    });

    it('lists the extractors per action with their facts', async () => {
        render(<FactExtractorsPanel aiSystemId="s1" />);
        const row = await screen.findByTestId('fe-row-e1');
        expect(row).toHaveTextContent('mcp:bureau/verify');
        expect(row).toHaveTextContent('/structuredContent/verified');
        expect(row).toHaveTextContent(/sensitive/);
    });

    it('tests against a pasted result and shows facts, masks and absent facts', async () => {
        mocks.test.mockResolvedValue({ facts: { verified: true, applicant_id: '(sensitive)' }, absent: [{ name: 'checked_at', why: 'missing' }], factsState: 'extracted', sourceTrusted: true });
        render(<FactExtractorsPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('fe-test-e1'));
        fireEvent.change(screen.getByTestId('fe-test-result'), { target: { value: '{"structuredContent":{"verified":true}}' } });
        fireEvent.click(screen.getByTestId('fe-test-run'));
        const out = await screen.findByTestId('fe-test-output');
        expect(out).toHaveTextContent('(sensitive)');
        expect(out).toHaveTextContent('checked_at');
        expect(out).toHaveTextContent('missing');
        expect(mocks.test.mock.calls[0][1]).toMatchObject({ extractor: { action: 'mcp:bureau/verify' }, result: { structuredContent: { verified: true } } });
    });

    it('says an untrusted source yields nothing, and refuses a result that is not JSON', async () => {
        mocks.test.mockResolvedValue({ facts: null, absent: [], factsState: 'untrusted', sourceTrusted: false });
        render(<FactExtractorsPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('fe-test-e1'));
        fireEvent.change(screen.getByTestId('fe-test-result'), { target: { value: '{' } });
        fireEvent.click(screen.getByTestId('fe-test-run'));
        expect(screen.getByTestId('fe-test-error')).toBeInTheDocument();
        expect(mocks.test).not.toHaveBeenCalled();
        fireEvent.change(screen.getByTestId('fe-test-result'), { target: { value: '{}' } });
        fireEvent.click(screen.getByTestId('fe-test-run'));
        expect(await screen.findByTestId('fe-test-output')).toHaveTextContent(/not a trusted fact source/i);
    });

    it('tests a recorded call by id', async () => {
        mocks.test.mockResolvedValue({ facts: {}, absent: [], factsState: 'extracted', sourceTrusted: true });
        render(<FactExtractorsPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('fe-test-e1'));
        fireEvent.change(screen.getByTestId('fe-test-log-id'), { target: { value: 'log-9' } });
        fireEvent.click(screen.getByTestId('fe-test-run'));
        await waitFor(() => expect(mocks.test).toHaveBeenCalled());
        expect(mocks.test.mock.calls[0][1]).toMatchObject({ proxy_log_id: 'log-9' });
    });

    it('creates an extractor and shows server problems', async () => {
        mocks.create.mockRejectedValue({ details: { detail: { code: 'fact_extractor_invalid', problems: [{ path: '/facts/0/path', problem: 'must start with /' }] } } });
        render(<FactExtractorsPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('fe-new'));
        fireEvent.change(screen.getByTestId('fe-action'), { target: { value: 'mcp:a/b' } });
        fireEvent.click(screen.getByTestId('fe-add-fact'));
        fireEvent.change(screen.getByTestId('fe-fact-name-0'), { target: { value: 'ok' } });
        fireEvent.change(screen.getByTestId('fe-fact-path-0'), { target: { value: 'ok' } });
        fireEvent.click(screen.getByTestId('fe-save'));
        expect(await screen.findByTestId('fe-problem-/facts/0/path')).toHaveTextContent('must start with /');
    });

    it('offers no write without run_policy:manage', async () => {
        auth.permissions = new Set(['run_policy:read']);
        render(<FactExtractorsPanel aiSystemId="s1" />);
        await screen.findByTestId('fe-row-e1');
        expect(screen.queryByTestId('fe-new')).toBeNull();
        expect(screen.getByTestId('fe-test-e1')).toBeInTheDocument();
    });

    it('says the actions of the AI System could not be read, with what the other side said', async () => {
        mocks.group.mockRejectedValue(new Error('The gateway is not reachable'));
        render(<FactExtractorsPanel aiSystemId="s1" />);
        expect(await screen.findByTestId('read-failed')).toHaveTextContent(/Failed to load the actions of the AI System.*not reachable/);
        expect(await screen.findByTestId('fe-row-e1')).toBeInTheDocument();
    });
});

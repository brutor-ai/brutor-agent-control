/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Guardrail test dialog.
 *
 * Pinned: the exact test request (trimmed content, the check surface and the saved
 * config the gateway runs), and the verdict banner matching the gateway's answer. A
 * dialog that reads "Content Passed" when the configuration does not run on the
 * surface would be false assurance, so that case says so instead.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import { getActionConfig } from '../../../lib/guardrailTypes';

const gateway = { testGuardrails: vi.fn(), listGuardrailConfigs: vi.fn() };
const toast = { success: vi.fn(), error: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));

import GuardrailTestPanel from '../GuardrailTestPanel';

const onClose = vi.fn();
const CONFIGS = [
    { id: 'c1', name: 'Strict', is_default: true, enabled: true },
    { id: 'c2', name: 'Off one', is_default: false, enabled: false },
];
const PASSED = {
    blocked: false, action: 'allow', violations: [], notes: [], duration_ms: 12.34,
    surface: 'chat_input', config_id: 'c1', config_name: 'Strict',
};

const typeContent = (v: string) =>
    fireEvent.change(screen.getByPlaceholderText('Enter or paste content to check against guardrails...'), {
        target: { value: v },
    });
const run = () => fireEvent.click(screen.getByRole('button', { name: 'Run Guardrail Test' }));
const open = async (initialConfigId?: string) => {
    render(<GuardrailTestPanel onClose={onClose} initialConfigId={initialConfigId} />);
    await waitFor(() => expect(screen.queryByText('Loading configurations...')).toBeNull());
};
/** The selects in order: configuration, surface. */
const selects = () => screen.getAllByRole<HTMLSelectElement>('combobox');

describe('GuardrailTestPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        gateway.testGuardrails.mockReset();
        gateway.listGuardrailConfigs.mockReset();
        gateway.listGuardrailConfigs.mockResolvedValue({ configs: CONFIGS });
        gateway.testGuardrails.mockResolvedValue(PASSED);
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('sends trimmed content on the default surface for the first config', async () => {
        await open();
        expect(screen.getByRole('button', { name: 'Run Guardrail Test' })).toBeDisabled();
        typeContent('  hello  ');
        run();
        await waitFor(() =>
            expect(gateway.testGuardrails).toHaveBeenCalledWith({
                content: 'hello',
                surface: 'chat_input',
                config_id: 'c1',
            }),
        );
    });

    it('offers no auto-resolve: a test runs one saved configuration', async () => {
        await open();
        expect(screen.queryByRole('option', { name: /Auto-resolve/ })).toBeNull();
    });

    it('labels default and disabled configs, and starts on the requested one', async () => {
        await open('c2');
        expect(screen.getByRole('option', { name: 'Strict ★ Default' })).toBeInTheDocument();
        expect(screen.getByRole('option', { name: 'Off one (disabled)' })).toBeInTheDocument();
        typeContent('x');
        run();
        await waitFor(() => expect(gateway.testGuardrails).toHaveBeenCalled());
        expect(gateway.testGuardrails.mock.calls[0][0]).toMatchObject({ config_id: 'c2' });
    });

    it('auto-selects the only config there is', async () => {
        gateway.listGuardrailConfigs.mockResolvedValue({ configs: [CONFIGS[0]] });
        await open();
        expect(selects()[0].value).toBe('c1');
    });

    it('says when there are no configs', async () => {
        gateway.listGuardrailConfigs.mockResolvedValue({ configs: [] });
        await open();
        expect(screen.getByText('No guardrail configurations found. Create one first.')).toBeInTheDocument();
    });

    it.todo('BUG: a failed config list reads as "No guardrail configurations found. Create one first." (GuardrailTestPanel.tsx load catch only logs)');

    it('offers every check surface and sends the choice', async () => {
        await open();
        const [config, surface] = selects();
        expect(selects()).toHaveLength(2);
        const offered = Array.from(surface.options).map((o) => o.value);
        expect(offered).toContain('mcp_output');
        expect(offered).toContain('a2a_inbound');
        expect(offered).not.toContain('mcp');
        fireEvent.change(surface, { target: { value: 'mcp_output' } });
        fireEvent.change(config, { target: { value: 'c2' } });
        typeContent('x');
        run();
        await waitFor(() =>
            expect(gateway.testGuardrails).toHaveBeenCalledWith({ content: 'x', surface: 'mcp_output', config_id: 'c2' }),
        );
    });

    it('an example fills the content and clears a stale verdict', async () => {
        await open();
        typeContent('x');
        run();
        await screen.findByText('Content Passed');
        fireEvent.click(screen.getByRole('button', { name: 'Clean input' }));
        expect(screen.queryByText('Content Passed')).toBeNull();
        expect(screen.getByRole<HTMLTextAreaElement>('textbox').value).toMatch(/capital of France/);
    });

    it('reports a pass with timing and the configuration tested', async () => {
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText('Content Passed')).toBeInTheDocument();
        expect(screen.getByText('12.3ms')).toBeInTheDocument();
        expect(screen.getByText('Tested against:')).toBeInTheDocument();
    });

    it('does not read as a clean pass when the configuration is off on the surface', async () => {
        gateway.testGuardrails.mockResolvedValue({
            ...PASSED,
            notes: [{ kind: 'surface_off', check: null, message: 'chat_input is off in this configuration' }],
        });
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText('No Checks Ran')).toBeInTheDocument();
        expect(screen.queryByText('Content Passed')).toBeNull();
        expect(screen.getByText(/chat_input is off in this configuration/)).toBeInTheDocument();
    });

    it('shows the content as forwarded, and a skipped check', async () => {
        gateway.testGuardrails.mockResolvedValue({
            ...PASSED,
            action: 'redact',
            violations: [{ action: 'redact', check: 'pii', message: 'email' }],
            redacted_content: 'mail [REDACTED-EMAIL]',
            notes: [{ kind: 'skipped', check: 'toxic_content', message: 'provider timed out' }],
        });
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText('mail [REDACTED-EMAIL]')).toBeInTheDocument();
        expect(screen.getByText('Check skipped (fail open)')).toBeInTheDocument();
        expect(screen.getByText(/provider timed out/)).toBeInTheDocument();
    });

    it('shows a block with each violation', async () => {
        gateway.testGuardrails.mockResolvedValue({
            blocked: true,
            action: 'block',
            duration_ms: 3,
            notes: [],
            surface: 'chat_input',
            config_id: 'c1',
            config_name: 'Strict',
            violations: [
                { action: 'block', check: 'pii', config_name: 'Strict', message: 'SSN found' },
                { action: 'warn', check: 'toxic', message: 'rude' },
            ],
        });
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText('Content Blocked')).toBeInTheDocument();
        expect(screen.getByText('2 Violations')).toBeInTheDocument();
        expect(screen.getByText('SSN found')).toBeInTheDocument();
        expect(screen.getByText('rude')).toBeInTheDocument();
        expect(screen.getAllByText(getActionConfig('block').label).length).toBeGreaterThan(0);
    });

    it('distinguishes violations that did not block', async () => {
        gateway.testGuardrails.mockResolvedValue({
            blocked: false,
            action: 'redact',
            duration_ms: 3,
            notes: [],
            surface: 'chat_input',
            config_id: 'c1',
            config_name: 'Strict',
            redacted_content: 'x',
            violations: [{ action: 'redact', check: 'pii', message: 'email' }],
        });
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText('Violations Detected')).toBeInTheDocument();
        expect(screen.getByText('1 Violation')).toBeInTheDocument();
    });

    it.each([
        [new Error('The gateway could not run the test'), 'The gateway could not run the test'],
        [{ message: 'This configuration names a provider the gateway does not have' }, 'This configuration names a provider the gateway does not have'],
        [{}, 'Test failed'],
    ])('reports a failed run: %#', async (rejection, shown) => {
        gateway.testGuardrails.mockRejectedValue(rejection);
        await open();
        typeContent('x');
        run();
        expect(await screen.findByText(shown)).toBeInTheDocument();
        expect(toast.error).toHaveBeenCalledWith('Test Failed', shown);
        expect(screen.queryByText('Content Passed')).toBeNull();
    });

    it('closes from the footer', async () => {
        await open();
        fireEvent.click(screen.getByRole('button', { name: 'Close' }));
        expect(onClose).toHaveBeenCalledTimes(1);
    });
});

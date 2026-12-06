/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The documents a model carries as the Control Plane holds them: its
 * capabilities (the catalogue's description, a closed document), its
 * request defaults (response format, stream options, tools, in the
 * provider's wire names) and its metadata (the operator's own). The form
 * sends each back as it was stored, so a save of an unchanged model never
 * changes one.
 */

import { describe, expect, it, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import type React from 'react';
import LLModelForm from '../components/llm/config/LLModelForm';

vi.mock('react-hot-toast', () => ({ default: { success: vi.fn(), error: vi.fn() } }));
// The form asks before it deletes a stored key; these tests never answer one.
vi.mock('../components/common/ConfirmationDialog', () => ({ useConfirm: () => vi.fn().mockResolvedValue(true) }));
vi.mock('../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: {}, groupTree: [] }) }));
vi.mock('../hooks/useLlmProviders', () => ({
    useLlmProviders: () => ({
        providers: [{ id: 'p-openai', key: 'openai', display_name: 'OpenAI', enabled: true }],
        loading: false,
    }),
}));

const CAPABILITIES = {
    context_window: 400000,
    max_output_tokens: 128000,
    modalities: ['text', 'vision'],
    supports_function_calling: true,
    supports_response_schema: true,
};
const RESPONSE_FORMAT = {
    type: 'json_schema',
    json_schema: { name: 'refund', schema: { type: 'object', properties: { order_id: { type: 'string' } } }, strict: true },
};
const STREAM_OPTIONS = { include_usage: true };
const TOOLS = [{ type: 'function', function: { name: 'get_order', parameters: { type: 'object' } } }];
const METADATA = { owner: 'platform-team', cost_center: 'cc-114' };

const baseModel = {
    id: 'llm-existing',
    tenant_id: 't1',
    name: 'Existing Model',
    description: 'desc',
    provider: 'openai',
    model_name: 'gpt-test',
    mode: 'chat',
    api_url_auto_discovered: true,
    api_url: '',
    auth_type: 'api_key',
    default_temperature: 0.7,
    default_max_tokens: 4096,
    timeout: 60,
    enabled: true,
    supports_function_calling: true,
    health_status: { status: 'unknown' },
    performance_metrics: {},
    capabilities: CAPABILITIES,
    response_format: RESPONSE_FORMAT,
    stream_options: STREAM_OPTIONS,
    tools: TOOLS,
    model_metadata: METADATA,
    created_at: '2026-05-13T00:00:00Z',
    updated_at: '2026-05-13T00:00:00Z',
};

type FormModel = React.ComponentProps<typeof LLModelForm>['model'];

function renderForm(over: Record<string, unknown> = {}) {
    const onSave = vi.fn(() => Promise.resolve(undefined));
    render(
        <LLModelForm model={{ ...baseModel, ...over } as unknown as FormModel} onSave={onSave} onClose={vi.fn()} />,
    );
    return { onSave };
}

async function save(onSave: ReturnType<typeof renderForm>['onSave']) {
    fireEvent.click(screen.getByRole('button', { name: /save model/i }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return (onSave.mock.calls[0] as unknown as [Record<string, unknown>])[0];
}

afterEach(cleanup);

describe("LLModelForm: a model's documents round-trip", () => {
    it('sends the capabilities back as stored, every member the catalogue wrote included', async () => {
        const { onSave } = renderForm();
        const sent = await save(onSave);
        expect(sent.capabilities).toEqual(CAPABILITIES);
    });

    it('sends the request defaults and the metadata back as stored, in the wire names', async () => {
        const { onSave } = renderForm();
        const sent = await save(onSave);
        expect(sent).toMatchObject({
            response_format: RESPONSE_FORMAT,
            stream_options: STREAM_OPTIONS,
            tools: TOOLS,
            model_metadata: METADATA,
        });
    });

    it('sends no capabilities for a model that has none', async () => {
        const { onSave } = renderForm({ capabilities: null });
        const sent = await save(onSave);
        expect(sent.capabilities).toBeUndefined();
    });
});

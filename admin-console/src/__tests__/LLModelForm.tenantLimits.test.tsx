/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A model's tenant-wide limits as the form sends them: a media model's
 * media limits at the top level of the document (the gateway reads them
 * there, and the Control Plane refuses a block keyed by the mode), and an
 * embedding model's as an LLM limits document (embeddings are counted
 * against the LLM limits).
 */

import { describe, expect, it, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import type React from 'react';
import LLModelForm from '../components/llm/config/LLModelForm';

vi.mock('react-hot-toast', () => ({ default: { success: vi.fn(), error: vi.fn() } }));
// The form asks before it deletes a stored key; these tests never answer one.
vi.mock('../components/common/ConfirmationDialog', () => ({ useConfirm: () => vi.fn().mockResolvedValue(true) }));
vi.mock('../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: {}, groupTree: [] }) }));
vi.mock('../hooks/useLlmProviders', () => ({ useLlmProviders: () => ({ providers: [], loading: false }) }));

const baseModel = {
    id: 'llm-existing',
    tenant_id: 't1',
    name: 'Existing Model',
    description: 'desc',
    provider: 'openai',
    model_name: 'gpt-image-1',
    mode: 'image_generation',
    api_url_auto_discovered: true,
    api_url: '',
    auth_type: 'api_key',
    default_temperature: 0.7,
    default_max_tokens: 4096,
    timeout: 60,
    enabled: true,
    health_status: { status: 'unknown' },
    performance_metrics: {},
    created_at: '2026-05-13T00:00:00Z',
    updated_at: '2026-05-13T00:00:00Z',
};

type FormModel = React.ComponentProps<typeof LLModelForm>['model'];

function renderForm(over: Record<string, unknown>) {
    const onSave = vi.fn(() => Promise.resolve(undefined));
    render(<LLModelForm model={{ ...baseModel, ...over } as unknown as FormModel} onSave={onSave} onClose={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: /^Limits/ }));
    return { onSave };
}

async function saved(onSave: ReturnType<typeof renderForm>['onSave']): Promise<Record<string, unknown>> {
    fireEvent.click(screen.getByRole('button', { name: /save model/i }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return (onSave.mock.calls[0] as unknown as [Record<string, unknown>])[0];
}

const input = (label: string) => {
    const field = screen.getByText(label).parentElement?.querySelector('input');
    if (!field) throw new Error(`no input labelled ${label}`);
    return field;
};

afterEach(cleanup);

describe("LLModelForm: a model's tenant-wide limits", () => {
    it("sends a media model's limits at the top level, keeping what is stored beside them", async () => {
        const { onSave } = renderForm({ tenant_limits: { monthly_images: 900, budget: { daily_limit_usd: 2 } } });
        expect(input('Monthly images').value).toBe('900');
        fireEvent.change(input('Daily images'), { target: { value: '40' } });
        const sent = await saved(onSave);
        expect(sent.tenant_limits).toEqual({ monthly_images: 900, daily_images: 40, budget: { daily_limit_usd: 2 } });
    });

    it("edits an embedding model's limits as an LLM limits document", async () => {
        const { onSave } = renderForm({ mode: 'embedding', model_name: 'text-embedding-3-small', tenant_limits: {} });
        expect(screen.queryByTestId('media-limits-embedding-unavailable')).toBeNull();
        fireEvent.change(screen.getByTestId('limit-input-budget.daily_limit_usd'), { target: { value: '3' } });
        const sent = await saved(onSave);
        expect(sent.tenant_limits).toEqual({ budget: { daily_limit_usd: 3 } });
    });
});

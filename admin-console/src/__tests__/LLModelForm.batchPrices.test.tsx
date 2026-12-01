/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A model's batch prices on the Cost tab: the price per 1M input and output
 * tokens a batch job of the model is costed at. The Control Plane takes each
 * as a number of 0 or more, or nothing (a batch job is then costed at the
 * model's standard price); the form refuses what the API would and sends a
 * blank as null, so a stored price can be removed.
 */

import { describe, expect, it, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import type React from 'react';
import LLModelForm from '../components/llm/config/LLModelForm';

vi.mock('../components/common/ConfirmationDialog', () => ({ useConfirm: () => vi.fn().mockResolvedValue(true) }));

vi.mock('react-hot-toast', () => ({ default: { success: vi.fn(), error: vi.fn() } }));
vi.mock('../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: {}, groupTree: [] }) }));
vi.mock('../hooks/useLlmProviders', () => ({
    useLlmProviders: () => ({
        providers: [{ id: 'p-openai', key: 'openai', display_name: 'OpenAI', enabled: true }],
        loading: false,
    }),
}));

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
    health_status: { status: 'unknown' },
    performance_metrics: {},
    cost_per_input_token: 2,
    cost_per_output_token: 8,
    created_at: '2026-05-13T00:00:00Z',
    updated_at: '2026-05-13T00:00:00Z',
};

type FormModel = React.ComponentProps<typeof LLModelForm>['model'];

function renderForm(over: Record<string, unknown> = {}) {
    const onSave = vi.fn(() => Promise.resolve(undefined));
    render(
        <LLModelForm
            model={{ ...baseModel, ...over } as unknown as FormModel}
            onSave={onSave}
            onClose={vi.fn()}
        />,
    );
    fireEvent.click(screen.getByRole('button', { name: /^cost/i }));
    return { onSave };
}

const input = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const BATCH_IN = 'Batch input cost (USD per 1M tokens)';
const BATCH_OUT = 'Batch output cost (USD per 1M tokens)';

async function save(onSave: ReturnType<typeof renderForm>['onSave']) {
    fireEvent.click(screen.getByRole('button', { name: /save model/i }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return (onSave.mock.calls[0] as unknown as [Record<string, unknown>])[0];
}

afterEach(cleanup);

describe("LLModelForm: a model's batch prices", () => {
    it('shows the stored batch prices', () => {
        renderForm({ batch_cost_per_input_token: 1, batch_cost_per_output_token: 4 });
        expect(input(BATCH_IN).value).toBe('1');
        expect(input(BATCH_OUT).value).toBe('4');
    });

    it('sends the batch prices typed in', async () => {
        const { onSave } = renderForm();
        fireEvent.change(input(BATCH_IN), { target: { value: '1.25' } });
        fireEvent.change(input(BATCH_OUT), { target: { value: '0' } });
        const sent = await save(onSave);
        expect(sent).toMatchObject({ batch_cost_per_input_token: 1.25, batch_cost_per_output_token: 0 });
    });

    it('clears a stored batch price with null when it is emptied', async () => {
        const { onSave } = renderForm({ batch_cost_per_input_token: 1, batch_cost_per_output_token: 4 });
        fireEvent.change(input(BATCH_IN), { target: { value: '' } });
        fireEvent.change(input(BATCH_OUT), { target: { value: '' } });
        const sent = await save(onSave);
        expect(sent).toMatchObject({ batch_cost_per_input_token: null, batch_cost_per_output_token: null });
    });

    it('refuses a negative batch price, as the Control Plane does, and does not save', async () => {
        const { onSave } = renderForm();
        fireEvent.change(input(BATCH_OUT), { target: { value: '-1' } });
        fireEvent.click(screen.getByRole('button', { name: /save model/i }));
        await waitFor(() =>
            expect(screen.getByTestId('batch-price-error-output')).toHaveTextContent(
                'A batch price is a number of USD per 1M tokens, 0 or more.',
            ),
        );
        expect(onSave).not.toHaveBeenCalled();
    });

    it('says what a blank batch price means', () => {
        renderForm();
        expect(screen.getByTestId('batch-prices')).toHaveTextContent(
            "Left empty, a batch job is costed at the model's standard price.",
        );
    });
});

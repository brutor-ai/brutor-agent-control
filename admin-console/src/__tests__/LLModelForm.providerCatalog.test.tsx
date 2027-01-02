/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * LLModelForm — provider dropdown sources the GLOBAL provider catalog.
 *
 * The model form's provider <select> options must come from
 * `gatewayClient.listProviderCatalog()` (the full browse list) — NOT the
 * per-tenant *configured* `useLlmProviders()` list — so any provider is
 * pickable when manually adding a model. The backend auto-imports the
 * chosen provider into `llm_providers` on save.
 *
 * Coverage:
 *   1. ADD flow: every catalog provider appears as an option (incl. ones
 *      NOT in the configured-providers list), grouped by category→tier.
 *   2. ADD flow: the icon preview renders the slug brand mark (no upload
 *      control — there's no configured provider id to upload against).
 *   3. EDIT flow with a configured provider: the upload control shows.
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import LLModelForm from '../components/llm/config/LLModelForm';
import { buildLLModelConfig } from '../test/llm/llmModelConfig';

vi.mock('../components/common/ConfirmationDialog', () => ({ useConfirm: () => vi.fn().mockResolvedValue(true) }));

vi.mock('react-hot-toast', () => ({
    default: { success: vi.fn(), error: vi.fn() },
}));

// Configured providers (per-tenant). Deliberately a SMALL subset so we can
// prove the dropdown isn't sourced from here alone; and two the administrator
// made, one of them switched off.
vi.mock('../hooks/useLlmProviders', () => ({
    useLlmProviders: () => ({
        providers: [
            {
                id: 'p-openai',
                key: 'openai',
                display_name: 'OpenAI',
                category: 'chat',
                has_icon: true,
                enabled: true,
            },
            {
                id: 'p-own', key: 'team-vllm', display_name: 'Team vLLM server', category: 'self_hosted', enabled: true,
                default_api_url: 'https://vllm.example.test/v1', default_auth_type: 'none',
            },
            { id: 'p-off', key: 'old-server', display_name: 'Old server', category: 'self_hosted', enabled: false },
        ],
        loading: false,
    }),
}));

const mockListProviderCatalog = vi.fn();

const _stableGatewayClient = {
    listProviderCatalog: mockListProviderCatalog,
    getProviderIconUrl: () => 'https://x/icon',
    uploadProviderIcon: vi.fn(),
};

vi.mock('../hooks/useGateway', () => ({
    useGateway: () => ({ gatewayClient: _stableGatewayClient, groupTree: [] }),
}));

const CATALOG = [
    { id: 'provcat-openai', key: 'openai', display_name: 'OpenAI', category: 'chat', icon_url: null },
    { id: 'provcat-anthropic', key: 'anthropic', display_name: 'Anthropic', category: 'chat', icon_url: null },
    // NOT in the configured list — proves we source the catalog.
    { id: 'provcat-voyage', key: 'voyage', display_name: 'Voyage AI', category: 'embeddings', icon_url: null },
    { id: 'provcat-ollama', key: 'ollama', display_name: 'Ollama', category: 'self_hosted', icon_url: null },
];

const baseModel = buildLLModelConfig({ id: 'llm-existing', name: 'Existing Model' });

function renderForm(model: Parameters<typeof LLModelForm>[0]['model'] | null = null) {
    render(
        <LLModelForm model={model} onSave={vi.fn(async () => undefined)} onClose={vi.fn()} />,
    );
}

describe('LLModelForm — provider dropdown sources the catalog', () => {
    beforeEach(() => {
        mockListProviderCatalog.mockReset();
        mockListProviderCatalog.mockResolvedValue({ providers: CATALOG, total: CATALOG.length });
    });

    it('lists every catalog provider as an option (ADD flow)', async () => {
        renderForm(null);

        await waitFor(() => expect(mockListProviderCatalog).toHaveBeenCalled());

        // Catalog providers appear as options — including ones NOT in the
        // configured-providers list (voyage / ollama / anthropic).
        await waitFor(() => {
            expect(
                screen.getByRole('option', { name: 'Voyage AI' }),
            ).toBeInTheDocument();
        });
        expect(screen.getByRole('option', { name: 'Anthropic' })).toBeInTheDocument();
        expect(screen.getByRole('option', { name: 'Ollama' })).toBeInTheDocument();
        expect(screen.getByRole('option', { name: 'OpenAI' })).toBeInTheDocument();

        // No "(disabled)" suffix logic — catalog has no per-tenant enabled state.
        expect(screen.queryByText(/\(disabled\)/)).toBeNull();
    });

    it('shows the slug brand mark (not the upload control) in the ADD flow', async () => {
        renderForm(null);
        await waitFor(() => expect(mockListProviderCatalog).toHaveBeenCalled());

        // The ADD flow renders ProviderLogo + an explanatory note; there is
        // no "Upload icon" / "Replace icon" button.
        await waitFor(() => {
            expect(
                screen.getByText(/imported automatically when the model is saved/i),
            ).toBeInTheDocument();
        });
        expect(screen.queryByText(/Upload icon/i)).toBeNull();
        expect(screen.queryByText(/Replace icon/i)).toBeNull();
    });

    it('shows the upload control in the EDIT flow for a configured provider', async () => {
        renderForm(baseModel);
        await waitFor(() => expect(mockListProviderCatalog).toHaveBeenCalled());

        // openai is in the configured-providers list (has_icon=true) → upload
        // control with "Replace icon".
        await waitFor(() => {
            expect(screen.getByText(/Replace icon/i)).toBeInTheDocument();
        });
        // The ADD-flow auto-import note must NOT appear here.
        expect(
            screen.queryByText(/imported automatically when the model is saved/i),
        ).toBeNull();
    });

    it('keeps the sections at the left in place when a field is left, so that the click on one arrives', async () => {
        renderForm(null);
        await screen.findByRole('option', { name: 'Voyage AI' });
        const model = screen.getByPlaceholderText('e.g., gpt-5.2');
        fireEvent.focus(model);
        fireEvent.change(model, { target: { value: 'my-model' } });
        const section = screen.getByRole('button', { name: 'API' });
        fireEvent.mouseDown(section);
        // The field is left now, and the form says whether it is filled in well.
        fireEvent.blur(model);
        expect(screen.getByRole('button', { name: 'API' })).toBe(section);
    });

    it('offers a provider the administrator made, and starts with its address and sign-in', async () => {
        const onSave = vi.fn(async (_model: Record<string, unknown>) => undefined);
        render(<LLModelForm model={null} onSave={onSave as never} onClose={vi.fn()} />);
        const own = await screen.findByRole('option', { name: 'Team vLLM server' });
        expect(own.closest('optgroup')).toHaveAttribute('label', 'Your own providers');
        // Switched off: none of its models would be served.
        expect(screen.queryByRole('option', { name: 'Old server' })).toBeNull();

        const select = own.closest('select') as HTMLSelectElement;
        fireEvent.change(select, { target: { value: 'team-vllm' } });
        fireEvent.change(document.getElementById('name') as HTMLInputElement, { target: { value: 'team-model' } });
        fireEvent.change(screen.getByPlaceholderText('e.g., gpt-5.2'), { target: { value: 'llama-4' } });
        fireEvent.submit(select.closest('form') as HTMLFormElement);
        await waitFor(() => expect(onSave).toHaveBeenCalled());
        expect(onSave.mock.calls[0][0]).toMatchObject({
            provider: 'team-vllm', model_name: 'llama-4', api_url: 'https://vllm.example.test/v1', api_url_auto_discovered: false, auth_type: 'none',
        });
    });

    it('takes the address of such a provider away again when another is chosen', async () => {
        renderForm(null);
        await screen.findByRole('option', { name: 'Team vLLM server' });
        const choose = (value: string) => {
            fireEvent.change(screen.getByRole('option', { name: 'OpenAI' }).closest('select') as HTMLSelectElement, { target: { value } });
        };
        const address = () => screen.queryByRole<HTMLInputElement>('textbox', { name: /API URL/ });
        choose('team-vllm');
        fireEvent.click(screen.getByRole('button', { name: 'API' }));
        expect(address()?.value).toBe('https://vllm.example.test/v1');
        expect(screen.getByLabelText<HTMLSelectElement>('Authentication Type').value).toBe('none');
        fireEvent.click(screen.getByRole('button', { name: 'General' }));
        choose('anthropic');
        fireEvent.click(screen.getByRole('button', { name: 'API' }));
        expect(address()).toBeNull();
        expect(screen.getByLabelText<HTMLSelectElement>('Authentication Type').value).toBe('api_key');
    });
});

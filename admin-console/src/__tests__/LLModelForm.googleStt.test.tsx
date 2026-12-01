/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * LLModelForm: a Google Cloud Speech-to-Text model (`google`; mode
 * `audio_transcription`).
 *
 * The gateway recognises short audio (about a minute, 10 MB) with the API key
 * or with the model's Google service account. Longer audio goes through the
 * model's Cloud Storage staging bucket (`model_metadata.gcs_staging_bucket`),
 * which takes the service account only (`auth_type: gcp_service_account`,
 * `provider_config.gcp_credentials_json`). The key is handled as Vertex AI's
 * is: never filled in from the server, sent only when typed, and what is
 * stored is what `provider_config_keys` says.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import toast from 'react-hot-toast';

import LLModelForm from '../components/llm/config/LLModelForm';

vi.mock('react-hot-toast', () => ({
    default: { success: vi.fn(), error: vi.fn() },
}));

const confirmMock = vi.hoisted(() => vi.fn<(options: { title: string; variant?: string }) => Promise<boolean>>());
vi.mock('../components/common/ConfirmationDialog', () => ({ useConfirm: () => confirmMock }));

vi.mock('../hooks/useLlmProviders', () => ({
    useLlmProviders: () => ({ providers: [], loading: false }),
}));

const CATALOG = [
    { id: 'pc-openai', key: 'openai', display_name: 'OpenAI', category: 'chat', icon_url: null },
    { id: 'pc-google', key: 'google', display_name: 'Google Cloud (TTS / STT)', category: 'audio', icon_url: null },
    { id: 'pc-vertex', key: 'vertex_ai', display_name: 'Vertex AI', category: 'chat', icon_url: null },
];

const client = {
    listProviderCatalog: vi.fn(),
    listLLMCatalog: vi.fn(),
    getProviderIconUrl: () => 'https://x/icon',
    uploadProviderIcon: vi.fn(),
};

vi.mock('../hooks/useGateway', () => ({
    useGateway: () => ({ gatewayClient: client, groupTree: [] }),
}));

// Made up here; nothing real.
const SA = '{"type":"service_account","project_id":"unit","private_key":"unit-test-private-key"}';
const KEY_LABEL = /^Service account JSON key/i;
const BUCKET_LABEL = /^Speech-to-Text staging bucket/i;

type FormModel = Parameters<typeof LLModelForm>[0]['model'];

function renderForm(model: Record<string, unknown> | null = null) {
    const onSave = vi.fn((_data: Record<string, unknown>) => Promise.resolve());
    render(<LLModelForm model={model as FormModel} onSave={onSave} onClose={vi.fn()} />);
    return onSave;
}

async function chooseProvider(key: string) {
    const option = await screen.findByRole('option', { name: CATALOG.find((p) => p.key === key)?.display_name });
    const select = option.closest('select');
    if (!select) throw new Error('no provider select');
    fireEvent.change(select, { target: { value: key } });
}

function chooseMode(value: string) {
    const select = screen.getByRole('option', { name: 'Audio Transcription' }).closest('select');
    if (!select) throw new Error('no mode select');
    fireEvent.change(select, { target: { value } });
}

function openApiTab() {
    fireEvent.click(screen.getByRole('button', { name: 'API' }));
}

function type(label: string | RegExp, value: string) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function nameTheModel() {
    fireEvent.change(document.getElementById('name') as HTMLInputElement, { target: { value: 'Speech' } });
    fireEvent.change(document.getElementById('model_name') as HTMLInputElement, { target: { value: 'latest_long' } });
}

async function newGoogleStt() {
    const onSave = renderForm();
    nameTheModel();
    await chooseProvider('google');
    chooseMode('audio_transcription');
    openApiTab();
    return onSave;
}

function authOptions(): string[] {
    return Array.from(screen.getByLabelText('Authentication Type').querySelectorAll('option')).map((o) => o.value);
}

async function save(onSave: ReturnType<typeof renderForm>): Promise<Record<string, unknown>> {
    fireEvent.click(screen.getByRole('button', { name: /save model/i }));
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return onSave.mock.calls[0][0];
}

/** Saves, and returns how many times `message` is shown once the form refused to. */
async function refusalShown(onSave: ReturnType<typeof renderForm>, message: string | RegExp): Promise<number> {
    fireEvent.click(screen.getByRole('button', { name: /save model/i }));
    await waitFor(() => expect(toast.error).toHaveBeenCalled());
    expect(onSave).not.toHaveBeenCalled();
    return screen.queryAllByText(message).length;
}

beforeEach(() => {
    confirmMock.mockReset();
    confirmMock.mockResolvedValue(true);
    vi.mocked(toast.error).mockClear();
    client.listProviderCatalog.mockReset();
    client.listProviderCatalog.mockResolvedValue({ providers: CATALOG, total: CATALOG.length });
    client.listLLMCatalog.mockReset();
    client.listLLMCatalog.mockImplementation(({ provider_key, mode }: { provider_key: string; mode: string }) =>
        Promise.resolve({ catalog: [{ id: `cat-${provider_key}`, provider_key, mode, requires_api_url: false }], total: 1 }),
    );
});

describe('LLModelForm: Google Cloud Speech-to-Text, a new model', () => {
    it('offers the service account beside the API key, and the staging bucket with when each is needed', async () => {
        await newGoogleStt();
        expect(authOptions()).toEqual(expect.arrayContaining(['api_key', 'gcp_service_account']));
        // The API key stays the default: short audio works with it.
        expect(screen.getByLabelText('Authentication Type')).toHaveValue('api_key');
        expect(screen.getByPlaceholderText('sk-...')).toBeInTheDocument();
        expect(screen.queryByLabelText(KEY_LABEL)).toBeNull();
        expect(screen.getByLabelText(BUCKET_LABEL)).toHaveValue('');
        const help = screen.getByTestId('google-stt-long-audio');
        expect(help).toHaveTextContent(/one minute/);
        expect(help).toHaveTextContent(/10 MB/);
        expect(help).toHaveTextContent(/service account/);
        expect(help).toHaveTextContent(/API key/);
    });

    it('asks for the service-account key, and for no project, location or API key, when the model authenticates with it', async () => {
        await newGoogleStt();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'gcp_service_account' } });
        expect(screen.getByLabelText(KEY_LABEL)).toHaveValue('');
        expect(screen.queryByPlaceholderText('sk-...')).toBeNull();
        expect(screen.queryByLabelText(/^GCP project ID/i)).toBeNull();
        expect(screen.queryByLabelText(/^GCP location/i)).toBeNull();
        expect(screen.queryByText(/for Vertex AI only/)).toBeNull();
    });

    it('sends the key as the provider_config the gateway reads, and the bucket in the metadata', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'gcp_service_account' } });
        type(KEY_LABEL, SA);
        type(BUCKET_LABEL, ' brutor-stt-staging ');
        const sent = await save(onSave);
        expect(sent.auth_type).toBe('gcp_service_account');
        expect(sent.provider_config).toEqual({ gcp_credentials_json: SA });
        expect(sent.model_metadata).toEqual({ gcs_staging_bucket: 'brutor-stt-staging' });
        expect(sent.api_key).toBeUndefined();
    });

    it('merges the bucket with the other metadata', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        fireEvent.change(screen.getByPlaceholderText(/"team": "platform"/), { target: { value: '{"team": "voice"}' } });
        type(BUCKET_LABEL, 'brutor-stt');
        const sent = await save(onSave);
        expect(sent.model_metadata).toEqual({ team: 'voice', gcs_staging_bucket: 'brutor-stt' });
    });

    it('saves an API-key model without a bucket: short audio needs neither', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        const sent = await save(onSave);
        expect(sent.auth_type).toBe('api_key');
        expect(sent.api_key).toBe('unit-api-key');
        expect(sent.provider_config).toBeUndefined();
    });

    it('refuses an enabled model that authenticates with a service account and has none', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'gcp_service_account' } });
        expect(await refusalShown(onSave, /^Service account JSON key is required for a model that is enabled/)).toBeGreaterThan(0);
    });

    it('refuses a key that is no service-account key, as for Vertex AI', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'gcp_service_account' } });
        type(KEY_LABEL, '{"type": "authorized_user"}');
        expect(await refusalShown(onSave, /^Service account JSON key must be the JSON file downloaded from Google Cloud/)).toBeGreaterThan(0);
    });

    it.each(['gs://brutor-stt', 'Brutor-STT', 'bucket/o/x', 'my-google-bucket'])('refuses %s as the staging bucket', async (bucket) => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        type(BUCKET_LABEL, bucket);
        expect(await refusalShown(onSave, /^Staging bucket must be a Cloud Storage bucket name/)).toBeGreaterThan(0);
    });

    it('refuses metadata JSON that is no object, rather than lose it to the bucket', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        fireEvent.change(screen.getByPlaceholderText(/"team": "platform"/), { target: { value: '{"team": ' } });
        type(BUCKET_LABEL, 'brutor-stt');
        expect(await refusalShown(onSave, /^Model metadata must be a JSON object/)).toBeGreaterThan(0);
    });
});

describe('LLModelForm: Google Cloud Speech-to-Text, a stored model', () => {
    const storedStt = {
        id: 'llm-stt',
        tenant_id: 't1',
        name: 'Speech',
        description: '',
        provider: 'google',
        model_name: 'latest_long',
        mode: 'audio_transcription',
        api_url_auto_discovered: true,
        api_url: '',
        auth_type: 'gcp_service_account',
        has_provider_config: true,
        gcp_project_id: null,
        gcp_location: null,
        provider_config_keys: { gcp_credentials_json: true },
        model_metadata: { team: 'voice', gcs_staging_bucket: 'brutor-stt' },
        default_temperature: 0.7,
        default_max_tokens: 4096,
        enabled: true,
        health_status: { status: 'unknown' },
        performance_metrics: {},
    };

    it('says a key is stored without showing it, and shows the bucket in its own field', () => {
        renderForm(storedStt);
        openApiTab();
        expect(screen.getByLabelText('Authentication Type')).toHaveValue('gcp_service_account');
        expect(screen.getByLabelText(KEY_LABEL)).toHaveValue('');
        expect(screen.getByTestId('gcp-stored-credentialsJson')).toHaveTextContent(/^Stored$/);
        expect(screen.getByLabelText(BUCKET_LABEL)).toHaveValue('brutor-stt');
        const metadata = screen.getByPlaceholderText(/"team": "platform"/);
        expect((metadata as HTMLTextAreaElement).value).toContain('voice');
        expect((metadata as HTMLTextAreaElement).value).not.toContain('gcs_staging_bucket');
    });

    it('keeps the stored key when nothing is changed, and keeps the metadata whole', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        const sent = await save(onSave);
        expect(sent.auth_type).toBe('gcp_service_account');
        expect(sent.provider_config).toBeUndefined();
        expect(sent.model_metadata).toEqual({ team: 'voice', gcs_staging_bucket: 'brutor-stt' });
    });

    it('removes the bucket when it is cleared', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        type(BUCKET_LABEL, '');
        const sent = await save(onSave);
        expect(sent.model_metadata).toEqual({ team: 'voice' });
    });

    it('sends only the key when it is replaced', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        type(KEY_LABEL, SA);
        const sent = await save(onSave);
        expect(sent.provider_config).toEqual({ gcp_credentials_json: SA });
    });

    it('clears the stored key when the model goes back to its API key', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'api_key' } });
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        const sent = await save(onSave);
        expect(sent.auth_type).toBe('api_key');
        expect(sent.provider_config).toEqual({ gcp_credentials_json: null });
    });

    it('warns that the stored key is deleted, and asks before saving, when the model goes back to its API key', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        expect(screen.queryByTestId('gcp-key-delete-warning')).toBeNull();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'api_key' } });
        const warning = screen.getByTestId('gcp-key-delete-warning');
        expect(warning).toHaveAttribute('role', 'status');
        expect(warning).toHaveTextContent(/stored service account key will be deleted/i);
        expect(screen.getByLabelText('Authentication Type')).toHaveAttribute('aria-describedby', warning.id);
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        await save(onSave);
        expect(confirmMock).toHaveBeenCalledTimes(1);
        expect(confirmMock.mock.calls[0][0]).toMatchObject({ variant: 'danger' });
        expect(confirmMock.mock.calls[0][0].title).toMatch(/delete/i);
    });

    it('keeps the key and sends nothing when the administrator cancels', async () => {
        confirmMock.mockResolvedValue(false);
        const onSave = renderForm(storedStt);
        openApiTab();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'api_key' } });
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        fireEvent.click(screen.getByRole('button', { name: /save model/i }));
        await waitFor(() => expect(confirmMock).toHaveBeenCalledTimes(1));
        await Promise.resolve();
        expect(onSave).not.toHaveBeenCalled();
        expect(screen.getByRole('button', { name: /save model/i })).not.toBeDisabled();
    });

    it('does not ask when the model keeps its service account', async () => {
        const onSave = renderForm(storedStt);
        openApiTab();
        expect(screen.queryByTestId('gcp-key-delete-warning')).toBeNull();
        await save(onSave);
        expect(confirmMock).not.toHaveBeenCalled();
    });

    it('does not ask when no key is stored', async () => {
        const onSave = renderForm({ ...storedStt, provider_config_keys: {} });
        openApiTab();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'api_key' } });
        expect(screen.queryByTestId('gcp-key-delete-warning')).toBeNull();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        await save(onSave);
        expect(confirmMock).not.toHaveBeenCalled();
    });

    it('does not ask for a new model', async () => {
        const onSave = await newGoogleStt();
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'gcp_service_account' } });
        type(KEY_LABEL, SA);
        fireEvent.change(screen.getByLabelText('Authentication Type'), { target: { value: 'api_key' } });
        expect(screen.queryByTestId('gcp-key-delete-warning')).toBeNull();
        fireEvent.change(screen.getByPlaceholderText('sk-...'), { target: { value: 'unit-api-key' } });
        await save(onSave);
        expect(confirmMock).not.toHaveBeenCalled();
    });

    it('never shows a service account the server were to send', () => {
        renderForm({ ...storedStt, provider_config: { gcp_credentials_json: SA } });
        openApiTab();
        expect(document.body.innerHTML).not.toContain('unit-test-private-key');
    });
});

describe('LLModelForm: a Google service account elsewhere', () => {
    it('is not offered on a Google model that is no transcription model', async () => {
        renderForm();
        await chooseProvider('google');
        chooseMode('audio_speech');
        openApiTab();
        expect(authOptions()).not.toContain('gcp_service_account');
        expect(screen.queryByLabelText(BUCKET_LABEL)).toBeNull();
    });

    it('is not offered on another provider', async () => {
        renderForm();
        await chooseProvider('openai');
        chooseMode('audio_transcription');
        openApiTab();
        expect(authOptions()).not.toContain('gcp_service_account');
    });

    it('says where the gateway uses one, for a model stored with it where it cannot be used', () => {
        renderForm({
            id: 'llm-x', tenant_id: 't1', name: 'X', provider: 'openai', model_name: 'gpt-5', mode: 'chat',
            auth_type: 'gcp_service_account', enabled: false, health_status: { status: 'unknown' }, performance_metrics: {},
        });
        openApiTab();
        expect(screen.getByText(/Vertex AI models and Google Cloud Speech-to-Text \(Audio Transcription\) models only/)).toBeInTheDocument();
        expect(screen.queryByText(/for Vertex AI only/)).toBeNull();
    });
});

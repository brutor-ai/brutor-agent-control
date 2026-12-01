/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Google Cloud Speech-to-Text (`google`, `google_cloud`; mode
 * `audio_transcription`). Short audio (about a minute, 10 MB) is recognised
 * with the API key or the service account; longer audio goes through the
 * model's Cloud Storage staging bucket (`model_metadata.gcs_staging_bucket`),
 * which takes the service account only (`auth_type: gcp_service_account`,
 * `provider_config.gcp_credentials_json`).
 */

import { describe, expect, it } from 'vitest';

import {
    GOOGLE_STT_PROVIDERS,
    gcsBucketNameError,
    googleSttCredentialErrors,
    googleSttProviderConfig,
    isGoogleSttModel,
    metadataTextWithoutStagingBucket,
    metadataWithStagingBucket,
    offersServiceAccount,
    storedStagingBucket,
    storedVertexCredential,
    vertexCredentialErrors,
} from '../providerConnection';

const SA = '{"type":"service_account","project_id":"unit","private_key":"unit-test-private-key"}';
const none = storedVertexCredential(null);
const stored = storedVertexCredential({ provider_config_keys: { gcp_credentials_json: true } });

describe('isGoogleSttModel', () => {
    it.each(['google', 'google_cloud', 'google-cloud', ' Google '])('is a transcription model of provider %s', (provider) => {
        expect(isGoogleSttModel(provider, 'audio_transcription')).toBe(true);
    });

    it.each([
        ['google', 'chat'],
        ['google', 'audio_speech'],
        ['gemini', 'audio_transcription'],
        ['openai', 'audio_transcription'],
        ['vertex_ai', 'audio_transcription'],
        [null, 'audio_transcription'],
    ])('is not %s in mode %s', (provider, mode) => {
        expect(isGoogleSttModel(provider, mode)).toBe(false);
    });

    it('names the providers of the gateway', () => {
        expect([...GOOGLE_STT_PROVIDERS].sort()).toEqual(['google', 'google-cloud', 'google_cloud']);
    });
});

describe('offersServiceAccount', () => {
    it('offers it on Vertex AI and on Google Speech-to-Text only', () => {
        expect(offersServiceAccount('vertex_ai', 'chat')).toBe(true);
        expect(offersServiceAccount('google', 'audio_transcription')).toBe(true);
        expect(offersServiceAccount('google', 'audio_speech')).toBe(false);
        expect(offersServiceAccount('openai', 'audio_transcription')).toBe(false);
    });
});

describe('googleSttCredentialErrors', () => {
    it('asks nothing of a model that authenticates with an API key: short audio works with it', () => {
        expect(googleSttCredentialErrors({ credentialsJson: '' }, { stored: none, enabled: true, authType: 'api_key' })).toEqual({});
    });

    it('needs the key for an enabled model that authenticates with a service account, unless one is stored', () => {
        const required = googleSttCredentialErrors({ credentialsJson: '' }, { stored: none, enabled: true, authType: 'gcp_service_account' });
        expect(required.credentialsJson).toMatch(/^Service account JSON key is required/);
        expect(googleSttCredentialErrors({ credentialsJson: '' }, { stored, enabled: true, authType: 'gcp_service_account' })).toEqual({});
        expect(googleSttCredentialErrors({ credentialsJson: '' }, { stored: none, enabled: false, authType: 'gcp_service_account' })).toEqual({});
    });

    it.each(['not json', '[1]', '{"type":"authorized_user"}', '{}'])('refuses %s as a service-account key, as Vertex AI does', (text) => {
        const errors = googleSttCredentialErrors({ credentialsJson: text }, { stored, enabled: true, authType: 'gcp_service_account' });
        const vertex = vertexCredentialErrors({ projectId: 'p', location: 'global', credentialsJson: text }, { stored, enabled: true });
        expect(errors.credentialsJson).toBeDefined();
        expect(errors.credentialsJson).toBe(vertex.credentialsJson);
    });

    it('takes a service-account key', () => {
        expect(googleSttCredentialErrors({ credentialsJson: ` ${SA} ` }, { stored: none, enabled: true, authType: 'gcp_service_account' })).toEqual({});
    });
});

describe('googleSttProviderConfig', () => {
    it('sends the key only when one is typed, and nothing else', () => {
        expect(googleSttProviderConfig({ credentialsJson: ` ${SA} ` }, none, 'gcp_service_account')).toEqual({ gcp_credentials_json: SA });
        expect(googleSttProviderConfig({ credentialsJson: '' }, stored, 'gcp_service_account')).toBeUndefined();
    });

    it('clears a stored key when the model goes back to its API key: a credential is not kept for nothing', () => {
        expect(googleSttProviderConfig({ credentialsJson: '' }, stored, 'api_key')).toEqual({ gcp_credentials_json: null });
        expect(googleSttProviderConfig({ credentialsJson: SA }, none, 'api_key')).toBeUndefined();
        expect(googleSttProviderConfig({ credentialsJson: '' }, none, 'api_key')).toBeUndefined();
    });
});

// The same vectors as the control plane and the gateway
// (`test_google_stt_model_rules.py`, `audio_transcribe.rs`).
const GOOD = ['brutor-stt-staging', 'abc', 'a'.repeat(63), 'my_bucket.example.com', '0-bucket-9'];
const BAD = [
    'ab',
    'a'.repeat(64),
    'Brutor-Staging',
    '-bucket',
    'bucket-',
    '_bucket',
    'bucket.',
    'my..bucket',
    `${'a'.repeat(64)}.example`,
    Array(4).fill('a'.repeat(63)).join('.'),
    '192.168.5.4',
    'goog-staging',
    'my-google-bucket',
    'my-g00gle-bucket',
    'bucket/o/other',
    'bucket?x=1',
    'bucket%2Fx',
    'gs://bucket',
    'bück',
];

describe('gcsBucketNameError', () => {
    it.each(GOOD)('takes %s', (name) => {
        expect(gcsBucketNameError(name)).toBeUndefined();
    });

    it.each(BAD)('refuses %s', (name) => {
        expect(gcsBucketNameError(name)).toMatch(/^Staging bucket must be a Cloud Storage bucket name/);
    });

    it('takes no bucket, and the name without the spaces around it', () => {
        expect(gcsBucketNameError('')).toBeUndefined();
        expect(gcsBucketNameError('  brutor-stt  ')).toBeUndefined();
    });
});

describe('the staging bucket in the model metadata', () => {
    it('is read from the stored metadata, and only a string is one', () => {
        expect(storedStagingBucket({ gcs_staging_bucket: 'stt', team: 'x' })).toBe('stt');
        expect(storedStagingBucket({ gcs_staging_bucket: 7 })).toBe('');
        expect(storedStagingBucket(undefined)).toBe('');
    });

    it('is not in the metadata JSON field, which shows the rest', () => {
        expect(metadataTextWithoutStagingBucket({ team: 'x', gcs_staging_bucket: 'stt' })).toBe(JSON.stringify({ team: 'x' }, null, 2));
        expect(metadataTextWithoutStagingBucket({ gcs_staging_bucket: 'stt' })).toBe('');
        expect(metadataTextWithoutStagingBucket(undefined)).toBe('');
    });

    it('is merged with the rest of the metadata', () => {
        expect(metadataWithStagingBucket('{"team": "x"}', ' stt ')).toEqual({ metadata: { team: 'x', gcs_staging_bucket: 'stt' } });
        expect(metadataWithStagingBucket('', 'stt')).toEqual({ metadata: { gcs_staging_bucket: 'stt' } });
    });

    it('is removed when it is cleared, keeping the rest', () => {
        expect(metadataWithStagingBucket('{"team": "x"}', '')).toEqual({ metadata: { team: 'x' } });
        expect(metadataWithStagingBucket('', '')).toEqual({ metadata: {} });
    });

    it('refuses to merge into metadata that is no JSON object, so nothing of it is lost', () => {
        for (const text of ['{"team": ', '[1]', '"x"']) {
            const result = metadataWithStagingBucket(text, 'stt');
            expect(result.metadata).toBeUndefined();
            expect(result.error).toMatch(/^Model metadata must be a JSON object/);
        }
    });

    it('refuses a bucket set in the metadata JSON too: the field is where it is set', () => {
        const result = metadataWithStagingBucket('{"gcs_staging_bucket": "other"}', 'stt');
        expect(result.metadata).toBeUndefined();
        expect(result.error).toMatch(/gcs_staging_bucket/);
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the gateway needs of a model row before it can send a request for it,
 * as the model form asks for it.
 *
 * The gateway refuses a row it cannot dispatch with 501 and one of four
 * error types (`brutor-gateway-core/src/services/providers.rs`,
 * `dispatch_refusal`); `dispatchRefusal.ts` puts those into words. This file
 * is the form's side: the two things an administrator can leave out.
 */

import { getNumber, getRecord, getString } from '../../../lib/narrow';

/**
 * Must a model of `provider` in `mode` carry its own API URL?
 *
 * The rule is the gateway's, and the control plane holds the one copy of it
 * outside the gateway (`app/services/llm/destination.py`).
 * The console keeps none. It reads the control plane's answer where
 * there is one: `requires_api_url` on a catalog entry, which the control
 * plane computes from the entry's provider and mode and nothing else. So an
 * entry of the same provider and mode answers for a model typed in by hand.
 *
 * `undefined`: no such entry, or an entry without the field. Then the form
 * cannot know, asks for nothing up front, and shows the control plane's
 * refusal (422, `apiUrlRefusal` below) next to the API URL field when it
 * comes. A list kept here would be a second copy that goes stale and
 * disagrees with the control plane's rule, which goes by mode and by route.
 */
export function catalogRequiresApiUrl(
    entries: ReadonlyArray<{ provider_key?: string | null; mode?: string | null; requires_api_url?: boolean | null }>,
    provider: string,
    mode: string,
): boolean | undefined {
    if (!provider) return undefined;
    const entry = entries.find(
        (candidate) =>
            candidate.provider_key === provider && candidate.mode === mode && typeof candidate.requires_api_url === 'boolean',
    );
    return entry?.requires_api_url ?? undefined;
}

/** What the form says when such a model has no API URL. */
export function apiUrlRequiredMessage(provider: string): string {
    return `API URL is required: the gateway knows no address for provider "${provider}".`;
}

/**
 * The control plane's refusal of a model that has no destination, when
 * `error` is one: 422 and a sentence that names `api_url` ("api_url is
 * required: model '...' is of provider '...', ..."), or a validation error of
 * the `api_url` field. The sentence is returned as the control plane wrote
 * it. `error` is what the API client threw, or what a list made of it for
 * its form (`saveFailure`).
 */
export function apiUrlRefusal(error: unknown): string | undefined {
    if (getNumber(error, 'status') !== 422) return undefined;
    const said = getString(getRecord(error, 'details'), 'detail') ?? getString(error, 'message');
    return said !== undefined && /\bapi_url\b/.test(said) ? said : undefined;
}

/** The two Amazon Bedrock providers. The gateway signs both with the model's own AWS credential. */
export const BEDROCK_PROVIDERS: readonly string[] = ['bedrock', 'bedrock_converse'];

export function isBedrockProvider(provider: string | null | undefined): boolean {
    return BEDROCK_PROVIDERS.includes((provider ?? '').trim().toLowerCase());
}

/**
 * The shape of an AWS region name: `eu-west-1`, `us-gov-west-1`,
 * `ap-southeast-2`. The gateway checks again (it accepts any lower-case
 * letters, digits and hyphens up to 32 characters; a region becomes part of
 * a host name), and answers 501 `provider_endpoint_invalid` otherwise.
 */
const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;

export function isAwsRegionName(region: string): boolean {
    return region.length <= 32 && AWS_REGION.test(region);
}

/**
 * What the administrator typed into the four AWS fields. The three secrets
 * are never filled in from the server; the region starts as the stored one
 * (`aws_region` of the model), which is no secret.
 */
export interface BedrockCredentialInput {
    accessKeyId: string;
    secretAccessKey: string;
    sessionToken: string;
    region: string;
}

export const EMPTY_BEDROCK_CREDENTIAL: BedrockCredentialInput = {
    accessKeyId: '',
    secretAccessKey: '',
    sessionToken: '',
    region: '',
};

/**
 * What the control plane says of a model's stored AWS credential: the
 * region, and for each secret whether one is stored (`aws_region` and
 * `provider_config_keys` of the model). Never a secret.
 */
export interface StoredBedrockCredential {
    accessKeyId: boolean;
    secretAccessKey: boolean;
    sessionToken: boolean;
    region: string;
}

export function storedBedrockCredential(
    model: { aws_region?: string | null; provider_config_keys?: Record<string, boolean> | null } | null | undefined,
): StoredBedrockCredential {
    const keys = model?.provider_config_keys ?? {};
    return {
        accessKeyId: keys.aws_access_key_id === true,
        secretAccessKey: keys.aws_secret_access_key === true,
        sessionToken: keys.aws_session_token === true,
        region: model?.aws_region ?? '',
    };
}

export type BedrockCredentialErrors = Partial<Record<'accessKeyId' | 'secretAccessKey' | 'region', string>>;

/**
 * The AWS region in the host of a Bedrock Runtime address
 * (`https://bedrock-runtime.<region>.amazonaws.com`); '' when the address
 * names none. The gateway reads the region there when the credential has
 * none.
 */
export function bedrockRegionOfApiUrl(apiUrl: string | null | undefined): string {
    const after = (apiUrl ?? '').split('bedrock-runtime.', 2)[1];
    return after !== undefined && after.includes('.') ? after.split('.', 1)[0] : '';
}

/**
 * The form's check of the AWS fields.
 *
 * The control plane merges what is sent into what is stored (a key present
 * replaces, a key absent is kept), so one part can be changed alone: an
 * empty secret field keeps the stored secret. The rules are the gateway's:
 * the access key id and the secret access key go together, whatever else is
 * true; a model that is enabled must have both, and a region. There is no
 * default region: it is the one typed, the one in the model's metadata
 * (`aws_region`), or the one in the host of a Bedrock Runtime API URL, in
 * that order. A model that is switched off is never sent for and may be
 * saved without (a catalog import arrives so).
 */
export function bedrockCredentialErrors(
    input: BedrockCredentialInput,
    {
        stored,
        enabled,
        apiUrl = '',
        metadata,
    }: { stored: StoredBedrockCredential; enabled: boolean; apiUrl?: string; metadata?: unknown },
): BedrockCredentialErrors {
    const region = input.region.trim();
    const hasId = input.accessKeyId.trim() !== '' || stored.accessKeyId;
    const hasSecret = input.secretAccessKey.trim() !== '' || stored.secretAccessKey;
    const errors: BedrockCredentialErrors = {};
    if (!hasId && (enabled || hasSecret)) {
        errors.accessKeyId = enabled
            ? 'AWS access key ID is required for a model that is enabled. Enter it, or save the model disabled.'
            : 'AWS access key ID is required: the gateway signs with the access key ID and the secret access key together.';
    }
    if (!hasSecret && (enabled || hasId)) {
        errors.secretAccessKey = enabled
            ? 'AWS secret access key is required for a model that is enabled. Enter it, or save the model disabled.'
            : 'AWS secret access key is required: the gateway signs with the access key ID and the secret access key together.';
    }
    if (region) {
        if (!isAwsRegionName(region)) errors.region = 'AWS region must be a region name such as eu-west-1.';
    } else if (enabled && !getString(metadata, 'aws_region') && !bedrockRegionOfApiUrl(apiUrl)) {
        errors.region = 'AWS region is required for a model that is enabled: the gateway has no default region. Enter it, or save the model disabled.';
    }
    return errors;
}

/**
 * The `provider_config` to send: the keys that changed, in the shape the
 * gateway reads (`ProviderCredentials` in
 * `brutor-gateway-core/src/services/cloud_auth.rs`). The control plane
 * merges them into what is stored, and `null` removes a key
 * (`removeSessionToken`: a model that moves from temporary credentials to a
 * long-lived key). `undefined` when nothing changed, which sends no
 * `provider_config` and keeps what is stored.
 */
export function bedrockProviderConfig(
    input: BedrockCredentialInput,
    stored: StoredBedrockCredential,
    { removeSessionToken = false }: { removeSessionToken?: boolean } = {},
): Record<string, string | null> | undefined {
    const patch: Record<string, string | null> = {};
    const accessKeyId = input.accessKeyId.trim();
    const secretAccessKey = input.secretAccessKey.trim();
    const sessionToken = input.sessionToken.trim();
    const region = input.region.trim();
    if (accessKeyId) patch.aws_access_key_id = accessKeyId;
    if (secretAccessKey) patch.aws_secret_access_key = secretAccessKey;
    if (region && region !== stored.region) patch.aws_region = region;
    if (sessionToken) patch.aws_session_token = sessionToken;
    else if (removeSessionToken && stored.sessionToken) patch.aws_session_token = null;
    return Object.keys(patch).length > 0 ? patch : undefined;
}

// --- Vertex AI ---------------------------------------------------------------

/**
 * Vertex AI. `vertex` is the same provider as `vertex_ai`. The gateway calls
 * a Vertex model with the model's own service account and uses no Google
 * identity of its own; it needs the project (it has no default one) and
 * takes the location. All three are in `provider_config`
 * (`gcp_project_id`, `gcp_location`, `gcp_credentials_json`), never in
 * `api_key`.
 */
export const VERTEX_PROVIDERS: readonly string[] = ['vertex_ai', 'vertex'];

export function isVertexProvider(provider: string | null | undefined): boolean {
    return VERTEX_PROVIDERS.includes((provider ?? '').trim().toLowerCase());
}

/**
 * What the administrator typed into the three Google Cloud fields. The
 * service-account key is never filled in from the server; the project and
 * the location start as the stored ones, which are no secrets.
 */
export interface VertexCredentialInput {
    projectId: string;
    location: string;
    credentialsJson: string;
}

export const EMPTY_VERTEX_CREDENTIAL: VertexCredentialInput = { projectId: '', location: '', credentialsJson: '' };

/**
 * What the control plane says of a model's stored Google Cloud credential:
 * the project and the location, and whether a service-account key is stored
 * (`gcp_project_id`, `gcp_location` and `provider_config_keys` of the
 * model). Never the key.
 */
export interface StoredVertexCredential {
    projectId: string;
    location: string;
    credentialsJson: boolean;
}

export function storedVertexCredential(
    model:
        | { gcp_project_id?: string | null; gcp_location?: string | null; provider_config_keys?: Record<string, boolean> | null }
        | null
        | undefined,
): StoredVertexCredential {
    return {
        projectId: model?.gcp_project_id ?? '',
        location: model?.gcp_location ?? '',
        credentialsJson: model?.provider_config_keys?.gcp_credentials_json === true,
    };
}

export type VertexCredentialErrors = Partial<Record<keyof VertexCredentialInput, string>>;

/** A location becomes part of a host name: lower-case letters, digits and hyphens (`europe-west4`, `global`). */
const GCP_LOCATION = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;
/** A project id as the gateway takes it: lower-case letters, digits, `-`, `.` and `:`, starting with a letter or digit. */
const GCP_PROJECT = /^[a-z0-9][a-z0-9.:-]{0,62}$/;

function isServiceAccountKey(text: string): boolean {
    try {
        const parsed: unknown = JSON.parse(text);
        return getString(parsed, 'type') === 'service_account';
    } catch {
        return false;
    }
}

/**
 * The check of a typed service-account key, for every model that
 * authenticates with one (Vertex AI, Google Speech-to-Text). Empty keeps the
 * stored key; `required`: the model is enabled, so it must have one.
 */
export function serviceAccountKeyError(
    credentialsJson: string,
    { stored, required }: { stored: boolean; required: boolean },
): string | undefined {
    const key = credentialsJson.trim();
    if (key) {
        return isServiceAccountKey(key)
            ? undefined
            : 'Service account JSON key must be the JSON file downloaded from Google Cloud (an object with "type": "service_account").';
    }
    return required && !stored
        ? 'Service account JSON key is required for a model that is enabled: the gateway uses no Google identity of its own. Enter it, or save the model disabled.'
        : undefined;
}

/** The `provider_config` key of a typed service-account key; nothing when none is typed. */
function serviceAccountKeyConfig(credentialsJson: string): Record<string, string> {
    const key = credentialsJson.trim();
    return key ? { gcp_credentials_json: key } : {};
}

/**
 * The form's check of the Google Cloud fields.
 *
 * An empty key field keeps the stored key. The rules are the gateway's: a
 * model that is enabled must have its own service account, a project and a
 * location. There is no default for either: each is the one typed, or the
 * one in the model's metadata (`project`, `region`). `addressGiven`: a
 * Claude model with an API URL is sent to that address, which needs
 * neither. A model that is switched off may be saved without (a catalog
 * import arrives so).
 */
export function vertexCredentialErrors(
    input: VertexCredentialInput,
    {
        stored,
        enabled,
        addressGiven = false,
        metadata,
    }: { stored: StoredVertexCredential; enabled: boolean; addressGiven?: boolean; metadata?: unknown },
): VertexCredentialErrors {
    const projectId = input.projectId.trim();
    const location = input.location.trim();
    const credentialsJson = input.credentialsJson.trim();
    const errors: VertexCredentialErrors = {};
    const keyError = serviceAccountKeyError(credentialsJson, { stored: stored.credentialsJson, required: enabled });
    if (keyError) errors.credentialsJson = keyError;
    if (projectId) {
        if (!GCP_PROJECT.test(projectId) || projectId.includes('..')) {
            errors.projectId = 'GCP project ID must be a project ID: lower-case letters, digits and hyphens.';
        }
    } else if (enabled && !addressGiven && !getString(metadata, 'project')) {
        errors.projectId = 'GCP project ID is required for a model that is enabled: the gateway has no default project. Enter it, or save the model disabled.';
    }
    if (location) {
        if (!GCP_LOCATION.test(location)) {
            errors.location = 'GCP location must be a location name: a region such as europe-west4, or global, us or eu.';
        }
    } else if (enabled && !addressGiven && !getString(metadata, 'region')) {
        errors.location =
            'GCP location is required for a model that is enabled: the gateway has no default location. Enter a region such as europe-west4, or global, us or eu; or save the model disabled.';
    }
    return errors;
}

/**
 * The `provider_config` to send for a Vertex AI model: the keys that
 * changed, which the control plane merges into what is stored. The key is
 * sent when one is typed; the project and the location when they differ
 * from the stored ones, and as `null` (which removes the key) when a stored
 * one was cleared. `undefined` when nothing changed, which sends no
 * `provider_config` and keeps what is stored.
 */
export function vertexProviderConfig(
    input: VertexCredentialInput,
    stored: StoredVertexCredential,
): Record<string, string | null> | undefined {
    const patch: Record<string, string | null> = {};
    const projectId = input.projectId.trim();
    const location = input.location.trim();
    if (projectId !== stored.projectId) patch.gcp_project_id = projectId || null;
    if (location !== stored.location) patch.gcp_location = location || null;
    Object.assign(patch, serviceAccountKeyConfig(input.credentialsJson));
    return Object.keys(patch).length > 0 ? patch : undefined;
}

// --- Google Cloud Speech-to-Text ----------------------------------------------

/**
 * Google Cloud Speech-to-Text: a transcription model of these providers
 * (`providers::google_stt_service_account` of the gateway). It recognises
 * audio of up to about a minute and 10 MB synchronously, with the API key or
 * the model's service account. Longer audio is uploaded to the model's Cloud
 * Storage staging bucket (`model_metadata.gcs_staging_bucket`) and recognised
 * from there, which takes the service account only (`auth_type`
 * `gcp_service_account`, `provider_config.gcp_credentials_json`: the only
 * Google key the gateway reads of such a model; no project, no location).
 */
export const GOOGLE_STT_PROVIDERS: readonly string[] = ['google', 'google_cloud', 'google-cloud'];

export function isGoogleSttModel(provider: string | null | undefined, mode: string | null | undefined): boolean {
    return GOOGLE_STT_PROVIDERS.includes((provider ?? '').trim().toLowerCase()) && mode === 'audio_transcription';
}

/** Whether the gateway can authenticate a model of `provider` in `mode` with a Google service account. */
export function offersServiceAccount(provider: string | null | undefined, mode: string | null | undefined): boolean {
    return isVertexProvider(provider) || isGoogleSttModel(provider, mode);
}

/** The service-account key typed for a Google Speech-to-Text model. */
export interface GoogleSttCredentialInput {
    credentialsJson: string;
}

export function googleSttCredentialErrors(
    input: GoogleSttCredentialInput,
    { stored, enabled, authType }: { stored: StoredVertexCredential; enabled: boolean; authType: string },
): VertexCredentialErrors {
    // Only the key: the gateway reads no project or location of such a model.
    if (authType !== 'gcp_service_account') return {};
    const error = serviceAccountKeyError(input.credentialsJson, { stored: stored.credentialsJson, required: enabled });
    return error ? { credentialsJson: error } : {};
}

/**
 * The `provider_config` to send for a Google Speech-to-Text model: the key
 * when one is typed; and, when the model goes back to its API key, `null`
 * for a stored key, which the gateway would read nowhere. `undefined` keeps
 * what is stored.
 */
export function googleSttProviderConfig(
    input: GoogleSttCredentialInput,
    stored: StoredVertexCredential,
    authType: string,
): Record<string, string | null> | undefined {
    if (authType !== 'gcp_service_account') {
        return stored.credentialsJson ? { gcp_credentials_json: null } : undefined;
    }
    const patch = serviceAccountKeyConfig(input.credentialsJson);
    return Object.keys(patch).length > 0 ? patch : undefined;
}

/** Where the model's long audio is staged (`audio_transcribe.rs`). */
export const GCS_STAGING_BUCKET = 'gcs_staging_bucket';

/**
 * Why `name` is not a Cloud Storage bucket name; `undefined` for one and
 * for none. The rule of the gateway and of the control plane, which is
 * Google's: 3 to 63 of `a-z 0-9 - _ .`, starting and ending with a letter
 * or digit; a name with dots at most 222, each dot-separated part 1 to 63;
 * not an IP address; not starting with `goog`; not containing `google` or
 * `g00gle`.
 */
export function gcsBucketNameError(name: string): string | undefined {
    const bucket = name.trim();
    if (!bucket) return undefined;
    const parts = bucket.split('.');
    const ok =
        bucket.length >= 3 &&
        bucket.length <= 222 &&
        /^[a-z0-9][a-z0-9._-]*[a-z0-9]$/.test(bucket) &&
        !(parts.length === 1 && bucket.length > 63) &&
        parts.every((part) => part.length >= 1 && part.length <= 63) &&
        !(parts.length === 4 && parts.every((part) => /^[0-9]+$/.test(part))) &&
        !bucket.startsWith('goog') &&
        !bucket.includes('google') &&
        !bucket.includes('g00gle');
    return ok
        ? undefined
        : 'Staging bucket must be a Cloud Storage bucket name: 3 to 63 lower-case letters, digits, "-", "_" and "." (up to 222 with dots), starting and ending with a letter or digit, not containing "google". The bare name (my-stt-staging), not a gs:// URL.';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The staging bucket in a model's stored metadata; `''` for none. */
export function storedStagingBucket(metadata: unknown): string {
    return getString(metadata, GCS_STAGING_BUCKET) ?? '';
}

/** The model's metadata as the metadata JSON field shows it beside the bucket field: without the bucket. */
export function metadataTextWithoutStagingBucket(metadata: unknown): string {
    if (!isPlainObject(metadata)) return '';
    const rest = Object.fromEntries(Object.entries(metadata).filter(([key]) => key !== GCS_STAGING_BUCKET));
    return Object.keys(rest).length > 0 ? JSON.stringify(rest, null, 2) : '';
}

/**
 * The `model_metadata` to send for a Google Speech-to-Text model: what the
 * metadata JSON field holds, with the bucket set (or removed when it is
 * cleared). An `error`, and nothing to send, when the field is no JSON
 * object, so none of it is lost, or sets the bucket too.
 */
export function metadataWithStagingBucket(
    metadataText: string,
    bucket: string,
): { metadata?: Record<string, unknown>; error?: string } {
    let base: Record<string, unknown> = {};
    if (metadataText.trim()) {
        let parsed: unknown;
        try {
            parsed = JSON.parse(metadataText);
        } catch {
            parsed = undefined;
        }
        if (!isPlainObject(parsed)) {
            return { error: 'Model metadata must be a JSON object ({"key": "value"}) for the staging bucket to be added to it. Correct it, or empty it.' };
        }
        if (GCS_STAGING_BUCKET in parsed) {
            return { error: `Model metadata sets ${GCS_STAGING_BUCKET} too: remove it there. The staging bucket is set in its own field.` };
        }
        base = parsed;
    }
    const name = bucket.trim();
    return { metadata: name ? { ...base, [GCS_STAGING_BUCKET]: name } : base };
}

/**
 * The `api_key` a cloud model sends: none. The gateway reads no API key of
 * an Amazon Bedrock or Vertex AI model, and the control plane refuses one.
 * A stored model that moves to a cloud provider may carry a key from its
 * old provider: `null` clears it. `undefined` sends nothing.
 */
export function cloudModelApiKey(storedProvider: string | null | undefined, provider: string): null | undefined {
    if (storedProvider == null) return undefined;
    const wasCloud = isBedrockProvider(storedProvider) || isVertexProvider(storedProvider);
    const isCloud = isBedrockProvider(provider) || isVertexProvider(provider);
    return isCloud && !wasCloud ? null : undefined;
}

// --- Microsoft Entra ID (Azure OpenAI, Azure AI Foundry) ----------------------

/** The providers whose models may sign in with Microsoft Entra ID (`auth_type` `azure_ad`). */
export const AZURE_PROVIDERS: readonly string[] = ['azure', 'azure_ai'];

export function isAzureProvider(provider: string | null | undefined): boolean {
    return AZURE_PROVIDERS.includes((provider ?? '').trim().toLowerCase());
}

/** How the gateway signs in (`azure_auth_method`, `services::azure_entra` of the gateway). */
export type EntraMethod = 'client_secret' | 'client_certificate' | 'managed_identity' | 'workload_identity';

export const ENTRA_METHODS: ReadonlyArray<{ value: EntraMethod; label: string }> = [
    { value: 'client_secret', label: 'Application: client secret' },
    { value: 'client_certificate', label: 'Application: certificate' },
    { value: 'managed_identity', label: "The gateway's managed identity" },
    { value: 'workload_identity', label: "The gateway's workload identity (federation)" },
];

/** The Entra authority hosts the gateway signs in at. */
export const ENTRA_AUTHORITY_HOSTS: readonly string[] = [
    'login.microsoftonline.com',
    'login.microsoftonline.us',
    'login.partner.microsoftonline.cn',
];

/** What the administrator typed. The secret and the certificate are never filled in from the server. */
export interface EntraInput {
    method: EntraMethod | '';
    tenantId: string;
    clientId: string;
    clientSecret: string;
    certificate: string;
    authorityHost: string;
    scope: string;
}

/** What the control plane says of the stored sign-in; for the secrets only whether one is stored. */
export interface StoredEntra {
    method: EntraMethod | '';
    tenantId: string;
    clientId: string;
    authorityHost: string;
    scope: string;
    clientSecret: boolean;
    certificate: boolean;
}

export function storedEntra(
    model:
        | {
              azure_auth_method?: string | null;
              azure_tenant_id?: string | null;
              azure_client_id?: string | null;
              azure_authority_host?: string | null;
              azure_scope?: string | null;
              provider_config_keys?: Record<string, boolean> | null;
          }
        | null
        | undefined,
): StoredEntra {
    const method = ENTRA_METHODS.find((m) => m.value === model?.azure_auth_method)?.value ?? '';
    return {
        method,
        tenantId: model?.azure_tenant_id ?? '',
        clientId: model?.azure_client_id ?? '',
        authorityHost: model?.azure_authority_host ?? '',
        scope: model?.azure_scope ?? '',
        clientSecret: model?.provider_config_keys?.azure_client_secret === true,
        certificate: model?.provider_config_keys?.azure_client_certificate === true,
    };
}

export function initialEntraInput(stored: StoredEntra): EntraInput {
    return { ...stored, clientSecret: '', certificate: '' };
}

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const TENANT = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;

export type EntraErrors = Partial<Record<keyof EntraInput, string>>;

/**
 * The form's check of the Entra fields, the gateway's rules: an application
 * sign-in needs the tenant, the application and its secret or certificate; the
 * gateway's own identity needs neither secret nor certificate (and a managed
 * identity no tenant), and is the operator's to grant to the tenant.
 */
export function entraErrors(input: EntraInput, stored: StoredEntra): EntraErrors {
    const errors: EntraErrors = {};
    const tenantId = input.tenantId.trim();
    const clientId = input.clientId.trim();
    if (!input.method) {
        errors.method = 'Choose how the gateway signs in to Microsoft Entra ID.';
        return errors;
    }
    const application = input.method === 'client_secret' || input.method === 'client_certificate';
    if (tenantId && !TENANT.test(tenantId)) errors.tenantId = 'Tenant ID must be a directory (tenant) ID or a domain name.';
    if (!tenantId && application) errors.tenantId = 'Tenant ID is required: the directory (tenant) ID of the application.';
    if (tenantId && input.method === 'managed_identity') errors.tenantId = "A managed identity takes no tenant ID: the identity's own is used.";
    if (clientId && !GUID.test(clientId)) errors.clientId = 'Client ID must be an application (client) ID: a GUID.';
    if (!clientId && application) errors.clientId = 'Client ID is required: the application (client) ID.';
    if (input.method === 'client_secret' && !input.clientSecret.trim() && !(stored.clientSecret && stored.method === 'client_secret')) {
        errors.clientSecret = 'Client secret is required.';
    }
    if (input.method === 'client_certificate') {
        const pem = input.certificate.trim();
        if (pem) {
            if (!pem.includes('-----BEGIN CERTIFICATE-----') || !/-----BEGIN (RSA )?PRIVATE KEY-----/.test(pem)) {
                errors.certificate = 'Paste the PEM certificate and its RSA private key (-----BEGIN CERTIFICATE----- and -----BEGIN PRIVATE KEY-----).';
            }
        } else if (!(stored.certificate && stored.method === 'client_certificate')) {
            errors.certificate = 'Certificate and private key are required (PEM).';
        }
    }
    const host = input.authorityHost.trim();
    if (host && !ENTRA_AUTHORITY_HOSTS.includes(host)) errors.authorityHost = `Authority must be one of ${ENTRA_AUTHORITY_HOSTS.join(', ')}.`;
    const scope = input.scope.trim();
    if (scope && !/^https:\/\/[^/?#\s]+(\/[^?#\s]*)?\/\.default$/.test(scope)) {
        errors.scope = 'Scope must have the form https://<resource>/.default.';
    }
    return errors;
}

/**
 * The `provider_config` to send for the Entra sign-in: the fields that
 * changed; the secret of another method is removed (`null`) when the method
 * changes, and so is a tenant a managed identity takes none of.
 */
export function entraProviderConfig(input: EntraInput, stored: StoredEntra): Record<string, string | null> | undefined {
    const patch: Record<string, string | null> = {};
    const text = (value: string) => value.trim();
    if (input.method && input.method !== stored.method) patch.azure_auth_method = input.method;
    const fields: Array<[keyof EntraInput & keyof StoredEntra, string]> = [
        ['tenantId', 'azure_tenant_id'],
        ['clientId', 'azure_client_id'],
        ['authorityHost', 'azure_authority_host'],
        ['scope', 'azure_scope'],
    ];
    for (const [field, key] of fields) {
        const value = text(input[field]);
        if (value !== stored[field]) patch[key] = value || null;
    }
    if (input.method === 'client_secret' && text(input.clientSecret)) patch.azure_client_secret = text(input.clientSecret);
    if (input.method === 'client_certificate' && text(input.certificate)) patch.azure_client_certificate = text(input.certificate);
    if (input.method !== 'client_secret' && stored.clientSecret) patch.azure_client_secret = null;
    if (input.method !== 'client_certificate' && stored.certificate) patch.azure_client_certificate = null;
    if (input.method === 'managed_identity' && stored.tenantId) patch.azure_tenant_id = null;
    return Object.keys(patch).length > 0 ? patch : undefined;
}

// --- Where a batch job of a cloud model is staged ----------------------------

/**
 * Amazon Bedrock batch inference and Vertex AI batch prediction read a job's
 * input from, and write its output to, the customer's object storage. The
 * fields are no secrets; all are optional until the model runs batch jobs.
 */
export interface BatchStagingInput {
    roleArn: string;
    inputUri: string;
    outputUri: string;
    kmsKeyId: string;
}

export function storedBedrockBatch(
    model:
        | {
              aws_batch_role_arn?: string | null;
              aws_batch_input_s3_uri?: string | null;
              aws_batch_output_s3_uri?: string | null;
              aws_batch_output_kms_key_id?: string | null;
          }
        | null
        | undefined,
): BatchStagingInput {
    return {
        roleArn: model?.aws_batch_role_arn ?? '',
        inputUri: model?.aws_batch_input_s3_uri ?? '',
        outputUri: model?.aws_batch_output_s3_uri ?? '',
        kmsKeyId: model?.aws_batch_output_kms_key_id ?? '',
    };
}

export function storedVertexBatch(
    model: { gcp_batch_input_gcs_uri?: string | null; gcp_batch_output_gcs_uri?: string | null } | null | undefined,
): BatchStagingInput {
    return { roleArn: '', inputUri: model?.gcp_batch_input_gcs_uri ?? '', outputUri: model?.gcp_batch_output_gcs_uri ?? '', kmsKeyId: '' };
}

const ROLE_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]+$/;

function locationOk(uri: string, scheme: 's3' | 'gs'): boolean {
    const match = new RegExp(`^${scheme}://([a-z0-9][a-z0-9._-]{2,62})(/.*)?$`).exec(uri);
    if (!match) return false;
    const prefix = (match[2] ?? '').replace(/^\/+|\/+$/g, '');
    return prefix.length <= 512 && !prefix.split('/').some((seg) => seg === '..' || seg === '.') && !/[\\?#]/.test(prefix);
}

export type BatchStagingErrors = Partial<Record<keyof BatchStagingInput, string>>;

export function batchStagingErrors(input: BatchStagingInput, scheme: 's3' | 'gs'): BatchStagingErrors {
    const errors: BatchStagingErrors = {};
    const where = scheme === 's3' ? 's3://bucket/prefix' : 'gs://bucket/prefix';
    if (input.inputUri.trim() && !locationOk(input.inputUri.trim(), scheme)) errors.inputUri = `Input location must have the form ${where}.`;
    if (input.outputUri.trim() && !locationOk(input.outputUri.trim(), scheme)) errors.outputUri = `Output location must have the form ${where}.`;
    if (scheme === 's3' && input.roleArn.trim() && !ROLE_ARN.test(input.roleArn.trim())) {
        errors.roleArn = 'Service role must be an IAM role ARN (arn:aws:iam::<account>:role/<name>).';
    }
    return errors;
}

/** The staging fields that changed, as `provider_config` keys; `null` removes a cleared one. */
export function batchStagingConfig(
    input: BatchStagingInput,
    stored: BatchStagingInput,
    scheme: 's3' | 'gs',
): Record<string, string | null> {
    const keys: Array<[keyof BatchStagingInput, string]> =
        scheme === 's3'
            ? [
                  ['roleArn', 'aws_batch_role_arn'],
                  ['inputUri', 'aws_batch_input_s3_uri'],
                  ['outputUri', 'aws_batch_output_s3_uri'],
                  ['kmsKeyId', 'aws_batch_output_kms_key_id'],
              ]
            : [
                  ['inputUri', 'gcp_batch_input_gcs_uri'],
                  ['outputUri', 'gcp_batch_output_gcs_uri'],
              ];
    const patch: Record<string, string | null> = {};
    for (const [field, key] of keys) {
        const value = input[field].trim();
        if (value !== stored[field]) patch[key] = value || null;
    }
    return patch;
}

/** Two `provider_config` patches as one; `undefined` when both are empty. */
export function mergeConfigPatches(
    ...patches: Array<Record<string, string | null> | undefined>
): Record<string, string | null> | undefined {
    const merged: Record<string, string | null> = {};
    for (const patch of patches) Object.assign(merged, patch);
    return Object.keys(merged).length > 0 ? merged : undefined;
}

// --- What the control plane refuses when a model is saved or imported ---------

const MODE_NAMES: Record<string, string> = { chat: 'Chat', embedding: 'Embedding' };

/**
 * The control plane's refusal of a model the gateway could not serve, or of
 * a credential it cannot store, in plain words; `undefined` for any other
 * failure. `error` is what the API client threw, or what a list made of it
 * for its form (`saveFailure`).
 *
 *   422 `unsupported_provider_api: ...`    a cloud model the gateway has no backend for, or not in this mode,
 *                                          or not as a member of a routing group or as a fallback
 *   422 `provider_config: ...`             a credential the gateway could not use
 *   422 `api_key: ...`                     an API key on a cloud model, which has none
 *   503 `... cannot be stored`             no `ENCRYPTION_KEY` on the control plane
 */
export function modelSaveRefusalText(error: unknown): string | undefined {
    const status = getNumber(error, 'status');
    const said = getString(getRecord(error, 'details'), 'detail') ?? getString(error, 'message');
    if (said === undefined) return undefined;
    if (status === 503 && said.startsWith('provider_config cannot be stored')) {
        return 'The cloud credential cannot be stored: this Control Plane has no encryption key (ENCRYPTION_KEY), and a credential is never stored unencrypted. Nothing was saved. Ask whoever runs the installation to set ENCRYPTION_KEY, then save again.';
    }
    if (status === 503 && said.startsWith('api_key cannot be stored')) {
        return 'The API key cannot be stored: this Control Plane has no encryption key (ENCRYPTION_KEY), and a credential is never stored unencrypted. Nothing was saved. Ask whoever runs the installation to set ENCRYPTION_KEY, then save again.';
    }
    if (status !== 422) return undefined;
    // A fallback list names its field first ("fallback_models: unsupported_provider_api: ...").
    const forwarded = /unsupported_provider_api: model '([^']*)' .* cannot be (a member of a routing group|a fallback)/.exec(said);
    if (forwarded) {
        const cloud = said.includes('on Vertex AI only') ? 'Vertex AI' : 'Amazon Bedrock';
        const role = forwarded[2] === 'a fallback' ? 'a fallback' : 'a member of a routing group';
        return `Model "${forwarded[1]}" cannot be ${role}. The gateway serves it on ${cloud} only when a request names it, and would skip it every time as ${role}. Nothing was saved. As members and fallbacks the gateway uses, of the cloud models, only Amazon Nova, Mistral and DeepSeek chat models and Amazon Titan Text and Cohere Embed v3 embedding models on Amazon Bedrock. Choose one of those, or a model of another provider.`;
    }
    if (said.startsWith('api_key:')) {
        return said.includes('Vertex AI')
            ? 'A Vertex AI model has no API key: the gateway calls it with the service account of the model. Nothing was saved. Enter the service account JSON key (API tab) and no API key.'
            : 'An Amazon Bedrock model has no API key: the gateway signs its requests with the AWS credential of the model. Nothing was saved. Enter the AWS access key ID and secret access key (API tab) and no API key.';
    }
    if (said.startsWith('unsupported_provider_api')) {
        const cloud = said.includes('Vertex AI') ? 'Vertex AI' : 'Amazon Bedrock';
        const served = /as an? (\w+) model only/.exec(said)?.[1];
        if (served) {
            const article = /^[aeiou]/.test(served) ? 'an' : 'a';
            return `The gateway serves this model on ${cloud} as ${article} ${served} model only. Nothing was saved. Set Mode to ${MODE_NAMES[served] ?? served} (General tab).`;
        }
        return 'The gateway cannot call this model on Amazon Bedrock. There it serves Anthropic Claude, Amazon Nova, Mistral and DeepSeek chat models, and Amazon Titan Text and Cohere Embed v3 embedding models. Nothing was saved. Choose one of those models.';
    }
    if (said.startsWith('provider_config:')) {
        return `Cloud credential:${said.slice('provider_config:'.length)} Nothing was saved.`;
    }
    return undefined;
}

// --- A model server on "localhost" ---------------------------------------------

/**
 * What to say of an API URL that names the local machine. The gateway sends
 * the requests, so `localhost` is the gateway's machine (its container, when
 * it runs in one), not the administrator's: an Ollama on the administrator's
 * laptop is not there. `undefined` for any other address.
 */
export function localAddressHint(apiUrl: string): string | undefined {
    let host: string;
    try {
        host = new URL(apiUrl.trim()).hostname.toLowerCase();
    } catch {
        return undefined;
    }
    if (host !== 'localhost' && host !== '127.0.0.1' && host !== '[::1]' && host !== '::1') return undefined;
    return 'This address is the gateway\'s own machine, not yours: the gateway sends the requests, and "localhost" is where it runs (its container, when it runs in one). Use an address the gateway can reach, such as http://host.docker.internal:11434 for a model server on the same host as a gateway in Docker.';
}

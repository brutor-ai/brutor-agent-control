/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { Fragment, useState, useEffect, useCallback, useRef } from 'react';
import { AlertCircle, Check, Info, Settings, Shield, Globe, Loader } from 'lucide-react';
import { addressIs } from '../../app/ownAddress';
import { useSlot } from '../../app/slots';
import { useGateway } from '../../hooks/useGateway';
import { IdPConfig } from '../../lib/types';
import AddressReach from '../common/AddressReach';
import { asyncHandler } from '../../lib/asyncSafe';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import { isTrustBundleRefusal, trustBundleRefusalSentence } from '../../lib/trustBundles';
import {
    generateAwsServerId,
    identityRefusalSentence,
    namesAnAddress,
    presetFieldProblems,
    prefillFor,
    WORKLOAD_PRESETS,
    workloadKindOf,
    type OwnAudience,
    type WorkloadKind,
} from '../../lib/workloadPresets';
import { unavailableProtocol } from './protocolAvailability';
import { CheckboxField, TextField } from './IdPFormFields';
import WorkloadPresetFields from './WorkloadPresetFields';
import { errorKind, errorMessage, getString } from '../../lib/narrow';
import { RoleButton } from '../common/RoleButton';

interface IdPServerFormProps {
    idp?: IdPConfig | null;
    isEdit?: boolean;
    onSave?: () => void;
    onSuccess?: () => void;
    onCancel: () => void;
}

/** The OIDC endpoint fields the form holds. */
const OIDC_FORM_FIELDS = [
    'well_known_url',
    'authorization_endpoint',
    'token_endpoint',
    'jwks_uri',
    'userinfo_endpoint',
    'revocation_endpoint',
    'introspection_endpoint',
] as const;

/** The audiences as the form holds them: one per line or comma-separated. */
const audiencesOf = (text: string): string[] => text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);

/** What is made of the tenant's own address, where the form has nothing yet. */
function withOwnAudience<F extends { workload_kind: string; issuer: string; workload_audiences: string; aws_server_id: string }>(form: F, own: OwnAudience): F {
    const kind = workloadKindOf(form);
    if (kind === 'aws_iam') return form.aws_server_id.trim() ? form : { ...form, aws_server_id: own.awsServerId };
    // An issuer known by its trust bundles alone may vouch for certificates, which have no audience.
    if (kind === null || !namesAnAddress(kind) || form.workload_audiences.trim() || form.issuer.startsWith('spiffe://')) return form;
    return { ...form, workload_audiences: own.audience };
}

/** The lifetime ceiling as the form holds it: '' for none. */
const lifetimeOf = (text: string): number | null => (text.trim() === '' ? null : Number(text));

const IdPServerForm: React.FC<IdPServerFormProps> = ({
                                                         idp,
                                                         isEdit = false,
                                                         onSave,
                                                         onSuccess,
                                                         onCancel
                                                     }) => {
    const { createIdPConfig, updateIdPConfig, gatewayClient } = useGateway();
    // The administrator's tenant, which a generated AWS server id names. Null
    // until it is read (or known unreadable, then `default`, the one tenant of
    // the Community Edition): an id is not generated before then, it is filled
    // in the moment the tenant settles. A console with no client has nothing
    // to read it with, so its tenant is `default` at once rather than never.
    const [readTenantId, setTenantId] = useState<string | null>(null);
    const tenantId = gatewayClient ? readTenantId : 'default';
    // The tenant as it settled, for a choice made in the same batch as the
    // answer: such a choice would read null from the render before it.
    const settledTenant = useRef<string | null>(null);
    // Why the tenant could not be read, said beside a generated server id.
    const [tenantUnread, setTenantUnread] = useState<string | null>(null);
    const [activeTab, setActiveTab] = useState('basic');
    const [submitting, setSubmitting] = useState(false);

    // Initial form state - memoized to prevent recreation. An identity
    // provider is an OIDC one, or an AWS IAM workload issuer (protocol
    // `aws_iam`, set from its kind on save).
    const initialFormState = useRef({
        name: '',
        issuer: '',
        protocol: 'oidc',
        type: 'oidc_discoverable',
        well_known_url: '',
        authorization_endpoint: '',
        token_endpoint: '',
        jwks_uri: '',
        userinfo_endpoint: '',
        revocation_endpoint: '',
        introspection_endpoint: '',
        supports_pkce: true,
        supports_refresh_tokens: true,
        supports_client_credentials: false,
        scopes_supported: '',
        token_endpoint_auth_methods: 'client_secret_post',
        response_types_supported: 'code',
        grant_types_supported: 'authorization_code,refresh_token',
        discovery_cache_ttl: 3600,
        enabled: true,
        verified: false,
        description: '',
        logo_url: '',
        // Accepted `aud` values for workload-identity (agent)
        // tokens, one per line or comma-separated; split on submit.
        // Empty: the core accepts no workload tokens from this IdP.
        workload_audiences: '',
        // The workload issuer kind ('' for none) and the fields of some kinds.
        workload_kind: '',
        spiffe_trust_domain: '',
        max_token_lifetime_s: '',
        aws_server_id: '',
    });

    const [formData, setFormData] = useState(initialFormState.current);

    // Where the tenant has an address of its own, its outside identities are
    // made for that address and for nothing else: it is told, not chosen.
    const atOwnAddress = addressIs() === 'tenant';
    const ownAudiencePanels = useSlot('idp-form.own-audience');
    const [ownAudience, setOwnAudience] = useState<OwnAudience | null>(null);
    const ownAudienceKnown = useCallback((own: OwnAudience) => {
        setOwnAudience(own);
        setFormData((prev) => withOwnAudience(prev, own));
    }, []);

    function settleTenant(id: string) {
        settledTenant.current = id;
        setTenantId(id);
        if (addressIs() === 'tenant') return;
        setFormData((prev) => (prev.workload_kind === 'aws_iam' && !prev.aws_server_id.trim()
            ? { ...prev, aws_server_id: generateAwsServerId(id) }
            : prev));
    }
    useEffect(() => {
        if (!gatewayClient) return;
        let current = true;
        gatewayClient.getCurrentTenant().then(
            (tenant) => { if (current) settleTenant(tenant.id || 'default'); },
            (error: unknown) => {
                if (!current) return;
                setTenantUnread(errorMessage(error, 'The tenant could not be read.'));
                settleTenant('default');
            },
        );
        return () => { current = false; };
    }, [gatewayClient]);

    // A stored provider of another protocol (SAML), or of none stated, cannot
    // be edited: shown as OIDC, a save would turn it into an OIDC provider.
    const unsupportedProtocol = unavailableProtocol(idp);
    const [errors, setErrors] = useState<Record<string, string>>({});

    // Use ref to track the last loaded IdP ID to prevent unnecessary reloads
    const loadedIdpIdRef = useRef<string | null>(null);

    // Load initial data when component mounts or when a different idp is passed
    // Only load when the IdP ID actually changes, not on every render
    useEffect(() => {
        const idpId = idp?.id || null;

        // Only load if we haven't loaded this specific IdP yet
        if (idp && idpId !== loadedIdpIdRef.current) {
            setFormData({
                name: idp.name || '',
                issuer: idp.issuer || '',
                protocol: 'oidc',
                type: idp.type || 'oidc_discoverable',
                well_known_url: idp.well_known_url || '',
                authorization_endpoint: idp.authorization_endpoint || '',
                token_endpoint: idp.token_endpoint || '',
                jwks_uri: idp.jwks_uri || '',
                userinfo_endpoint: idp.userinfo_endpoint || '',
                revocation_endpoint: idp.revocation_endpoint || '',
                introspection_endpoint: idp.introspection_endpoint || '',
                supports_pkce: idp.supports_pkce ?? true,
                supports_refresh_tokens: idp.supports_refresh_tokens ?? true,
                supports_client_credentials: idp.supports_client_credentials ?? false,
                scopes_supported: Array.isArray(idp.scopes_supported)
                    ? idp.scopes_supported.join(', ')
                    : idp.scopes_supported || '',
                token_endpoint_auth_methods: Array.isArray(idp.token_endpoint_auth_methods)
                    ? idp.token_endpoint_auth_methods.join(', ')
                    : idp.token_endpoint_auth_methods || 'client_secret_post',
                response_types_supported: Array.isArray(idp.response_types_supported)
                    ? idp.response_types_supported.join(', ')
                    : idp.response_types_supported || 'code',
                grant_types_supported: Array.isArray(idp.grant_types_supported)
                    ? idp.grant_types_supported.join(', ')
                    : idp.grant_types_supported || 'authorization_code,refresh_token',
                discovery_cache_ttl: idp.discovery_cache_ttl || 3600,
                enabled: idp.enabled ?? true,
                verified: idp.verified ?? false,
                description: idp.description || '',
                logo_url: idp.logo_url || '',
                workload_audiences: Array.isArray(idp.workload_audiences)
                    ? idp.workload_audiences.join('\n')
                    : '',
                workload_kind: workloadKindOf(idp) ?? '',
                spiffe_trust_domain: idp.spiffe_trust_domain ?? '',
                max_token_lifetime_s: typeof idp.max_token_lifetime_s === 'number' ? String(idp.max_token_lifetime_s) : '',
                aws_server_id: idp.aws_server_id ?? '',
            });
            loadedIdpIdRef.current = idpId;
        } else if (!idp && loadedIdpIdRef.current !== null) {
            // Reset form when switching from edit to create
            setFormData(initialFormState.current);
            loadedIdpIdRef.current = null;
        }
    }, [idp?.id]); // Only depend on the ID, not the whole object

    // Memoized handleChange to prevent recreation on every render
    const handleChange = useCallback((e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => {
        const { name, value, type } = e.target;
        const checked = (e.target as HTMLInputElement).checked;

        // Update the form - React guarantees 'prev' is always the latest state.
        const nextValue = type === 'checkbox' ? checked : value;
        setFormData(prev => ({ ...prev, [name]: nextValue }));

        // Clear field error if exists
        if (errors[name]) {
            setErrors(prev => {
                const newErrors = { ...prev };
                delete newErrors[name];
                return newErrors;
            });
        }
    }, [errors]); // Only recreate if errors change

    const kind = workloadKindOf(formData);
    const isAws = kind === 'aws_iam';
    // A stored provider keeps its protocol: an OIDC one cannot become an AWS
    // IAM issuer, nor an AWS IAM one anything else.
    const storedAws = isEdit && idp?.protocol === 'aws_iam';

    /** Choosing a kind fills in what that kind always has, where the field is still empty. */
    const chooseKind = (next: WorkloadKind | null) => {
        const tenant = gatewayClient ? settledTenant.current : 'default';
        setFormData((prev) => {
            const updated = { ...prev, workload_kind: next ?? '' };
            if (next === null) return updated;
            const fill = prefillFor(next, prev.issuer);
            if (fill.issuer && !prev.issuer.trim()) updated.issuer = fill.issuer;
            if (fill.jwks_uri && !prev.jwks_uri.trim()) updated.jwks_uri = fill.jwks_uri;
            if (fill.workload_audiences && !atOwnAddress && !prev.workload_audiences.trim()) updated.workload_audiences = fill.workload_audiences.join('\n');
            if (fill.max_token_lifetime_s && !prev.max_token_lifetime_s.trim()) updated.max_token_lifetime_s = String(fill.max_token_lifetime_s);
            if (atOwnAddress) return ownAudience ? withOwnAudience(updated, ownAudience) : updated;
            if (next === 'aws_iam' && !prev.aws_server_id.trim() && tenant !== null) updated.aws_server_id = generateAwsServerId(tenant);
            return updated;
        });
        setErrors({});
    };

    // Before the tenant settles there is nothing to name yet; the id is filled
    // in when it does, and what the administrator typed is kept.
    const generateServerId = () => {
        if (tenantId === null) return;
        setFormData((prev) => ({ ...prev, aws_server_id: generateAwsServerId(tenantId) }));
    };

    const validateForm = () => {
        const newErrors: Record<string, string> = {};

        if (!formData.name.trim()) newErrors.name = 'Name is required';

        // What the kind needs, and the fields it names.
        Object.assign(newErrors, presetFieldProblems(kind, {
            issuer: formData.issuer,
            jwks_uri: formData.jwks_uri,
            spiffe_trust_domain: formData.spiffe_trust_domain,
            aws_server_id: formData.aws_server_id,
            max_token_lifetime_s: lifetimeOf(formData.max_token_lifetime_s),
            workload_audiences: audiencesOf(formData.workload_audiences),
        }, atOwnAddress));
        if (isAws) {
            // An AWS IAM issuer has no issuer URL and no endpoints.
            setErrors(newErrors);
            return Object.keys(newErrors).length === 0;
        }

        if (!formData.issuer.trim()) newErrors.issuer = 'Issuer is required';
        if (!formData.type) newErrors.type = 'Type is required';

        // A workload issuer signs tokens; it logs nobody in.
        if (kind === null && !formData.authorization_endpoint.trim()) {
            newErrors.authorization_endpoint = 'Authorization endpoint is required';
        }
        if (kind === null && !formData.token_endpoint.trim()) {
            newErrors.token_endpoint = 'Token endpoint is required';
        }

        const urlFields = ['issuer', 'logo_url', ...OIDC_FORM_FIELDS] as const;

        urlFields.forEach(field => {
            const value = formData[field];
            if (value && typeof value === 'string' && value.trim() && !newErrors[field]) {
                try {
                    new URL(value.trim());
                } catch {
                    newErrors[field] = 'Must be a valid URL';
                }
            }
        });

        if (formData.discovery_cache_ttl < 60) {
            newErrors.discovery_cache_ttl = 'Cache TTL must be at least 60 seconds';
        }

        setErrors(newErrors);
        return Object.keys(newErrors).length === 0;
    };

    const handleSubmit = async () => {
        if (!validateForm()) {
            return;
        }

        setSubmitting(true);
        try {
            // What the last save was refused for no longer stands.
            setErrors(prev => {
                if (!prev.submit) return prev;
                const rest = { ...prev };
                delete rest.submit;
                return rest;
            });

            if (isAws) {
                // Nothing of OIDC: the Control Plane gives the provider its
                // issuer from the server id.
                const aws = {
                    name: formData.name,
                    enabled: formData.enabled,
                    description: formData.description,
                    logo_url: formData.logo_url,
                    workload_kind: 'aws_iam' as const,
                    // Empty at a tenant's own address: the Control Plane fills it in.
                    aws_server_id: formData.aws_server_id.trim() || null,
                };
                if (isEdit && idp?.id) {
                    await updateIdPConfig(idp.id, aws);
                } else {
                    await createIdPConfig({ ...aws, protocol: 'aws_iam', type: 'manual' });
                }
                if (onSuccess) onSuccess();
                if (onSave) onSave();
                return;
            }

            const {
                workload_kind: _kind,
                spiffe_trust_domain: _trustDomain,
                max_token_lifetime_s: _lifetime,
                aws_server_id: _serverId,
                ...oidcFields
            } = formData;
            // The kind and what it takes: sent with a kind, and on every
            // update so that "not a workload issuer" clears them. A new
            // provider without a kind is sent as before: not a workload issuer.
            const preset = kind !== null || isEdit
                ? {
                    workload_kind: kind,
                    spiffe_trust_domain: kind !== null && WORKLOAD_PRESETS[kind].needsTrustDomain ? formData.spiffe_trust_domain.trim() : null,
                    max_token_lifetime_s: kind !== null ? lifetimeOf(formData.max_token_lifetime_s) : null,
                    aws_server_id: null,
                }
                : {};
            const configData = {
                ...oidcFields,
                protocol: 'oidc' as const,
                scopes_supported: formData.scopes_supported
                    .split(',')
                    .map(s => s.trim())
                    .filter(Boolean),
                token_endpoint_auth_methods: formData.token_endpoint_auth_methods
                    .split(',')
                    .map(s => s.trim())
                    .filter(Boolean),
                response_types_supported: formData.response_types_supported
                    .split(',')
                    .map(s => s.trim())
                    .filter(Boolean),
                grant_types_supported: formData.grant_types_supported
                    .split(',')
                    .map(s => s.trim())
                    .filter(Boolean),
                // Always sent, so clearing the field clears the
                // audiences (no workload tokens accepted).
                workload_audiences: audiencesOf(formData.workload_audiences),
                ...preset,
            };

            if (isEdit && idp?.id) {
                await updateIdPConfig(idp.id, configData);
            } else {
                await createIdPConfig(configData);
            }

            if (onSuccess) onSuccess();
            if (onSave) onSave();
        } catch (error) {
            console.error('❌ Failed to save IdP config:', errorKind(error));
            // A coded refusal of the preset rules says what to do, and a
            // field it names gets the server's sentence beside it.
            const coded = serverRefusal(error);
            const field = getString(coded?.context, 'field');
            setErrors(prev => ({
                ...prev,
                ...(field && coded?.message ? { [field]: coded.message } : {}),
                submit: coded
                    ? isTrustBundleRefusal(coded)
                        ? trustBundleRefusalSentence(coded)
                        : identityRefusalSentence(coded)
                    : refusalMessage(error, 'Failed to save configuration')
            }));
        } finally {
            setSubmitting(false);
        }
    };

    if (unsupportedProtocol) {
        return (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50">
                <div className="bg-surface rounded-lg shadow-xl max-w-xl w-full mx-4 flex flex-col" role="alertdialog" aria-labelledby="idp-unsupported-title">
                    <div className="px-6 py-4 border-b">
                        <h2 id="idp-unsupported-title" className="text-2xl font-semibold text-default">
                            Identity Provider
                        </h2>
                    </div>
                    <p className="px-6 py-4 text-sm text-secondary" data-testid="idp-unsupported-protocol">
                        This identity provider uses the protocol <span className="font-mono">{unsupportedProtocol}</span>,
                        which this Admin Console cannot edit. It has not been changed.
                    </p>
                    <div className="px-6 py-4 bg-surface-alt border-t flex justify-end rounded-b-lg">
                        <button
                            type="button"
                            onClick={onCancel}
                            className="px-4 py-2 border border-strong rounded-md text-secondary hover:bg-surface-raised transition-colors"
                        >
                            Close
                        </button>
                    </div>
                </div>
            </div>
        );
    }

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50">
            <div className="bg-surface rounded-lg shadow-xl max-w-3xl w-full mx-4 max-h-[90vh] flex flex-col">
                {/* Header */}
                <div className="px-6 py-4 border-b flex-shrink-0">
                    <h2 className="text-2xl font-semibold text-default">
                        {isEdit ? 'Edit Identity Provider' : 'Add New Identity Provider'}
                    </h2>
                    <p className="text-sm text-secondary mt-1">
                        Configure OIDC / OAuth 2.0 identity provider settings
                    </p>
                </div>

                {/* Tab Navigation */}
                <div className="flex border-b flex-shrink-0">
                    {[
                        { id: 'basic', label: 'Basic Settings', icon: Info },
                        { id: 'endpoints', label: 'Endpoints', icon: Globe },
                        { id: 'oauth', label: 'OAuth Settings', icon: Shield },
                        { id: 'advanced', label: 'Advanced', icon: Settings },
                    ].map(({ id, label, icon: Icon }) => (
                        <button
                            key={id}
                            onClick={() => setActiveTab(id)}
                            className={`flex items-center space-x-2 px-6 py-3 border-b-2 transition-colors ${
                                activeTab === id
                                    ? 'border-blue-500 text-blue-600 bg-blue-50'
                                    : 'border-transparent text-secondary hover:text-default hover:bg-surface-alt'
                            }`}
                        >
                            <Icon size={16} />
                            <span className="font-medium">{label}</span>
                        </button>
                    ))}
                </div>

                {/* Form Content - Scrollable */}
                <div className="scroll-region px-6 py-4">
                    {/* Basic Settings Tab */}
                    {activeTab === 'basic' && (
                        <div>
                            <TextField
                                label="Provider Name"
                                name="name"
                                value={formData.name}
                                onChange={handleChange}
                                errors={errors}
                                required
                                placeholder="e.g., Google, Okta, Auth0"
                                helpText="A friendly name for this identity provider"
                            />

                            <WorkloadPresetFields
                                kind={formData.workload_kind}
                                spiffeTrustDomain={formData.spiffe_trust_domain}
                                maxTokenLifetime={formData.max_token_lifetime_s}
                                awsServerId={formData.aws_server_id}
                                errors={errors}
                                onKindChange={chooseKind}
                                onChange={handleChange}
                                onGenerateServerId={generateServerId}
                                generateServerIdPending={tenantId === null ? 'Reading the tenant…' : null}
                                serverIdNote={tenantUnread ? `${tenantUnread} A generated server id names the tenant "default"; edit it if you like.` : null}
                                disabledKinds={isEdit && !storedAws ? ['aws_iam'] : []}
                                locked={storedAws}
                                atOwnAddress={atOwnAddress}
                            />

                            {atOwnAddress && ownAudiencePanels.map((panel) => (
                                <Fragment key={panel.id}>{panel.render({ kind, onKnown: ownAudienceKnown })}</Fragment>
                            ))}

                            {!isAws && (<>
                            <TextField
                                label="Issuer URL"
                                name="issuer"
                                value={formData.issuer}
                                onChange={handleChange}
                                errors={errors}
                                required
                                placeholder="https://accounts.google.com"
                                helpText="The issuer identifier from the IdP"
                            />

                                    <div className="mb-4">
                                        <label className="block text-sm font-medium text-secondary mb-1">
                                            Provider Type <span className="text-red-500">*</span>
                                        </label>
                                        <select
                                            name="type"
                                            value={formData.type}
                                            onChange={handleChange}
                                            className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                        >
                                            <option value="oidc_discoverable">OIDC (Auto-Discovery)</option>
                                            <option value="oidc">OIDC (Manual Configuration)</option>
                                            <option value="oauth2">OAuth 2.0</option>
                                        </select>
                                        <p className="text-xs text-muted mt-1">
                                            Auto-discovery uses the .well-known endpoint for configuration
                                        </p>
                                    </div>

                                    <TextField
                                        label="Well-Known Discovery URL"
                                        name="well_known_url"
                                        value={formData.well_known_url}
                                        onChange={handleChange}
                                        errors={errors}
                                        placeholder="https://accounts.google.com/.well-known/openid-configuration"
                                        helpText="OIDC discovery endpoint (optional if manually configuring)"
                                    />
                                    <AddressReach className="mb-4" urls={[formData.issuer, formData.well_known_url]} />
                            </>)}

                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Description
                                </label>
                                <textarea
                                    name="description"
                                    value={formData.description}
                                    onChange={handleChange}
                                    rows={3}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder="Additional notes about this provider"
                                />
                            </div>

                            <TextField
                                label="Logo URL"
                                name="logo_url"
                                value={formData.logo_url}
                                onChange={handleChange}
                                errors={errors}
                                placeholder="https://example.com/logo.png"
                                helpText="Optional logo to display in login UI"
                            />

                            <CheckboxField
                                label="Enabled"
                                name="enabled"
                                checked={formData.enabled}
                                onChange={handleChange}
                                helpText="Allow users to authenticate with this provider"
                            />
                        </div>
                    )}

                    {/* Endpoints Tab */}
                    {activeTab === 'endpoints' && isAws && (
                        <p className="text-sm text-secondary" data-testid="idp-aws-no-endpoints">
                            An AWS IAM issuer has no endpoints: agents send a signed AWS request to the token exchange, and the gateway asks AWS who signed it.
                        </p>
                    )}
                    {activeTab === 'endpoints' && !isAws && (
                        <div>
                            <TextField
                                label="Authorization Endpoint"
                                name="authorization_endpoint"
                                value={formData.authorization_endpoint}
                                onChange={handleChange}
                                errors={errors}
                                required={kind === null}
                                placeholder="https://accounts.google.com/o/oauth2/v2/auth"
                                helpText="OAuth 2.0 authorization endpoint"
                            />

                            <TextField
                                label="Token Endpoint"
                                name="token_endpoint"
                                value={formData.token_endpoint}
                                onChange={handleChange}
                                errors={errors}
                                required={kind === null}
                                placeholder="https://oauth2.googleapis.com/token"
                                helpText="OAuth 2.0 token endpoint"
                            />

                            <TextField
                                label="JWKS URI"
                                name="jwks_uri"
                                value={formData.jwks_uri}
                                onChange={handleChange}
                                errors={errors}
                                required={kind !== null}
                                placeholder="https://www.googleapis.com/oauth2/v3/certs"
                                helpText="JSON Web Key Set URI for validating tokens"
                            />

                            <div className="mb-4">
                                <label
                                    htmlFor="idp-workload-audiences"
                                    className="block text-sm font-medium text-secondary mb-1"
                                >
                                    Workload token audiences
                                </label>
                                <textarea
                                    id="idp-workload-audiences"
                                    name="workload_audiences"
                                    value={formData.workload_audiences}
                                    onChange={handleChange}
                                    rows={2}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder={atOwnAddress && kind !== 'entra' ? ownAudience?.audience : atOwnAddress ? 'api://<Application (client) ID>' : 'api://brutor-gateway'}
                                />
                                {atOwnAddress ? (
                                    <p className="text-xs text-muted mt-1" data-testid="idp-own-audience-help">
                                        {kind === 'entra'
                                            ? 'What a token must be made for (aud): the Application (client) ID of the application you registered for Brutor, with and without api:// in front. One per line. An application can be used by one Brutor customer only.'
                                            : 'What a token must be made for (aud): the address of your own gateway. Leave this empty and it is filled in. No other value is accepted. A token that names anything else beside it is refused.'}
                                    </p>
                                ) : (
                                <p className="text-xs text-muted mt-1">
                                    Workload identity (agents) tokens from this IdP are accepted only when their{' '}
                                    <code>aud</code> matches one of these. Leave empty to not accept workload tokens
                                    from this IdP. One per line or comma-separated.
                                </p>
                                )}
                                {errors.workload_audiences && (
                                    <div className="flex items-center gap-1 mt-1 text-red-500 text-sm">
                                        <AlertCircle size={14} />
                                        <span>{errors.workload_audiences}</span>
                                    </div>
                                )}
                            </div>

                            <TextField
                                label="UserInfo Endpoint"
                                name="userinfo_endpoint"
                                value={formData.userinfo_endpoint}
                                onChange={handleChange}
                                errors={errors}
                                placeholder="https://openidconnect.googleapis.com/v1/userinfo"
                                helpText="OIDC userinfo endpoint for fetching user details"
                            />

                            <TextField
                                label="Revocation Endpoint"
                                name="revocation_endpoint"
                                value={formData.revocation_endpoint}
                                onChange={handleChange}
                                errors={errors}
                                placeholder="https://oauth2.googleapis.com/revoke"
                                helpText="Token revocation endpoint (optional)"
                            />

                            <TextField
                                label="Introspection Endpoint"
                                name="introspection_endpoint"
                                value={formData.introspection_endpoint}
                                onChange={handleChange}
                                errors={errors}
                                placeholder="https://oauth2.googleapis.com/tokeninfo"
                                helpText="Token introspection endpoint (optional)"
                            />
                            <AddressReach urls={OIDC_FORM_FIELDS.map((field) => formData[field])} />
                        </div>
                    )}

                    {/* OAuth Settings Tab */}
                    {activeTab === 'oauth' && (
                        <div>
                            <CheckboxField
                                label="Supports PKCE"
                                name="supports_pkce"
                                checked={formData.supports_pkce}
                                onChange={handleChange}
                                helpText="Proof Key for Code Exchange (recommended for security)"
                            />

                            <CheckboxField
                                label="Supports Refresh Tokens"
                                name="supports_refresh_tokens"
                                checked={formData.supports_refresh_tokens}
                                onChange={handleChange}
                                helpText="Allow long-lived refresh tokens"
                            />

                            <CheckboxField
                                label="Supports Client Credentials"
                                name="supports_client_credentials"
                                checked={formData.supports_client_credentials}
                                onChange={handleChange}
                                helpText="Support machine-to-machine authentication"
                            />

                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Globally Supported Scopes
                                </label>
                                <input
                                    type="text"
                                    name="scopes_supported"
                                    value={formData.scopes_supported}
                                    onChange={handleChange}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder="openid, profile, email"
                                />
                                <p className="text-xs text-muted mt-1">
                                    Comma-separated list of supported OAuth scopes. See client configuration for what is specifically enabled.
                                </p>
                            </div>
                        </div>
                    )}

                    {/* Advanced Configuration Tab */}
                    {activeTab === 'advanced' && (
                        <div>
                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Token Endpoint Auth Methods
                                </label>
                                <input
                                    type="text"
                                    name="token_endpoint_auth_methods"
                                    value={formData.token_endpoint_auth_methods}
                                    onChange={handleChange}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder="client_secret_post, client_secret_basic"
                                />
                                <p className="text-xs text-muted mt-1">
                                    Comma-separated list of supported authentication methods
                                </p>
                            </div>

                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Response Types Supported
                                </label>
                                <input
                                    type="text"
                                    name="response_types_supported"
                                    value={formData.response_types_supported}
                                    onChange={handleChange}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder="code, token"
                                />
                                <p className="text-xs text-muted mt-1">
                                    Comma-separated list of OAuth response types
                                </p>
                            </div>

                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Grant Types Supported
                                </label>
                                <input
                                    type="text"
                                    name="grant_types_supported"
                                    value={formData.grant_types_supported}
                                    onChange={handleChange}
                                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
                                    placeholder="authorization_code, refresh_token, client_credentials"
                                />
                                <p className="text-xs text-muted mt-1">
                                    Comma-separated list of OAuth grant types
                                </p>
                            </div>

                            <div className="mb-4">
                                <label className="block text-sm font-medium text-secondary mb-1">
                                    Discovery Cache TTL (seconds)
                                </label>
                                <input
                                    type="number"
                                    name="discovery_cache_ttl"
                                    value={formData.discovery_cache_ttl}
                                    onChange={handleChange}
                                    min={60}
                                    className={`w-full px-3 py-2 border rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500 ${
                                        errors.discovery_cache_ttl ? 'border-red-500' : 'border-strong'
                                    }`}
                                />
                                <p className="text-xs text-muted mt-1">
                                    How long to cache discovery data (minimum 60 seconds)
                                </p>
                                {errors.discovery_cache_ttl && (
                                    <div className="flex items-center gap-1 mt-1 text-red-500 text-sm">
                                        <AlertCircle size={14} />
                                        <span>{errors.discovery_cache_ttl}</span>
                                    </div>
                                )}
                            </div>
                        </div>
                    )}

                </div>

                {/* Error Display */}
                {/* A save the Control Plane refused (a 422 among them), in its words. */}
                {errors.submit && (
                    <div className="px-6 py-3 bg-red-50 border-t border-red-200" role="alert" data-testid="idp-form-submit-error">
                        <div className="flex items-center gap-2 text-red-700">
                            <AlertCircle size={16} />
                            <span className="text-sm">{errors.submit}</span>
                        </div>
                    </div>
                )}

                {/* Footer Actions */}
                <div className="px-6 py-4 bg-surface-alt border-t flex gap-3 justify-end rounded-b-lg flex-shrink-0">
                    <button
                        type="button"
                        onClick={onCancel}
                        disabled={submitting}
                        className="px-4 py-2 border border-strong rounded-md text-secondary hover:bg-surface-raised transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                        Cancel
                    </button>
                    <RoleButton needs={isEdit ? 'idp:server:update' : 'idp:server:create'}
                        type="button"
                        onClick={asyncHandler(handleSubmit, 'click')}
                        disabled={submitting}
                        className="px-4 py-2 bg-primary-500 hover:bg-primary-600 text-white rounded-md transition-colors flex items-center space-x-2 disabled:opacity-50"
                    >
                        {submitting ? (
                            <>
                                <Loader size={16} className="animate-spin" />
                                <span>{isEdit ? 'Updating...' : 'Creating...'}</span>
                            </>
                        ) : (
                            <>
                                <Check size={16} />
                                <span>{isEdit ? 'Update Provider' : 'Create Provider'}</span>
                            </>
                        )}
                    </RoleButton>
                </div>
            </div>
        </div>
    );
};

export default IdPServerForm;
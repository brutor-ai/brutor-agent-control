/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The credential forms of an AI System: which forms this installation
 * offers the tenant (an API key, a network-bound key, a workload token, a
 * Brutor token, and with proof of possession a DPoP-bound Brutor token, an
 * X.509-SVID over mutual TLS and a token on a verified mutual-TLS
 * connection), and for each agent of the system which of them it can
 * present, and why not.
 *
 * This is what makes the lifecycle gate's `required_level_not_presentable`
 * actionable: the gate refuses to put a system in service at a level no
 * agent can present, and this view names the setting that is missing (the
 * agent's credential binding, its issuer, the issuer's trust bundle, the
 * gateway's mutual-TLS listener, the forwarded-certificate self-test).
 *
 * Whether the gateway runs a mutual-TLS listener (or believes a forwarded
 * client certificate) is the gateway's configuration: the Control Plane asks
 * the gateway, and a gateway it cannot reach offers no certificate form.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { ASSURANCE_LEVELS, LEVEL_LABELS, type AssuranceLevel } from './identityPolicy';
import { bindingOf, type CredentialBinding } from './credentialBinding';

export interface FormOffer {
    form: string;
    level: AssuranceLevel;
    credential_kind: string;
    label: string;
    offered: boolean;
    not_offered_reason: string | null;
}

export interface PopCapabilities {
    replica_id: string | null;
    dpop: boolean;
    mtls_listener: boolean;
    mtls_public_url: string | null;
    proxy_listener: boolean;
    forwarded_client_cert: string;
    forwarded_self_test: string;
    certificate_forms_available: boolean;
}

export interface AgentFormVerdict {
    form: string;
    presentable: boolean;
    reasons: string[];
}

export interface AgentForms {
    agent_id: string;
    name: string;
    idp_server_id: string | null;
    credential_binding: CredentialBinding;
    forms: AgentFormVerdict[];
}

export interface CredentialForms {
    required: AssuranceLevel | null;
    stage: string | null;
    forms: FormOffer[];
    /** null: the gateway could not be asked, so no certificate form is offered. */
    capabilities: PopCapabilities | null;
    agents: AgentForms[];
    /** Every agent of the system (the client reads every page of them). */
    total: number;
}

const isLevel = (value: unknown): value is AssuranceLevel => typeof value === 'string' && (ASSURANCE_LEVELS as readonly string[]).includes(value);
const strings = (value: unknown, key: string): string[] => (getArray(value, key) ?? []).filter((s): s is string => typeof s === 'string');

function capabilitiesOf(value: unknown): PopCapabilities | null {
    if (!isRecord(value)) return null;
    return {
        replica_id: getString(value, 'replica_id') ?? null,
        dpop: getBoolean(value, 'dpop') ?? false,
        mtls_listener: getBoolean(value, 'mtls_listener') ?? false,
        mtls_public_url: getString(value, 'mtls_public_url') ?? null,
        proxy_listener: getBoolean(value, 'proxy_listener') ?? false,
        forwarded_client_cert: getString(value, 'forwarded_client_cert') ?? 'off',
        forwarded_self_test: getString(value, 'forwarded_self_test') ?? 'not_run',
        certificate_forms_available: getBoolean(value, 'certificate_forms_available') ?? false,
    };
}

/** The answer of the credential forms route; throws when it has no forms. */
export function parseCredentialForms(value: unknown): CredentialForms {
    const rawForms = getArray(value, 'forms');
    if (!rawForms) throw new Error('The credential forms of this AI System could not be read.');
    const forms = rawForms.flatMap((item): FormOffer[] => {
        const form = getString(item, 'form');
        const level = isRecord(item) ? item.level : undefined;
        if (!form || !isLevel(level)) return [];
        return [
            {
                form,
                level,
                credential_kind: getString(item, 'credential_kind') ?? '',
                label: getString(item, 'label') ?? form,
                offered: getBoolean(item, 'offered') ?? false,
                not_offered_reason: getString(item, 'not_offered_reason') ?? null,
            },
        ];
    });
    const agents = (getArray(value, 'agents') ?? []).flatMap((item): AgentForms[] => {
        const id = getString(item, 'agent_id');
        if (!id) return [];
        return [
            {
                agent_id: id,
                name: getString(item, 'name') ?? id,
                idp_server_id: getString(item, 'idp_server_id') ?? null,
                credential_binding: bindingOf(item),
                forms: (getArray(item, 'forms') ?? []).flatMap((verdict): AgentFormVerdict[] => {
                    const form = getString(verdict, 'form');
                    if (!form) return [];
                    return [{ form, presentable: getBoolean(verdict, 'presentable') ?? false, reasons: strings(verdict, 'reasons') }];
                }),
            },
        ];
    });
    const required = isRecord(value) ? value.required : undefined;
    return {
        required: isLevel(required) ? required : null,
        stage: getString(value, 'stage') ?? null,
        forms,
        capabilities: capabilitiesOf(getRecord(value, 'capabilities')),
        agents,
        total: getNumber(value, 'total') ?? agents.length,
    };
}

/**
 * Why an agent cannot present a form, per reason code: the registry's one
 * list of codes, which the credential forms route and the lifecycle gate's
 * "level cannot be presented" both answer with. A code this console has no
 * words for is shown as it is.
 */
export const AGENT_FORM_REASONS: Record<string, string> = {
    binding_excludes_form: 'its credential binding does not admit this form',
    no_workload_issuer: 'it names no enabled workload issuer and subject',
    issuer_not_spiffe: 'its issuer is not a SPIFFE issuer',
    no_trust_bundle_source: 'its SPIFFE issuer has no trust bundle source',
    trust_bundle_distrusted: 'its trust domain is distrusted',
    required_claims_present: 'it pins claims, which a certificate cannot carry',
    form_not_offered: 'this installation does not offer the form',
    token_exchange_not_signing: 'the token exchange has no active signing key for this tenant',
    issuer_not_allowed: 'its identity provider is not an allowed issuer of the policy',
    subject_not_spiffe_id: 'its subject is not a SPIFFE ID with a path',
    exchange_only_issuer: 'its issuer’s credentials authenticate only at the token exchange',
    no_audiences: 'its issuer accepts no audience',
    no_api_key: 'it has no live API key the policy admits',
    no_network_bound_key: 'none of its live API keys is a network-bound API key with an expiry, narrow enough for the policy',
    check_failed: 'the Control Plane’s check of this form for the agent failed: it could not be checked, so it is not counted as presentable',
};

/** Why the installation does not offer a form, per reason code. */
export const NOT_OFFERED_REASONS: Record<string, string> = {
    token_exchange_not_signing: 'the token exchange has no active signing key for this tenant',
    no_certificate_listener: 'the gateway runs no mutual-TLS listener and believes no forwarded client certificate',
    forwarded_self_test: 'the forwarded-certificate self-test has not passed',
    core_unreachable: 'the gateway could not be asked',
    dpop_unavailable: 'the gateway cannot accept DPoP proofs for this tenant now: it cannot issue their nonces (its keyring cannot derive the nonce key)',
    offer_check_failed: 'the Control Plane’s check of this form failed: whether the installation offers it could not be checked, so it is not counted as offered',
};

export const SELF_TEST_TEXT: Record<string, string> = {
    passed: 'passed: the proxy strips a forged certificate header',
    failed: 'failed: the proxy lets a forged certificate header through (readiness fails)',
    bypassed: 'bypassed: requests reached the gateway without the proxy',
    unreachable: 'unreachable: the canary request did not come back',
    not_run: 'not run yet',
    not_applicable: 'not applicable: no forwarded client certificate is configured',
};

export function agentFormReasonText(reasons: readonly string[]): string {
    return reasons.map((r) => AGENT_FORM_REASONS[r] ?? r).join('; ');
}

export function notOfferedText(form: FormOffer, capabilities: PopCapabilities | null): string {
    const reason = form.not_offered_reason;
    if (reason === 'forwarded_self_test' && capabilities) {
        return `the forwarded-certificate self-test is ${SELF_TEST_TEXT[capabilities.forwarded_self_test] ?? capabilities.forwarded_self_test}`;
    }
    return reason ? (NOT_OFFERED_REASONS[reason] ?? reason) : 'not offered';
}

/** The offered forms that meet `level`. */
export function formsMeeting(forms: readonly FormOffer[], level: AssuranceLevel): FormOffer[] {
    const rank = ASSURANCE_LEVELS.indexOf(level);
    return forms.filter((f) => f.offered && ASSURANCE_LEVELS.indexOf(f.level) >= rank);
}

export const levelLabel = (level: AssuranceLevel): string => LEVEL_LABELS[level];

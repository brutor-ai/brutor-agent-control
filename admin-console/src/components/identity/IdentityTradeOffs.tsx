/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The ways an agent can authenticate, shown as choices wherever an
 * administrator makes one: what each option proves, what a copy of its
 * credential can do, where it works, the lifecycle stages it is allowed in,
 * how the assurance report shows it, its pros and cons, and the docs guide
 * that compares them all.
 *
 * `TradeOffList` takes any options. The identity policy editor shows the
 * credential levels (`LevelTradeOffs`), the identity provider form the
 * workload issuer kinds (`PresetTradeOffs`), an agent identity's credential
 * binding (`BindingTradeOffs`, compact: what each binding admits and what a
 * copy of a credential can then do, and how mutual TLS and DPoP differ). The rows of the levels are in
 * `lib/identityPolicy.ts`; what each option is like beyond them is here, so
 * every list shows one text per option. The API key dialog, where there is a
 * key to name first, answers four short questions of an API key and of
 * workload identity (`KeyTradeOffs`).
 */

import React from 'react';

import { ExternalLink } from 'lucide-react';

import {
    CHOOSING_IDENTITY_URL,
    LEVEL_TRADE_OFFS,
    levelsToOffer,
    type AssuranceLevel,
    type TradeOff,
} from '../../lib/identityPolicy';
import { presetGuideUrl, WORKLOAD_KINDS, WORKLOAD_PRESETS, type WorkloadKind } from '../../lib/workloadPresets';
import { BINDING_ADMITS, BINDING_LABELS, CREDENTIAL_BINDINGS, type CredentialBinding } from '../../lib/credentialBinding';
import { TABLE_TBODY, TABLE_TH_TYPE } from '../ui/tableStyles';

/** An option with what it is like beyond what it proves. */
export interface Choice extends TradeOff {
    /** Where the credential works. */
    where?: string;
    /** The lifecycle stages it is allowed in by default. */
    stages?: string;
    /** How the assurance report shows traffic with it. */
    report?: string;
    pros?: readonly string[];
    cons?: readonly string[];
}

type Details = Required<Pick<Choice, 'where' | 'stages' | 'report' | 'pros' | 'cons'>>;

const WORKLOAD_STAGES = 'every stage, production included';
const WORKLOAD_REPORT = 'workload-attributed';

/** What each option is like, by option: the credential levels and the workload issuer kinds. */
const DETAILS: Readonly<Record<string, Details>> = {
    key: {
        where: 'from anywhere',
        stages: 'every stage but production',
        report: 'possession: the key, not who held it',
        pros: ['nothing to set up', 'works from any machine and any language'],
        cons: ['a copy works from anywhere until the key is revoked', 'refused for an AI System in production'],
    },
    bound_key: {
        where: 'only from the networks listed on the key',
        stages: 'every stage; production only under a gate exception or the tenant setting',
        report: 'network-attributed: the network, not the workload',
        pros: ['a copy is useless outside the allowed networks', 'no identity provider to run'],
        cons: [
            'proves where a call came from, not which workload made it: traffic from another system on the same network that holds a copy of the key is attributed to this agent',
            'needs stable egress addresses and an expiry',
            'in production only under a gate exception or the tenant setting',
        ],
    },
    workload: {
        where: 'wherever the identity provider issues tokens to the workload',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['short-lived: nothing to store or rotate', 'names the workload, not a holder of a secret'],
        cons: ['needs an identity provider that issues workload tokens'],
    },
    workload_pop: {
        where: 'wherever the workload holds its private key',
        stages: WORKLOAD_STAGES,
        report: `${WORKLOAD_REPORT}, with proof of possession`,
        pros: ['a copied token is useless without the private key'],
        cons: ['needs a client that proves possession of the key on each request'],
    },
    spiffe: {
        where: 'anywhere SPIRE runs: virtual machines, Kubernetes, the spire profile of the package',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['SPIRE attests the process itself before it issues an identity', 'tokens of minutes, on any platform'],
        cons: ['you run SPIRE servers and agents'],
    },
    kubernetes: {
        where: 'in a cluster whose OIDC issuer and keys the gateway can reach',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['built into every cluster: nothing to install', 'projected tokens rotate on their own'],
        cons: ['names a service account, which every pod running as it shares'],
    },
    github_actions: {
        where: 'in GitHub Actions workflow runs',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['no secret stored in the repository', 'tokens live for minutes'],
        cons: ['the identity must pin the repository and the environment: a subject alone can name a branch anyone can push to'],
    },
    gcp: {
        where: 'on Google Cloud, for a workload that runs as a service account',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['built into Google Cloud: nothing to install'],
        cons: ['names the service account, which everything running as it shares'],
    },
    entra: {
        where: 'on Azure, through the token exchange only: the gateway trades the Entra token for a short-lived one',
        stages: WORKLOAD_STAGES,
        report: `${WORKLOAD_REPORT}, through the exchange`,
        pros: ['built into Azure managed identities: no secret to store'],
        cons: ['an Entra token lives up to a day, so the agent makes one extra call to exchange it', 'the identity must pin the tenant (tid)'],
    },
    aws_iam: {
        where: 'on AWS, through the token exchange only: a signed request proves the role, the gateway answers with a short-lived token',
        stages: WORKLOAD_STAGES,
        report: `${WORKLOAD_REPORT}, through the exchange`,
        pros: ['no OIDC issuer needed: any role credentials (EC2, ECS, Lambda, EKS) work', 'a captured request expires in minutes'],
        cons: ['one extra call to exchange the signed request', 'names the role, which everything that can assume it shares'],
    },
    generic_oidc: {
        where: 'wherever your OIDC issuer issues tokens to the workload',
        stages: WORKLOAD_STAGES,
        report: WORKLOAD_REPORT,
        pros: ['any OIDC issuer you already run'],
        cons: ['no preset checks: what a subject means depends on your issuer'],
    },
    none: {
        where: 'not for agents: single sign-on and MCP OAuth only',
        stages: 'none, for agents',
        report: 'not an agent credential',
        pros: ['nothing an agent can present by mistake'],
        cons: ['no agent can authenticate with this provider'],
    },
};

/** The workload issuer kinds as choices, and "not a workload issuer". */
const PRESET_CHOICES: readonly Choice[] = [
    ...WORKLOAD_KINDS.map((kind): Choice => ({ option: kind, label: WORKLOAD_PRESETS[kind].label, ...presetText(kind) })),
    { option: 'none', label: 'Not a workload issuer', proves: 'The gateway authenticates no agent with this provider.', copied: 'Nothing: it authenticates no agent.' },
];

function presetText(kind: WorkloadKind): Pick<Choice, 'proves' | 'copied'> {
    switch (kind) {
        case 'spiffe':
            return { proves: 'SPIRE attested the workload and issued it a SPIFFE ID in your trust domain.', copied: 'Works until the token expires (15 minutes by default).' };
        case 'kubernetes':
            return { proves: 'The cluster vouches for the pod\'s service account.', copied: 'Works until the projected token expires (up to an hour).' };
        case 'github_actions':
            return { proves: 'GitHub vouches for the repository, workflow and environment of a run.', copied: 'Works until the token expires (minutes).' };
        case 'gcp':
            return { proves: 'Google vouches for the service account the workload runs as.', copied: 'Works until the ID token expires (up to an hour).' };
        case 'entra':
            return { proves: 'Microsoft Entra vouches for the managed identity.', copied: 'Works at the token exchange only, until the Entra token expires.' };
        case 'aws_iam':
            return { proves: 'AWS confirms the caller holds credentials of the IAM role.', copied: 'A signed request works at the token exchange only, for 5 minutes.' };
        case 'generic_oidc':
            return { proves: 'Your OIDC issuer vouches for the subject.', copied: 'Works until the token expires.' };
    }
}

const sentence = (items: readonly string[]) => `${items.join('; ')}.`;

const GuideLink: React.FC = () => (
    <a href={CHOOSING_IDENTITY_URL} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary-600 hover:underline">
        Choosing how agents authenticate <ExternalLink className="w-3 h-3" />
    </a>
);

interface TradeOffListProps {
    rows: readonly Choice[];
    /** One line under the rows. */
    note?: string;
    /** The option currently chosen, marked. */
    selected?: string;
    testId: string;
    /** A second link, after the guide's: the chosen option's own page. */
    extraLink?: { href: string; label: string };
    /** One row per option: what it proves and what a copy can do, without the details. */
    compact?: boolean;
}

export const TradeOffList: React.FC<TradeOffListProps> = ({ rows, note, selected, testId, extraLink, compact = false }) => (
    <div className="border border-default rounded-lg bg-surface-alt p-3 text-xs space-y-2" data-testid={testId}>
        <table className="w-full">
            <thead>
                <tr className="text-left">
                    <th className={`${TABLE_TH_TYPE} pr-3 pb-1`}> </th>
                    <th className={`${TABLE_TH_TYPE} pr-3 pb-1`}>Proves</th>
                    <th className={`${TABLE_TH_TYPE} pb-1`}>A copied credential</th>
                </tr>
            </thead>
            <tbody className={TABLE_TBODY}>
                {rows.map((row) => {
                    const details: Partial<Details> = { ...DETAILS[row.option], ...definedOf(row) };
                    const isSelected = selected === row.option;
                    return (
                        <React.Fragment key={row.option}>
                            <tr
                                data-testid={`trade-off-${row.option}`}
                                data-selected={isSelected ? 'true' : 'false'}
                                className={isSelected ? 'text-default font-medium' : 'text-secondary'}
                            >
                                <td className="pr-3 pt-1 align-top whitespace-nowrap">{row.label}</td>
                                <td className="pr-3 pt-1 align-top">{row.proves}</td>
                                <td className="pt-1 align-top">{row.copied}</td>
                            </tr>
                            {!compact && <tr className="text-secondary">
                                <td />
                                <td colSpan={2} className="pb-1 align-top space-y-0.5">
                                    {details.where && details.stages && details.report && (
                                        <div data-testid={`trade-off-${row.option}-facts`}>
                                            Works {details.where}. Stages: {details.stages}. Report: {details.report}.
                                        </div>
                                    )}
                                    {details.pros && details.pros.length > 0 && (
                                        <div data-testid={`trade-off-${row.option}-pros`}>Pros: {sentence(details.pros)}</div>
                                    )}
                                    {details.cons && details.cons.length > 0 && (
                                        <div data-testid={`trade-off-${row.option}-cons`}>Cons: {sentence(details.cons)}</div>
                                    )}
                                </td>
                            </tr>}
                        </React.Fragment>
                    );
                })}
            </tbody>
        </table>
        {note && (
            <p className="text-secondary" data-testid="trade-offs-note">
                {note}
            </p>
        )}
        <div className="flex flex-wrap gap-x-4 gap-y-1">
            <GuideLink />
            {extraLink && (
                <a href={extraLink.href} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary-600 hover:underline">
                    {extraLink.label} <ExternalLink className="w-3 h-3" />
                </a>
            )}
        </div>
    </div>
);

/** The details a row states itself, which take the place of the shared ones. */
function definedOf(row: Choice): Partial<Details> {
    const own: Partial<Details> = {};
    if (row.where !== undefined) own.where = row.where;
    if (row.stages !== undefined) own.stages = row.stages;
    if (row.report !== undefined) own.report = row.report;
    if (row.pros !== undefined) own.pros = row.pros;
    if (row.cons !== undefined) own.cons = row.cons;
    return own;
}

/** The credential levels the policy is offered under `floor` (`levelsToOffer`), beside the policy's minimum level. */
export const LevelTradeOffs: React.FC<{ selected?: string; floor?: AssuranceLevel | null }> = ({ selected, floor = null }) => {
    const offered = levelsToOffer(floor, selected);
    return <TradeOffList rows={LEVEL_TRADE_OFFS.filter((row) => offered.some((level) => level === row.option))} selected={selected} testId="trade-offs-levels" />;
};

/** The same questions of both, one sentence each. */
const KEY_OR_WORKLOAD = [
    {
        option: 'key', label: 'API key',
        answers: [
            ['To set up', 'Nothing: it works from any machine and any language.'],
            ['Proves', 'Only that the caller has the key, not who the caller is.'],
            ['A stolen copy', 'Works from anywhere until the key is revoked, or only from the networks you allow.'],
            ['In production', 'Refused, unless the key is bound to networks and your rules allow it.'],
        ],
    },
    {
        option: 'workload', label: 'Workload identity',
        answers: [
            ['To set up', 'An identity provider that issues tokens to your agents.'],
            ['Proves', 'Which agent is calling: an identity provider you trust vouches for it.'],
            ['A stolen copy', 'Works until the token expires, after minutes.'],
            ['In production', 'Accepted at every stage.'],
        ],
    },
] as const;

/** An API key against workload identity, in the API key dialog. */
export const KeyTradeOffs: React.FC = () => (
    <section aria-labelledby="key-or-workload" className="rounded-lg border border-default bg-surface-alt p-4 text-sm" data-testid="trade-offs-keys">
        <p id="key-or-workload" className="text-secondary">An agent signs in with an API key, or with its workload identity instead.</p>
        <div className="mt-3 grid gap-4 sm:grid-cols-2">
            {KEY_OR_WORKLOAD.map(({ option, label, answers }) => (
                <div key={option} data-testid={`trade-off-${option}`} className="rounded-md border border-default bg-surface p-3">
                    <h4 className="font-semibold text-default">{label}</h4>
                    <dl className="mt-2 space-y-2">
                        {answers.map(([question, answer]) => (
                            <div key={question}>
                                <dt className="text-xs font-medium text-muted">{question}</dt>
                                <dd className="text-secondary">{answer}</dd>
                            </div>
                        ))}
                    </dl>
                </div>
            ))}
        </div>
        <p className="mt-3 text-xs"><GuideLink /></p>
    </section>
);

const PRESET_NOTE = 'Entra and AWS IAM credentials authenticate only at the token exchange, which answers with a short-lived gateway token the agent then uses.';

/** The workload issuer kinds, in the identity provider form. `selected` null: not a workload issuer. */
export const PresetTradeOffs: React.FC<{ selected: WorkloadKind | null }> = ({ selected }) => (
    <TradeOffList
        rows={PRESET_CHOICES}
        selected={selected ?? 'none'}
        note={PRESET_NOTE}
        testId="trade-offs-presets"
        extraLink={selected ? { href: presetGuideUrl(selected), label: `Set up ${WORKLOAD_PRESETS[selected].label}` } : undefined}
    />
);

/** What each credential binding proves of a request, and what a copied credential of the agent can then do. */
const BINDING_COPIED: Record<CredentialBinding, string> = {
    any: 'A copied bearer token works until it expires; a DPoP-bound token or a certificate is useless without the private key.',
    token: 'A copied bearer token works until it expires.',
    mtls: 'Useless without the private key of the certificate.',
    pop: 'Useless without the private key: every admitted form proves possession.',
};

/** The credential bindings as choices. */
const BINDING_CHOICES: readonly Choice[] = CREDENTIAL_BINDINGS.map(
    (binding): Choice => ({ option: binding, label: BINDING_LABELS[binding], proves: `Admits ${BINDING_ADMITS[binding]}.`, copied: BINDING_COPIED[binding] }),
);

const BINDING_NOTE =
    'Mutual TLS proves the key in the TLS handshake on the gateway’s mutual TLS listener: the agent needs a SPIFFE issuer with a trust bundle and its X.509-SVID. ' +
    'DPoP proves it on each request with a signed proof bound to a Brutor token from the token exchange: any workload issuer, no listener to run. ' +
    'Proof of possession only is the binding for the agents of a high-risk system.';

/** An agent identity's credential binding, compactly, beside its selector. */
export const BindingTradeOffs: React.FC<{ selected: CredentialBinding }> = ({ selected }) => (
    <TradeOffList rows={BINDING_CHOICES} selected={selected} note={BINDING_NOTE} testId="trade-offs-bindings" compact />
);

export default TradeOffList;

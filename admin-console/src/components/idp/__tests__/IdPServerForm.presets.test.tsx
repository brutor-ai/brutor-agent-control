/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity provider form and its workload issuer preset.
 *
 * A provider is a workload issuer of one kind, or none: only then do agents
 * authenticate with it. Choosing a kind pre-fills what that kind always has,
 * shows the fields it needs and the trade-offs of every kind, and the save
 * sends the kind with exactly the fields it takes.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import IdPServerForm from '../IdPServerForm';
import type { IdPConfig } from '../../../lib/types';
import { WORKLOAD_KINDS, WORKLOAD_PRESETS } from '../../../lib/workloadPresets';
import {
    createIdPConfig,
    expectNotSaved,
    field,
    hasField,
    openTab,
    refusedByServer,
    resetIdPServerForm,
    save,
    sent,
    set,
    updateIdPConfig,
} from '../../../test/idp/idpServerForm';

// The shared double, with the client's read of the administrator's tenant.
// One client for the whole test (a new object per render would restart the read);
// `absent` stands for a console with no client at all.
const getCurrentTenant = vi.hoisted(() => vi.fn());
const tenantClient = vi.hoisted(() => ({ client: { getCurrentTenant }, absent: false }));
vi.mock('../../../hooks/useGateway', async () => {
    const shared = await import('../../../test/idp/idpServerForm');
    return { useGateway: () => ({ ...shared.useGatewayModule().useGateway(), gatewayClient: tenantClient.absent ? null : tenantClient.client }) };
});

beforeEach(() => {
    resetIdPServerForm();
    tenantClient.absent = false;
    getCurrentTenant.mockReset().mockResolvedValue({ id: 'default' });
});

const pick = (r: ReturnType<typeof render>, kind: string) => set(r, 'workload_kind', kind);

const SPIFFE_ROW = {
    id: 'idp-3',
    name: 'SPIRE',
    issuer: 'https://spire.example.org',
    enabled: true,
    protocol: 'oidc',
    type: 'oidc',
    jwks_uri: 'https://spire.example.org/keys',
    workload_audiences: ['brutor'],
    workload_kind: 'spiffe',
    spiffe_trust_domain: 'example.org',
    max_token_lifetime_s: 900,
} as IdPConfig;

const AWS_ROW = {
    id: 'idp-4',
    name: 'AWS',
    issuer: 'urn:brutor:aws-iam:brutor:default:0123abcd',
    enabled: true,
    protocol: 'aws_iam',
    type: 'manual',
    workload_kind: 'aws_iam',
    aws_server_id: 'brutor:default:0123abcd',
} as IdPConfig;

describe('the preset picker', () => {
    it('offers every kind and "not a workload issuer", which a new provider starts as', () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        const options = Array.from(field(r, 'workload_kind').querySelectorAll('option')).map((o) => [o.value, o.textContent]);
        expect(options).toEqual([['', 'Not a workload issuer'], ...WORKLOAD_KINDS.map((kind) => [kind, WORKLOAD_PRESETS[kind].label])]);
        expect(field(r, 'workload_kind').value).toBe('');
        expect(screen.getByTestId('trade-off-none')).toHaveAttribute('data-selected', 'true');
        expect(hasField(r, 'spiffe_trust_domain')).toBe(false);
        expect(hasField(r, 'aws_server_id')).toBe(false);
        expect(hasField(r, 'max_token_lifetime_s')).toBe(false);
    });

    it('shows the trade-offs of the chosen kind, with its setup page', () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        pick(r, 'gcp');
        expect(screen.getByTestId('trade-off-gcp')).toHaveAttribute('data-selected', 'true');
        expect(screen.getByRole('link', { name: /Set up Google Cloud/ })).toHaveAttribute('href', 'https://docs.brutor.ai/build-demo-system-agent/identity/google-cloud/');
    });
});

describe('a Kubernetes issuer', () => {
    it('is pre-filled, needs no login endpoints, and is sent with its kind', async () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        set(r, 'name', 'Cluster');
        pick(r, 'kubernetes');
        expect(field(r, 'max_token_lifetime_s').value).toBe('3600');
        set(r, 'issuer', 'https://k8s.example.org');
        openTab('Endpoints');
        expect(field(r, 'workload_audiences').value).toBe('brutor');
        set(r, 'jwks_uri', 'https://k8s.example.org/openid/v1/jwks');
        save();
        await waitFor(() => expect(createIdPConfig).toHaveBeenCalledTimes(1));
        expect(sent(createIdPConfig)).toMatchObject({
            name: 'Cluster',
            protocol: 'oidc',
            issuer: 'https://k8s.example.org',
            jwks_uri: 'https://k8s.example.org/openid/v1/jwks',
            workload_audiences: ['brutor'],
            workload_kind: 'kubernetes',
            max_token_lifetime_s: 3600,
            spiffe_trust_domain: null,
            aws_server_id: null,
        });
    });

    it('is not saved without its key set, and says so', async () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        set(r, 'name', 'Cluster');
        pick(r, 'kubernetes');
        set(r, 'issuer', 'https://k8s.example.org');
        save();
        await expectNotSaved();
        openTab('Endpoints');
        expect(screen.getByText(/needs its JWKS URI/)).toBeInTheDocument();
    });
});

describe('a SPIFFE issuer', () => {
    const fill = (r: ReturnType<typeof render>) => {
        set(r, 'name', 'SPIRE');
        pick(r, 'spiffe');
        set(r, 'issuer', 'https://spire.example.org');
        openTab('Endpoints');
        set(r, 'jwks_uri', 'https://spire.example.org/keys');
        set(r, 'workload_audiences', 'brutor');
        openTab('Basic Settings');
    };

    it('needs its trust domain', async () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        fill(r);
        expect(field(r, 'max_token_lifetime_s').value).toBe('900');
        set(r, 'spiffe_trust_domain', 'Example.org');
        save();
        await expectNotSaved();
        expect(screen.getByText(/lower-case letters/)).toBeInTheDocument();
        set(r, 'spiffe_trust_domain', 'example.org');
        save();
        await waitFor(() => expect(createIdPConfig).toHaveBeenCalledTimes(1));
        expect(sent(createIdPConfig)).toMatchObject({ workload_kind: 'spiffe', spiffe_trust_domain: 'example.org', max_token_lifetime_s: 900 });
    });

    it('holds the lifetime ceiling to an hour; empty is the default', async () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        fill(r);
        set(r, 'spiffe_trust_domain', 'example.org');
        set(r, 'max_token_lifetime_s', '7200');
        save();
        await expectNotSaved();
        expect(screen.getByText(/Between 60 and 3600 seconds/)).toBeInTheDocument();
        set(r, 'max_token_lifetime_s', '');
        save();
        await waitFor(() => expect(createIdPConfig).toHaveBeenCalledTimes(1));
        expect(sent(createIdPConfig)).toMatchObject({ max_token_lifetime_s: null });
    });

    it('opens a stored one with its kind, and saves it so; "not a workload issuer" clears what the kind had', async () => {
        const r = render(<IdPServerForm idp={SPIFFE_ROW} isEdit onCancel={() => {}} />);
        expect(field(r, 'workload_kind').value).toBe('spiffe');
        expect(field(r, 'spiffe_trust_domain').value).toBe('example.org');
        expect(field(r, 'max_token_lifetime_s').value).toBe('900');
        save('Update Provider');
        await waitFor(() => expect(updateIdPConfig).toHaveBeenCalledTimes(1));
        expect(sent(updateIdPConfig, 1)).toMatchObject({ workload_kind: 'spiffe', spiffe_trust_domain: 'example.org', max_token_lifetime_s: 900, aws_server_id: null });

        // Not a workload issuer, it is a provider people sign in with: it needs the login endpoints.
        pick(r, '');
        save('Update Provider');
        await new Promise((resolve) => setTimeout(resolve, 20));
        expect(updateIdPConfig).toHaveBeenCalledTimes(1);
        openTab('Endpoints');
        set(r, 'authorization_endpoint', 'https://spire.example.org/auth');
        set(r, 'token_endpoint', 'https://spire.example.org/token');
        save('Update Provider');
        await waitFor(() => expect(updateIdPConfig).toHaveBeenCalledTimes(2));
        expect(sent(updateIdPConfig, 1)).toMatchObject({ workload_kind: null, spiffe_trust_domain: null, max_token_lifetime_s: null, aws_server_id: null });
    });
});

describe('a GitHub Actions issuer', () => {
    it('is pre-filled with GitHub\'s issuer and key set', () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        pick(r, 'github_actions');
        expect(field(r, 'issuer').value).toBe('https://token.actions.githubusercontent.com');
        openTab('Endpoints');
        expect(field(r, 'jwks_uri').value).toBe('https://token.actions.githubusercontent.com/.well-known/jwks');
    });

    it('keeps an issuer already entered, and gives it its own key set', () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        set(r, 'issuer', 'https://ghe.acme.com/_services/token');
        pick(r, 'github_actions');
        expect(field(r, 'issuer').value).toBe('https://ghe.acme.com/_services/token');
        openTab('Endpoints');
        expect(field(r, 'jwks_uri').value).toBe('https://ghe.acme.com/_services/token/.well-known/jwks');
    });
});

describe('an AWS IAM issuer', () => {
    it('has a generated server id and no issuer, and is sent as protocol aws_iam with nothing of OIDC', async () => {
        const r = render(<IdPServerForm onCancel={() => {}} />);
        set(r, 'name', 'AWS');
        pick(r, 'aws_iam');
        expect(hasField(r, 'issuer')).toBe(false);
        expect(hasField(r, 'max_token_lifetime_s')).toBe(false);
        // The id is generated once the tenant has been read.
        await waitFor(() => expect(field(r, 'aws_server_id').value).toMatch(/^brutor:default:[0-9a-f]{8}$/));
        const first = field(r, 'aws_server_id').value;
        fireEvent.click(screen.getByRole('button', { name: /Generate/ }));
        expect(field(r, 'aws_server_id').value).toMatch(/^brutor:default:[0-9a-f]{8}$/);
        const serverId = field(r, 'aws_server_id').value;
        expect(serverId).not.toBe(first);
        openTab('Endpoints');
        expect(hasField(r, 'jwks_uri')).toBe(false);
        expect(hasField(r, 'workload_audiences')).toBe(false);
        expect(screen.getByTestId('idp-aws-no-endpoints')).toBeInTheDocument();
        save();
        await waitFor(() => expect(createIdPConfig).toHaveBeenCalledTimes(1));
        const payload = sent(createIdPConfig);
        expect(payload).toEqual({
            name: 'AWS',
            protocol: 'aws_iam',
            type: 'manual',
            enabled: true,
            description: '',
            logo_url: '',
            workload_kind: 'aws_iam',
            aws_server_id: serverId,
        });
    });

    it('names the administrator\'s tenant in a generated server id', async () => {
        getCurrentTenant.mockResolvedValue({ id: 'acme' });
        const r = render(<IdPServerForm onCancel={() => {}} />);
        await waitFor(() => expect(getCurrentTenant).toHaveBeenCalled());
        pick(r, 'aws_iam');
        // The id is filled in once the tenant has been read, whichever came first.
        await waitFor(() => expect(field(r, 'aws_server_id').value).toMatch(/^brutor:acme:[0-9a-f]{8}$/));
    });

    it('does not name "default" in a generated server id while the tenant is still being read', async () => {
        let resolveTenant: (tenant: { id: string }) => void = () => {};
        getCurrentTenant.mockReturnValue(new Promise((resolve) => { resolveTenant = resolve; }));
        const r = render(<IdPServerForm onCancel={() => {}} />);
        pick(r, 'aws_iam');
        expect(field(r, 'aws_server_id').value).toBe('');
        // Generate cannot name a tenant not yet read: it says so instead of doing nothing.
        const generate = screen.getByRole('button', { name: /Generate/ });
        expect(generate).toBeDisabled();
        expect(generate).toHaveAttribute('title', 'Reading the tenant…');
        resolveTenant({ id: 'acme' });
        await waitFor(() => expect(field(r, 'aws_server_id').value).toMatch(/^brutor:acme:[0-9a-f]{8}$/));
        expect(generate).not.toBeDisabled();
        expect(generate).not.toHaveAttribute('title', 'Reading the tenant…');
    });

    it('fills the server id when AWS IAM is chosen after the tenant answered but before it was rendered', async () => {
        // A loaded browser: the tenant's answer and the administrator's choice land in one
        // batch, so the choice must not read the tenant from the render before the answer.
        let resolveTenant: (tenant: { id: string }) => void = () => {};
        getCurrentTenant.mockReturnValue(new Promise((resolve) => { resolveTenant = resolve; }));
        const r = render(<IdPServerForm onCancel={() => {}} />);
        await act(async () => {
            resolveTenant({ id: 'acme' });
            await Promise.resolve();
            pick(r, 'aws_iam');
        });
        expect(field(r, 'aws_server_id').value).toMatch(/^brutor:acme:[0-9a-f]{8}$/);
    });

    it('names "default" when the console has no client to read the tenant with', () => {
        // Nothing would ever settle the tenant: the form must not wait for it forever.
        tenantClient.absent = true;
        const r = render(<IdPServerForm onCancel={() => {}} />);
        pick(r, 'aws_iam');
        expect(field(r, 'aws_server_id').value).toMatch(/^brutor:default:[0-9a-f]{8}$/);
        const first = field(r, 'aws_server_id').value;
        const generate = screen.getByRole('button', { name: /Generate/ });
        expect(generate).not.toBeDisabled();
        fireEvent.click(generate);
        expect(field(r, 'aws_server_id').value).toMatch(/^brutor:default:[0-9a-f]{8}$/);
        expect(field(r, 'aws_server_id').value).not.toBe(first);
        expect(getCurrentTenant).not.toHaveBeenCalled();
    });

    it('says so when the tenant cannot be read, and names "default"', async () => {
        getCurrentTenant.mockRejectedValue(new Error('HTTP 503'));
        const r = render(<IdPServerForm onCancel={() => {}} />);
        await waitFor(() => expect(getCurrentTenant).toHaveBeenCalled());
        pick(r, 'aws_iam');
        await waitFor(() => expect(field(r, 'aws_server_id').value).toMatch(/^brutor:default:/));
        expect(screen.getByTestId('idp-server-id-note')).toHaveTextContent(/HTTP 503.*"default"/);
    });

    it('is opened with its server id, and cannot become another kind', async () => {
        const r = render(<IdPServerForm idp={AWS_ROW} isEdit onCancel={() => {}} />);
        expect(field(r, 'workload_kind').value).toBe('aws_iam');
        expect(field(r, 'workload_kind')).toBeDisabled();
        expect(field(r, 'aws_server_id').value).toBe('brutor:default:0123abcd');
        save('Update Provider');
        await waitFor(() => expect(updateIdPConfig).toHaveBeenCalledTimes(1));
        expect(sent(updateIdPConfig, 1)).toEqual({ name: 'AWS', enabled: true, description: '', logo_url: '', workload_kind: 'aws_iam', aws_server_id: 'brutor:default:0123abcd' });
    });

    it('is not offered for a stored OIDC provider', () => {
        const r = render(<IdPServerForm idp={SPIFFE_ROW} isEdit onCancel={() => {}} />);
        const aws = within(field(r, 'workload_kind')).getByRole('option', { name: WORKLOAD_PRESETS.aws_iam.label });
        expect(aws).toBeDisabled();
    });
});

describe('a save the Control Plane refuses for the preset', () => {
    it('names the agent identities a change would leave without a working subject', async () => {
        updateIdPConfig.mockRejectedValueOnce(
            refusedByServer(409, { detail: { code: 'idp_change_orphans_agents', message: 'm', agent_ids: ['agent-1', 'agent-2'] } }),
        );
        const r = render(<IdPServerForm idp={SPIFFE_ROW} isEdit onCancel={() => {}} />);
        set(r, 'spiffe_trust_domain', 'other.org');
        save('Update Provider');
        expect(await screen.findByRole('alert')).toHaveTextContent(/agent-1, agent-2/);
    });

    it('says why the trust domain of a provider with trust bundle sources cannot change', async () => {
        updateIdPConfig.mockRejectedValueOnce(
            refusedByServer(422, { detail: { code: 'trust_bundle_invalid', message: 'raw', field: 'spiffe_trust_domain', problem: 'trust_domain_has_sources' } }),
        );
        const r = render(<IdPServerForm idp={SPIFFE_ROW} isEdit onCancel={() => {}} />);
        set(r, 'spiffe_trust_domain', 'other.org');
        save('Update Provider');
        expect(await screen.findByRole('alert')).toHaveTextContent(/^Trust domain: .*remove them before changing it/);
    });

    it('shows a preset refusal beside the field it names', async () => {
        createIdPConfig.mockRejectedValueOnce(
            refusedByServer(422, { detail: { code: 'idp_preset_invalid', message: 'The issuer is not GitHub\'s.', field: 'issuer', problem: 'issuer_not_allowed' } }),
        );
        const r = render(<IdPServerForm onCancel={() => {}} />);
        set(r, 'name', 'GH');
        pick(r, 'github_actions');
        openTab('Endpoints');
        set(r, 'workload_audiences', 'brutor');
        openTab('Basic Settings');
        save();
        expect(await screen.findByRole('alert')).toHaveTextContent(/issuer \(issuer_not_allowed\)/);
        expect(screen.getByText('The issuer is not GitHub\'s.')).toBeInTheDocument();
    });
});

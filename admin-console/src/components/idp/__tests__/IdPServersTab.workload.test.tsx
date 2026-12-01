/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity providers list and workload issuers: each row says which kind
 * of workload issuer it is, if any, and a workload issuer has "Verify a
 * token". An AWS IAM issuer is listed as such and is not tested or
 * discovered like an OIDC provider: it has no endpoints.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';

const shared = vi.hoisted(() => () => import('../../../test/idp/idpServersTab'));
vi.mock('../../../hooks/useGateway', async () => (await shared()).useGatewayModule());
vi.mock('../../../components/common/Toast', async () => (await shared()).toastModule());
vi.mock('../IdPServerForm', async () => (await shared()).formModule());
vi.mock('../VerifyTokenPanel', () => ({
    default: (p: { idp: { id: string }; onClose: () => void }) => (
        <div data-testid="verify-panel">
            <span data-testid="verify-panel-idp">{p.idp.id}</span>
            <button onClick={p.onClose}>verify-close</button>
        </div>
    ),
}));

import IdPServersTab from '../IdPServersTab';
import { WithBuiltinSlots } from '../../../test/builtinSlots';
import { gateway, OKTA, resetIdPServersTab, rowOf } from '../../../test/idp/idpServersTab';

const SPIRE = { id: 'spire', name: 'SPIRE', issuer: 'https://spire.test', protocol: 'oidc', enabled: true, workload_kind: 'spiffe', spiffe_trust_domain: 'example.org' };
const AWS = { id: 'aws', name: 'AWS', issuer: 'urn:brutor:aws-iam:brutor:default:0123abcd', protocol: 'aws_iam', enabled: true, workload_kind: 'aws_iam', aws_server_id: 'brutor:default:0123abcd' };

async function open() {
    render(<IdPServersTab />, { wrapper: WithBuiltinSlots });
    await screen.findByText('SPIRE');
}

describe('IdPServersTab and workload issuers', () => {
    beforeEach(() => {
        resetIdPServersTab();
        gateway.fetchIdPConfigs.mockResolvedValue({ idps: { okta: OKTA, spire: SPIRE, aws: AWS } });
    });
    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('names the kind of each workload issuer, and none for a provider that is not one', async () => {
        await open();
        expect(within(rowOf('SPIRE')).getByTestId('idp-workload-kind')).toHaveTextContent('SPIFFE / SPIRE');
        expect(within(rowOf('AWS')).getByTestId('idp-workload-kind')).toHaveTextContent('AWS IAM role');
        expect(within(rowOf('Okta')).queryByTestId('idp-workload-kind')).toBeNull();
        expect(within(rowOf('AWS')).getByText('AWS IAM')).toBeInTheDocument();
        expect(within(rowOf('AWS')).queryByTestId('idp-protocol-unavailable')).toBeNull();
    });

    it('opens "Verify a token" for a workload issuer, and closes it', async () => {
        await open();
        fireEvent.click(within(rowOf('SPIRE')).getByTitle('Verify a token'));
        expect(screen.getByTestId('verify-panel-idp')).toHaveTextContent('spire');
        fireEvent.click(screen.getByText('verify-close'));
        expect(screen.queryByTestId('verify-panel')).toBeNull();
    });

    it('offers no verification where agents do not authenticate, and says why', async () => {
        await open();
        const button = within(rowOf('Okta')).getByTitle(/^Verify a token is not available/);
        expect(button).toBeDisabled();
        expect(button).toHaveAttribute('title', expect.stringMatching(/not a workload issuer/));
    });

    it('does not test an AWS IAM issuer as an OIDC provider', async () => {
        await open();
        const aws = within(rowOf('AWS'));
        expect(aws.getByTitle(/^Test Connection is not available/)).toBeDisabled();
        expect(aws.getByTitle('Verify a token')).toBeEnabled();
        expect(aws.getByTitle('Edit')).toBeEnabled();
        expect(aws.getByTitle('Delete')).toBeEnabled();
    });
});

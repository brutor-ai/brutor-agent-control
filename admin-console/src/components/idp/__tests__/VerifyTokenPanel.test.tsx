/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Verify a token": an administrator pastes a workload token and sees each
 * check the gateway makes, the agent it names, the acting group, the level
 * and the verdict.
 *
 * A token is a credential. The panel keeps it in one field and nowhere else:
 * not in browser storage, the URL, the console or the clipboard, and the
 * field is emptied once the answer is in.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';
import { VERIFY_CHECKS, type VerifyTokenResult } from '../../../lib/workloadPresets';

const verifyIdpToken = vi.fn();
const searchAISystems = vi.fn();
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: { verifyIdpToken, searchAISystems } }) }));

import VerifyTokenPanel from '../VerifyTokenPanel';

const TOKEN = 'eyJhbGciOiJFUzI1NiJ9.MARKER-TOKEN-7f3a.sig';
const IDP = { id: 'idp-1', name: 'SPIRE', enabled: true, workload_kind: 'spiffe' };

const MET: VerifyTokenResult = {
    verified: true,
    usableOn: 'governed_routes',
    checks: VERIFY_CHECKS.map((check) => ({ check, status: check.startsWith('aws_') ? 'skipped' : 'pass', detail: check === 'subject' ? 'spiffe://example.org/billing' : null })),
    claims: { iss: 'https://spire', sub: 'spiffe://example.org/billing', aud: ['brutor'], iat: 1795003200, exp: 1795004100, kid: 'k1', alg: 'ES256' },
    agent: { id: 'agent-1', name: 'billing-bot', stands: true },
    actingGroup: { id: 'rg-1', name: 'Loans' },
    level: 'workload',
    verdict: { outcome: 'met', reason: null, required: 'workload', aiSystemId: 'rg-1' },
};

const tokenField = () => screen.getByLabelText<HTMLTextAreaElement>(/^Token/);

let setItem: ReturnType<typeof vi.spyOn>;
let sessionSetItem: ReturnType<typeof vi.spyOn>;
const logged: unknown[][] = [];

const SYSTEMS = {
    groups: [
        { id: 'rg-7', name: 'loan-prescreen', display_name: 'Loan Pre-screening', lifecycle_stage: 'active' },
        { id: 'rg-8', name: 'support-bot', display_name: null, lifecycle_stage: 'proposed' },
    ],
    total: 2,
};

beforeEach(() => {
    verifyIdpToken.mockReset().mockResolvedValue(MET);
    searchAISystems.mockReset().mockResolvedValue(SYSTEMS);
    setItem = vi.spyOn(Storage.prototype, 'setItem');
    sessionSetItem = vi.spyOn(window.sessionStorage, 'setItem');
    logged.length = 0;
    for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) {
        vi.spyOn(console, level).mockImplementation((...args: unknown[]) => { logged.push(args); });
    }
});
afterEach(() => vi.restoreAllMocks());

function verify(token = TOKEN) {
    fireEvent.change(tokenField(), { target: { value: token } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
}

describe('VerifyTokenPanel', () => {
    it('takes the token in a field that is not remembered or spell-checked, and sends it with the provider', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        const field = tokenField();
        expect(field).toHaveAttribute('autocomplete', 'off');
        expect(field).toHaveAttribute('spellcheck', 'false');
        expect(field).not.toHaveAttribute('name');
        expect(screen.getByRole('button', { name: 'Verify' })).toBeDisabled();
        verify();
        await waitFor(() => expect(verifyIdpToken).toHaveBeenCalledWith('idp-1', { token: TOKEN, resource_group_id: null }));
    });

    it('picks the AI System from a search of the tenant\'s systems, showing each with its name and stage, and sends its ID', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        const picker = screen.getByRole('combobox', { name: /AI System/ });
        fireEvent.change(picker, { target: { value: 'loan' } });
        await waitFor(() => expect(searchAISystems).toHaveBeenLastCalledWith('loan', 20));
        const options = await screen.findAllByRole('option');
        expect(options.map((option) => option.textContent)).toEqual(['Loan Pre-screeningActiverg-7', 'support-botProposedrg-8']);
        fireEvent.mouseDown(options[0]);
        expect(screen.getByTestId('ai-system-picked')).toHaveTextContent('Loan Pre-screening');
        expect(screen.getByTestId('ai-system-picked-stage')).toHaveTextContent('Active');
        verify();
        await waitFor(() => expect(verifyIdpToken).toHaveBeenCalledWith('idp-1', { token: TOKEN, resource_group_id: 'rg-7' }));
    });

    it('takes no free-text ID: what is typed only searches, and nothing is sent until a system is picked', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        fireEvent.change(screen.getByRole('combobox', { name: /AI System/ }), { target: { value: 'rg-unknown' } });
        await screen.findAllByRole('option');
        verify();
        await waitFor(() => expect(verifyIdpToken).toHaveBeenCalledWith('idp-1', { token: TOKEN, resource_group_id: null }));
    });

    it('picks with the keyboard, and a picked system can be cleared', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        const picker = screen.getByRole('combobox', { name: /AI System/ });
        fireEvent.focus(picker);
        await screen.findAllByRole('option');
        fireEvent.keyDown(picker, { key: 'ArrowDown' });
        fireEvent.keyDown(picker, { key: 'ArrowDown' });
        fireEvent.keyDown(picker, { key: 'Enter' });
        expect(screen.getByTestId('ai-system-picked')).toHaveTextContent('support-bot');
        fireEvent.click(screen.getByRole('button', { name: 'Clear the AI System support-bot' }));
        expect(screen.getByRole('combobox', { name: /AI System/ })).toBeInTheDocument();
        verify();
        await waitFor(() => expect(verifyIdpToken).toHaveBeenCalledWith('idp-1', { token: TOKEN, resource_group_id: null }));
    });

    it('says when nothing matches, and when the search failed', async () => {
        searchAISystems.mockImplementation((query: string) =>
            query === 'down' ? Promise.reject(new GatewayAPIError('HTTP 503', 503)) : Promise.resolve({ groups: [], total: 0 }),
        );
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        const picker = screen.getByRole('combobox', { name: /AI System/ });
        fireEvent.change(picker, { target: { value: 'zzz' } });
        await waitFor(() => expect(screen.getByTestId('ai-system-none')).toHaveTextContent('No AI System of this tenant matches.'));
        fireEvent.change(picker, { target: { value: 'down' } });
        expect(await screen.findByText('HTTP 503')).toBeInTheDocument();
    });

    it('lists every check in order with its status, then the agent, acting group, level and verdict', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        verify();
        const list = await screen.findByTestId('verify-checks');
        const rows = within(list).getAllByTestId(/^verify-check-/);
        expect(rows.map((row) => row.dataset.testid)).toEqual(VERIFY_CHECKS.map((c) => `verify-check-${c}`));
        expect(screen.getByTestId('verify-check-signature')).toHaveAttribute('data-status', 'pass');
        expect(screen.getByTestId('verify-check-aws_sts')).toHaveAttribute('data-status', 'skipped');
        expect(screen.getByTestId('verify-check-subject')).toHaveTextContent('spiffe://example.org/billing');
        expect(screen.getByTestId('verify-outcome')).toHaveTextContent(/Verified/);
        expect(screen.getByTestId('verify-agent')).toHaveTextContent('billing-bot');
        expect(screen.getByTestId('verify-acting-group')).toHaveTextContent('Loans');
        expect(screen.getByTestId('verify-level')).toHaveTextContent('workload');
        expect(screen.getByTestId('verify-verdict')).toHaveTextContent(/met/);
        expect(screen.getByTestId('verify-claims')).toHaveTextContent('spiffe://example.org/billing');
    });

    it('shows a failed check with its detail, and an agent that does not stand', async () => {
        verifyIdpToken.mockResolvedValueOnce({
            ...MET,
            verified: false,
            checks: [{ check: 'required_claims', status: 'fail', detail: 'repository: required acme/loans, presented acme/other' }],
            agent: { id: 'agent-1', name: 'billing-bot', stands: false },
            verdict: { outcome: 'refused', reason: 'below_floor', required: 'workload', aiSystemId: 'rg-1' },
        } satisfies VerifyTokenResult);
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        verify();
        const failed = await screen.findByTestId('verify-check-required_claims');
        expect(failed).toHaveAttribute('data-status', 'fail');
        expect(failed).toHaveTextContent('presented acme/other');
        expect(screen.getByTestId('verify-outcome')).toHaveTextContent(/Not verified/);
        expect(screen.getByTestId('verify-agent')).toHaveTextContent(/does not stand/);
        expect(screen.getByTestId('verify-verdict')).toHaveTextContent(/refused.*below_floor/);
    });

    it('says when a token is usable only at the token exchange', async () => {
        verifyIdpToken.mockResolvedValueOnce({ ...MET, usableOn: 'token_exchange_only' });
        render(<VerifyTokenPanel idp={{ ...IDP, workload_kind: 'entra' }} onClose={() => {}} />);
        verify();
        expect(await screen.findByTestId('verify-usable-on')).toHaveTextContent(/token exchange only/);
    });

    it('empties the field once the answer is in, and after a refusal too', async () => {
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        verify();
        await screen.findByTestId('verify-checks');
        expect(tokenField().value).toBe('');

        verifyIdpToken.mockRejectedValueOnce(
            new GatewayAPIError('HTTP 503', 503, undefined, { detail: { code: 'verify_token_core_unavailable', message: 'The gateway did not answer.' } }),
        );
        verify();
        expect(await screen.findByRole('alert')).toHaveTextContent(/could not be reached/);
        expect(tokenField().value).toBe('');
    });

    it('keeps the token out of browser storage, the URL, the clipboard and the console', async () => {
        const writeText = vi.fn();
        Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
        const before = window.location.href;
        verifyIdpToken.mockRejectedValueOnce(new Error(`boom ${TOKEN}`));
        render(<VerifyTokenPanel idp={IDP} onClose={() => {}} />);
        verify();
        await screen.findByRole('alert');
        verify();
        await screen.findByTestId('verify-checks');
        expect(setItem).not.toHaveBeenCalled();
        expect(sessionSetItem).not.toHaveBeenCalled();
        expect(writeText).not.toHaveBeenCalled();
        expect(window.location.href).toBe(before);
        expect(JSON.stringify(logged)).not.toContain('MARKER-TOKEN');
        expect(document.body.innerHTML).not.toContain('MARKER-TOKEN');
    });

    it('closes, and the token goes with it', () => {
        const onClose = vi.fn();
        render(<VerifyTokenPanel idp={IDP} onClose={onClose} />);
        fireEvent.change(tokenField(), { target: { value: TOKEN } });
        fireEvent.click(screen.getByRole('button', { name: 'Close' }));
        expect(tokenField().value).toBe('');
        expect(onClose).toHaveBeenCalledTimes(1);
    });
});

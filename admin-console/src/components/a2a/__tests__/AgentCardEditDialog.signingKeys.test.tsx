/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The "Outcome signing keys" editor of an agent card: paste a JWK or a JWK
 * Set, see the keys by kid and type, remove one, and send the set with the
 * save. Private key material is refused on the form; the Control Plane's 422
 * is shown at the row it names.
 */

import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react';

const client = {
    listGuardrailConfigs: vi.fn().mockResolvedValue({ guardrails: [] }),
    updateA2AAgentCard: vi.fn(),
    setA2AAgentCardOutcomeSigningKeys: vi.fn(),
    createA2AAgentCard: vi.fn(),
    replaceA2AAgentCardCapabilities: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));
// The fact-source trust toggle reads the session; this file is about something else.
vi.mock('../../common/FactSourceTrustToggle', () => ({ default: () => null }));

import { AgentCardEditDialog } from '../AgentCardEditDialog';
import type { AgentCardDetailResponse } from '../../../lib/a2aTypes';

const ED = { kty: 'OKP', crv: 'Ed25519', kid: 'ed-1', x: '5A1s77yXXkb1IaKXnuIqAvMSEAEFN53I-AOkWZ0ObuI' };
const EC = {
    kty: 'EC',
    crv: 'P-256',
    kid: 'ec-1',
    x: 'ZU34uP0EbuExdu0vOatTlrGg6wqUirkNyQZO_1ZzTYU',
    y: 'r6zl23UMYkkGys6jPIPm3nSh5I70mZIFLW0Td3KbkBk',
};

const card = (keys: unknown): AgentCardDetailResponse =>
    ({
        id: 'card-1',
        name: 'Billing agent',
        version: '1.0',
        description: '',
        source_url: 'https://source.example.com/card.json',
        trust_tier: 'tenant_signed',
        enabled: true,
        card_json: {},
        capabilities: [],
        outcome_signing_jwks: keys,
    }) as unknown as AgentCardDetailResponse;

const paste = (value: unknown) =>
    fireEvent.change(screen.getByTestId('signing-keys-input'), { target: { value: typeof value === 'string' ? value : JSON.stringify(value) } });
const add = () => fireEvent.click(screen.getByTestId('signing-keys-add'));
const save = () => fireEvent.click(screen.getByRole('button', { name: /Save/ }));

beforeEach(() => {
    client.updateA2AAgentCard.mockReset().mockResolvedValue({});
    client.setA2AAgentCardOutcomeSigningKeys.mockReset().mockResolvedValue({});
    client.createA2AAgentCard.mockReset().mockResolvedValue({ id: 'card-2' });
    client.replaceA2AAgentCardCapabilities.mockReset().mockResolvedValue({});
});
afterEach(cleanup);

describe('Outcome signing keys', () => {
    it('lists the stored keys by kid and type', () => {
        render(<AgentCardEditDialog initial={card({ keys: [ED, EC] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        expect(screen.getByTestId('signing-key-0')).toHaveTextContent('ed-1');
        expect(screen.getByTestId('signing-key-0')).toHaveTextContent('Ed25519');
        expect(screen.getByTestId('signing-key-1')).toHaveTextContent('ec-1');
        expect(screen.getByTestId('signing-key-1')).toHaveTextContent('P-256');
        expect(screen.getByTestId('signing-keys-help')).toHaveTextContent('public keys only');
    });

    it('says so when there are none', () => {
        render(<AgentCardEditDialog initial={card(null)} onClose={vi.fn()} onSaved={vi.fn()} />);
        expect(screen.getByTestId('signing-keys-empty')).toBeInTheDocument();
        expect(screen.queryByTestId('signing-key-0')).toBeNull();
    });

    it('adds a pasted JWK and a pasted JWK Set, and sends the set with the save', async () => {
        render(<AgentCardEditDialog initial={card(null)} onClose={vi.fn()} onSaved={vi.fn()} />);
        paste(ED);
        add();
        expect(screen.getByTestId('signing-key-0')).toHaveTextContent('ed-1');
        expect(screen.getByTestId('signing-keys-input')).toHaveValue('');
        paste({ keys: [EC] });
        add();
        expect(screen.getByTestId('signing-key-1')).toHaveTextContent('ec-1');
        save();
        await waitFor(() => expect(client.setA2AAgentCardOutcomeSigningKeys).toHaveBeenCalledTimes(1));
        expect(client.setA2AAgentCardOutcomeSigningKeys).toHaveBeenCalledWith('card-1', { keys: [ED, EC] });
        await waitFor(() => expect(client.updateA2AAgentCard).toHaveBeenCalledTimes(1));
        // the general update names no signing keys
        const body = client.updateA2AAgentCard.mock.calls[0][1] as Record<string, unknown>;
        expect(body).not.toHaveProperty('outcome_signing_jwks');
    });

    it('sends nothing for the keys when they did not change', async () => {
        render(<AgentCardEditDialog initial={card({ keys: [ED] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        save();
        await waitFor(() => expect(client.updateA2AAgentCard).toHaveBeenCalledTimes(1));
        expect(client.setA2AAgentCardOutcomeSigningKeys).not.toHaveBeenCalled();
    });

    it('removes a key, and the last removal sends null', async () => {
        render(<AgentCardEditDialog initial={card({ keys: [ED, EC] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        fireEvent.click(screen.getByTestId('signing-key-0-remove'));
        expect(screen.queryByText('ed-1')).toBeNull();
        save();
        await waitFor(() => expect(client.setA2AAgentCardOutcomeSigningKeys).toHaveBeenCalledWith('card-1', { keys: [EC] }));
        cleanup();
        client.setA2AAgentCardOutcomeSigningKeys.mockClear();
        render(<AgentCardEditDialog initial={card({ keys: [ED] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        fireEvent.click(screen.getByTestId('signing-key-0-remove'));
        save();
        await waitFor(() => expect(client.setA2AAgentCardOutcomeSigningKeys).toHaveBeenCalledWith('card-1', null));
    });

    it('refuses a private key on the form and sends nothing; the secret is not echoed', async () => {
        render(<AgentCardEditDialog initial={card(null)} onClose={vi.fn()} onSaved={vi.fn()} />);
        paste({ ...ED, d: 'SECRET-PRIVATE-PART' });
        add();
        const err = screen.getByTestId('signing-keys-error');
        expect(err).toHaveTextContent('private key material');
        expect(err.textContent).not.toContain('SECRET-PRIVATE-PART');
        expect(screen.queryByTestId('signing-key-0')).toBeNull();
        // and the pasted text is cleared of the secret: the textarea is emptied
        expect(screen.getByTestId('signing-keys-input')).toHaveValue('');
        save();
        await waitFor(() => expect(client.updateA2AAgentCard).toHaveBeenCalledTimes(1));
        expect(client.setA2AAgentCardOutcomeSigningKeys).not.toHaveBeenCalled();
    });

    it.each([
        ['{nope', 'not JSON'],
        [{ ...ED, kid: 'a b' }, 'kid'],
        [{ ...EC, y: EC.x }, 'public key'],
        [{ ...ED, kid: 'ed-1' }, 'ed-1'],
    ])('refuses %j at the form', (value, text) => {
        render(<AgentCardEditDialog initial={card({ keys: [ED] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        paste(value);
        add();
        expect(screen.getByTestId('signing-keys-error')).toHaveTextContent(text);
        expect(screen.queryByTestId('signing-key-1')).toBeNull();
    });

    it('refuses a ninth key', () => {
        const eight = { keys: Array.from({ length: 8 }, (_, i) => ({ ...ED, kid: `k${i}` })) };
        render(<AgentCardEditDialog initial={card(eight)} onClose={vi.fn()} onSaved={vi.fn()} />);
        paste(EC);
        add();
        expect(screen.getByTestId('signing-keys-error')).toHaveTextContent('1 to 8');
    });

    it('shows the 422 at the row it names, and keeps the dialog open', async () => {
        client.setA2AAgentCardOutcomeSigningKeys.mockRejectedValue({
            message: 'x',
            details: {
                detail: {
                    code: 'outcome_signing_jwks_invalid',
                    message: 'outcome_signing_jwks.keys[1].x must be unpadded base64url of 32 bytes',
                    field: 'outcome_signing_jwks.keys[1].x',
                    problem: 'bad_coordinate',
                },
            },
        });
        const onSaved = vi.fn();
        render(<AgentCardEditDialog initial={card({ keys: [ED] })} onClose={vi.fn()} onSaved={onSaved} />);
        paste(EC);
        add();
        save();
        const row = await screen.findByTestId('signing-key-1-error');
        expect(within(screen.getByTestId('signing-key-1')).getByTestId('signing-key-1-error')).toBe(row);
        expect(row).toHaveTextContent('unpadded base64url of 32 bytes');
        expect(onSaved).not.toHaveBeenCalled();
        expect(client.updateA2AAgentCard).not.toHaveBeenCalled();
    });

    it('shows a 422 that names no row above the list', async () => {
        client.setA2AAgentCardOutcomeSigningKeys.mockRejectedValue({
            details: { detail: { code: 'outcome_signing_jwks_invalid', message: 'must hold 1 to 8 keys', field: 'outcome_signing_jwks.keys', problem: 'key_count' } },
        });
        render(<AgentCardEditDialog initial={card({ keys: [ED] })} onClose={vi.fn()} onSaved={vi.fn()} />);
        paste(EC);
        add();
        save();
        expect(await screen.findByTestId('signing-keys-error')).toHaveTextContent('1 to 8 keys');
    });

    it('sends the keys with a new card', async () => {
        render(<AgentCardEditDialog initial={null} onClose={vi.fn()} onSaved={vi.fn()} />);
        fireEvent.change(screen.getByPlaceholderText('https://source.example.com/agent-card.json'), { target: { value: 'https://a.example.com/c.json' } });
        fireEvent.change(screen.getAllByRole('textbox')[0], { target: { value: 'New agent' } });
        paste(ED);
        add();
        fireEvent.click(screen.getByRole('button', { name: /Create|Save/ }));
        await waitFor(() => expect(client.createA2AAgentCard).toHaveBeenCalledTimes(1));
        expect(client.createA2AAgentCard.mock.calls[0][0]).toMatchObject({ outcome_signing_jwks: { keys: [ED] } });
        expect(client.setA2AAgentCardOutcomeSigningKeys).not.toHaveBeenCalled();
    });

    it('sends no member for the keys of a new card without any', async () => {
        render(<AgentCardEditDialog initial={null} onClose={vi.fn()} onSaved={vi.fn()} />);
        fireEvent.change(screen.getAllByRole('textbox')[0], { target: { value: 'New agent' } });
        fireEvent.click(screen.getByRole('button', { name: /Create|Save/ }));
        await waitFor(() => expect(client.createA2AAgentCard).toHaveBeenCalledTimes(1));
        expect(client.createA2AAgentCard.mock.calls[0][0]).not.toHaveProperty('outcome_signing_jwks');
    });
});

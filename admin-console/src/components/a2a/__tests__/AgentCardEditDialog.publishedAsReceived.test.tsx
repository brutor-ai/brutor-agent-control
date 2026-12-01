/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Signing tab says when the gateway publishes a partner card exactly as
 * it was received (a card that carries the partner's own signatures), and
 * says nothing of it for any other card.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, cleanup, fireEvent } from '@testing-library/react';

const gateway = { gatewayClient: { listGuardrailConfigs: vi.fn().mockResolvedValue({ guardrails: [] }) } };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../common/FactSourceTrustToggle', () => ({ default: () => null }));

import { AgentCardEditDialog } from '../AgentCardEditDialog';
import type { AgentCardDetailResponse } from '../../../lib/a2aTypes';

const card = (published_as_received: boolean | undefined) =>
    ({
        id: 'card-1',
        name: 'Partner agent',
        version: '1.0',
        description: '',
        trust_tier: 'partner_signed',
        enabled: true,
        card_json: {},
        capabilities: [],
        published_as_received,
    }) as unknown as AgentCardDetailResponse;

const openSigning = (c: AgentCardDetailResponse) => {
    render(<AgentCardEditDialog initial={c} onClose={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Signing' }));
};

afterEach(cleanup);

describe('AgentCardEditDialog: a partner card published as received', () => {
    it('says the card is published byte for byte as received', () => {
        openSigning(card(true));
        expect(screen.getByTestId('published-as-received')).toHaveTextContent(
            "Exactly as received from the partner, byte for byte: never translated, so the partner's signatures cover what is served.",
        );
    });

    it.each([false, undefined])('says nothing of it otherwise (%s)', (value) => {
        openSigning(card(value));
        expect(screen.queryByTestId('published-as-received')).toBeNull();
    });

    it('offers to verify the partner signature again', () => {
        openSigning({ ...card(true), source_url: 'https://partner.example' });
        expect(screen.getByRole('button', { name: 'Verify partner signature again' })).toBeInTheDocument();
    });

    it.each([false, undefined])(
        'offers no verification of a card not published as received (%s): no partner signed it',
        (value) => {
            openSigning({ ...card(value), source_url: 'https://partner.example' });
            expect(screen.queryByRole('button', { name: 'Verify partner signature again' })).toBeNull();
        },
    );
});

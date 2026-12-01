/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The unsigned-card warning. Signed cards are not required by default, so an unsigned card
 * is trusted only for that reason; the console says so on every such card, and links to the
 * setting. A card that is signed, revoked, or gated by a rule that requires a signature
 * gets no warning (the gateway does not trust the last one at all).
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import UnsignedCardNotice, { isTrustedUnsigned } from '../UnsignedCardNotice';

afterEach(cleanup);

describe('isTrustedUnsigned', () => {
    it('is true for an unsigned card when neither rule requires a signature', () => {
        expect(isTrustedUnsigned({ trust_tier: 'unsigned', require_signed_cards: null }, false)).toBe(true);
        expect(isTrustedUnsigned({ trust_tier: 'unsigned', require_signed_cards: false }, true)).toBe(true);
    });
    it('is false when the tenant requires signing and the card does not override it', () => {
        expect(isTrustedUnsigned({ trust_tier: 'unsigned', require_signed_cards: null }, true)).toBe(false);
    });
    it('is false when the card itself requires signing', () => {
        expect(isTrustedUnsigned({ trust_tier: 'unsigned', require_signed_cards: true }, false)).toBe(false);
    });
    it.each(['tenant_signed', 'partner_signed', 'revoked'])('is false for a %s card', tier => {
        expect(isTrustedUnsigned({ trust_tier: tier as never, require_signed_cards: null }, false)).toBe(false);
    });
});

describe('UnsignedCardNotice', () => {
    it('warns that the card is unsigned and trusted only because signed cards are not required', () => {
        render(<UnsignedCardNotice card={{ trust_tier: 'unsigned', require_signed_cards: null }} tenantRequires={false} onOpenSetting={() => {}} />);
        const notice = screen.getByTestId('unsigned-card-notice');
        expect(notice.textContent).toMatch(/unsigned/i);
        expect(notice.textContent).toMatch(/trusted only because signed cards are not required/i);
        expect(notice.getAttribute('role')).toBe('alert');
    });

    it('names the card\'s own rule when the card allows unsigned itself', () => {
        render(<UnsignedCardNotice card={{ trust_tier: 'unsigned', require_signed_cards: false }} tenantRequires={true} onOpenSetting={() => {}} />);
        expect(screen.getByTestId('unsigned-card-notice').textContent).toMatch(/this card is set to allow it unsigned/i);
    });

    it('links to the setting', () => {
        const open = vi.fn();
        render(<UnsignedCardNotice card={{ trust_tier: 'unsigned', require_signed_cards: null }} tenantRequires={false} onOpenSetting={open} />);
        fireEvent.click(screen.getByRole('button', { name: /require signed cards/i }));
        expect(open).toHaveBeenCalledTimes(1);
    });

    it('renders nothing for a signed card, a revoked card, or a required signature', () => {
        for (const [tier, rule, tenant] of [['tenant_signed', null, false], ['partner_signed', null, false], ['revoked', null, false], ['unsigned', true, false], ['unsigned', null, true]] as const) {
            const { container, unmount } = render(<UnsignedCardNotice card={{ trust_tier: tier, require_signed_cards: rule }} tenantRequires={tenant} onOpenSetting={() => {}} />);
            expect(container.textContent).toBe('');
            unmount();
        }
    });

    it('compact mode is a short badge with the same link', () => {
        const open = vi.fn();
        render(<UnsignedCardNotice compact card={{ trust_tier: 'unsigned', require_signed_cards: null }} tenantRequires={false} onOpenSetting={open} />);
        const badge = screen.getByTestId('unsigned-card-badge');
        expect(badge.getAttribute('title')).toMatch(/trusted only because signed cards are not required/i);
        fireEvent.click(screen.getByRole('button', { name: /setting/i }));
        expect(open).toHaveBeenCalled();
    });
});

/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The warning on an unsigned Agent Card.
 *
 * Signed cards are not required by default, so the gateway publishes and routes to an
 * unsigned card like a signed one. The card is trusted only for that reason, and every
 * place that shows such a card says so and links to the setting that changes it.
 */

import React from 'react';
import { AlertTriangle } from 'lucide-react';
import type { AgentCardTrustTier } from '../../lib/a2aTypes';

export interface NoticeCard {
    trust_tier: AgentCardTrustTier;
    require_signed_cards?: boolean | null;
}

/**
 * True when the card is unsigned and the gateway still trusts it: the card's own rule,
 * else the tenant's, does not require a verified signature.
 */
export function isTrustedUnsigned(card: NoticeCard, tenantRequires: boolean): boolean {
    if (card.trust_tier !== 'unsigned') return false;
    return !(card.require_signed_cards ?? tenantRequires);
}

interface Props {
    card: NoticeCard;
    /** The tenant's `require_signed_cards` setting. */
    tenantRequires: boolean;
    /** Opens the setting (Signing Keys, Unsigned cards). */
    onOpenSetting: () => void;
    /** A short badge for a table row instead of the full warning. */
    compact?: boolean;
}

const UnsignedCardNotice: React.FC<Props> = ({ card, tenantRequires, onOpenSetting, compact = false }) => {
    if (!isTrustedUnsigned(card, tenantRequires)) return null;
    const reason = card.require_signed_cards === false
        ? 'this card is set to allow it unsigned'
        : 'signed cards are not required';

    if (compact) {
        return (
            <span data-testid="unsigned-card-badge" className="inline-flex items-center gap-1 text-xs text-yellow-800 dark:text-yellow-300"
                title={`Unsigned: trusted only because ${reason}.`}>
                <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                <button type="button" onClick={onOpenSetting} className="underline hover:no-underline">
                    Unsigned, see setting
                </button>
            </span>
        );
    }
    return (
        <div data-testid="unsigned-card-notice" role="alert"
            className="flex items-start gap-2 rounded-md border border-yellow-300 bg-yellow-50 dark:bg-yellow-900/20 dark:border-yellow-700 p-3 text-sm text-yellow-900 dark:text-yellow-200">
            <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" aria-hidden="true" />
            <p>
                <strong>This card is unsigned.</strong> It is trusted only because {reason}: the
                gateway publishes it and routes to it with no verified signature.{' '}
                <button type="button" onClick={onOpenSetting} className="underline hover:no-underline font-medium">
                    Require signed cards
                </button>{' '}
                for this tenant, or set the rule on the card.
            </p>
        </div>
    );
};

export default UnsignedCardNotice;

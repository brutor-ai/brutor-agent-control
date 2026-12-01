// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whether the gateway publishes and routes to an Agent Card: one rule for
//! every A2A surface (discovery, outbound, inbound, the v1.0 routes).
//!
//! * A revoked card never.
//! * An unsigned card not when the card's own rule, or else its tenant's
//!   (`tenant_a2a_settings.require_signed_cards`), requires a verified
//!   signature. The control plane decides a card's trust tier: a card it
//!   signed with the tenant's keys (`tenant_signed`), or a partner card whose
//!   signature it verified with a key source the tenant trusts
//!   (`partner_signed`). An edit of the card's body unsigns it.
//!
//! A trust tier this gateway does not know is not signed (fail closed).
//!
//! A partner's signature covers the card exactly as the partner sent it: a
//! card the gateway does not serve as received (`agent_cards.received_card`)
//! is served in its A2A v1.0 form, which no partner signed, so it is
//! `unsigned` here whatever its row says ([`served_tier`]).

/// The trust tiers that carry a verified signature.
pub const SIGNED_TIERS: [&str; 2] = ["tenant_signed", "partner_signed"];

/// The trust tier of a partner card the control plane verified.
pub const PARTNER_SIGNED: &str = "partner_signed";
/// The trust tier of a card no verified signature covers.
pub const UNSIGNED: &str = "unsigned";

/// The trust tier the gateway holds a card to: its row's, except that a
/// `partner_signed` card is `unsigned` unless it is served as received
/// (`served_as_received`): the partner's signatures cover nothing else.
pub fn served_tier(trust_tier: &str, served_as_received: bool) -> &str {
    if trust_tier == PARTNER_SIGNED && !served_as_received {
        UNSIGNED
    } else {
        trust_tier
    }
}

/// Why a card is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardRefusal {
    Revoked,
    Unsigned,
}

impl CardRefusal {
    /// The sentence a caller is told.
    pub fn message(self) -> &'static str {
        match self {
            CardRefusal::Revoked => "Agent card is revoked",
            CardRefusal::Unsigned => {
                "Agent card is not signed, and a verified signature is required for it"
            }
        }
    }

    /// The `check` a refusal names.
    pub fn check(self) -> &'static str {
        match self {
            CardRefusal::Revoked => "card_revoked",
            CardRefusal::Unsigned => "card_signature_required",
        }
    }
}

/// The refusal of a card, or `None` when the gateway may publish and route
/// to it. `require_signed` is the card's effective rule (its own, else its
/// tenant's).
pub fn refusal(trust_tier: &str, revoked: bool, require_signed: bool) -> Option<CardRefusal> {
    if revoked || trust_tier == "revoked" {
        return Some(CardRefusal::Revoked);
    }
    if require_signed && !SIGNED_TIERS.contains(&trust_tier) {
        return Some(CardRefusal::Unsigned);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revoked_card_is_refused_whatever_its_rule() {
        for require in [false, true] {
            assert_eq!(
                refusal("revoked", false, require),
                Some(CardRefusal::Revoked)
            );
            assert_eq!(
                refusal("tenant_signed", true, require),
                Some(CardRefusal::Revoked)
            );
        }
    }

    #[test]
    fn an_unsigned_card_is_refused_only_where_a_signature_is_required() {
        assert_eq!(refusal("unsigned", false, false), None);
        assert_eq!(
            refusal("unsigned", false, true),
            Some(CardRefusal::Unsigned)
        );
    }

    #[test]
    fn a_signed_card_passes_the_rule() {
        for tier in SIGNED_TIERS {
            assert_eq!(refusal(tier, false, true), None);
        }
    }

    #[test]
    fn a_partner_signature_holds_only_over_the_card_as_received() {
        assert_eq!(served_tier("partner_signed", true), "partner_signed");
        assert_eq!(served_tier("partner_signed", false), "unsigned");
        assert_eq!(
            refusal(served_tier("partner_signed", false), false, true),
            Some(CardRefusal::Unsigned)
        );
        for tier in ["tenant_signed", "unsigned", "revoked", "trusted", ""] {
            for received in [false, true] {
                assert_eq!(served_tier(tier, received), tier, "{tier} {received}");
            }
        }
    }

    #[test]
    fn an_unknown_tier_is_not_signed() {
        assert_eq!(refusal("trusted", false, true), Some(CardRefusal::Unsigned));
        assert_eq!(refusal("", false, true), Some(CardRefusal::Unsigned));
    }
}

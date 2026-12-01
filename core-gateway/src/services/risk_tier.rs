// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Which AI Systems are high risk.
//!
//! A system is high risk when its EU AI Act risk tier is `high` or
//! `unacceptable`, or when another framework's classification of it counts
//! the same: Korea's AI Basic Act classifies a system `high_impact` in the
//! `classification` field of the compliance profile's `korea` block.
//! `unacceptable` is stricter than `high` in the law, and a high-impact
//! system carries the same kind of duties, so nothing treats either more
//! leniently: every decision the core takes for a high-risk system (the
//! identity policy's floors, the evidence options' high-risk default, the
//! drift severity's risk weight) it takes for all of them.
//!
//! This module is the one place it is decided, always on both inputs (the EU
//! tier and the profile's framework blocks);
//! `tests/high_risk_tier_guard.rs` holds every product file to it.

use serde_json::Value;

/// EU AI Act risk tiers that carry the high-risk floors and duties.
pub const HIGH_RISK_TIERS: [&str; 2] = ["high", "unacceptable"];

/// Other frameworks' classifications that carry them: (framework id, the
/// field of the profile's framework block, the values that count).
pub const HIGH_RISK_CLASSIFICATIONS: [(&str, &str, &[&str]); 1] =
    [("korea", "classification", &["high_impact"])];

/// What makes a system high risk: its EU AI Act tier (`tier`, the column or
/// a framework block's `risk_tier`) when that is a high-risk tier, else the
/// first high-risk classification its profile's framework blocks
/// (`frameworks`) declare (any case); `None` when it is not high risk.
pub fn high_risk_classification(
    tier: Option<&str>,
    frameworks: Option<&Value>,
) -> Option<&'static str> {
    if let Some(tier) = tier
        && let Some(high) = HIGH_RISK_TIERS.iter().find(|high| **high == tier)
    {
        return Some(high);
    }
    HIGH_RISK_CLASSIFICATIONS
        .iter()
        .find_map(|(framework, field, values)| {
            let value = frameworks?.get(framework)?.get(field)?.as_str()?;
            values
                .iter()
                .find(|high| high.eq_ignore_ascii_case(value))
                .copied()
        })
}

/// Whether a system with EU AI Act tier `tier` and profile framework blocks
/// `frameworks` carries the high-risk floors and duties.
pub fn is_high_risk_tier(tier: Option<&str>, frameworks: Option<&Value>) -> bool {
    high_risk_classification(tier, frameworks).is_some()
}

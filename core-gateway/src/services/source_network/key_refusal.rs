// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The identity policy's one rule on network classes: an administrator may
//! name classes (`key_refused_network_classes`) an API key of a group may
//! not be used from. This is the only place a call's network class decides
//! anything (`tests/network_class_not_enforced_guard.rs`): [`judge`] is
//! this module's one public function, called once, from
//! `identity_policy::judge_call`, after the key's level is settled and
//! before the credential ladder is judged.
//!
//! For a call of an API key (plain or bound; no other credential kind is
//! ever judged here) under an effective policy that refuses some classes:
//!
//! 1. no client address, or one that does not parse → unverified;
//! 2. a class decided from the address alone (`loopback`, `private`,
//!    `cgnat`, `link_local`) → refused when it is in the set;
//! 3. `cloud` and `other`, which only the cloud range files tell apart:
//!    allowed when the set names neither; otherwise the loaded ranges must
//!    be usable ([`super::Snapshot::ranges_usable`]: configured, read, at
//!    least one provider, every provider loaded and fetched within 30
//!    days), else unverified (fail closed); usable → refused when the class
//!    is in the set.
//!
//! The effective policy's `mode` applies as to every other member: in
//! `enforce` mode the call is refused with 403 (the refusal envelope, code
//! [`CODE_REFUSED`] or [`CODE_UNVERIFIED`], member `network_requirement`);
//! in `audit` mode it is served and the judge records the audit verdict.
//! Either way the decision is counted (`brutor_key_network_class_refusals_total`
//! or `brutor_key_network_class_would_refuse_total`, by reason).
//!
//! [`KeyNetworkVerdict`] keeps its facts private: outside this module it
//! answers only whether it is enforced, its code and reason, and the
//! refusal a caller is told.

use axum::http::StatusCode;
use brutor_time::UtcDateTime;
use serde_json::{Value, json};

use super::{NetworkClass, Snapshot};
use crate::models::auth::{AuthContext, CredentialKind};
use crate::services::identity_policy::{CallPolicy, DOCS_BASE_URL, Mode};
use crate::services::refusal_envelope::Refusal;

/// The code of a refusal for a refused class.
pub const CODE_REFUSED: &str = "API_KEY_NETWORK_CLASS_REFUSED";

/// The code of a refusal for an address whose class cannot be verified.
pub const CODE_UNVERIFIED: &str = "API_KEY_NETWORK_CLASS_UNVERIFIED";

/// The reasons the requirement states, and the metrics' label.
pub const REASON_REFUSED: &str = "network_class_refused";
pub const REASON_UNVERIFIED: &str = "network_class_unverified";

/// The member of the refusal body.
pub const MEMBER: &str = "network_requirement";

/// The `@type` of the requirement in a `google.rpc` error's `details`.
pub const DETAIL_TYPE: &str = "type.brutor.ai/NetworkRequirement";

/// Where the documentation explains each refusal (an anchor per code).
pub const ERRORS_PATH: &str = "/build-demo-system-agent/identity/errors/";

/// The rule's verdict on one call that it refuses (enforce) or would
/// refuse (audit). Stored on the judged context with the ladder's verdict,
/// so a surface that judges twice tells the same refusal and writes one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyNetworkVerdict {
    /// The policy's mode was `enforce`.
    enforced: bool,
    /// The class could not be verified (no address, or unusable ranges).
    unverified: bool,
    /// The address's class, when it was verified.
    presented: Option<NetworkClass>,
}

impl KeyNetworkVerdict {
    /// Refused (enforce mode); `false`: served and recorded (audit mode).
    pub fn enforced(&self) -> bool {
        self.enforced
    }

    pub fn code(&self) -> &'static str {
        if self.unverified {
            CODE_UNVERIFIED
        } else {
            CODE_REFUSED
        }
    }

    pub fn reason(&self) -> &'static str {
        if self.unverified {
            REASON_UNVERIFIED
        } else {
            REASON_REFUSED
        }
    }

    /// The human sentence, without the code. `call` is the policy the
    /// verdict was reached under (it names the subject).
    pub fn sentence(&self, call: &CallPolicy) -> String {
        let subject = call.subject();
        match (self.unverified, self.presented) {
            (false, Some(class)) => format!(
                "{subject} refuses API keys used from {} networks",
                class.as_str()
            ),
            _ => format!(
                "{subject} refuses API keys from networks whose class cannot be verified: no \
                 client address, or the cloud IP ranges are missing, incomplete or older than {} \
                 days",
                super::cloud_ranges::STALE_AFTER_DAYS
            ),
        }
    }

    /// `<CODE>: <sentence>`: the refusal's message and its row's
    /// `error_message`.
    pub fn message(&self, call: &CallPolicy) -> String {
        format!("{}: {}", self.code(), self.sentence(call))
    }

    /// The `network_requirement` member.
    pub fn requirement(&self, call: &CallPolicy) -> Value {
        json!({
            "ai_system_id": call.ai_system.as_ref().map(|(id, _)| id),
            "ai_system_name": call.ai_system.as_ref().map(|(_, name)| name),
            "group_id": call.group.as_ref().map(|(id, _)| id),
            "refused_classes": call.resolved.effective.key_refused_network_classes.names(),
            "presented_class": self.presented.map(NetworkClass::as_str),
            "reason": self.reason(),
            "docs_url": format!("{DOCS_BASE_URL}{ERRORS_PATH}#{}", self.code().to_ascii_lowercase()),
        })
    }

    /// The refusal as every surface's envelope carries it
    /// ([`refusal_envelope`](crate::services::refusal_envelope)): 403, the
    /// code, the sentence and the `network_requirement` member.
    pub fn refusal(&self, call: &CallPolicy) -> Refusal<'static> {
        Refusal {
            status: StatusCode::FORBIDDEN,
            code: self.code(),
            sentence: self.sentence(call),
            member: Some((MEMBER, self.requirement(call))),
            detail_type: Some(DETAIL_TYPE),
            fields: Vec::new(),
            header: None,
        }
    }
}

/// The rule for one authenticated call `auth` under its policy `call`,
/// with the classification loaded now (`snapshot`) judged at `now`.
/// `None`: the rule refuses nothing for this call (another credential kind,
/// a policy that names no class, or an allowed class).
pub fn judge(
    auth: &AuthContext,
    call: &CallPolicy,
    snapshot: &Snapshot,
    now: UtcDateTime,
) -> Option<KeyNetworkVerdict> {
    let refused = &call.resolved.effective.key_refused_network_classes;
    if auth.credential_kind != CredentialKind::ApiKey || refused.is_empty() {
        return None;
    }
    let enforced = call.resolved.effective.mode == Mode::Enforce;
    let verdict = |unverified, presented| KeyNetworkVerdict {
        enforced,
        unverified,
        presented,
    };
    let class = snapshot
        .facts_of(auth.client_ip.as_deref())
        .map(|facts| facts.network_class);
    let decided = match class {
        // No address the row records, or one that is not an address.
        None => Some(verdict(true, None)),
        Some(class) if !class.needs_range_data() => refused
            .contains(class.as_str())
            .then(|| verdict(false, Some(class))),
        Some(class) => {
            let needs_ranges = NetworkClass::ALL
                .iter()
                .any(|c| c.needs_range_data() && refused.contains(c.as_str()));
            if !needs_ranges {
                None
            } else if !snapshot.ranges_usable(now) {
                // Not a class it can vouch for: none is presented.
                Some(verdict(true, None))
            } else {
                refused
                    .contains(class.as_str())
                    .then(|| verdict(false, Some(class)))
            }
        }
    }?;
    let reason = decided.reason();
    if enforced {
        metrics::counter!("brutor_key_network_class_refusals_total", "reason" => reason)
            .increment(1);
    } else {
        metrics::counter!("brutor_key_network_class_would_refuse_total", "reason" => reason)
            .increment(1);
        tracing::info!(
            tenant_id = %auth.tenant_id,
            code = decided.code(),
            sentence = %decided.sentence(call),
            "audit mode: the identity policy would refuse this API key's network; served"
        );
    }
    Some(decided)
}

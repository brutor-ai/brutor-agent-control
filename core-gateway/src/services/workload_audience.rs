// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Whom an outside identity is made for, where addresses belong to tenants
//!
//! An installation with one address for everybody accepts the audiences its
//! administrator has written at the identity provider; nothing below refuses
//! anything there. Where each tenant has an address of its own
//! (`services::address`), two tenants may know the same issuer, trust domain
//! and subject, and only what the credential is made for tells whose it is.
//! So, beside being one the identity provider accepts:
//!
//! | Credential | Is made for the tenant when |
//! |---|---|
//! | a token that carries what the workload asked for (SPIFFE, Kubernetes, GitHub, Google Cloud, any other issuer) | **every** audience in it is one of the tenant's own live addresses, of the gateway or the mutual TLS listener, to the letter |
//! | a token of Microsoft Entra, whose audience is an application and never an address | every audience in it is an application that is this tenant's in the whole installation, and the agent identity pins the directory (`tid`) |
//! | a signed request of AWS | the server id signed into it is the host of one of the tenant's own live gateway addresses |
//! | a certificate | it has no audience. Its holder proves the key in a handshake with the tenant's own listener, so nobody it was shown to can show it elsewhere |
//!
//! Every audience, and not one of them: whoever else the token is for
//! receives it, and could present it here.
//!
//! The control plane has the same rule when an identity provider is saved.
//! This one does not rely on it: a value written into the database in another
//! way is refused when it is used, also for a credential that was verified a
//! moment ago. The caller is told what a caller nobody knows is told.

use serde_json::{Map, Value};

use crate::services::address::{self, Published};
use crate::services::workload_identity::WorkloadKind;

/// The claim of a Microsoft Entra token that names its directory.
const DIRECTORY: &str = "tid";

/// Why the audience `aud` of a verified token of an issuer of `kind` does not
/// make it this tenant's; `None` when it does. For the tenant's administrator:
/// the caller is not told.
pub fn misfit(kind: WorkloadKind, aud: Option<&Value>) -> Option<&'static str> {
    address::current()?;
    let entra = kind == WorkloadKind::Entra;
    let own = address::published();
    let is_own = |named: &str| {
        own.as_deref().is_some_and(|own| match entra {
            true => own.applications.contains(&folded(named)),
            false => own.live.iter().any(|live| live == named),
        })
    };
    let all_own = match aud {
        Some(Value::String(one)) => is_own(one),
        Some(Value::Array(all)) => {
            !all.is_empty() && all.iter().all(|one| one.as_str().is_some_and(is_own))
        }
        _ => false,
    };
    match (all_own, entra) {
        (true, _) => None,
        (false, false) => Some(
            "a token is accepted only when every audience in it is an address of your own gateway",
        ),
        (false, true) => Some(
            "a token of Microsoft Entra is accepted only when every audience in it is an \
             application registered here for you",
        ),
    }
}

/// Whether a token of Microsoft Entra with these claims names the directory
/// its agent identity pins. `true` for every other kind, and where addresses
/// are nobody's: there the pin is judged as any other (`claims_fit`).
pub fn directory_pinned(
    kind: WorkloadKind,
    pinned: Option<&Value>,
    claims: &Map<String, Value>,
) -> bool {
    if kind != WorkloadKind::Entra || address::current().is_none() {
        return true;
    }
    let pin = pinned.and_then(|pinned| pinned.get(DIRECTORY));
    pin.is_some_and(|pin| pin.is_string() && claims.get(DIRECTORY) == Some(pin))
}

/// Whether an AWS caller that signed `server_id` meant this tenant.
pub fn own_server_id(server_id: &str) -> bool {
    let is_own = |own: &Published| own.gateway_hosts.iter().any(|host| host == server_id);
    address::current().is_none() || address::published().is_some_and(|own| is_own(&own))
}

/// An audience of Microsoft Entra as whose it is, is written down: the same
/// application is named by its id and by `api://` and its id. Whoever writes
/// [`Published::applications`] folds in the same way.
pub fn folded(audience: &str) -> String {
    let lower = audience.to_ascii_lowercase();
    let bare = lower.strip_prefix("api://").unwrap_or(&lower);
    bare.trim_end_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn where_addresses_are_nobodys_the_administrators_list_decides() {
        for kind in WorkloadKind::ALL {
            assert_eq!(misfit(kind, Some(&json!("brutor"))), None);
            assert_eq!(misfit(kind, None), None);
            assert!(directory_pinned(kind, None, &Map::new()));
        }
        assert!(own_server_id("brutor:default:0123abcd"));
    }

    #[test]
    fn an_application_is_the_same_however_it_is_written() {
        for written in ["App-1", "api://app-1", "API://APP-1/", "app-1"] {
            assert_eq!(folded(written), "app-1", "{written}");
        }
    }
}

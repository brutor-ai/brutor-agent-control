// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Addresses that a tenant's private network has
//!
//! An extension may let a tenant say that an address is reached through a
//! network of the tenant's own, and in no other way. This module is what the
//! outbound policy (`services::outbound_policy`) asks then: [`Networks`], the
//! rules of one tenant. Without an extension nothing here is used.
//!
//! What the policy promises, whatever [`Networks`] answers:
//!
//! * **Before anything else.** The rules are asked before a list, before DNS
//!   and before a proxy of the installation's. An address that one covers goes
//!   through its network or fails; it never goes out another way.
//! * **Nobody else's connection.** The tenant, its rules and what the call is
//!   for ([`Purpose`]) are a part of what a kept client belongs to.
//! * **Who named the address counts** ([`NamedBy`]). What a stranger, an end
//!   user or a model names never enters a network, and a page of the internet
//!   cannot redirect into one.
//! * **What the caller is told** has no name of the tenant's network:
//!   [`Refusal`] says it in a fixed text, and the log has the code.

use std::sync::Arc;
use std::time::Instant;

use reqwest::Url;

/// What a call is for. The other end may let only some of them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    Mcp,
    Models,
    A2a,
    Identity,
    Guardrails,
    Search,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Models => "models",
            Self::A2a => "a2a",
            Self::Identity => "identity",
            Self::Guardrails => "guardrails",
            Self::Search => "search",
        }
    }
}

/// Who named the address of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedBy<'a> {
    /// An administrator typed it.
    Administrator,
    /// A stranger, an end user or a model.
    Other,
    /// It was read from another server's answer. `from`: the network that the
    /// server is in; `None`: the internet.
    Answer { from: Option<&'a str> },
    /// A server's redirect leads there.
    Redirect { from: Option<&'a str> },
}

/// Where a call goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Way {
    /// No rule covers the address: as without private networks.
    Internet,
    /// Through this network, or nowhere.
    Through(String),
    Stop(Refusal),
}

/// Why a call to an address of a private network was not made. `code` is for
/// the log and the administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    /// The status that belongs to it, for whoever answers a caller.
    pub status: u16,
}

/// The one thing a caller is told, whatever happened.
pub const UNAVAILABLE: &str = "private_network_unavailable";

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{UNAVAILABLE}: This service cannot be reached now. Ask your administrator."
        )
    }
}

impl std::error::Error for Refusal {}

/// The refusal in an error of a client, if a private network is why it failed.
pub fn refusal_in(error: &(dyn std::error::Error + 'static)) -> Option<Refusal> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(refusal) = error.downcast_ref::<Refusal>() {
            return Some(*refusal);
        }
        let denied = error.downcast_ref::<super::outbound_policy::Denied>();
        if let Some(refusal) = denied.and_then(|denied| denied.network) {
            return Some(refusal);
        }
        next = error.source();
    }
    None
}

/// The rules of one tenant, or what stands for them while they cannot be read.
pub trait Networks: Send + Sync {
    /// Whose rules these are, and which: two answers are the same only for the
    /// same tenant, the same rules and the same authorities.
    fn identity(&self) -> &str;

    fn way(&self, url: &Url, by: NamedBy<'_>) -> Way;

    /// Whether a rule covers this host on any port, so that nobody asks our DNS
    /// for it; also while nobody knows.
    fn covers(&self, host: &str) -> bool;

    /// The way into the tenant's networks for calls of one purpose.
    fn door(&self, purpose: Purpose) -> Result<Arc<dyn Door>, Refusal>;

    /// Goes up when clients that were made before are to be made again: a part
    /// of the way ends, and a kept connection would hold it.
    fn changes(&self) -> u64;

    /// Certificate authorities (PEM) that are believed for the servers of some
    /// networks, and for no other host. `None`: there are none.
    fn authorities(&self) -> Option<Arc<dyn Authorities>>;
}

/// The rules of a tenant while nobody knows them: nothing is called, public
/// addresses neither, since any could be one that is bound.
pub struct Unknown;

/// The code of a call while the rules cannot be read.
pub const RULES_UNKNOWN: Refusal = Refusal {
    code: "bridge_rules_unknown",
    status: 503,
};

impl Networks for Unknown {
    fn identity(&self) -> &str {
        "unknown"
    }

    fn way(&self, _: &Url, _: NamedBy<'_>) -> Way {
        Way::Stop(RULES_UNKNOWN)
    }

    fn covers(&self, _: &str) -> bool {
        true
    }

    fn door(&self, _: Purpose) -> Result<Arc<dyn Door>, Refusal> {
        Err(RULES_UNKNOWN)
    }

    fn changes(&self) -> u64 {
        0
    }

    fn authorities(&self) -> Option<Arc<dyn Authorities>> {
        None
    }
}

/// What a client dials for an address in a network. Dropped with the last
/// client that has it.
pub trait Door: Send + Sync {
    /// `socks5h://<user>:<password>@127.0.0.1:<port>`: this client's own.
    fn address(&self) -> &str;

    /// Why the last connection to the host and port of `url` failed, if it
    /// failed since `began`.
    fn refusal(&self, url: &Url, began: Instant) -> Option<Refusal>;
}

/// Certificate authorities by the name of the server that they may sign for.
pub trait Authorities: Send + Sync {
    /// All of them, each with a number of its own.
    fn all(&self) -> Vec<(usize, Arc<Vec<u8>>)>;

    /// The number of those that are believed for `host` (a name, or an address
    /// without brackets).
    fn of(&self, host: &str) -> Option<usize>;
}

/// The code of a target's certificate that is not trusted.
pub const TARGET_CERTIFICATE: Refusal = Refusal {
    code: "bridge_target_certificate",
    status: 502,
};

/// The code of a call that says of no purpose what it is for, or that somebody
/// named who may not.
pub const NOT_FOR_THIS_CALL: Refusal = Refusal {
    code: "bridge_not_for_this_call",
    status: 502,
};

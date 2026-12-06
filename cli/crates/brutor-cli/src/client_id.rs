// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! How `brutor` names itself to a server: the `User-Agent` and the
//! `X-Brutor-Client` label, `brutor/<version> (<os>-<arch>)`, with
//! `; agent=<host>` when a coding agent runs it
//! (`brutor/0.12.0 (darwin-arm64; agent=claude-code)`).
//!
//! The coding-agent host is read from the variables the hosts set, in one
//! table ([`AGENT_HOSTS`]), which the documentation lists. It is
//! **self-reported**: the server records it as a label on the audit row
//! (beside the verified channel), never as an identity, and nothing it
//! decides reads it.
//!
//! The label follows the one grammar both servers keep
//! ([`CLIENT_LABEL_PATTERN`]): words of letters, digits and `._:/;=()+,-`,
//! one space apart, at most [`MAX_CLIENT_LABEL_LEN`] characters.

use crate::env::Env;
use crate::interaction::is_on;

/// The product name in the label.
pub const PRODUCT: &str = "brutor";

/// The header the label travels in.
pub const CLIENT_HEADER: &str = "X-Brutor-Client";

/// The longest label a server keeps.
pub const MAX_CLIENT_LABEL_LEN: usize = 128;

/// The label grammar, as both servers hold it (the control plane's
/// `CLIENT_PATTERN`, the core's `CLIENT_LABEL_PATTERN`).
pub const CLIENT_LABEL_PATTERN: &str = r"^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$";

/// A coding-agent host and the variable that betrays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentHost {
    /// The `agent=` value.
    pub id: &'static str,
    /// The host's name.
    pub label: &'static str,
    /// The variables it sets in the processes it runs (any one, turned on).
    pub variables: &'static [&'static str],
}

/// The coding-agent hosts, in the order they are tested.
pub const AGENT_HOSTS: &[AgentHost] = &[
    AgentHost {
        id: "claude-code",
        label: "Claude Code",
        variables: &["CLAUDECODE"],
    },
    AgentHost {
        id: "codex",
        label: "Codex CLI",
        variables: &["CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"],
    },
    AgentHost {
        id: "cursor",
        label: "Cursor agent",
        variables: &["CURSOR_AGENT"],
    },
    AgentHost {
        id: "gemini-cli",
        label: "Gemini CLI",
        variables: &["GEMINI_CLI"],
    },
];

/// The coding-agent host running this process, when one is detected.
pub fn detect_agent(env: &dyn Env) -> Option<&'static AgentHost> {
    AGENT_HOSTS
        .iter()
        .find(|h| h.variables.iter().any(|v| is_on(env.var_os(v).as_deref())))
}

/// The platform part of the label: `<os>-<arch>` (`darwin-arm64`,
/// `linux-x86_64`, `windows-x86_64`).
pub fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// What `brutor` sends as its `User-Agent` and `X-Brutor-Client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The CLI's version.
    pub version: &'static str,
    /// `<os>-<arch>`.
    pub platform: String,
    /// The coding-agent host, when detected.
    pub agent: Option<&'static AgentHost>,
}

impl ClientIdentity {
    /// This process's identity.
    pub fn detect(env: &dyn Env) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            platform: platform(),
            agent: detect_agent(env),
        }
    }

    /// The label: `brutor/<version> (<platform>[; agent=<id>])`.
    pub fn label(&self) -> String {
        match self.agent {
            Some(a) => format!(
                "{PRODUCT}/{} ({}; agent={})",
                self.version, self.platform, a.id
            ),
            None => format!("{PRODUCT}/{} ({})", self.version, self.platform),
        }
    }
}

/// Whether `label` is a label both servers keep (after collapsing runs of
/// spaces and trimming, as they do).
pub fn is_client_label(label: &str) -> bool {
    if label.len() > MAX_CLIENT_LABEL_LEN || label.is_empty() {
        return false;
    }
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._:/;=()+,-".contains(c);
    label
        .split(' ')
        .all(|w| !w.is_empty() && w.chars().all(allowed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    #[test]
    fn no_agent_by_default() {
        let id = ClientIdentity::detect(&MapEnv::new());
        assert_eq!(id.agent, None);
        let label = id.label();
        assert_eq!(
            label,
            format!("brutor/{} ({})", env!("CARGO_PKG_VERSION"), platform())
        );
        assert!(is_client_label(&label), "{label}");
    }

    #[test]
    fn each_host_is_detected_from_its_variables() {
        for host in AGENT_HOSTS {
            for var in host.variables {
                let env = MapEnv::new().with(var, "1");
                let id = ClientIdentity::detect(&env);
                assert_eq!(id.agent.map(|a| a.id), Some(host.id), "{var}");
                let label = id.label();
                assert!(label.ends_with(&format!("; agent={})", host.id)), "{label}");
                assert!(is_client_label(&label), "{label}");
            }
        }
    }

    #[test]
    fn a_variable_turned_off_is_no_agent() {
        for v in ["", "0", "false", "off"] {
            assert_eq!(detect_agent(&MapEnv::new().with("CLAUDECODE", v)), None);
        }
    }

    #[test]
    fn ids_are_label_words_and_unique() {
        let mut ids: Vec<&str> = AGENT_HOSTS.iter().map(|h| h.id).collect();
        for id in &ids {
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            );
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), AGENT_HOSTS.len());
    }

    #[test]
    fn the_grammar() {
        for ok in [
            "brutor/0.12.0 (darwin-arm64; agent=claude-code)",
            "portal",
            "python-httpx/0.28.1",
        ] {
            assert!(is_client_label(ok), "{ok}");
        }
        for bad in [
            "",
            "a  b",
            " a",
            "a\"b",
            "<script>",
            "naïve",
            "a\tb",
            &"x".repeat(129),
        ] {
            assert!(!is_client_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_platform_has_the_documented_shape() {
        let p = platform();
        let (os, arch) = p.split_once('-').unwrap_or_default();
        assert!(!os.is_empty() && !arch.is_empty(), "{p}");
        assert_ne!(os, "macos");
    }
}

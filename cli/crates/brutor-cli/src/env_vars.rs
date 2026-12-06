// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The environment variables `brutor` reads: every Brutor one, defined
//! once, and the standard ones that change its behaviour. Reading a
//! `BRUTOR_*` variable that is not here, or keeping one here that nothing
//! reads, fails `tests/env_registry.rs`; the documentation checks its pages
//! against this file.

/// Who defines a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Definer {
    /// The Brutor CLI.
    Brutor,
    /// A convention other software shares (`CI`, `NO_COLOR`).
    Standard,
}

/// A variable `brutor` reads.
#[derive(Debug, Clone, Copy)]
pub struct EnvVar {
    /// Its name.
    pub name: &'static str,
    /// Who defines it.
    pub definer: Definer,
    /// Whether its value is a credential (never printed, never logged).
    pub secret: bool,
    /// What it does.
    pub description: &'static str,
    /// An example value.
    pub example: &'static str,
}

/// The variables of the Brutor CLI.
pub static REGISTRY: &[EnvVar] = &[
    EnvVar {
        name: "BRUTOR_PROFILE",
        definer: Definer::Brutor,
        secret: false,
        description: "The profile to use, instead of the profiles file's current one; --profile \
                      wins over it.",
        example: "ci",
    },
    EnvVar {
        name: "BRUTOR_CONTROL_PLANE_URL",
        definer: Definer::Brutor,
        secret: false,
        description: "The control plane's URL, instead of the profile's; --control-plane wins \
                      over it.",
        example: "https://brutor.example.com:5050",
    },
    EnvVar {
        name: "BRUTOR_GATEWAY_URL",
        definer: Definer::Brutor,
        secret: false,
        description: "The gateway's URL, instead of the profile's; --gateway wins over it.",
        example: "https://brutor.example.com:8100",
    },
    EnvVar {
        name: "BRUTOR_TENANT",
        definer: Definer::Brutor,
        secret: false,
        description: "The tenant, for an Enterprise system administrator; refused by a Community \
                      server; --tenant wins over it.",
        example: "acme",
    },
    EnvVar {
        name: "BRUTOR_SERVICE_<NAME>_URL",
        definer: Definer::Brutor,
        secret: false,
        description: "The URL of the profile's service <NAME> (services.<name>), instead of the \
                      profile's; passed to external subcommands. brutor itself never calls it.",
        example: "BRUTOR_SERVICE_AGENTS_URL=https://agents.example.com",
    },
    EnvVar {
        name: "BRUTOR_CONFIG_PROVIDERS",
        definer: Definer::Brutor,
        secret: false,
        description: "The configuration providers (comma-separated names of brutor-<name> \
                      external subcommands) whose kinds diff, apply and export route documents \
                      to, instead of the profile's config_providers.",
        example: "agents,example-provider",
    },
    EnvVar {
        name: "BRUTOR_CLI_VERSION",
        definer: Definer::Brutor,
        secret: false,
        description: "Set by brutor for an external subcommand (brutor-<name>): the version of \
                      the brutor that started it. Never read by brutor.",
        example: "0.12.0",
    },
    EnvVar {
        name: "BRUTOR_TOKEN",
        definer: Definer::Brutor,
        secret: true,
        description: "A service-account token, used for this process instead of the profile's \
                      admin credential, and never stored.",
        example: "<a service-account token>",
    },
    EnvVar {
        name: "BRUTOR_API_KEY",
        definer: Definer::Brutor,
        secret: true,
        description: "A runtime API key, used for this process instead of the profile's runtime \
                      credential, and never stored.",
        example: "<a resource group's API key>",
    },
    EnvVar {
        name: "BRUTOR_OUTPUT",
        definer: Definer::Brutor,
        secret: false,
        description: "The default output format (table, yaml, json, jsonl); --output and --json \
                      win over it.",
        example: "json",
    },
    EnvVar {
        name: "BRUTOR_CREDENTIAL_FD",
        definer: Definer::Brutor,
        secret: false,
        description: "Set by brutor for an external subcommand when the credential came from \
                      BRUTOR_TOKEN or BRUTOR_API_KEY: the inherited descriptor through which \
                      `brutor auth admin-token` and `brutor auth runtime-key` ask the parent for \
                      it (Linux, macOS). Never set it yourself.",
        example: "3",
    },
    EnvVar {
        name: "BRUTOR_CREDENTIAL_PIPE",
        definer: Definer::Brutor,
        secret: false,
        description: "Set by brutor for an external subcommand when the credential came from \
                      BRUTOR_TOKEN or BRUTOR_API_KEY: the named pipe through which \
                      `brutor auth admin-token` and `brutor auth runtime-key` ask the parent for \
                      it (Windows), answering only the processes the subcommand runs. Never set \
                      it yourself.",
        example: r"\\.\pipe\brutor-credential-4242-0123456789abcdef0123456789abcdef",
    },
    EnvVar {
        name: "BRUTOR_NO_INPUT",
        definer: Definer::Brutor,
        secret: false,
        description: "When on, brutor never prompts, as with --no-input: input it needs is an \
                      exit 2 naming the flag to pass.",
        example: "1",
    },
    EnvVar {
        name: "BRUTOR_UPDATE_CLI_SCHEMAS",
        definer: Definer::Brutor,
        secret: false,
        description: "Read by the CLI's tests only: 1 re-records the golden output schemas and \
                      the golden command tree (a change that is not additive still fails).",
        example: "1",
    },
    EnvVar {
        name: "BRUTOR_TEST_KEYCHAIN",
        definer: Definer::Brutor,
        secret: false,
        description: "Read by the CLI's tests only: what the host's OS keychain is (required: \
                      store, read and delete must work; unavailable: every call must refuse).",
        example: "required",
    },
    EnvVar {
        name: "BRUTOR_TEST_LIVE",
        definer: Definer::Brutor,
        secret: false,
        description: "Read by the CLI's tests only: a JSON file describing a running \
                      installation (its control plane, gateway and administrator), against \
                      which the live contract and agent-session tests run; unset, they say they \
                      did not run.",
        example: "/tmp/brutor-live.json",
    },
    EnvVar {
        name: "CI",
        definer: Definer::Standard,
        secret: false,
        description: "Set by CI systems: when on, brutor never prompts, as with --no-input.",
        example: "true",
    },
    EnvVar {
        name: "NO_COLOR",
        definer: Definer::Standard,
        secret: false,
        description: "When set and not empty, no colour on stderr with --color auto.",
        example: "1",
    },
];

/// The registered variable `name` (a pattern's, `BRUTOR_SERVICE_<NAME>_URL`,
/// for any name it matches).
pub fn get(name: &str) -> Option<&'static EnvVar> {
    REGISTRY.iter().find(|v| match v.name.split_once("<NAME>") {
        Some((prefix, suffix)) => {
            name.len() > prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
        }
        None => v.name == name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_brutor_names_are_prefixed() {
        for (i, v) in REGISTRY.iter().enumerate() {
            assert!(REGISTRY[..i].iter().all(|w| w.name != v.name), "{}", v.name);
            assert_eq!(
                v.name.starts_with("BRUTOR_"),
                v.definer == Definer::Brutor,
                "{}",
                v.name
            );
            assert!(!v.description.is_empty() && !v.example.is_empty());
        }
        assert!(get("BRUTOR_OUTPUT").is_some());
        assert_eq!(
            get("BRUTOR_SERVICE_AGENTS_URL").map(|v| v.name),
            Some("BRUTOR_SERVICE_<NAME>_URL")
        );
        assert!(get("BRUTOR_SERVICE__URL").is_none());
        assert!(get("BRUTOR_NOPE").is_none());
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The exit codes of `brutor`: one enum, the only place they are defined.
//!
//! The codes are stable: scripts and coding agents branch on them instead of
//! parsing text. `brutor commands --json` lists them with their meaning, and
//! the documentation's table is this enum's [`Exit::ALL`].

use serde::Serialize;

use crate::error::CliCode;

/// How `brutor` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Exit {
    /// Success; for `diff --exit-code` and `assurance gate`: no difference, gate passed.
    Ok = 0,
    /// An unexpected error: a bug, or an answer the CLI cannot interpret.
    Unexpected = 1,
    /// Bad usage: flags, input missing in non-interactive mode, an unreadable or invalid file.
    Usage = 2,
    /// Not authenticated, the session ended, or no credential for the profile.
    NotAuthenticated = 3,
    /// Permission denied, including self-approval.
    PermissionDenied = 4,
    /// Not found, or expired.
    NotFound = 5,
    /// Conflict: stale plan, owned by another stack, already decided.
    Conflict = 6,
    /// Refused by the server's validation or plan.
    Refused = 7,
    /// `diff --exit-code`: there are changes.
    Changes = 8,
    /// A gate failed: the assurance gate, `lifecycle --check`, or evidence that does not verify.
    GateFailed = 9,
    /// Accepted but pending, or `--wait` timed out before completion.
    Pending = 10,
    /// Unavailable: network, TLS, a server error, or rate-limited after the retry budget.
    Unavailable = 11,
    /// Not available here: the feature is not on this server or not licensed.
    NotAvailable = 12,
    /// A check that could not look at everything (`skills check`), and found nothing wrong in the rest.
    Incomplete = 13,
    /// Interrupted (SIGINT).
    Interrupted = 130,
}

impl Exit {
    /// Every exit code, in numeric order.
    pub const ALL: [Exit; 15] = [
        Exit::Ok,
        Exit::Unexpected,
        Exit::Usage,
        Exit::NotAuthenticated,
        Exit::PermissionDenied,
        Exit::NotFound,
        Exit::Conflict,
        Exit::Refused,
        Exit::Changes,
        Exit::GateFailed,
        Exit::Pending,
        Exit::Unavailable,
        Exit::NotAvailable,
        Exit::Incomplete,
        Exit::Interrupted,
    ];

    /// The codes every command can end with: success, a bug, bad usage, Ctrl-C.
    pub const LOCAL: &'static [Exit] =
        &[Exit::Ok, Exit::Unexpected, Exit::Usage, Exit::Interrupted];

    /// The codes of a command that calls a Brutor server, beyond [`Exit::LOCAL`].
    pub const SERVER: &'static [Exit] = &[
        Exit::NotAuthenticated,
        Exit::PermissionDenied,
        Exit::NotFound,
        Exit::Conflict,
        Exit::Refused,
        Exit::Unavailable,
        Exit::NotAvailable,
    ];

    /// The codes a command may end with after writing its document, a
    /// verdict a script branches on: a report of what the server left alone
    /// (6) or refused (7), changes (8), a failed gate (9), pending (10), a check
    /// that could not look at everything (13).
    pub const VERDICTS: &'static [Exit] = &[
        Exit::Conflict,
        Exit::Refused,
        Exit::Changes,
        Exit::GateFailed,
        Exit::Pending,
        Exit::Incomplete,
    ];

    /// Whether this code is one of [`Exit::VERDICTS`].
    pub const fn is_verdict(self) -> bool {
        matches!(
            self,
            Exit::Conflict
                | Exit::Refused
                | Exit::Changes
                | Exit::GateFailed
                | Exit::Pending
                | Exit::Incomplete
        )
    }

    /// The process exit code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The exit code with this number.
    pub fn from_code(code: u8) -> Option<Exit> {
        Self::ALL.into_iter().find(|e| e.code() == code)
    }

    /// Its stable name (`snake_case`).
    pub const fn name(self) -> &'static str {
        match self {
            Exit::Ok => "ok",
            Exit::Unexpected => "unexpected",
            Exit::Usage => "usage",
            Exit::NotAuthenticated => "not_authenticated",
            Exit::PermissionDenied => "permission_denied",
            Exit::NotFound => "not_found",
            Exit::Conflict => "conflict",
            Exit::Refused => "refused",
            Exit::Changes => "changes",
            Exit::GateFailed => "gate_failed",
            Exit::Pending => "pending",
            Exit::Unavailable => "unavailable",
            Exit::NotAvailable => "not_available",
            Exit::Incomplete => "incomplete",
            Exit::Interrupted => "interrupted",
        }
    }

    /// What it means, one sentence (the documentation's table).
    pub const fn meaning(self) -> &'static str {
        match self {
            Exit::Ok => {
                "Success; for `diff --exit-code` and `assurance gate`: no difference, the gate passed"
            }
            Exit::Unexpected => "Unexpected error: a bug, or an answer the CLI cannot interpret",
            Exit::Usage => {
                "Usage: bad flags, input missing in non-interactive mode, an unreadable or invalid file"
            }
            Exit::NotAuthenticated => {
                "Not authenticated or the session ended (401), or no credential for the profile"
            }
            Exit::PermissionDenied => "Permission denied (403), including self-approval",
            Exit::NotFound => "Not found (404), or expired (410)",
            Exit::Conflict => {
                "Conflict (409): a stale plan, owned by another stack, an unowned resource, already decided"
            }
            Exit::Refused => {
                "Refused by the server's validation (400, 422) or plan: a document the server will not accept"
            }
            Exit::Changes => "`diff --exit-code`: there are changes",
            Exit::GateFailed => {
                "Gate failed: the assurance gate, `lifecycle --check` with missing requirements, evidence that does not verify, a `doctor` check, a `models probe` of a model that is not healthy, or a skill on this computer that is not an approved one (`skills check`)"
            }
            Exit::Pending => {
                "Accepted but pending: admission, a scan, a backtest, or `--wait` timed out before completion"
            }
            Exit::Unavailable => {
                "Unavailable: network, TLS, a server error (5xx but 501), or rate-limited (429) after the retry budget"
            }
            Exit::NotAvailable => {
                "Not available here: the feature is not on this server or not licensed, or the server lacks the operation (405, 501)"
            }
            Exit::Incomplete => {
                "Incomplete: `skills check` could not look at every skill, and found nothing wrong in the rest"
            }
            Exit::Interrupted => "Interrupted (SIGINT, Ctrl-C)",
        }
    }

    /// The exit code an HTTP refusal status means. `None` for a status that is
    /// not a refusal (1xx to 3xx). The exit code of the CLI's code for the
    /// status ([`CliCode::for_status`]): one mapping, which the
    /// documentation's table is generated from (`cargo xtask docs`).
    pub const fn from_http_status(status: u16) -> Option<Exit> {
        if status < 400 {
            return None;
        }
        Some(CliCode::for_status(status).exit())
    }
}

impl From<Exit> for std::process::ExitCode {
    fn from(e: Exit) -> Self {
        std::process::ExitCode::from(e.code())
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.code(), self.name())
    }
}

impl Serialize for Exit {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(self.code())
    }
}

impl schemars::JsonSchema for Exit {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ExitCode".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let codes: Vec<u8> = Exit::ALL.iter().map(|e| e.code()).collect();
        schemars::json_schema!({
            "description": "An exit code of `brutor`.",
            "type": "integer",
            "enum": codes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_are_the_documented_ones() {
        let codes: Vec<u8> = Exit::ALL.iter().map(|e| e.code()).collect();
        assert_eq!(codes, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 130]);
        for e in Exit::ALL {
            assert_eq!(Exit::from_code(e.code()), Some(e));
        }
        assert_eq!(Exit::from_code(14), None);
    }

    #[test]
    fn names_are_unique_snake_case() {
        let mut names: Vec<&str> = Exit::ALL.iter().map(|e| e.name()).collect();
        assert!(
            names
                .iter()
                .all(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Exit::ALL.len());
    }

    #[test]
    fn http_statuses_map_to_the_contract() {
        for (status, want) in [
            (200, None),
            (304, None),
            (400, Some(Exit::Refused)),
            (401, Some(Exit::NotAuthenticated)),
            (403, Some(Exit::PermissionDenied)),
            (404, Some(Exit::NotFound)),
            (405, Some(Exit::NotAvailable)),
            (409, Some(Exit::Conflict)),
            (410, Some(Exit::NotFound)),
            (418, Some(Exit::Unexpected)),
            (422, Some(Exit::Refused)),
            (429, Some(Exit::Unavailable)),
            (500, Some(Exit::Unavailable)),
            (501, Some(Exit::NotAvailable)),
            (502, Some(Exit::Unavailable)),
            (503, Some(Exit::Unavailable)),
            (504, Some(Exit::Unavailable)),
        ] {
            assert_eq!(Exit::from_http_status(status), want, "{status}");
        }
    }

    /// The statuses a meaning names (`(401)`, `(400, 422)`, `5xx`).
    fn statuses_named(text: &str) -> Vec<u16> {
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        let mut i = 0;
        while i + 3 <= bytes.len() {
            let word = &text[i..i + 3];
            let bounded = (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && bytes.get(i + 3).is_none_or(|b| !b.is_ascii_alphanumeric());
            if bounded
                && let Ok(n) = word.parse::<u16>()
                && (400..600).contains(&n)
            {
                out.push(n);
            } else if bounded && word == "5xx" {
                // `5xx but 501`: the hundred without the ones named after it.
                let rest = &text[i + 3..];
                let but: Vec<u16> = rest
                    .strip_prefix(" but ")
                    .map(|r| {
                        r.split(|c: char| !c.is_ascii_digit())
                            .take_while(|w| !w.is_empty())
                            .filter_map(|w| w.parse().ok())
                            .collect()
                    })
                    .unwrap_or_default();
                out.extend((500..600).filter(|s| !but.contains(s)));
                i += 3 + if but.is_empty() { 0 } else { 5 + 3 * but.len() };
                continue;
            }
            i += 1;
        }
        out
    }

    #[test]
    fn every_status_a_meaning_names_maps_to_that_exit() {
        let mut named = 0;
        for exit in Exit::ALL {
            for status in statuses_named(exit.meaning()) {
                named += 1;
                assert_eq!(
                    Exit::from_http_status(status),
                    Some(exit),
                    "{exit}: its meaning names {status}"
                );
            }
        }
        assert!(named > 100, "the meanings name the statuses ({named})");
    }

    #[test]
    fn every_status_an_error_codes_meaning_names_is_that_code() {
        use crate::error::CliCode;
        for code in CliCode::ALL {
            for status in statuses_named(code.meaning()) {
                assert_eq!(
                    CliCode::for_status(status),
                    code,
                    "{}: its meaning names {status}",
                    code.name()
                );
            }
        }
    }

    #[test]
    fn a_plant_naming_the_wrong_status_is_caught() {
        assert_eq!(statuses_named("Conflict (404)"), vec![404]);
        assert_ne!(Exit::from_http_status(404), Some(Exit::Conflict));
        assert_eq!(
            statuses_named("a 5xx, or 4040 or x401"),
            (500..600).collect::<Vec<_>>()
        );
        assert_eq!(
            statuses_named("(5xx but 501)"),
            (500..600).filter(|s| *s != 501).collect::<Vec<_>>()
        );
    }
}

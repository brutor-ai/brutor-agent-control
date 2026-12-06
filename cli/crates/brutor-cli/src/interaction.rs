// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Whether `brutor` may prompt.
//!
//! It is interactive only when stdin and stderr are terminals, `--no-input`
//! is absent, and neither `CI` nor `BRUTOR_NO_INPUT` is set. Otherwise any
//! input it would prompt for is an exit 2 ([`CliCode::InputRequired`]) whose
//! message names the flag or variable to pass instead: nothing ever waits
//! for a person who is not there.

use std::ffi::OsStr;

use crate::env::Env;
use crate::error::{CliCode, CliError};

/// The variables that make `brutor` non-interactive when set.
pub const NO_INPUT_VARS: &[&str] = &["BRUTOR_NO_INPUT", "CI"];

/// Which of the standard streams are terminals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terminals {
    /// Standard input is a terminal.
    pub stdin: bool,
    /// Standard output is a terminal (a credential helper refuses to print to one).
    pub stdout: bool,
    /// Standard error (where prompts are written) is a terminal.
    pub stderr: bool,
}

impl Terminals {
    /// This process's.
    pub fn detect() -> Self {
        use std::io::IsTerminal;
        Self {
            stdin: std::io::stdin().is_terminal(),
            stdout: std::io::stdout().is_terminal(),
            stderr: std::io::stderr().is_terminal(),
        }
    }

    /// None is a terminal (tests, pipes).
    pub const NONE: Terminals = Terminals {
        stdin: false,
        stdout: false,
        stderr: false,
    };
}

/// Why `brutor` will not prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonInteractive {
    /// `--no-input` was given.
    NoInputFlag,
    /// The variable is set.
    Variable(&'static str),
    /// Standard input is not a terminal.
    StdinNotTerminal,
    /// Standard error is not a terminal.
    StderrNotTerminal,
}

impl NonInteractive {
    /// Why, in words.
    pub fn reason(self) -> String {
        match self {
            NonInteractive::NoInputFlag => "--no-input was given".to_owned(),
            NonInteractive::Variable(v) => format!("{v} is set"),
            NonInteractive::StdinNotTerminal => "standard input is not a terminal".to_owned(),
            NonInteractive::StderrNotTerminal => "standard error is not a terminal".to_owned(),
        }
    }

    /// Its stable name (the error document's `details.reason`).
    pub fn name(self) -> &'static str {
        match self {
            NonInteractive::NoInputFlag => "no_input_flag",
            NonInteractive::Variable("CI") => "ci",
            NonInteractive::Variable(_) => "no_input_variable",
            NonInteractive::StdinNotTerminal => "stdin_not_terminal",
            NonInteractive::StderrNotTerminal => "stderr_not_terminal",
        }
    }
}

/// Whether a variable's value turns it on: set, and not empty, `0`, `false`,
/// `no` or `off` (any case).
pub fn is_on(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| {
        let v = v.to_string_lossy();
        let v = v.trim();
        !(v.is_empty()
            || v == "0"
            || v.eq_ignore_ascii_case("false")
            || v.eq_ignore_ascii_case("no")
            || v.eq_ignore_ascii_case("off"))
    })
}

/// Whether `brutor` may prompt in this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interaction {
    refused: Option<NonInteractive>,
}

impl Interaction {
    /// Decide from the flag, the environment and the terminals.
    pub fn detect(no_input: bool, env: &dyn Env, terminals: Terminals) -> Self {
        let refused = if no_input {
            Some(NonInteractive::NoInputFlag)
        } else if let Some(v) = NO_INPUT_VARS
            .iter()
            .find(|v| is_on(env.var_os(v).as_deref()))
        {
            Some(NonInteractive::Variable(v))
        } else if !terminals.stdin {
            Some(NonInteractive::StdinNotTerminal)
        } else if !terminals.stderr {
            Some(NonInteractive::StderrNotTerminal)
        } else {
            None
        };
        Self { refused }
    }

    /// A non-interactive run (tests, library callers).
    pub const fn non_interactive(why: NonInteractive) -> Self {
        Self { refused: Some(why) }
    }

    /// Whether prompting is allowed.
    pub fn is_interactive(&self) -> bool {
        self.refused.is_none()
    }

    /// Why prompting is not allowed, `None` when it is.
    pub fn refused(&self) -> Option<NonInteractive> {
        self.refused
    }

    /// Allow a prompt for `what`, or the exit-2 error that names `instead`
    /// (the flag or variable that gives it without a prompt).
    pub fn require(&self, what: &str, instead: &str) -> Result<(), CliError> {
        match self.refused {
            None => Ok(()),
            Some(why) => Err(CliError::new(
                CliCode::InputRequired,
                format!(
                    "{what} is needed and brutor will not prompt ({}): pass {instead}",
                    why.reason()
                ),
            )
            .with_detail("needs", what)
            .with_detail("pass", instead)
            .with_detail("reason", why.name())),
        }
    }

    /// Allow a destructive action: `--yes`, or a person at a terminal (who is
    /// then asked to confirm).
    pub fn require_confirmation(&self, yes: bool, action: &str) -> Result<(), CliError> {
        if yes {
            return Ok(());
        }
        self.require(&format!("confirmation to {action}"), "--yes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    const TTY: Terminals = Terminals {
        stdin: true,
        stdout: false,
        stderr: true,
    };

    #[test]
    fn interactive_only_with_both_terminals_and_nothing_set() {
        let env = MapEnv::new();
        assert!(Interaction::detect(false, &env, TTY).is_interactive());
        for (t, why) in [
            (
                Terminals {
                    stdin: false,
                    stdout: false,
                    stderr: true,
                },
                NonInteractive::StdinNotTerminal,
            ),
            (
                Terminals {
                    stdin: true,
                    stdout: false,
                    stderr: false,
                },
                NonInteractive::StderrNotTerminal,
            ),
        ] {
            assert_eq!(Interaction::detect(false, &env, t).refused(), Some(why));
        }
        assert_eq!(
            Interaction::detect(true, &env, TTY).refused(),
            Some(NonInteractive::NoInputFlag)
        );
    }

    #[test]
    fn ci_and_brutor_no_input() {
        for (var, value, off) in [
            ("CI", "true", false),
            ("CI", "1", false),
            ("CI", "woodpecker", false),
            ("BRUTOR_NO_INPUT", "1", false),
            ("CI", "", true),
            ("CI", "0", true),
            ("CI", "false", true),
            ("BRUTOR_NO_INPUT", "OFF", true),
            ("BRUTOR_NO_INPUT", "no", true),
        ] {
            let env = MapEnv::new().with(var, value);
            let i = Interaction::detect(false, &env, TTY);
            assert_eq!(i.is_interactive(), off, "{var}={value:?}");
        }
        let env = MapEnv::new().with("CI", "true");
        assert_eq!(
            Interaction::detect(false, &env, TTY)
                .refused()
                .map(NonInteractive::name),
            Some("ci")
        );
    }

    #[test]
    fn required_input_is_exit_2_naming_the_flag() {
        let i = Interaction::non_interactive(NonInteractive::StdinNotTerminal);
        let e = i.require("the password", "--password-stdin").unwrap_err();
        assert_eq!(e.code, "input_required");
        assert_eq!(e.exit, crate::exit::Exit::Usage);
        assert!(e.message.contains("pass --password-stdin"), "{}", e.message);
        assert_eq!(e.details["reason"], "stdin_not_terminal");
        assert!(
            Interaction::detect(false, &MapEnv::new(), TTY)
                .require("x", "--x")
                .is_ok()
        );
    }

    #[test]
    fn destructive_actions_need_yes_when_non_interactive() {
        let i = Interaction::non_interactive(NonInteractive::Variable("CI"));
        assert!(i.require_confirmation(true, "prune").is_ok());
        let e = i
            .require_confirmation(false, "prune 3 resources")
            .unwrap_err();
        assert!(e.message.contains("--yes"));
        assert!(e.message.contains("CI is set"));
    }
}

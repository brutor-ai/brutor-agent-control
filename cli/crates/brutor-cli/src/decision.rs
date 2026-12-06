// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The controls a decision needs at the terminal: approving or rejecting a
//! held tool call (`brutor approvals`), and any later decision of human
//! oversight.
//!
//! The rules are the product's and the server enforces them: the person who
//! raised a request may not approve it, automation never decides, a decision
//! is made once, and a decision made with a CLI session carries a fresh code
//! of the person's authenticator ([`crate::step_up::decide`]). A coding agent
//! runs as the same OS user as the person and can read the person's keychain,
//! so the CLI adds what a terminal can:
//!
//! 1. [`require_person`]: never a service account's token, never a read-only
//!    profile (exit 4); never without a person at a terminal: standard input
//!    and standard error terminals, no `--no-input`, no `CI` or
//!    `BRUTOR_NO_INPUT` (exit 2). There is no `--yes`.
//! 2. [`confirm`]: the request is shown, and the person types its
//!    confirmation code (the last six characters of its id; of a contract,
//!    its hash: [`confirm_subject`]) at the controlling terminal, never on
//!    standard input.
//!
//! This is friction, not a guarantee (a program can allocate a terminal):
//! the guarantee is the server's step-up.

use crate::commands::auth::SERVICE_ACCOUNT_PREFIX;
use crate::error::{CliCode, CliError};
use crate::output::table::sanitize;
use crate::registry::Context;

/// How many characters of an id its confirmation code is.
pub const CODE_LENGTH: usize = 6;

/// Where a person decides without a terminal.
const ELSEWHERE: &str = "decide at a terminal yourself, or in the Admin Console";

/// The confirmation code of the request `id`: its last six characters, in
/// lower case.
pub fn confirmation_code(id: &str) -> String {
    let chars: Vec<char> = id.trim().chars().collect();
    chars[chars.len().saturating_sub(CODE_LENGTH)..]
        .iter()
        .collect::<String>()
        .to_lowercase()
}

/// Whether `typed` confirms `id` (surrounding blanks and case aside).
pub fn confirms(typed: &str, id: &str) -> bool {
    let code = confirmation_code(id);
    !code.is_empty() && typed.trim().to_lowercase() == code
}

/// Refuse the decision `action` (`approve the request`) unless a person
/// makes it at a terminal with a credential of their own. Nothing is sent.
pub fn require_person(ctx: &Context<'_>, action: &str) -> Result<(), CliError> {
    let session = ctx.session;
    let sel = session.selection()?;
    if sel.read_only {
        return Err(CliError::new(
            CliCode::PermissionDenied,
            format!(
                "the profile {:?} is read-only: it never decides; brutor will not {action}",
                sel.name
            ),
        )
        .with_detail("reason", "read_only_profile")
        .with_detail("profile", sel.name.clone())
        .with_hint(ELSEWHERE));
    }
    let cred = session.require_admin_credential()?;
    if cred.secret.expose().starts_with(SERVICE_ACCOUNT_PREFIX) {
        return Err(CliError::new(
            CliCode::PermissionDenied,
            format!(
                "a decision is a person's, and this credential is a service account's: \
                 automation never decides; brutor will not {action}"
            ),
        )
        .with_detail("reason", "service_account")
        .with_hint(ELSEWHERE));
    }
    if let Some(why) = ctx.interaction.refused() {
        return Err(CliError::new(
            CliCode::InputRequired,
            format!(
                "a decision needs a person at a terminal ({}), and there is no flag for it: \
                 brutor will not {action}. Agents and scripts may list and watch approvals, never decide",
                why.reason()
            ),
        )
        .with_detail("needs", "a person at a terminal")
        .with_detail("reason", why.name())
        .with_hint(ELSEWHERE));
    }
    Ok(())
}

/// Show `summary` (field, value) for `verb` (`approve`, `reject`) and ask
/// the person at the terminal for the confirmation code of the request `id`.
/// Anything else ends the command (exit 2) with nothing decided.
pub fn confirm(
    ctx: &mut Context<'_>,
    verb: &str,
    id: &str,
    summary: &[(&str, String)],
) -> Result<(), CliError> {
    confirm_subject(ctx, verb, &Subject::request(id), summary)
}

/// What a decision is about, and the value its confirmation code is taken from.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// What it is, for a person (`request`, `contract`).
    pub noun: &'a str,
    /// What the code is the end of, for a person (`id`, `hash`).
    pub code_of: &'a str,
    /// The value whose last six characters are the code.
    pub value: &'a str,
}

impl<'a> Subject<'a> {
    /// A held request, confirmed by its id.
    pub fn request(id: &'a str) -> Self {
        Self {
            noun: "request",
            code_of: "id",
            value: id,
        }
    }
}

/// [`confirm`] for any subject. The request is shown at the controlling
/// terminal the code is read from, never on standard error: in a
/// structured format standard error carries only the error document, and
/// the person confirming is the one at that terminal.
pub fn confirm_subject(
    ctx: &mut Context<'_>,
    verb: &str,
    subject: &Subject<'_>,
    summary: &[(&str, String)],
) -> Result<(), CliError> {
    let Subject {
        noun,
        code_of,
        value,
    } = *subject;
    let code = confirmation_code(value);
    if code.chars().count() < CODE_LENGTH {
        return Err(CliError::new(
            CliCode::InvalidResponse,
            format!("the {noun}'s {code_of} {value:?} is too short to confirm"),
        ));
    }
    ctx.flush();
    // Every value is the server's: a capability name or an argument could
    // carry terminal controls that rewrite what the person reads.
    let width = summary.iter().map(|(f, _)| f.len()).max().unwrap_or(0);
    let mut text = format!("You are about to {verb} this {noun}:\n");
    for (field, value) in summary {
        text.push_str(&format!(
            "  {field}:{} {}\n",
            " ".repeat(width - field.len()),
            sanitize(&ctx.output.redactor.text(value))
        ));
    }
    text.push_str(&format!(
        "Type {code} (the last {CODE_LENGTH} characters of its {code_of}) to {verb} it: "
    ));
    let typed = ctx.session.host.ask_terminal(&text).map_err(|e| {
        CliError::usage(format!(
            "cannot read the confirmation from the terminal: {e}; nothing was decided"
        ))
    })?;
    if confirms(&typed, value) {
        Ok(())
    } else {
        Err(CliError::usage(format!(
            "not confirmed (the code is {code}): nothing was decided"
        ))
        .with_detail("reason", "not_confirmed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_the_ids_last_six_characters() {
        assert_eq!(confirmation_code("01JCLIAPPROVAL00000000AB12"), "00ab12");
        assert_eq!(confirmation_code(" a-1 "), "a-1");
        assert!(confirms("00AB12", "01JCLIAPPROVAL00000000AB12"));
        assert!(confirms("  00ab12\n", "01JCLIAPPROVAL00000000AB12"));
        for wrong in [
            "",
            "y",
            "yes",
            "0ab12",
            "000ab12",
            "01JCLIAPPROVAL00000000AB12",
        ] {
            assert!(!confirms(wrong, "01JCLIAPPROVAL00000000AB12"), "{wrong:?}");
        }
        assert!(!confirms("", ""));
    }
}

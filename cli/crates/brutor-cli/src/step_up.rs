// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Step-up on decisions: approving or rejecting a held tool call, approving,
//! rejecting or promoting an AI System's contract.
//!
//! A decision made with a CLI session needs a fresh code of the person's
//! authenticator when they have one (`step_up_for_decisions` on
//! `GET /v1/admin/session`): a coding agent at the same machine can present
//! the session, but it does not hold the authenticator. The server answers
//! `428 step_up_required`; [`decide`] then asks the person at the terminal
//! (never standard input, never a flag or a variable: that would be the
//! agent's to fill) and sends the call again with
//! `X-Brutor-Step-Up: totp=<code>`. A wrong or used code is
//! `401 step_up_failed` (exit 3); automation is refused any decision
//! (`403 decision_needs_a_person`, exit 4). A Console session or a person
//! without a second factor decides without a code.

use std::future::Future;

use brutor_api::control_plane::Client;

use crate::credentials::Secret;
use crate::error::{CliCode, CliError};
use crate::http::HttpTransport;
use crate::interaction::{Interaction, Terminals};
use crate::registry::Context;

/// The refusal that asks for the code.
pub const STEP_UP_REQUIRED: &str = "step_up_required";

/// Whether `code` is a TOTP code: six digits.
pub fn is_totp_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Make the decision `call` with the profile's admin credential, and once
/// more with a fresh code when the server asks for one.
pub fn decide<T, F, Fut>(ctx: &mut Context<'_>, call: F) -> Result<T, CliError>
where
    F: Fn(Client<HttpTransport>) -> Fut,
    Fut: Future<Output = Result<T, brutor_api::Error>>,
{
    let session = ctx.session;
    let transport = session.admin_transport()?;
    let first = session.admin()?;
    match session.run(call(first)) {
        Err(e) if e.code == STEP_UP_REQUIRED => {
            let code = ask_code(ctx)?;
            session.verbose("the decision is sent again with a fresh code (X-Brutor-Step-Up)");
            session.run(call(Client::new(transport.with_step_up(&code))))
        }
        other => other,
    }
}

/// The code, from the person at the terminal.
fn ask_code(ctx: &mut Context<'_>) -> Result<Secret, CliError> {
    let session = ctx.session;
    let at_terminal = Terminals {
        stdin: true,
        ..session.host.terminals()
    };
    let no_input = ctx.interaction.refused().is_some();
    if no_input
        || Interaction::detect(false, session.host.env(), at_terminal)
            .refused()
            .is_some()
    {
        return Err(CliError::new(
            CliCode::InputRequired,
            "a decision made with a CLI session needs a fresh code from your authenticator, \
             and brutor will not prompt here",
        )
        .with_hint("run it at a terminal, or decide in the Admin Console"));
    }
    ctx.flush();
    let line = session
        .host
        .ask_terminal("Code from your authenticator (this decision needs a fresh one): ")
        .map_err(|e| CliError::usage(format!("cannot read the code from the terminal: {e}")))?;
    let code = line.trim();
    if !is_totp_code(code) {
        return Err(CliError::usage(
            "a step-up code is the six digits your authenticator shows (a recovery code is not accepted here)",
        ));
    }
    let secret = Secret::new(code).map_err(|e| CliError::usage(e.to_string()))?;
    ctx.output.redactor.register(secret.expose());
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_six_digits() {
        for ok in ["000000", "123456"] {
            assert!(is_totp_code(ok));
        }
        for bad in ["", "12345", "1234567", "12345a", " 12345", "ABCD-EFGH-JKLM"] {
            assert!(!is_totp_code(bad), "{bad}");
        }
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The run admission hook
//!
//! Before a governed step joins a run, and when a run is opened with
//! `POST /v1/runs` (or by an extension), the run step asks one
//! [`RunAdmission`] whether that run may proceed, so an edition extension can
//! refuse a run by who opened it or by what governs it.
//!
//! The Community Edition installs [`NoRunAdmission`]: it does not ask, and
//! admits everything. An extension installs its own in `AppState` when it
//! assembles its state, as the trial gate does for tenants.
//!
//! An admission that cannot decide answers [`AdmissionRefusal::Unavailable`]
//! and the step is refused (fail closed, `503`).

use crate::services::AppState;
use crate::services::run_continuity::CallerClass;
use crate::services::run_controls::StepKind;
use crate::services::run_identity::Continuity;

/// Asked by the run step for every governed step, and by every run opening.
#[async_trait::async_trait]
pub trait RunAdmission: Send + Sync {
    /// `false` lets the run step skip the question on every request.
    fn asks(&self) -> bool {
        true
    }

    /// Admit the run step described by `q`, or refuse it.
    async fn admit(
        &self,
        state: &AppState,
        q: &AdmissionQuestion<'_>,
    ) -> Result<(), AdmissionRefusal>;
}

/// What the run step knows when it asks.
#[derive(Debug, Clone, Copy)]
pub struct AdmissionQuestion<'a> {
    pub tenant_id: &'a str,
    pub group_id: Option<&'a str>,
    pub ai_system_id: Option<&'a str>,
    pub principal_ref: Option<&'a str>,
    /// Who the caller is: a principal, the platform's own service key, or
    /// unidentified (no principal and not the platform's key).
    pub caller: CallerClass,
    pub root_task_id: &'a str,
    pub continuity: Continuity,
    /// How the run was opened: `api`, `first_call`, or an extension's name.
    pub opened_by: &'a str,
    /// `true` for `POST /v1/runs` and an extension's opening.
    pub opening: bool,
    pub kind: StepKind,
}

/// Why an admission did not admit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// Refused: `code` matches `^[A-Z][A-Z_]{2,63}$`, `sentence` is the human
    /// text after `"<code>: "`, `docs_path` a path under the docs site.
    Refused {
        code: &'static str,
        sentence: String,
        docs_path: &'static str,
    },
    /// The extension could not decide: the step is refused, `503`.
    Unavailable,
}

/// The Community Edition's admission: asks nothing, admits every run.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRunAdmission;

#[async_trait::async_trait]
impl RunAdmission for NoRunAdmission {
    fn asks(&self) -> bool {
        false
    }

    async fn admit(
        &self,
        _state: &AppState,
        _q: &AdmissionQuestion<'_>,
    ) -> Result<(), AdmissionRefusal> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_community_admission_does_not_ask() {
        assert!(!NoRunAdmission.asks());
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The process environment behind a trait.
//!
//! Everything that reads a variable (paths, credentials, agent detection)
//! takes an [`Env`], so tests give each case its own environment instead of
//! changing the process's (which Rust 2024 makes `unsafe`, and which races
//! between tests).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

/// Read access to environment variables.
pub trait Env {
    /// The value of `name`, `None` when it is not set.
    fn var_os(&self, name: &str) -> Option<OsString>;

    /// The value of `name` when it is set and not empty.
    fn non_empty(&self, name: &str) -> Option<OsString> {
        self.var_os(name).filter(|v| !v.is_empty())
    }
}

/// The environment of this process.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn var_os(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }
}

/// A fixed environment (tests, and callers that compose one).
#[derive(Debug, Clone, Default)]
pub struct MapEnv(BTreeMap<String, OsString>);

impl MapEnv {
    /// An empty environment.
    pub fn new() -> Self {
        Self::default()
    }

    /// This environment with `name` set to `value`.
    #[must_use]
    pub fn with(mut self, name: &str, value: impl AsRef<OsStr>) -> Self {
        self.0.insert(name.to_owned(), value.as_ref().to_owned());
        self
    }
}

impl Env for MapEnv {
    fn var_os(&self, name: &str) -> Option<OsString> {
        self.0.get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_empty_treats_an_empty_value_as_unset() {
        let env = MapEnv::new().with("A", "").with("B", "x");
        assert_eq!(env.non_empty("A"), None);
        assert_eq!(env.non_empty("B"), Some("x".into()));
        assert_eq!(env.non_empty("C"), None);
        assert_eq!(env.var_os("A"), Some("".into()));
    }
}

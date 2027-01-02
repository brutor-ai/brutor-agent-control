// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the sign-in, profile and server tests share: a host whose
//! terminals, stdin, terminal answers, browser and credential store each
//! test sets, and a mock server on a runtime of its own.

#![cfg(test)] // helpers of the tests: a panic is how a test fails

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use brutor_cli::credentials::{
    self, Account, CredentialError, CredentialKind, Secret, SecretStore, StoragePolicy,
    StoreLocation,
};
use brutor_cli::env::{Env, MapEnv};
use brutor_cli::host::Host;
use brutor_cli::interaction::Terminals;
use zeroize::Zeroizing;

/// The OS keychain, in memory.
#[derive(Debug, Default, Clone)]
pub struct MemoryKeychain(pub Arc<Mutex<BTreeMap<(CredentialKind, String), String>>>);

impl MemoryKeychain {
    pub fn get(&self, kind: CredentialKind, account: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .get(&(kind, account.to_owned()))
            .cloned()
    }
    pub fn put(&self, kind: CredentialKind, account: &str, secret: &str) {
        self.0
            .lock()
            .unwrap()
            .insert((kind, account.to_owned()), secret.to_owned());
    }
    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

impl SecretStore for MemoryKeychain {
    fn location(&self) -> StoreLocation {
        StoreLocation::Keychain
    }
    fn get(
        &self,
        kind: CredentialKind,
        account: &Account,
    ) -> Result<Option<Secret>, CredentialError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(kind, account.as_str().to_owned()))
            .map(|s| Secret::new(s.clone()).unwrap()))
    }
    fn set(
        &self,
        kind: CredentialKind,
        account: &Account,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        self.put(kind, account.as_str(), secret.expose());
        Ok(())
    }
    fn delete(&self, kind: CredentialKind, account: &Account) -> Result<bool, CredentialError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .remove(&(kind, account.as_str().to_owned()))
            .is_some())
    }
}

/// A test machine.
pub struct TestHost {
    pub env: MapEnv,
    pub terminals: Terminals,
    pub stdin: Mutex<VecDeque<String>>,
    pub answers: Mutex<VecDeque<String>>,
    /// What was written to the terminal when asking (`ask_terminal`'s prompts).
    pub prompts: Mutex<Vec<String>>,
    /// `None`: no keychain is reachable.
    pub keychain: Option<MemoryKeychain>,
    pub opened: Mutex<Vec<String>>,
    /// What `sleep` was asked to wait, in order (it does not wait).
    pub slept: Mutex<Vec<std::time::Duration>>,
    pub config: tempfile::TempDir,
    /// The directory `brutor` runs in (`None`: unknown).
    pub cwd: Option<PathBuf>,
}

impl TestHost {
    /// A host with a keychain, its configuration in a directory of its own.
    pub fn new() -> Self {
        let config = tempfile::tempdir().unwrap();
        Self {
            env: brutor_cli::paths::contained_env(config.path()),
            terminals: Terminals::NONE,
            stdin: Mutex::new(VecDeque::new()),
            answers: Mutex::new(VecDeque::new()),
            prompts: Mutex::new(Vec::new()),
            keychain: Some(MemoryKeychain::default()),
            opened: Mutex::new(Vec::new()),
            slept: Mutex::new(Vec::new()),
            config,
            cwd: None,
        }
    }

    pub fn with_env(mut self, name: &str, value: &str) -> Self {
        self.env = self.env.with(name, value);
        self
    }

    pub fn with_stdin(self, lines: &[&str]) -> Self {
        *self.stdin.lock().unwrap() = lines.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn interactive(mut self) -> Self {
        self.terminals = Terminals {
            stdin: true,
            stdout: true,
            stderr: true,
        };
        self
    }

    pub fn keychain(&self) -> &MemoryKeychain {
        self.keychain.as_ref().unwrap()
    }

    pub fn config_file(&self) -> PathBuf {
        self.config.path().join("brutor").join("config.toml")
    }

    pub fn write_config(&self, text: &str) {
        std::fs::create_dir_all(self.config_file().parent().unwrap()).unwrap();
        std::fs::write(self.config_file(), text).unwrap();
    }

    pub fn config_text(&self) -> String {
        std::fs::read_to_string(self.config_file()).unwrap_or_default()
    }
}

impl Host for TestHost {
    fn env(&self) -> &dyn Env {
        &self.env
    }
    fn terminals(&self) -> Terminals {
        self.terminals
    }
    fn stdin_line(&self) -> std::io::Result<Option<Zeroizing<String>>> {
        Ok(self.stdin.lock().unwrap().pop_front().map(Zeroizing::new))
    }
    fn ask_terminal(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        self.prompts.lock().unwrap().push(prompt.to_owned());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| std::io::Error::other("no answer"))
    }
    fn store(&self, policy: StoragePolicy) -> Result<Box<dyn SecretStore>, CredentialError> {
        match (policy, &self.keychain) {
            (StoragePolicy::Keychain, Some(k)) => Ok(Box::new(k.clone())),
            (StoragePolicy::Keychain, None) => Err(CredentialError::KeychainUnavailable {
                detail: "no Secret Service on this session bus".into(),
                env_var: "BRUTOR_TOKEN",
            }),
            (StoragePolicy::InsecureFile, _) => credentials::open(policy, &self.env),
        }
    }
    fn open_browser(&self, url: &str) -> bool {
        self.opened.lock().unwrap().push(url.to_owned());
        true
    }
    fn sleep(&self, duration: std::time::Duration) {
        self.slept.lock().unwrap().push(duration);
    }
    fn hostname(&self) -> Option<String> {
        Some("test-host".into())
    }
    fn current_dir(&self) -> Option<PathBuf> {
        self.cwd.clone()
    }
}

/// What a run wrote.
#[derive(Debug)]
pub struct Ran {
    pub code: u8,
    pub out: String,
    pub err: String,
}

impl Ran {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}", self.out))
    }
    /// The error document on stderr (after any lines written for the person
    /// before it, such as a device sign-in's code).
    pub fn error(&self) -> serde_json::Value {
        let start = self
            .err
            .find("\n{")
            .map(|i| i + 1)
            .filter(|_| !self.err.starts_with('{'))
            .unwrap_or(0);
        serde_json::from_str(&self.err[start..]).unwrap_or_else(|e| panic!("{e}: {}", self.err))
    }
    /// Neither stream holds `secret`.
    pub fn assert_hides(&self, secret: &str) {
        assert!(
            !self.out.contains(secret),
            "stdout shows the secret:\n{}",
            self.out
        );
        assert!(
            !self.err.contains(secret),
            "stderr shows the secret:\n{}",
            self.err
        );
    }
}

/// Run `brutor args` on `host`.
pub fn run(host: &TestHost, args: &[&str]) -> Ran {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut argv = vec!["brutor"];
    argv.extend_from_slice(args);
    let code = brutor_cli::run_host(argv, &[], None, host, &mut out, &mut err);
    Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

/// A mock server and the runtime that serves it.
pub struct Server {
    pub rt: tokio::runtime::Runtime,
    pub mock: wiremock::MockServer,
}

impl Server {
    pub fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mock = rt.block_on(wiremock::MockServer::start());
        Self { rt, mock }
    }

    pub fn uri(&self) -> String {
        self.mock.uri()
    }

    pub fn mount(&self, m: wiremock::Mock) {
        self.rt.block_on(m.mount(&self.mock));
    }

    pub fn requests(&self) -> Vec<wiremock::Request> {
        self.rt
            .block_on(self.mock.received_requests())
            .unwrap_or_default()
    }

    pub fn requests_to(&self, path: &str) -> Vec<wiremock::Request> {
        self.requests()
            .into_iter()
            .filter(|r| r.url.path() == path)
            .collect()
    }
}

/// The `/auth/info` of a server of `edition`.
pub fn auth_info(edition: &str) -> serde_json::Value {
    serde_json::json!({
        "edition": edition,
        "sign_in": [
            {"method": "password", "admin_type": "tenant", "endpoint": "/v1/admin/users/tenant/login"},
            {"method": "device", "admin_type": null, "endpoint": "/v1/admin/auth/device"}
        ]
    })
}

/// The `/version` of a server of this CLI's version and document.
pub fn version_doc(version: &str, edition: &str, sha: &str) -> serde_json::Value {
    serde_json::json!({
        "service": "Brutor Agent Control Plane",
        "version": version,
        "edition": edition,
        "api": {"document": format!("control-plane-{edition}"), "sha256": sha},
        "features": {"portal": {"available": edition == "enterprise", "licensed": null}}
    })
}

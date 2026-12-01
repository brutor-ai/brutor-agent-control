// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the runner's HTTP tests share: a version (its files and its content
//! manifest, built as the Control Plane's database builds it), tokens signed
//! for its hash, request bodies, and a router.

#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use brutor_skill_runner::api::AppState;
use brutor_skill_runner::config::Config;
use brutor_skill_runner::manifest::{Builder, sha256_hex};
use brutor_skill_runner::sandbox::Backend;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde::Serialize;
use serde_json::{Value, json};
use tower::ServiceExt;

pub const TEST_SECRET: &str = "test-secret-at-least-32-characters-long-aaa";
/// A key the runner does not hold.
#[allow(dead_code)]
pub const OTHER_SECRET: &str = "other-secret-at-least-32-characters-long-bbb";
pub const BODY_CAP: usize = 8 * 1024 * 1024;

/// One skill version.
#[derive(Clone)]
pub struct Version {
    pub skill_md: String,
    pub description: String,
    /// The skill the version belongs to.
    pub skill_id: String,
    /// `egress host|cidr <dest> <ports>` lines, without the newline.
    pub egress: Vec<String>,
    /// (path, language, mode, content)
    pub scripts: Vec<(String, String, String, String)>,
    pub resources: Vec<(String, String)>,
    /// (path, stored text, encoding)
    pub assets: Vec<(String, String, String)>,
}

impl Version {
    pub fn new() -> Self {
        Self {
            skill_md: "# test\n".into(),
            description: "test skill".into(),
            skill_id: "skill-test".into(),
            egress: Vec::new(),
            scripts: Vec::new(),
            resources: Vec::new(),
            assets: Vec::new(),
        }
    }

    pub fn script(mut self, path: &str, content: &str) -> Self {
        self.scripts.push((
            path.into(),
            "PYTHON".into(),
            "SANDBOX".into(),
            content.into(),
        ));
        self
    }

    pub fn script_as(mut self, path: &str, language: &str, mode: &str, content: &str) -> Self {
        self.scripts
            .push((path.into(), language.into(), mode.into(), content.into()));
        self
    }

    pub fn resource(mut self, path: &str, content: &str) -> Self {
        self.resources.push((path.into(), content.into()));
        self
    }

    /// A text asset (`utf-8`).
    pub fn asset(mut self, path: &str, content: &str) -> Self {
        self.assets
            .push((path.into(), content.into(), "utf-8".into()));
        self
    }

    /// A binary asset, stored and sent as canonical base64.
    pub fn binary_asset(mut self, path: &str, bytes: &[u8]) -> Self {
        use base64::Engine as _;
        self.assets.push((
            path.into(),
            base64::engine::general_purpose::STANDARD.encode(bytes),
            "base64".into(),
        ));
        self
    }

    pub fn egress(mut self, line: &str) -> Self {
        self.egress.push(line.into());
        self
    }

    /// The same content as another skill.
    pub fn of_skill(mut self, skill_id: &str) -> Self {
        self.skill_id = skill_id.into();
        self
    }

    pub fn md(mut self, md: &str) -> Self {
        self.skill_md = md.into();
        self
    }

    /// The version's canonical SKILL.md (`agent_skills.skill_md`): the
    /// manifest's `skill_md` line and the file a scanner reads.
    pub fn canonical_skill_md(&self) -> String {
        format!(
            "---\nname: \"test-skill\"\ndescription: \"{}\"\n---\n{}",
            self.description, self.skill_md
        )
    }

    /// The manifest (format 2), as the Control Plane's database writes it.
    pub fn manifest(&self) -> String {
        use base64::Engine as _;
        let mut b = Builder::new("test-skill", "1.0.0", &self.description, &self.skill_md);
        b.skill_md = Some(self.canonical_skill_md().into_bytes());
        b.sidecar = Some(b"format: brutor.skill/1\nversion: \"1.0.0\"\n".to_vec());
        b.egress_lines = self.egress.iter().map(|l| format!("egress {l}")).collect();
        for (p, l, mo, c) in &self.scripts {
            b = b.script(p, c, l, mo);
        }
        for (p, c) in &self.resources {
            b = b.resource(p, c);
        }
        for (p, c, e) in &self.assets {
            let bytes = if e == "base64" {
                base64::engine::general_purpose::STANDARD
                    .decode(c)
                    .expect("a test asset is base64")
            } else {
                c.as_bytes().to_vec()
            };
            b = b.asset(p, &bytes, e);
        }
        b.text()
    }

    pub fn hash(&self) -> String {
        sha256_hex(self.manifest().as_bytes())
    }

    fn scripts_json(&self) -> Vec<Value> {
        self.scripts
            .iter()
            .map(|(p, l, mo, c)| {
                json!({"filename": p, "language": l, "execution_mode": mo, "script_content": c})
            })
            .collect()
    }

    fn files_json(files: &[(String, String)]) -> Vec<Value> {
        files
            .iter()
            .map(|(p, c)| json!({"filename": p, "content": c}))
            .collect()
    }

    fn assets_json(&self) -> Vec<Value> {
        self.assets
            .iter()
            .map(|(p, c, e)| json!({"filename": p, "content": c, "encoding": e}))
            .collect()
    }

    /// A `scan` body for the whole version.
    pub fn scan_body(&self, scan_id: &str, scanner: &str) -> Value {
        json!({
            "scan_id": scan_id,
            "tenant_id": "tenant-test",
            "skill_id": self.skill_id,
            "skill_name": "test-skill",
            "skill_version": "1.0.0",
            "skill_description": self.description,
            "skill_md_content": self.skill_md,
            "skill_md": self.canonical_skill_md(),
            "content_manifest": self.manifest(),
            "scanner": scanner,
            "scripts": self.scripts_json(),
            "resources": Self::files_json(&self.resources),
            "assets": self.assets_json(),
        })
    }

    /// An `execute` body for the whole version.
    pub fn execute_body(&self, execution_id: &str, input: Value) -> Value {
        json!({
            "skill_id": self.skill_id,
            "skill_name": "test-skill",
            "skill_version": "1.0.0",
            "skill_description": self.description,
            "execution_id": execution_id,
            "tenant_id": "tenant-test",
            "skill_md_content": self.skill_md,
            "content_manifest": self.manifest(),
            "input_params": input,
            "scripts": self.scripts_json(),
            "assets": self.assets_json(),
            "resources": Self::files_json(&self.resources),
        })
    }

    /// A `run_script` body for the script at `path`.
    pub fn run_script_body(
        &self,
        execution_id: &str,
        session: &str,
        path: &str,
        args: Value,
    ) -> Value {
        let script = self
            .scripts_json()
            .into_iter()
            .find(|s| s["filename"] == path)
            .expect("the version has that script");
        json!({
            "skill_id": self.skill_id,
            "skill_name": "test-skill",
            "skill_version": "1.0.0",
            "execution_id": execution_id,
            "tenant_id": "tenant-test",
            "session_id": session,
            "content_manifest": self.manifest(),
            "script": script,
            "args": args,
            "assets": self.assets_json(),
            "resources": Self::files_json(&self.resources),
        })
    }
}

#[derive(Serialize)]
pub struct Claims<'a> {
    pub exec: &'a str,
    pub tnt: &'a str,
    pub skl: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ses: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bdy: Option<String>,
    /// The runner instance the token is for (`AppState::instance`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<&'a str>,
    pub exp: u64,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The SHA-256 (hex) of the bytes [`post`] sends for `body`.
pub fn body_hash(body: &Value) -> String {
    brutor_skill_runner::manifest::sha256_hex(&serde_json::to_vec(body).unwrap())
}

/// A session workspace key as the Core Gateway derives it (`ws-` and 64 hex
/// digits), named by `name` so a test can tell its sessions apart.
pub fn session_key(name: &str) -> String {
    format!("ws-{}", sha256_hex(name.as_bytes()))
}

/// A fresh session workspace key.
pub fn fresh_session() -> String {
    session_key(&ulid::Ulid::new().to_string())
}

/// The token the Core Gateway mints for `body` at the runner `state`: bound
/// to its bytes, its execution, tenant, skill and session, to the runner's
/// instance, and signed for `sha` (none: no `sha` claim).
pub fn mint(
    state: &AppState,
    body: &Value,
    sha: Option<&str>,
    ttl_secs: u64,
    secret: &str,
) -> String {
    let s = |k: &str| body[k].as_str().unwrap_or_default().to_string();
    let (exec, tnt, skl) = (s("execution_id"), s("tenant_id"), s("skill_id"));
    let ses = body["session_id"].as_str();
    sign(
        &Claims {
            exec: &exec,
            tnt: &tnt,
            skl: &skl,
            ses,
            sha,
            bdy: Some(body_hash(body)),
            aud: Some(state.instance.id()),
            exp: now() + ttl_secs,
        },
        secret,
    )
}

/// The token the Core Gateway's scan worker mints for a scan `body` at the
/// runner `state`: bound to its bytes, its scan, tenant and skill, signed
/// for `sha`, for the scan audience (`aud`: `None` leaves it out) at the
/// runner's instance (`ins`), with the runner credential `secret`.
#[allow(dead_code)]
pub fn mint_scan(
    state: &AppState,
    body: &Value,
    sha: &str,
    aud: Option<&str>,
    secret: &str,
) -> String {
    mint_scan_at(body, sha, aud, Some(state.instance.id()), secret)
}

/// [`mint_scan`] for the runner instance `ins` (`None` leaves it out).
pub fn mint_scan_at(
    body: &Value,
    sha: &str,
    aud: Option<&str>,
    ins: Option<&str>,
    secret: &str,
) -> String {
    let s = |k: &str| body[k].as_str().unwrap_or_default().to_string();
    let mut claims = json!({
        "exec": s("scan_id"),
        "tnt": s("tenant_id"),
        "skl": s("skill_id"),
        "sha": sha,
        "bdy": body_hash(body),
        "exp": now() + 60,
    });
    if let Some(aud) = aud {
        claims["aud"] = json!(aud);
    }
    if let Some(ins) = ins {
        claims["ins"] = json!(ins);
    }
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

/// Sign `claims` as they are.
pub fn sign(claims: &Claims<'_>, secret: &str) -> String {
    encode(
        &Header::default(),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

pub fn config() -> Config {
    Config {
        listen_addr: "127.0.0.1:8210".parse().unwrap(),
        jwt_secret: TEST_SECRET.to_string(),
        sandbox_timeout_secs: 10,
        trusted_timeout_secs: 10,
        workspace_root: std::env::temp_dir().join(format!("brutor-skill-ws-{}", ulid::Ulid::new())),
        trusted_env: Default::default(),
        sandbox_backend: test_backend(),
        egress_private_networks: Default::default(),
        script_limits: brutor_skill_runner::sandbox::ScriptLimits::DEFAULT,
        workspace_limits: brutor_skill_runner::quota::WorkspaceLimits::defaults(256 << 20),
        max_concurrent_runs: 4,
        max_concurrent_runs_per_tenant: 2,
        pids_limit: None,
    }
}

/// The backend the sandbox tests run: `BRUTOR_TEST_SANDBOX_BACKEND`
/// (`native` or `gvisor`; the gVisor job runs them inside runsc), native
/// when unset.
pub fn test_backend() -> Backend {
    match std::env::var("BRUTOR_TEST_SANDBOX_BACKEND") {
        Ok(v) => Backend::parse(&v).unwrap_or_else(|| panic!("BRUTOR_TEST_SANDBOX_BACKEND={v:?}")),
        Err(_) => Backend::Native,
    }
}

/// A state like [`state`] with another backend.
pub fn state_with(backend: Backend) -> AppState {
    let mut c = config();
    c.sandbox_backend = backend;
    AppState::new(c, env!("CARGO_BIN_EXE_brutor-skill-runner").into())
}

/// A state for `config`, its self-test not run yet.
#[allow(dead_code)]
pub fn state_for(config: Config) -> AppState {
    AppState::new(config, env!("CARGO_BIN_EXE_brutor-skill-runner").into())
}

/// A state whose sandboxes start the runner binary built for the tests. Its
/// self-test has not run: executions are refused until it does.
pub fn state() -> AppState {
    AppState::new(config(), env!("CARGO_BIN_EXE_brutor-skill-runner").into())
}

/// POST `body` to `path` with `token` (none: no Authorization header).
pub async fn post(
    router: axum::Router,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut req = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let res = router
        .oneshot(
            req.body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), BODY_CAP).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn get(router: axum::Router, path: &str) -> (StatusCode, String) {
    let res = router
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), BODY_CAP).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

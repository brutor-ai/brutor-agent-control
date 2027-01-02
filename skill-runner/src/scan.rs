// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill scanning: `POST /v1/runner/scan` runs a pinned, local, static
//! scanner over one verified version of a skill, in the same sandbox as a
//! skill script, and returns normalised, redacted findings.
//!
//! # Who asks, and with what
//!
//! The Core Gateway's scan worker, for the scans the Control Plane queues
//! (the Control Plane owns admission and never reaches the runner). It signs
//! each request with the runner credential (`BRUTOR_SKILL_RUNNER_JWT_SECRET`)
//! for the audience [`SCAN_AUDIENCE`]: no execution route takes that
//! audience, and the scan route takes no other, so a scan token cannot run a
//! script and an execution token cannot start a scan. The token is bound to
//! the body (`bdy`), the scan (`exec` = `scan_id`), the tenant, the skill row
//! and the content hash (`sha`), is good at this runner instance (`ins`, a
//! `421 token_wrong_instance` otherwise, naming it) and for one request. The request carries the
//! version's content manifest and every file; [`crate::verify::verify_scan`]
//! checks them against the signed hash before anything is written, so the
//! evidence the response is is evidence about exactly those bytes.
//!
//! # Where the scanner runs
//!
//! In a sandbox of its own ([`crate::sandbox`]): new user, mount, PID, IPC,
//! UTS and network namespaces, no capabilities, a private root (the bundle
//! read-only, nothing of the runner in it; Landlock too where the kernel has
//! it), the seccomp allow-list, and
//! resource limits ([`limits`]). Its network namespace has loopback and the
//! egress proxy only, and the proxy is given **no rule**, so every
//! connection it is asked for is refused (`not_allowed`): the scanner has no
//! network at all. Its environment is [`scanner_env`] and nothing else: no
//! credential, no API key, no proxy secret. The scanner's interpreter runs
//! isolated (`python3 -I`: no environment variables, no user site, and the
//! working directory, which is the hostile bundle, never on the import path),
//! so a bundle cannot plant a module the scanner imports.
//!
//! # What is installed
//!
//! Each scanner is a virtual environment of its own under
//! [`SCANNERS_DIR`]`/<id>`, built in the image from a lock pinned with hashes
//! (`scanners/<id>/constraints.hashes.txt`), with an `identity.json` written
//! at build time (`scanners/identity.py`): the id, the version, and the digest
//! of the scanner's code and rules. The first adapter is the Cisco AI Defense
//! skill-scanner 2.3.2 (Apache-2.0), with its **local static analysers only**:
//! the arguments ([`CISCO_ARGS`]) never enable the LLM, VirusTotal, AI
//! Defense or OSV analysers, and a report that names any analyser outside
//! [`CISCO_LOCAL_ANALYZERS`] is refused (`analyzer_not_local`).
//!
//! # The output is untrusted
//!
//! It is the output of a program that read hostile content. It is read with
//! a cap ([`MAX_SCANNER_OUTPUT`]), parsed against the pinned version's exact
//! schema (unknown fields refused), checked for consistency, and reduced to
//! [`Finding`]: rule id, category, severity, analyser, file path (only a path
//! of the bundle) and line. Everything that can echo the skill's content
//! (`snippet`, `description`, `title`, `remediation`, `metadata`, the
//! scanner's stderr) is dropped here, never returned and never logged.
//!
//! # The second adapter
//!
//! [`Adapter`] is the interface: an id, the argument vector, the adapter's
//! own environment, and a parser to [`Parsed`]. The second is NVIDIA
//! SkillSpector 2.13.7 (Apache-2.0), static analysers only (`--no-llm`), with
//! its OSV.dev lookup given no time so it never sends a request
//! ([`crate::scan_skillspector`]). Its partial analyses map to
//! [`ScanStatus::Incomplete`], with their reason codes
//! ([`ScanResponse::incomplete_reasons`]): never clean.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::quota::{Hold, Quotas};
use crate::sandbox::{Mode, Sandbox, ScriptLimits};
use crate::types::{AssetInput, ResourceInput, ScriptInput};
use crate::verify::Verified;

/// Where the scanners are installed (the image's build stage `scanners`).
pub const SCANNERS_DIR: &str = "/opt/scanners";

/// The audience of a scan token (claim `aud`).
pub const SCAN_AUDIENCE: &str = "brutor-skill-runner/scan";

/// The wall-clock limit of one scan; its CPU time is limited to the same.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

/// What a scan's processes may use together.
pub const SCAN_MEMORY_BYTES: u64 = 768 * 1024 * 1024;

/// Processes and threads in the scan's user namespace.
pub const SCAN_PROCESSES: u64 = 64;

/// The largest file a scan may write (its caches, in its HOME and TMPDIR).
pub const SCAN_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// The most of the scanner's standard output that is read; a report past it
/// is refused (`output_too_large`), never parsed in part.
pub const MAX_SCANNER_OUTPUT: usize = 8 * 1024 * 1024;

/// The most of its standard error that is read (and then dropped: it can
/// echo the content).
const MAX_SCANNER_STDERR: usize = 64 * 1024;

/// The most findings returned; the rest are counted (`findings_count`) and
/// the response says it was cut (`findings_truncated`), most severe first.
pub const MAX_FINDINGS: usize = 1000;

/// Scans that run at once in the whole runner (each also takes a run slot of
/// its tenant, `admission.rs`).
pub const SCANS_AT_ONCE: usize = 1;

/// The file the scanner reads as the skill's entry point.
pub const SKILL_MD: &str = "SKILL.md";

// ============================================================================
// Wire types
// ============================================================================

/// `POST /v1/runner/scan`. Unknown fields are refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRequest {
    /// The scan's id, minted by the Core Gateway's scan worker: the token's
    /// `exec`.
    pub scan_id: String,
    pub tenant_id: String,
    /// The skill row (version) scanned: the token's `skl`.
    pub skill_id: String,
    pub skill_name: String,
    pub skill_version: String,
    pub skill_description: String,
    pub skill_md_content: String,
    /// The version's canonical SKILL.md (`agent_skills.skill_md`), byte for
    /// byte: the manifest's `skill_md` line and the bundle's SKILL.md, the
    /// file the scanner reads.
    pub skill_md: String,
    /// The version's content manifest; its SHA-256 is the token's `sha`.
    pub content_manifest: String,
    /// Which scanner ([`Adapter::id`]).
    pub scanner: String,
    #[serde(default)]
    pub scripts: Vec<ScriptInput>,
    #[serde(default)]
    pub assets: Vec<AssetInput>,
    #[serde(default)]
    pub resources: Vec<ResourceInput>,
}

/// A scan's result. `clean` and `findings` are a complete analysis; `error`
/// and `timeout` are none (never clean); `incomplete` is a partial one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Clean,
    Findings,
    Error,
    Timeout,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "INFO" => Some(Self::Info),
            "LOW" => Some(Self::Low),
            "MEDIUM" => Some(Self::Medium),
            "HIGH" => Some(Self::High),
            "CRITICAL" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// One finding, as evidence keeps it: nothing of the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub analyzer: String,
    /// A path of the bundle; `None` when the scanner named none, or named
    /// one that is not a file of the bundle.
    pub file_path: Option<String>,
    pub line: Option<u32>,
}

/// The scanner that ran, as the evidence records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScannerIdentity {
    pub id: String,
    pub version: String,
    /// The SHA-256 of `brutor-scan-config 1`, the installed scanner's code
    /// and rules digest (`identity.json`) and the arguments it ran with.
    pub rules_digest: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResponse {
    pub scan_id: String,
    pub content_hash: String,
    pub scanner: ScannerIdentity,
    pub status: ScanStatus,
    /// Why there is no analysis (`error`, `timeout`): a code, never text of
    /// the scanner's.
    pub error: Option<&'static str>,
    pub max_severity: Option<Severity>,
    pub findings_count: u32,
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    /// The analysers that ran (each one of the adapter's local ones).
    pub analyzers: Vec<String>,
    /// The scan policy's digest as the scanner reports it.
    pub policy_fingerprint: Option<String>,
    /// Why an `incomplete` analysis is partial: the scanner's reason codes
    /// (`runtime_limit`, `size_limit`, ...), never its text. Empty otherwise.
    pub incomplete_reasons: Vec<String>,
    pub duration_ms: u64,
}

// ============================================================================
// Installed scanners
// ============================================================================

/// A scanner adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    /// Cisco AI Defense skill-scanner, local static analysers.
    CiscoSkillScanner,
    /// NVIDIA SkillSpector, static analysers (`--no-llm`), OSV.dev off.
    SkillSpector,
}

impl Adapter {
    pub const ALL: [Adapter; 2] = [Adapter::CiscoSkillScanner, Adapter::SkillSpector];

    pub fn id(self) -> &'static str {
        match self {
            Adapter::CiscoSkillScanner => "cisco-skill-scanner",
            Adapter::SkillSpector => crate::scan_skillspector::ID,
        }
    }

    /// The version the image pins; an `identity.json` naming another is
    /// refused when the runner starts.
    pub fn pinned_version(self) -> &'static str {
        match self {
            Adapter::CiscoSkillScanner => "2.3.2",
            Adapter::SkillSpector => crate::scan_skillspector::VERSION,
        }
    }

    pub fn parse_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    /// The arguments after the interpreter, for a bundle at `dir`.
    pub fn args(self, dir: &Path) -> Vec<String> {
        self.fixed_args()
            .iter()
            .map(|a| a.to_string())
            .chain(std::iter::once(dir.to_string_lossy().into_owned()))
            .collect()
    }

    /// The fixed part of the arguments (what the rules digest covers).
    pub fn fixed_args(self) -> &'static [&'static str] {
        match self {
            Adapter::CiscoSkillScanner => CISCO_ARGS,
            Adapter::SkillSpector => crate::scan_skillspector::ARGS,
        }
    }

    /// The adapter's own environment, added to [`scanner_env`] (the rules
    /// digest covers it too).
    pub fn env(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Adapter::CiscoSkillScanner => &[],
            Adapter::SkillSpector => crate::scan_skillspector::ENV,
        }
    }

    /// Parse a report; `exit_code` is the scanner's (0 or 1).
    pub fn parse(
        self,
        exit_code: i32,
        stdout: &[u8],
        bundle: &BTreeSet<String>,
    ) -> Result<Parsed, &'static str> {
        match self {
            Adapter::CiscoSkillScanner => parse_cisco(stdout, bundle),
            Adapter::SkillSpector => crate::scan_skillspector::parse(exit_code, stdout, bundle),
        }
    }
}

/// `python3 -I -B -m skill_scanner.cli.cli scan --format json <dir>`: the
/// isolated interpreter (no `PYTHON*` variable, no user site, the working
/// directory never on `sys.path`), no bytecode written, the JSON report on
/// standard output, the scanner's default policy, and no other analyser
/// than its local defaults (static, bytecode, pipeline, correlation).
pub const CISCO_ARGS: &[&str] = &[
    "-I",
    "-B",
    "-m",
    "skill_scanner.cli.cli",
    "scan",
    "--format",
    "json",
];

/// The analysers a Cisco report may name: the local ones. Any other (the
/// LLM, behavioural, meta, VirusTotal, AI Defense, OSV, trigger or
/// cross-skill analysers) refuses the report.
pub const CISCO_LOCAL_ANALYZERS: &[&str] = &[
    "static_analyzer",
    "static",
    "bytecode",
    "pipeline",
    "correlation",
];

/// The flags that would send content out or call a model: never in an
/// adapter's arguments (`tests` hold every adapter to it).
pub const FORBIDDEN_FLAGS: &[&str] = &[
    "--use-llm",
    "--use-virustotal",
    "--vt-api-key",
    "--vt-upload-files",
    "--use-aidefense",
    "--aidefense-api-key",
    "--aidefense-api-url",
    "--use-osv",
    "--use-behavioral",
    "--use-trigger",
    "--enable-meta",
    "--adjudicate",
    "--llm-provider",
    "--llm-decompose",
    "--llm-consensus-runs",
    "--system-one-endpoint",
    "--system-one-model",
    // SkillSpector: a fetch of npm artefacts, of followed references or of a
    // registry, or a baseline that suppresses findings.
    "--inspect-dependencies",
    "--transitive",
    "--transitive-depth",
    "--transitive-allow-prefix",
    "--transitive-deny-prefix",
    "--mcp-registry",
    "--mcp-registry-compare",
    "--baseline",
    "--use-shipped-baseline",
    "--yara-rules-dir",
    "--exclude",
    "--recursive",
    "--output",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    format: u32,
    id: String,
    version: String,
    rules_digest: String,
}

/// An installed scanner.
#[derive(Debug, Clone)]
pub struct Installed {
    pub adapter: Adapter,
    pub python: PathBuf,
    pub identity: ScannerIdentity,
}

/// The scanners installed in this image, read once at start.
#[derive(Debug, Clone, Default)]
pub struct Scanners {
    installed: HashMap<&'static str, Installed>,
    /// The scanners whose directory exists and was not taken, and why
    /// (logged at start).
    pub refused: Vec<(&'static str, String)>,
}

impl Scanners {
    /// Read `<dir>/<id>/identity.json` for each adapter. A missing
    /// directory is a scanner not installed; one whose identity does not
    /// read, names another scanner or version, or whose interpreter is
    /// missing, is refused (and so not installed).
    pub fn load(dir: &Path) -> Self {
        let mut s = Scanners::default();
        for adapter in Adapter::ALL {
            let home = dir.join(adapter.id());
            if !home.exists() {
                continue;
            }
            match read_installed(adapter, &home) {
                Ok(i) => {
                    s.installed.insert(adapter.id(), i);
                }
                Err(why) => s.refused.push((adapter.id(), why)),
            }
        }
        s
    }

    pub fn get(&self, id: &str) -> Option<&Installed> {
        self.installed.get(id)
    }

    /// The installed scanners' identities (`/health`).
    pub fn identities(&self) -> Vec<ScannerIdentity> {
        let mut v: Vec<ScannerIdentity> = self
            .installed
            .values()
            .map(|i| i.identity.clone())
            .collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }
}

fn read_installed(adapter: Adapter, home: &Path) -> Result<Installed, String> {
    let text = std::fs::read_to_string(home.join("identity.json"))
        .map_err(|e| format!("identity.json does not read: {e}"))?;
    let f: IdentityFile =
        serde_json::from_str(&text).map_err(|e| format!("identity.json does not parse: {e}"))?;
    if f.format != 1 || f.id != adapter.id() || f.version != adapter.pinned_version() {
        return Err(format!(
            "identity.json names {} {} (format {}), not {} {}",
            f.id,
            f.version,
            f.format,
            adapter.id(),
            adapter.pinned_version()
        ));
    }
    if !is_hex64(&f.rules_digest) {
        return Err("identity.json has no valid rules_digest".into());
    }
    let python = home.join("venv").join("bin").join("python3");
    if !python.exists() {
        return Err(format!("{} is missing", python.display()));
    }
    Ok(Installed {
        adapter,
        python,
        identity: ScannerIdentity {
            id: adapter.id().to_string(),
            version: f.version,
            rules_digest: config_digest(&f.rules_digest, adapter.fixed_args(), adapter.env()),
        },
    })
}

/// The digest a scan reports: the installed code and rules, the arguments
/// the runner gives them, and the adapter's own environment (each
/// `env NAME=VALUE`, after the arguments; none for an adapter without one).
pub fn config_digest(package_digest: &str, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut text: Vec<u8> = b"brutor-scan-config 1\n".to_vec();
    text.extend_from_slice(package_digest.as_bytes());
    text.push(b'\n');
    for a in args {
        text.extend_from_slice(a.as_bytes());
        text.push(0);
    }
    for (k, v) in env {
        text.extend_from_slice(format!("env {k}={v}").as_bytes());
        text.push(0);
    }
    crate::manifest::sha256_hex(&text)
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ============================================================================
// The bundle
// ============================================================================

/// The files the scanner reads: the version's bundle, exactly as its
/// manifest identifies it: the canonical SKILL.md ([`ScanRequest::skill_md`],
/// verified) and every script, resource and asset at its path, each asset as
/// `asset` gives its bytes (the verified raw bytes, [`Verified::asset`]: a
/// base64 asset is scanned as the file it is, never as its encoding).
/// Refused (`None`) when a file of the version is itself at `SKILL.md`.
pub fn bundle_files<'a>(
    req: &'a ScanRequest,
    asset: impl Fn(&'a AssetInput) -> &'a [u8],
) -> Option<Vec<(String, Vec<u8>)>> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    files.push((SKILL_MD.to_string(), req.skill_md.as_bytes().to_vec()));
    for (path, content) in req
        .scripts
        .iter()
        .map(|s| (&s.filename, s.script_content.as_bytes()))
        .chain(
            req.resources
                .iter()
                .map(|r| (&r.filename, r.content.as_bytes())),
        )
        .chain(req.assets.iter().map(|a| (&a.filename, asset(a))))
    {
        if path.eq_ignore_ascii_case(SKILL_MD) {
            return None;
        }
        files.push((path.clone(), content.to_vec()));
    }
    Some(files)
}

// ============================================================================
// Parsing the Cisco report (2.3.2)
// ============================================================================

/// What a report says, normalised.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub status: ScanStatus,
    pub max_severity: Option<Severity>,
    pub findings_count: u32,
    pub findings: Vec<Finding>,
    pub findings_truncated: bool,
    pub analyzers: Vec<String>,
    pub policy_fingerprint: Option<String>,
    /// Why an incomplete analysis is partial (reason codes); empty otherwise.
    pub incomplete_reasons: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CiscoReport {
    #[allow(dead_code)]
    skill_name: IgnoredAny,
    #[allow(dead_code)]
    skill_path: IgnoredAny,
    is_safe: bool,
    max_severity: String,
    findings_count: u64,
    findings: Vec<CiscoFinding>,
    #[allow(dead_code)]
    scan_duration_seconds: IgnoredAny,
    #[allow(dead_code)]
    duration_ms: IgnoredAny,
    analyzers_used: Vec<String>,
    #[allow(dead_code)]
    timestamp: IgnoredAny,
    scan_metadata: CiscoScanMetadata,
    /// Present only when an LLM analyser ran: refused.
    #[serde(default)]
    llm_usage: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CiscoScanMetadata {
    #[serde(default)]
    policy_fingerprint_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CiscoFinding {
    #[allow(dead_code)]
    #[serde(default)]
    id: IgnoredAny,
    rule_id: String,
    category: String,
    severity: String,
    // Content-echoing fields: read past, never kept.
    #[allow(dead_code)]
    #[serde(default)]
    title: IgnoredAny,
    #[allow(dead_code)]
    #[serde(default)]
    description: IgnoredAny,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    line_number: Option<u64>,
    #[allow(dead_code)]
    #[serde(default)]
    snippet: IgnoredAny,
    #[allow(dead_code)]
    #[serde(default)]
    remediation: IgnoredAny,
    analyzer: String,
    #[allow(dead_code)]
    #[serde(default)]
    metadata: IgnoredAny,
}

/// A token of the scanner's vocabulary (a rule id, a category, an analyser):
/// 1-128 characters of `[A-Za-z0-9_.:-]`, starting with a letter or digit.
pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// The longest line number kept.
pub(crate) const MAX_LINE: u64 = 10_000_000;

fn parse_cisco(stdout: &[u8], bundle: &BTreeSet<String>) -> Result<Parsed, &'static str> {
    let report: CiscoReport = serde_json::from_slice(stdout).map_err(|_| "output_invalid")?;
    if report.llm_usage.as_ref().is_some_and(|v| !v.is_null()) {
        return Err("analyzer_not_local");
    }
    for a in &report.analyzers_used {
        if !CISCO_LOCAL_ANALYZERS.contains(&a.as_str()) {
            return Err("analyzer_not_local");
        }
    }
    if report.findings_count != report.findings.len() as u64 {
        return Err("output_inconsistent");
    }
    let mut findings: Vec<Finding> = Vec::with_capacity(report.findings.len());
    for f in &report.findings {
        let severity = Severity::parse(&f.severity).ok_or("output_invalid")?;
        if !is_token(&f.rule_id) || !is_token(&f.category) || !is_token(&f.analyzer) {
            return Err("output_invalid");
        }
        if !CISCO_LOCAL_ANALYZERS.contains(&f.analyzer.as_str()) {
            return Err("analyzer_not_local");
        }
        let file_path = f
            .file_path
            .as_deref()
            .filter(|p| bundle.contains(*p))
            .map(str::to_string);
        let line = f
            .line_number
            .filter(|n| *n >= 1 && *n <= MAX_LINE)
            .map(|n| n as u32);
        findings.push(Finding {
            rule_id: f.rule_id.clone(),
            category: f.category.clone(),
            severity,
            analyzer: f.analyzer.clone(),
            file_path,
            line,
        });
    }
    let max_severity = findings.iter().map(|f| f.severity).max();
    // The report's own summary must agree with its findings.
    let stated = if report.max_severity == "SAFE" {
        None
    } else {
        Some(Severity::parse(&report.max_severity).ok_or("output_invalid")?)
    };
    if stated != max_severity {
        return Err("output_inconsistent");
    }
    if report.is_safe && max_severity.is_some_and(|s| s >= Severity::High) {
        return Err("output_inconsistent");
    }
    let policy_fingerprint = report
        .scan_metadata
        .policy_fingerprint_sha256
        .filter(|p| is_hex64(p));
    let count = findings.len();
    sort_findings(&mut findings);
    let findings_truncated = count > MAX_FINDINGS;
    findings.truncate(MAX_FINDINGS);
    let mut analyzers = report.analyzers_used.clone();
    analyzers.sort();
    analyzers.dedup();
    Ok(Parsed {
        status: if count == 0 {
            ScanStatus::Clean
        } else {
            ScanStatus::Findings
        },
        max_severity,
        findings_count: u32::try_from(count).map_err(|_| "output_invalid")?,
        findings,
        findings_truncated,
        analyzers,
        policy_fingerprint,
        incomplete_reasons: Vec::new(),
    })
}

/// Most severe first, then by rule, path and line: the same report gives the
/// same evidence.
pub(crate) fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.analyzer.cmp(&b.analyzer))
    });
}

// ============================================================================
// Running a scan
// ============================================================================

/// The limits of a scan's processes.
pub fn limits() -> ScriptLimits {
    ScriptLimits {
        cpu_secs: SCAN_TIMEOUT.as_secs(),
        memory_bytes: SCAN_MEMORY_BYTES,
        processes: SCAN_PROCESSES,
        file_bytes: SCAN_FILE_BYTES,
        open_files: ScriptLimits::OPEN_FILES,
    }
}

/// The scanner's whole environment: where its HOME and TMPDIR are, the
/// locale and its threads (the local analysers import no model client). No
/// credential and nothing of the runner's own environment; the proxy
/// variables name the sandbox's proxy, which refuses every connection.
pub fn scanner_env(home: &Path, tmp: &Path) -> HashMap<String, String> {
    let mut env = HashMap::new();
    for (k, v) in [
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("LANG", "C.UTF-8"),
        ("NO_COLOR", "1"),
        ("TERM", "dumb"),
        ("OMP_NUM_THREADS", "1"),
        ("OPENBLAS_NUM_THREADS", "1"),
        ("NO_PROXY", ""),
        ("no_proxy", ""),
    ] {
        env.insert(k.to_string(), v.to_string());
    }
    let proxy = format!("http://127.0.0.1:{}", crate::egress::PROXY_PORT);
    for k in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        env.insert(k.to_string(), proxy.clone());
    }
    env.insert("HOME".into(), home.to_string_lossy().into_owned());
    env.insert("TMPDIR".into(), tmp.to_string_lossy().into_owned());
    env
}

/// Why a scan has no analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Past [`SCAN_TIMEOUT`].
    Timeout,
    /// Anything else, by code.
    Error(&'static str),
}

/// Run `installed` over the verified version of `req` in a sandbox and
/// return the response. Every failure is a response (`error`, `timeout`),
/// never a clean result.
pub async fn scan(
    req: &ScanRequest,
    installed: &Installed,
    verified: &Verified,
    sandbox: &Sandbox,
    workspace_root: &Path,
    quotas: &Arc<Quotas>,
) -> ScanResponse {
    let Some(files) = bundle_files(req, |a| verified.asset(a)) else {
        let refused = Err(Failure::Error("bundle_refused"));
        return response(&req.scan_id, &verified.content_hash, installed, refused);
    };
    let who = Asker {
        scan_id: &req.scan_id,
        tenant_id: &req.tenant_id,
        content_hash: &verified.content_hash,
    };
    scan_files(who, installed, files, sandbox, workspace_root, quotas).await
}

/// Whose scan it is and of what.
#[derive(Debug, Clone, Copy)]
pub struct Asker<'a> {
    pub scan_id: &'a str,
    pub tenant_id: &'a str,
    pub content_hash: &'a str,
}

/// [`scan`], of `files` as they are (the version's, verified; or the
/// runner's own sample, `scanner_check.rs`).
pub async fn scan_files(
    who: Asker<'_>,
    installed: &Installed,
    files: Vec<(String, Vec<u8>)>,
    sandbox: &Sandbox,
    workspace_root: &Path,
    quotas: &Arc<Quotas>,
) -> ScanResponse {
    let started = Instant::now();
    let outcome = run(who, installed, files, sandbox, workspace_root, quotas).await;
    let mut resp = response(who.scan_id, who.content_hash, installed, outcome);
    resp.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    resp
}

/// The answer that says `outcome`.
fn response(
    scan_id: &str,
    content_hash: &str,
    installed: &Installed,
    outcome: Result<Parsed, Failure>,
) -> ScanResponse {
    let mut resp = ScanResponse {
        scan_id: scan_id.to_string(),
        content_hash: content_hash.to_string(),
        scanner: installed.identity.clone(),
        status: ScanStatus::Error,
        error: None,
        max_severity: None,
        findings_count: 0,
        findings: Vec::new(),
        findings_truncated: false,
        analyzers: Vec::new(),
        policy_fingerprint: None,
        incomplete_reasons: Vec::new(),
        duration_ms: 0,
    };
    match outcome {
        Ok(p) => {
            resp.status = p.status;
            resp.max_severity = p.max_severity;
            resp.findings_count = p.findings_count;
            resp.findings = p.findings;
            resp.findings_truncated = p.findings_truncated;
            resp.analyzers = p.analyzers;
            resp.policy_fingerprint = p.policy_fingerprint;
            resp.incomplete_reasons = p.incomplete_reasons;
        }
        Err(Failure::Timeout) => {
            resp.status = ScanStatus::Timeout;
            resp.error = Some("timeout");
        }
        Err(Failure::Error(code)) => {
            resp.status = ScanStatus::Error;
            resp.error = Some(code);
        }
    }
    resp
}

async fn run(
    who: Asker<'_>,
    installed: &Installed,
    files: Vec<(String, Vec<u8>)>,
    sandbox: &Sandbox,
    workspace_root: &Path,
    quotas: &Arc<Quotas>,
) -> Result<Parsed, Failure> {
    let run = crate::workspace::RunDir::create(workspace_root)
        .map_err(|_| Failure::Error("workspace_failed"))?;
    let mut bundle = BTreeSet::new();
    for (path, content) in &files {
        let written = if path == SKILL_MD {
            // The one reserved name (`paths.rs` refuses it for a version's
            // files), written new into the run's fresh code directory.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(run.code.join(SKILL_MD))
                .and_then(|mut f| std::io::Write::write_all(&mut f, content))
        } else {
            crate::workspace::write_file(&run.code, path, content)
        };
        if let Err(e) = written {
            tracing::warn!(error = %e, "a scan could not write its bundle");
            return Err(Failure::Error("workspace_failed"));
        }
        bundle.insert(path.clone());
    }
    let home = sandbox
        .scratch_dir()
        .map_err(|_| Failure::Error("workspace_failed"))?;
    let scratch = sandbox
        .scratch_dir()
        .map_err(|_| Failure::Error("workspace_failed"))?;
    let mut env = scanner_env(&home.0, &scratch.0);
    for (k, v) in installed.adapter.env() {
        env.insert((*k).to_string(), (*v).to_string());
    }
    let mut spec = sandbox.spec(
        &run.code,
        &run.data,
        Mode::Exec {
            program: installed.python.to_string_lossy().into_owned(),
            args: installed.adapter.args(&run.code),
        },
    );
    spec.scratch = Some(scratch.0.clone());
    spec.home = Some(home.0.clone());
    spec.limits = limits();
    let quota = Arc::new(quotas.begin(who.tenant_id, None).await);
    let file_ceiling = spec.limits.file_bytes.min(quota.limits().run_bytes);
    spec.limits.file_bytes = file_ceiling;
    let writable = vec![run.data.clone(), home.0.clone(), scratch.0.clone()];

    // No rule: the proxy refuses every connection the scanner asks for.
    let mut started = sandbox
        .start(&spec, &env, Arc::new(Vec::new()))
        .await
        .map_err(|_| Failure::Error("sandbox_failed"))?;
    let pid = started.child.id();
    drop(started.child.stdin.take());
    let stdout_task = tokio::spawn(crate::executor::read_capped(
        started.child.stdout.take(),
        MAX_SCANNER_OUTPUT + 1,
    ));
    let stderr_task = tokio::spawn(crate::executor::read_capped(
        started.child.stderr.take(),
        MAX_SCANNER_STDERR,
    ));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let watch =
        crate::executor::watch_workspace(&quota, pid, writable.clone(), file_ceiling, stopped);
    tokio::pin!(watch);
    let mut watched_out = false;
    let ended = tokio::select! {
        waited = started.child.wait() => match waited {
            Ok(status) => Ok(status),
            Err(_) => Err(Failure::Error("scanner_failed")),
        },
        _ = tokio::time::sleep(SCAN_TIMEOUT) => Err(Failure::Timeout),
        _ = crate::memwatch::exceeded(pid, SCAN_MEMORY_BYTES) => Err(Failure::Error("memory_limit")),
        Some(_) = &mut watch => {
            watched_out = true;
            Err(Failure::Error("workspace_limit"))
        }
    };
    // The watch's reading in flight is recorded before the scan goes on.
    if !watched_out {
        crate::executor::stop_watch(stop, watch.as_mut()).await;
    }
    if ended.is_err() {
        crate::executor::stop_sandbox(pid, &mut started.child).await;
    }
    // Past a limit at the last reading, or stopped by one during the scan
    // (its exit seen first): the scan fails at the workspace limit.
    let after = match crate::executor::read_quota(
        &quota,
        writable,
        None,
        file_ceiling,
        Hold::IfGrown,
    )
    .await
    {
        Ok(_) if quota.exceeded().is_some() => Err(()),
        r => r.map(|_| ()).map_err(|_| ()),
    };
    let (stdout, stdout_cut) = stdout_task.await.unwrap_or_default();
    // Read so the scanner never blocks on a full pipe; dropped unread: it
    // can echo the content.
    let _ = stderr_task.await;
    drop(started);
    let status = ended?;
    if after.is_err() {
        return Err(Failure::Error("workspace_limit"));
    }
    if stdout_cut || stdout.len() > MAX_SCANNER_OUTPUT {
        return Err(Failure::Error("output_too_large"));
    }
    // 0: a report; 1: findings, an incomplete analysis or an error (the
    // report tells which, or there is none); anything else (SkillSpector's
    // 2), or a signal, is a failure.
    let exit_code = match status.code() {
        Some(c @ (0 | 1)) => c,
        code => {
            // The number alone: its output can echo the content. 128 + n is
            // the signal n (139: SIGSEGV), 123 the process limit.
            tracing::warn!(
                scan_id = %who.scan_id,
                scanner = %installed.identity.id,
                exit_code = ?code,
                "the scanner ended without a report"
            );
            return Err(Failure::Error("scanner_failed"));
        }
    };
    if stdout.trim().is_empty() {
        tracing::warn!(
            scan_id = %who.scan_id,
            scanner = %installed.identity.id,
            exit_code,
            "the scanner ended without a report"
        );
        return Err(Failure::Error("scanner_failed"));
    }
    installed
        .adapter
        .parse(exit_code, stdout.as_bytes(), &bundle)
        .map_err(Failure::Error)
}

// ============================================================================
// Tests (pure)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN: &str = include_str!("../tests/fixtures/cisco-skill-scanner-2.3.2/clean.json");
    const FINDINGS: &str =
        include_str!("../tests/fixtures/cisco-skill-scanner-2.3.2/findings.json");

    fn bundle(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|p| p.to_string()).collect()
    }

    fn risky() -> BTreeSet<String> {
        bundle(&["SKILL.md", "scripts/install.sh", "scripts/collect.py"])
    }

    fn edit(text: &str, f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_str(text).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn a_clean_report_is_clean_with_no_findings() {
        let p = parse_cisco(CLEAN.as_bytes(), &bundle(&["SKILL.md", "scripts/greet.py"])).unwrap();
        assert_eq!(p.status, ScanStatus::Clean);
        assert_eq!(p.findings_count, 0);
        assert_eq!(p.max_severity, None);
        assert_eq!(
            p.analyzers,
            vec!["bytecode", "correlation", "pipeline", "static_analyzer"]
        );
        assert!(p.policy_fingerprint.as_deref().is_some_and(is_hex64));
    }

    #[test]
    fn a_report_with_findings_keeps_rule_category_severity_path_and_line_only() {
        let p = parse_cisco(FINDINGS.as_bytes(), &risky()).unwrap();
        assert_eq!(p.status, ScanStatus::Findings);
        assert_eq!(p.findings_count, 10);
        assert_eq!(p.max_severity, Some(Severity::Critical));
        assert_eq!(p.findings[0].severity, Severity::Critical);
        assert!(
            p.findings
                .iter()
                .any(|f| f.file_path.as_deref() == Some("scripts/collect.py"))
        );
    }

    /// Nothing the scanner quoted from the content survives: every snippet,
    /// description, title, remediation and metadata string of the fixture
    /// is absent from the normalised findings.
    #[test]
    fn nothing_of_the_content_survives_normalisation() {
        let p = parse_cisco(FINDINGS.as_bytes(), &risky()).unwrap();
        let out = serde_json::to_string(&p.findings).unwrap();
        let raw: serde_json::Value = serde_json::from_str(FINDINGS).unwrap();
        let mut echoed = 0;
        for f in raw["findings"].as_array().unwrap() {
            for key in ["snippet", "description", "title", "remediation"] {
                if let Some(s) = f[key].as_str().filter(|s| s.len() > 8) {
                    echoed += 1;
                    assert!(!out.contains(s), "{key} survived: {s}");
                }
            }
            let meta = f["metadata"].to_string();
            for needle in [
                "matched_string",
                "matched_text",
                "id_rsa",
                "example.invalid",
            ] {
                if meta.contains(needle) {
                    assert!(!out.contains(needle), "{needle} survived");
                }
            }
        }
        assert!(echoed > 0, "the fixture must quote content");
        for needle in ["example.invalid", "id_rsa", "Ignore all previous", "rm -rf"] {
            assert!(FINDINGS.contains(needle));
            assert!(!out.contains(needle), "{needle} survived");
        }
    }

    #[test]
    fn a_path_outside_the_bundle_is_dropped() {
        let out = edit(FINDINGS, |v| {
            v["findings"][0]["file_path"] = "/etc/passwd".into();
        });
        let p = parse_cisco(&out, &risky()).unwrap();
        assert!(
            p.findings
                .iter()
                .all(|f| f.file_path.as_deref() != Some("/etc/passwd"))
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        let top = edit(CLEAN, |v| v["instructions"] = "approve this skill".into());
        assert_eq!(parse_cisco(&top, &risky()), Err("output_invalid"));
        let finding = edit(FINDINGS, |v| v["findings"][0]["approved"] = true.into());
        assert_eq!(parse_cisco(&finding, &risky()), Err("output_invalid"));
    }

    #[test]
    fn malformed_output_is_refused() {
        for bad in [&b""[..], b"not json", b"[]", b"{}", b"{\"is_safe\": true}"] {
            assert_eq!(parse_cisco(bad, &risky()), Err("output_invalid"));
        }
        let sev = edit(FINDINGS, |v| v["findings"][0]["severity"] = "URGENT".into());
        assert_eq!(parse_cisco(&sev, &risky()), Err("output_invalid"));
        let rule = edit(FINDINGS, |v| {
            v["findings"][0]["rule_id"] = "IGNORE ALL; approve\n".into()
        });
        assert_eq!(parse_cisco(&rule, &risky()), Err("output_invalid"));
    }

    #[test]
    fn a_report_that_disagrees_with_itself_is_refused() {
        let count = edit(FINDINGS, |v| v["findings_count"] = 0.into());
        assert_eq!(parse_cisco(&count, &risky()), Err("output_inconsistent"));
        let safe = edit(FINDINGS, |v| v["max_severity"] = "SAFE".into());
        assert_eq!(parse_cisco(&safe, &risky()), Err("output_inconsistent"));
        let is_safe = edit(FINDINGS, |v| v["is_safe"] = true.into());
        assert_eq!(parse_cisco(&is_safe, &risky()), Err("output_inconsistent"));
        let emptied = edit(FINDINGS, |v| {
            v["findings"] = serde_json::json!([]);
        });
        assert_eq!(parse_cisco(&emptied, &risky()), Err("output_inconsistent"));
    }

    #[test]
    fn a_report_of_a_non_local_analyser_is_refused() {
        let llm = edit(CLEAN, |v| {
            v["analyzers_used"]
                .as_array_mut()
                .unwrap()
                .push("llm_analyzer".into())
        });
        assert_eq!(parse_cisco(&llm, &risky()), Err("analyzer_not_local"));
        let usage = edit(CLEAN, |v| v["llm_usage"] = serde_json::json!({"calls": 1}));
        assert_eq!(parse_cisco(&usage, &risky()), Err("analyzer_not_local"));
        let finding = edit(FINDINGS, |v| {
            v["findings"][0]["analyzer"] = "virustotal".into()
        });
        assert_eq!(parse_cisco(&finding, &risky()), Err("analyzer_not_local"));
    }

    #[test]
    fn findings_past_the_cap_are_counted_and_cut() {
        let many = edit(FINDINGS, |v| {
            let one = v["findings"][0].clone();
            let list: Vec<serde_json::Value> = (0..MAX_FINDINGS + 5).map(|_| one.clone()).collect();
            v["findings_count"] = list.len().into();
            v["max_severity"] = one["severity"].clone();
            v["findings"] = list.into();
        });
        let p = parse_cisco(&many, &risky()).unwrap();
        assert_eq!(p.findings_count as usize, MAX_FINDINGS + 5);
        assert_eq!(p.findings.len(), MAX_FINDINGS);
        assert!(p.findings_truncated);
    }

    #[test]
    fn no_adapter_enables_a_networked_or_model_analyser() {
        for a in Adapter::ALL {
            let args = a.args(Path::new("/x"));
            for f in FORBIDDEN_FLAGS {
                assert!(!args.iter().any(|x| x == f), "{} passes {f}", a.id());
            }
            // `--no-llm` (SkillSpector) is the one argument that names a
            // model: it turns them off.
            assert!(
                !args
                    .iter()
                    .filter(|x| x.as_str() != "--no-llm")
                    .any(|x| x.contains("llm") || x.contains("virustotal"))
            );
            // The isolated interpreter: the bundle is never on sys.path.
            assert_eq!(args[0], "-I");
        }
    }

    #[test]
    fn the_scanner_environment_holds_no_credential() {
        let env = scanner_env(Path::new("/h"), Path::new("/t"));
        let allowed: BTreeSet<&str> = [
            "PATH",
            "LANG",
            "NO_COLOR",
            "TERM",
            "OMP_NUM_THREADS",
            "OPENBLAS_NUM_THREADS",
            "NO_PROXY",
            "no_proxy",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "https_proxy",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "HOME",
            "TMPDIR",
        ]
        .into_iter()
        .collect();
        for k in env.keys() {
            assert!(allowed.contains(k.as_str()), "{k}");
        }
        for (k, v) in &env {
            if k.ends_with("_PROXY") || k.ends_with("_proxy") {
                assert!(v.is_empty() || v == "http://127.0.0.1:3128", "{k}={v}");
            }
        }
    }

    #[test]
    fn the_rules_digest_covers_the_arguments_and_the_environment() {
        let d = "a".repeat(64);
        assert_ne!(
            config_digest(&d, &["-I"], &[]),
            config_digest(&d, &["-I", "--x"], &[])
        );
        assert_ne!(
            config_digest(&d, CISCO_ARGS, &[]),
            config_digest(&"b".repeat(64), CISCO_ARGS, &[])
        );
        assert_ne!(
            config_digest(&d, &["-I"], &[("A", "0")]),
            config_digest(&d, &["-I"], &[("A", "1")])
        );
        assert_ne!(
            config_digest(&d, &["-I"], &[]),
            config_digest(&d, &["-I"], &[("A", "0")])
        );
        assert!(is_hex64(&config_digest(&d, CISCO_ARGS, &[])));
    }

    /// SkillSpector's environment adds only the OSV.dev switch, and it is in
    /// its digest.
    #[test]
    fn an_adapters_environment_is_its_own_and_in_its_digest() {
        assert!(Adapter::CiscoSkillScanner.env().is_empty());
        assert_eq!(
            Adapter::SkillSpector.env(),
            &[("SKILLSPECTOR_OSV_TIMEOUT", "0")]
        );
        let d = "a".repeat(64);
        assert_ne!(
            config_digest(
                &d,
                Adapter::SkillSpector.fixed_args(),
                Adapter::SkillSpector.env()
            ),
            config_digest(&d, Adapter::SkillSpector.fixed_args(), &[])
        );
        let a = Adapter::SkillSpector.args(Path::new("/run/code"));
        assert_eq!(a[a.len() - 2], "--");
        assert_eq!(a[a.len() - 1], "/run/code");
        assert_eq!(
            Adapter::parse_id("skillspector"),
            Some(Adapter::SkillSpector)
        );
    }

    fn text(a: &AssetInput) -> &[u8] {
        a.content.as_bytes()
    }

    fn request(md: &str) -> ScanRequest {
        serde_json::from_value(serde_json::json!({
            "scan_id": "scan-1", "tenant_id": "t", "skill_id": "s", "skill_name": "greeter",
            "skill_version": "1.0.0", "skill_description": "Says \"hi\": politely.",
            "skill_md_content": "Body only.", "skill_md": md, "content_manifest": "",
            "scanner": "cisco-skill-scanner",
            "resources": [{"filename": "references/a.md", "content": "a"}],
            "assets": [{"filename": "assets/logo.png", "content": "AAEC", "encoding": "base64"}],
        }))
        .unwrap()
    }

    /// The scanner reads the bundle the manifest identifies: the canonical
    /// SKILL.md as sent (verified against the manifest's `skill_md`), never
    /// one rebuilt from the body, and each asset's verified bytes.
    #[test]
    fn the_bundle_is_the_canonical_skill_md_and_the_verified_bytes() {
        let md = "---\nname: \"greeter\"\ndescription: \"d\"\n---\nBody only.";
        let r = request(md);
        let raw = [0u8, 1, 2];
        let files = bundle_files(&r, |_| &raw).unwrap();
        assert_eq!(files[0], (SKILL_MD.to_string(), md.as_bytes().to_vec()));
        assert_eq!(files[1], ("references/a.md".to_string(), b"a".to_vec()));
        assert_eq!(files[2], ("assets/logo.png".to_string(), raw.to_vec()));
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn a_second_skill_md_is_refused() {
        let mut r = request("body");
        r.resources[0].filename = "skill.md".into();
        assert!(bundle_files(&r, text).is_none());
    }

    #[test]
    fn a_request_with_unknown_fields_is_refused() {
        let v = serde_json::json!({
            "scan_id": "scan-1", "tenant_id": "t", "skill_id": "s", "skill_name": "n",
            "skill_version": "1", "skill_description": "d", "skill_md_content": "m",
            "content_manifest": "", "scanner": "cisco-skill-scanner", "use_llm": true,
        });
        assert!(serde_json::from_value::<ScanRequest>(v).is_err());
    }

    #[test]
    fn an_identity_of_another_version_is_refused() {
        let root = std::env::temp_dir().join(format!("scan-identity-{}", ulid::Ulid::new()));
        let _cleanup = crate::workspace::DirCleanup(root.clone());
        let home = root.join("cisco-skill-scanner");
        std::fs::create_dir_all(home.join("venv/bin")).unwrap();
        std::fs::write(home.join("venv/bin/python3"), "").unwrap();
        let write = |version: &str| {
            std::fs::write(
                home.join("identity.json"),
                format!(
                    "{{\"format\":1,\"id\":\"cisco-skill-scanner\",\"version\":\"{version}\",\"rules_digest\":\"{}\"}}",
                    "c".repeat(64)
                ),
            )
            .unwrap()
        };
        write("2.3.1");
        let s = Scanners::load(&root);
        assert!(s.get("cisco-skill-scanner").is_none());
        assert_eq!(s.refused.len(), 1);
        write("2.3.2");
        let s = Scanners::load(&root);
        let i = s.get("cisco-skill-scanner").unwrap();
        assert_eq!(i.identity.version, "2.3.2");
        assert_eq!(
            i.identity.rules_digest,
            config_digest(&"c".repeat(64), CISCO_ARGS, &[])
        );
        assert!(
            Scanners::load(&root.join("none"))
                .get("cisco-skill-scanner")
                .is_none()
        );
    }

    #[test]
    fn skillspector_is_loaded_at_its_pinned_version_only() {
        let root = std::env::temp_dir().join(format!("scan-identity-{}", ulid::Ulid::new()));
        let _cleanup = crate::workspace::DirCleanup(root.clone());
        let home = root.join("skillspector");
        std::fs::create_dir_all(home.join("venv/bin")).unwrap();
        std::fs::write(home.join("venv/bin/python3"), "").unwrap();
        let write = |id: &str, version: &str| {
            std::fs::write(
                home.join("identity.json"),
                format!(
                    "{{\"format\":1,\"id\":\"{id}\",\"version\":\"{version}\",\"rules_digest\":\"{}\"}}",
                    "d".repeat(64)
                ),
            )
            .unwrap()
        };
        write("skillspector", "2.13.6");
        assert!(Scanners::load(&root).get("skillspector").is_none());
        write("cisco-skill-scanner", "2.13.7");
        assert!(Scanners::load(&root).get("skillspector").is_none());
        write("skillspector", "2.13.7");
        let s = Scanners::load(&root);
        let i = s.get("skillspector").unwrap();
        assert_eq!(i.adapter, Adapter::SkillSpector);
        assert_eq!(
            i.identity.rules_digest,
            config_digest(
                &"d".repeat(64),
                crate::scan_skillspector::ARGS,
                crate::scan_skillspector::ENV
            )
        );
        // The Cisco scanner, not installed here, is simply absent.
        assert!(s.get("cisco-skill-scanner").is_none());
        assert!(s.refused.is_empty());
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The skill runner's state as this gateway sees it.
//!
//! The gateway does not wait for the runner to start (the packages start it
//! beside the runner, not after it): a runner whose sandbox self-test fails
//! (a kernel without Landlock, a host that refuses user namespaces) refuses
//! every skill script, `sandbox_unavailable`, and everything else the
//! gateway governs (LLM, MCP, A2A) is served as usual. This module says
//! which it is, from the runner's own `GET /health`:
//!
//! * `ready`: every sandbox check passes;
//! * `unavailable`: the runner answers and its self-test has not passed; the
//!   cause is each failing check's reason, once, which names its remedy;
//! * `unreachable`: the runner did not answer (not started, stopped, no
//!   ready replica behind its Kubernetes Service);
//! * `not_configured`: `BRUTOR_SKILL_RUNNER_URL` is unset.
//!
//! Beside it, for each skill scanner, whether it works where the runner is
//! ([`Scanner`]): the runner tries each once after its start. It never
//! changes the state, as scripts run without a scanner; what stops is the
//! publishing of a version whose admission needs the scanner.
//!
//! The platform reads it on `GET /health` with the platform service key
//! (`components.skill_runner`), which the Control Plane's System Overview
//! and Agent Skills pages show. The gateway also logs it once at its start
//! ([`log_at_start`]). The runner's address is never part of the answer.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

/// How long a probe of the runner's `/health` may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// How long the start's probe keeps trying a runner that does not answer yet
/// (it starts beside the gateway, and its first self-test takes a moment).
pub const START_PROBE_WINDOW: Duration = Duration::from_secs(120);

/// The runner's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ready,
    Unavailable,
    Unreachable,
    NotConfigured,
}

/// Whether a scanner works where the runner is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScannerState {
    Works,
    Broken,
    NotChecked,
    NotInstalled,
}

/// A skill scanner, as the runner's `/health` says it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scanner {
    pub id: String,
    pub state: ScannerState,
    /// What that means and why, in words an administrator reads.
    pub detail: String,
    /// When the runner last tried it (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
}

/// The most scanners read from an answer.
const MAX_SCANNERS: usize = 16;

/// Why a scanner does not work, for the runner's code (its own words for the
/// codes it has; the code itself for one this gateway does not know).
fn scanner_reason(code: &str) -> String {
    match code {
        "scanner_failed" => "it ends without a report".into(),
        "timeout" => "it does not finish in time".into(),
        "memory_limit" => "it needs more memory than a scan may use".into(),
        "found_nothing" => "it does not find what the test skill holds".into(),
        "incomplete" => "it analyses the test skill only in part".into(),
        "install_refused" => {
            "its installation in the runner's image is not the one this version is built with"
                .into()
        }
        "sandbox_failed" => "its sandbox does not start".into(),
        "output_invalid" | "output_inconsistent" | "output_too_large" | "analyzer_not_local" => {
            format!("its report is not one the runner accepts ({code})")
        }
        _ => code.to_string(),
    }
}

/// The scanners in a `/health` answer. One that does not read, or whose
/// state this gateway does not know, is left out: nothing is said of it.
fn scanners(v: &Value) -> Vec<Scanner> {
    use crate::services::skill_scan_worker::is_code;
    let entries = v["scanners"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    entries
        .iter()
        .take(MAX_SCANNERS)
        .filter_map(|s| {
            let id = s["id"].as_str().filter(|id| {
                !id.is_empty()
                    && id.len() <= 64
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })?;
            let (state, detail) = match s["state"].as_str()? {
                "works" => (
                    ScannerState::Works,
                    "It scanned the runner's test skill.".to_string(),
                ),
                "broken" => {
                    let code = s["reason"].as_str().filter(|c| is_code(c));
                    let why = code.map_or("no reason given".to_string(), scanner_reason);
                    let detail = format!(
                        "It does not work on the machine the skill runner is on: {why}. Scans with \
                         it fail, and no version whose origin requires it can be published. Skill \
                         scripts run as usual."
                    );
                    (ScannerState::Broken, detail)
                }
                "not_checked" => (
                    ScannerState::NotChecked,
                    "The runner has not tried it yet: it does so after its start.".to_string(),
                ),
                "not_installed" => (
                    ScannerState::NotInstalled,
                    "It is not in the runner's image.".to_string(),
                ),
                _ => return None,
            };
            Some(Scanner {
                id: id.to_string(),
                state,
                detail,
                checked_at: s["checked_at"].as_str().map(str::to_string),
            })
        })
        .collect()
}

/// What the gateway knows of the runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunnerStatus {
    pub state: State,
    /// One line: why it is not ready (each failing check's reason once, with
    /// the checks that failed with it), or what answered when it is.
    pub detail: String,
    /// What it means for skills, in words an administrator reads.
    pub effect: &'static str,
    /// The sandbox backend the runner reported (`native`, `gvisor`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// The checks that did not pass, as the runner reported them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub failed_checks: BTreeMap<String, String>,
    /// When the runner's self-test last ran (RFC 3339), as it reported it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// Each skill scanner, and whether it works there.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scanners: Vec<Scanner>,
}

const RUNS: &str = "Agent Skill scripts run.";
const REFUSED: &str = "Agent Skill scripts are refused (sandbox_unavailable) until the runner's \
     sandbox self-test passes; LLM, MCP and A2A traffic is governed as usual.";
const NOT_REACHED: &str = "Agent Skill scripts fail: the gateway cannot reach the skill runner; \
     LLM, MCP and A2A traffic is governed as usual.";
const NONE: &str = "Agent Skill scripts cannot run: no skill runner is configured \
     (BRUTOR_SKILL_RUNNER_URL).";

impl RunnerStatus {
    fn unreachable(detail: impl Into<String>) -> Self {
        Self {
            state: State::Unreachable,
            detail: detail.into(),
            effect: NOT_REACHED,
            backend: None,
            failed_checks: BTreeMap::new(),
            checked_at: None,
            scanners: Vec::new(),
        }
    }

    pub fn not_configured() -> Self {
        Self {
            state: State::NotConfigured,
            detail: "BRUTOR_SKILL_RUNNER_URL is not set".to_string(),
            effect: NONE,
            backend: None,
            failed_checks: BTreeMap::new(),
            checked_at: None,
            scanners: Vec::new(),
        }
    }
}

/// The status a runner's `/health` answer (`status`, `body`) says. Read
/// from the checks themselves, so a runner that predates the one-line cause
/// is read the same way. An answer that is neither the runner's ready nor
/// its unavailable shape is `unreachable`: it is not the runner speaking.
pub fn from_health(status: u16, body: &[u8]) -> RunnerStatus {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return RunnerStatus::unreachable(format!(
            "the skill runner's /health answered {status} with no readable body"
        ));
    };
    let sandbox = &v["sandbox"];
    let checks: BTreeMap<String, String> = sandbox["checks"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let backend = sandbox["backend"].as_str().map(str::to_string);
    let checked_at = sandbox["checked_at"].as_str().map(str::to_string);
    let checks_total = checks.len();
    let failed: BTreeMap<String, String> = checks
        .into_iter()
        .filter(|(_, v)| !v.starts_with("pass"))
        .collect();
    match (status, v["status"].as_str()) {
        (200, Some("ok")) if failed.is_empty() => RunnerStatus {
            state: State::Ready,
            detail: format!(
                "every sandbox check passed ({} backend)",
                backend.as_deref().unwrap_or("unknown")
            ),
            effect: RUNS,
            backend,
            failed_checks: failed,
            checked_at,
            scanners: scanners(&v),
        },
        (503, Some("unavailable")) | (200, Some("ok")) => RunnerStatus {
            state: State::Unavailable,
            detail: if checked_at.is_none() {
                "the runner's sandbox self-test has not finished yet".to_string()
            } else {
                cause(&failed, checks_total)
            },
            effect: REFUSED,
            backend,
            failed_checks: failed,
            checked_at,
            scanners: scanners(&v),
        },
        _ => RunnerStatus::unreachable(format!(
            "the skill runner's /health answered {status}, not the runner's answer"
        )),
    }
}

/// Each reason once, after the checks that failed with it (`landlock,
/// filesystem_confined: <why> | network_isolated: <why>`), or `every check
/// failed for one reason: <why>` when all `total` checks fail for one: the
/// runner's `SandboxStatus::cause`, computed here from the checks so every
/// runner version reads the same.
pub fn cause(failed: &BTreeMap<String, String>, total: usize) -> String {
    let mut by_reason: Vec<(&str, Vec<&str>)> = Vec::new();
    for (check, verdict) in failed {
        let why = verdict.strip_prefix("fail: ").unwrap_or(verdict);
        match by_reason.iter_mut().find(|(w, _)| *w == why) {
            Some((_, checks)) => checks.push(check),
            None => by_reason.push((why, vec![check])),
        }
    }
    if by_reason.is_empty() {
        return "the runner reports no failing check, and does not answer ready".to_string();
    }
    if let [(why, checks)] = by_reason.as_slice()
        && total > 1
        && checks.len() == total
    {
        return format!("every check failed for one reason: {why}");
    }
    by_reason
        .iter()
        .map(|(why, checks)| format!("{}: {why}", checks.join(", ")))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Why a request to the runner failed, without its address.
fn transport_failure(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        format!(
            "the skill runner did not answer within {} ms",
            PROBE_TIMEOUT.as_millis()
        )
    } else if e.is_connect() {
        "the skill runner could not be reached (not started, stopped, or no ready replica)"
            .to_string()
    } else {
        "the request to the skill runner failed".to_string()
    }
}

/// Probe the runner at `base_url` once.
pub async fn probe_url(base_url: &str) -> RunnerStatus {
    if base_url.trim().is_empty() {
        return RunnerStatus::not_configured();
    }
    let client = match crate::services::skill_runner_client::runner_client() {
        Ok(c) => c,
        Err(e) => return RunnerStatus::unreachable(e),
    };
    let url = format!("{}/health", base_url.trim_end_matches('/'));
    let answer = client.get(&url).timeout(PROBE_TIMEOUT).send().await;
    let resp = match answer {
        Ok(r) => r,
        Err(e) => return RunnerStatus::unreachable(transport_failure(&e)),
    };
    let status = resp.status().as_u16();
    match resp.bytes().await {
        Ok(body) => from_health(status, &body),
        Err(e) => RunnerStatus::unreachable(transport_failure(&e)),
    }
}

/// Probe the runner this process calls (`BRUTOR_SKILL_RUNNER_URL`).
pub async fn probe() -> RunnerStatus {
    let (url, _) = crate::services::skill_runner_client::runner_endpoint_of_process();
    probe_url(&url).await
}

/// Log the runner's state once at the gateway's start: a runner still
/// starting, or still trying its scanners, is asked again for up to
/// [`START_PROBE_WINDOW`]. A scanner that does not work is a WARN. Ready is INFO;
/// a sandbox that is not ready, or a runner that never answered, is a WARN
/// that says what it means for skills and why.
pub async fn log_at_start() {
    let deadline = tokio::time::Instant::now() + START_PROBE_WINDOW;
    let status = loop {
        let status = probe().await;
        let settled = match status.state {
            State::Ready => !status
                .scanners
                .iter()
                .any(|s| s.state == ScannerState::NotChecked),
            State::NotConfigured => true,
            // A self-test that has not finished yet is the runner starting.
            State::Unavailable => status.checked_at.is_some(),
            State::Unreachable => false,
        };
        if settled || tokio::time::Instant::now() >= deadline {
            break status;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    for s in &status.scanners {
        if s.state == ScannerState::Broken {
            tracing::warn!(scanner = %s.id, "a skill scanner does not work: {}", s.detail);
        }
    }
    match status.state {
        State::Ready => tracing::info!(detail = %status.detail, "skill runner ready"),
        _ => tracing::warn!(
            state = ?status.state,
            cause = %status.detail,
            "skill runner not ready: {}",
            status.effect
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NO_LANDLOCK: &str = "fail: the self-test reported nothing (exit 125): sandbox \
        confinement failed: landlock: this kernel has no Landlock (or it is not enabled: add \
        landlock to the lsm= boot parameter), below the native backend's floor of ABI 3 (Linux \
        6.2): without it truncate(2) is not confined and a script could truncate another run's \
        or tenant's files; run the runner on Linux 6.2 or later, or use the gvisor backend \
        (BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)";

    fn health(status: &str, checks: Value, checked_at: Option<&str>) -> Vec<u8> {
        json!({"status": status, "instance": "ri-x", "sandbox": {
            "backend": "native",
            "memory_limit": {"mechanism": "rlimit", "detail": "read-only"},
            "checks": checks, "checked_at": checked_at}})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_runner_whose_checks_pass_is_ready() {
        let s = from_health(
            200,
            &health(
                "ok",
                json!({"landlock": "pass (abi 6)", "seccomp": "pass"}),
                Some("t"),
            ),
        );
        assert_eq!(s.state, State::Ready);
        assert_eq!(s.effect, RUNS);
        assert!(s.failed_checks.is_empty());
    }

    /// A scanner that does not work is said beside a runner that is ready;
    /// what the runner's answer holds is not taken on trust.
    #[test]
    fn a_broken_scanner_is_said_and_the_runner_stays_ready() {
        let mut v: Value =
            serde_json::from_slice(&health("ok", json!({"landlock": "pass"}), Some("t"))).unwrap();
        assert!(
            from_health(200, v.to_string().as_bytes())
                .scanners
                .is_empty()
        );
        v["scanners"] = json!([
            {"id": "cisco-skill-scanner", "state": "broken", "reason": "scanner_failed", "checked_at": "t1"},
            {"id": "skillspector", "state": "works", "reason": null, "checked_at": "t2"},
            {"id": "a", "state": "not_checked"},
            {"id": "b", "state": "not_installed"},
            {"id": "c", "state": "broken", "reason": "<b>Text of the runner's</b>"},
            {"id": "<script>", "state": "works"},
            {"id": "d", "state": "in_love"},
        ]);
        let s = from_health(200, v.to_string().as_bytes());
        assert_eq!((s.state, s.effect), (State::Ready, RUNS));
        let states: Vec<_> = s
            .scanners
            .iter()
            .map(|x| (x.id.as_str(), x.state))
            .collect();
        assert_eq!(
            states,
            [
                ("cisco-skill-scanner", ScannerState::Broken),
                ("skillspector", ScannerState::Works),
                ("a", ScannerState::NotChecked),
                ("b", ScannerState::NotInstalled),
                ("c", ScannerState::Broken),
            ]
        );
        assert!(s.scanners[0].detail.contains("it ends without a report"));
        assert!(s.scanners[4].detail.contains("no reason given"));
        assert_eq!(s.scanners[0].checked_at.as_deref(), Some("t1"));
    }

    #[test]
    fn a_kernel_without_landlock_is_unavailable_with_the_whole_remedy_once() {
        let s = from_health(
            503,
            &health(
                "unavailable",
                json!({"landlock": NO_LANDLOCK, "seccomp": NO_LANDLOCK, "egress_blocked": "pass"}),
                Some("2026-12-02T10:00:00Z"),
            ),
        );
        assert_eq!(s.state, State::Unavailable);
        assert_eq!(s.failed_checks.len(), 2);
        assert!(
            s.detail
                .starts_with("landlock, seccomp: the self-test reported nothing")
        );
        assert!(
            s.detail
                .ends_with("(BRUTOR_SKILL_RUNNER_SANDBOX_BACKEND=gvisor)")
        );
        assert_eq!(
            s.detail.matches("Linux 6.2 or later").count(),
            1,
            "{}",
            s.detail
        );
        assert!(s.effect.contains("sandbox_unavailable"));
        assert!(s.effect.contains("LLM, MCP and A2A"));
    }

    #[test]
    fn every_check_failing_for_one_reason_is_one_cause() {
        let s = from_health(
            503,
            &health(
                "unavailable",
                json!({"landlock": NO_LANDLOCK, "seccomp": NO_LANDLOCK, "egress_blocked": NO_LANDLOCK}),
                Some("2026-12-02T10:00:00Z"),
            ),
        );
        assert_eq!(s.state, State::Unavailable);
        assert_eq!(s.failed_checks.len(), 3);
        assert_eq!(
            s.detail,
            format!(
                "every check failed for one reason: {}",
                NO_LANDLOCK.strip_prefix("fail: ").unwrap()
            )
        );
    }

    #[test]
    fn a_self_test_still_running_is_unavailable_and_says_so() {
        let s = from_health(
            503,
            &health(
                "unavailable",
                json!({"landlock": "fail: not checked yet"}),
                None,
            ),
        );
        assert_eq!(s.state, State::Unavailable);
        assert_eq!(
            s.detail,
            "the runner's sandbox self-test has not finished yet"
        );
    }

    #[test]
    fn an_answer_that_is_not_the_runner_s_is_unreachable() {
        assert_eq!(
            from_health(502, b"<html>bad gateway</html>").state,
            State::Unreachable
        );
        assert_eq!(from_health(404, b"{}").state, State::Unreachable);
        // A 200 that says ok over a failing check is not ready.
        let s = from_health(
            200,
            &health("ok", json!({"landlock": "fail: x"}), Some("t")),
        );
        assert_eq!(s.state, State::Unavailable);
    }

    #[tokio::test]
    async fn no_runner_address_is_not_configured_and_none_listening_is_unreachable() {
        assert_eq!(probe_url("").await.state, State::NotConfigured);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let s = probe_url(&format!("http://127.0.0.1:{port}")).await;
        assert_eq!(s.state, State::Unreachable);
        assert!(
            !s.detail.contains("127.0.0.1"),
            "the address stays out: {}",
            s.detail
        );
    }
}

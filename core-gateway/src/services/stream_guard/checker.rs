// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The output checks themselves, apart from any stream.
//!
//! An [`OutputChecker`] runs the output guardrails of one surface on model
//! output (a text segment, a tool call's input) and remembers what they did:
//! the first block, and whether a PII check redacted. A [`StreamGuard`]
//! drives one per stream (segmenting, holding tool calls, polling for an
//! abort); a complete answer is judged by one directly
//! ([`guard_answer_tool_inputs`](OutputChecker::guard_answer_tool_inputs)),
//! with no stream state, no run to watch and no outcome row of a stream.
//!
//! [`StreamGuard`]: super::StreamGuard

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use super::CheckResult;
use super::tool_calls::{ArgumentShape, TOOL_ARGUMENTS_CHECK, TOOL_ARGUMENTS_UNREDACTABLE};
use crate::models::db::GuardrailConfig;
use crate::services::guardrails::{self, CheckOutcome, GuardrailViolation};

/// The output guardrails of one surface, and what they did.
pub struct OutputChecker {
    pub(super) configs: Vec<GuardrailConfig>,
    http_client: reqwest::Client,
    /// The guardrail surface every check runs on: `chat_output` for a
    /// streamed or complete chat answer, `batch_output` for batch results
    /// ([`on_surface`](Self::on_surface)).
    pub(super) surface: &'static str,
    /// The first violation that blocked: the one that stopped the output.
    blocked: OnceLock<GuardrailViolation>,
    /// A PII check redacted something released, so the row is stamped
    /// `pii_detected` (GDPR / HIPAA tagging).
    pii_redacted: AtomicBool,
}

impl OutputChecker {
    /// The checks of `configs`, on `chat_output`.
    pub fn new(configs: Vec<GuardrailConfig>, http_client: reqwest::Client) -> Self {
        Self {
            configs,
            http_client,
            surface: crate::constants::guardrail_surface::CHAT_OUTPUT,
            blocked: OnceLock::new(),
            pii_redacted: AtomicBool::new(false),
        }
    }

    /// Run every check on `surface` instead of `chat_output` (batch results
    /// are judged on `batch_output`).
    pub fn on_surface(mut self, surface: &'static str) -> Self {
        self.surface = surface;
        self
    }

    /// Did a PII check redact something?
    pub fn redacted_pii(&self) -> bool {
        self.pii_redacted.load(Ordering::Relaxed)
    }

    /// The violation that blocked, once one has: a detector's, or the
    /// checker's own ([`TOOL_ARGUMENTS_CHECK`]).
    pub fn violation(&self) -> Option<&GuardrailViolation> {
        self.blocked.get()
    }

    pub(super) async fn check(&self, text: &str) -> CheckResult {
        if self.configs.is_empty() || text.is_empty() {
            return CheckResult::Text(text.to_string());
        }
        match guardrails::check_output(text, &self.configs, self.surface, &self.http_client).await {
            CheckOutcome::Block(v) => {
                let message = v.message.clone();
                // First block wins: it is the one that stopped the output.
                let _ = self.blocked.set(v);
                CheckResult::Block(message)
            }
            CheckOutcome::Redacted { content, warnings } => {
                if warnings
                    .iter()
                    .any(|w| crate::services::llm_preflight::check_is_pii(&w.check))
                {
                    self.pii_redacted.store(true, Ordering::Relaxed);
                }
                CheckResult::Text(content)
            }
            CheckOutcome::Pass | CheckOutcome::Warn { .. } => CheckResult::Text(text.to_string()),
        }
    }

    /// Check one tool call's complete arguments. `Ok` carries what may be
    /// released (the arguments, redacted where a redaction fired); `Err` the
    /// reason to refuse them.
    ///
    /// A JSON argument is checked whole first (a detector sees the call as the
    /// model wrote it). Only when that redacts is the document redacted leaf
    /// by leaf — keys, strings, and numbers, which become strings when
    /// redacted — and the result checked whole again: if it would still be
    /// redacted, the entity spans the JSON structure and no valid document
    /// can carry the redaction, so the call is refused rather than released.
    pub(crate) async fn guard_arguments(
        &self,
        raw: &str,
        shape: ArgumentShape,
    ) -> Result<String, String> {
        if self.configs.is_empty() || raw.is_empty() {
            return Ok(raw.to_string());
        }
        let whole = match self.check(raw).await {
            CheckResult::Block(reason) => return Err(reason),
            CheckResult::Text(t) => t,
        };
        if whole == raw || shape == ArgumentShape::Text {
            return Ok(whole);
        }
        let Ok(document) = serde_json::from_str::<Value>(raw) else {
            // Not JSON to begin with: there is no structure to keep.
            return Ok(whole);
        };
        let redacted = self.redact_json(document).await?;
        let serialized = redacted.to_string();
        match self.check(&serialized).await {
            CheckResult::Block(reason) => Err(reason),
            CheckResult::Text(t) if t == serialized => Ok(serialized),
            CheckResult::Text(_) => Err(self.refuse(TOOL_ARGUMENTS_UNREDACTABLE)),
        }
    }

    /// Redact every key, string and number of `value`, depth first.
    fn redact_json(&self, value: Value) -> futures::future::BoxFuture<'_, Result<Value, String>> {
        Box::pin(async move {
            Ok(match value {
                Value::String(s) => Value::String(self.redact_leaf(&s).await?),
                Value::Number(n) => {
                    let text = n.to_string();
                    let checked = self.redact_leaf(&text).await?;
                    if checked == text {
                        Value::Number(n)
                    } else {
                        Value::String(checked)
                    }
                }
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(self.redact_json(item).await?);
                    }
                    Value::Array(out)
                }
                Value::Object(map) => {
                    let mut out = Map::with_capacity(map.len());
                    for (key, item) in map {
                        let key = self.redact_leaf(&key).await?;
                        out.insert(key, self.redact_json(item).await?);
                    }
                    Value::Object(out)
                }
                other => other,
            })
        })
    }

    async fn redact_leaf(&self, text: &str) -> Result<String, String> {
        match self.check(text).await {
            CheckResult::Block(reason) => Err(reason),
            CheckResult::Text(t) => Ok(t),
        }
    }

    /// Refuse for a reason of the checker's own, recording it as the
    /// violation, attributed to the configuration that makes tool calls be
    /// held. Returns the reason.
    pub(crate) fn refuse(&self, reason: &str) -> String {
        let config = self
            .configs
            .iter()
            .find(|c| super::needs_sync(std::slice::from_ref(*c)))
            .or_else(|| self.configs.first());
        let _ = self.blocked.set(GuardrailViolation {
            config_id: config.map(|c| c.id.clone()).unwrap_or_default(),
            config_name: config.map(|c| c.name.clone()).unwrap_or_default(),
            check: TOOL_ARGUMENTS_CHECK.to_string(),
            action: "block".to_string(),
            message: reason.to_string(),
            surface: self.surface.to_string(),
        });
        reason.to_string()
    }
}

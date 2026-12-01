// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Audit events: every key operation produces one. An event never carries
//! key material, a plaintext or a ciphertext: key ids, states, backend names
//! and key references, counts and reasons.

use std::sync::Mutex;

use serde::Serialize;

/// A key operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum KeyEvent {
    /// A keyring was loaded and installed.
    KeyringLoaded {
        source: String,
        encrypting: String,
        kids: Vec<String>,
    },
    /// A keyring could not be loaded; the one installed before (if any)
    /// stays in use.
    KeyringLoadFailed { source: String, reason: String },
    /// A loaded keyring was not installed because it would have lost a key
    /// that may still protect data, or changed a key's material.
    KeyringChangeRefused { source: String, reason: String },
    /// A new version was created.
    VersionCreated {
        kid: String,
        state: String,
        backend: String,
        key_ref: String,
        activate_at: Option<i64>,
    },
    /// The encrypting version changed.
    VersionActivated { kid: String, previous: String },
    /// The asserted run and session ids are keyed by another version (the
    /// keying version `from` was retired, acknowledged as a split): every
    /// asserted run and session starts anew. Recorded by the retirement,
    /// and by every component that loads the change.
    AssertedIdsSplit { from: String, to: String },
    /// A version's state changed.
    StateChanged {
        kid: String,
        from: String,
        to: String,
    },
    /// A version's root was re-wrapped under another backend key.
    RootRewrapped {
        kid: String,
        from_backend: String,
        from_key_ref: String,
        to_backend: String,
        to_key_ref: String,
    },
    /// A backend call failed.
    BackendFailed {
        backend: String,
        key_ref: String,
        operation: String,
        reason: String,
    },
    /// A value was refused: unknown or retired key id, wrong purpose or
    /// context, altered bytes. Rate-limited by the caller.
    OpenRefused { kid: String, reason: String },
    /// One pass of re-encryption over a store.
    ReencryptionPass {
        store: String,
        scanned: u64,
        rewrapped: u64,
        conflicts: u64,
        failed: u64,
        remaining: u64,
    },
    /// A stored value could not be re-encrypted (it does not open); it is
    /// left as it is.
    ReencryptionValueFailed {
        store: String,
        id: String,
        reason: String,
    },
}

impl KeyEvent {
    /// The event's name.
    pub fn name(&self) -> &'static str {
        match self {
            KeyEvent::KeyringLoaded { .. } => "keyring_loaded",
            KeyEvent::KeyringLoadFailed { .. } => "keyring_load_failed",
            KeyEvent::KeyringChangeRefused { .. } => "keyring_change_refused",
            KeyEvent::VersionCreated { .. } => "version_created",
            KeyEvent::VersionActivated { .. } => "version_activated",
            KeyEvent::StateChanged { .. } => "state_changed",
            KeyEvent::AssertedIdsSplit { .. } => "asserted_ids_split",
            KeyEvent::RootRewrapped { .. } => "root_rewrapped",
            KeyEvent::BackendFailed { .. } => "backend_failed",
            KeyEvent::OpenRefused { .. } => "open_refused",
            KeyEvent::ReencryptionPass { .. } => "reencryption_pass",
            KeyEvent::ReencryptionValueFailed { .. } => "reencryption_value_failed",
        }
    }

    /// Whether the event reports a failure.
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            KeyEvent::KeyringLoadFailed { .. }
                | KeyEvent::KeyringChangeRefused { .. }
                | KeyEvent::BackendFailed { .. }
                | KeyEvent::OpenRefused { .. }
                | KeyEvent::ReencryptionValueFailed { .. }
        )
    }
}

/// Where key events go.
pub trait KeyAuditSink: Send + Sync {
    /// Record `event`. Must not block for long and must not fail the
    /// operation: a sink that cannot write reports that itself.
    fn record(&self, event: &KeyEvent);
}

/// Events as structured log lines on the `brutor::key_audit` target: one
/// JSON object per event, at `warn` for a failure and `info` otherwise.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSink;

impl KeyAuditSink for TracingSink {
    fn record(&self, event: &KeyEvent) {
        let json = serde_json::to_string(event)
            .unwrap_or_else(|_| format!("{{\"event\":\"{}\"}}", event.name()));
        if event.is_failure() {
            tracing::warn!(target: "brutor::key_audit", key_event = event.name(), detail = %json, "key operation");
        } else {
            tracing::info!(target: "brutor::key_audit", key_event = event.name(), detail = %json, "key operation");
        }
    }
}

/// Events kept in memory (tests).
#[derive(Debug, Default)]
pub struct MemorySink {
    events: Mutex<Vec<KeyEvent>>,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// The events so far.
    pub fn events(&self) -> Vec<KeyEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// The names of the events so far.
    pub fn names(&self) -> Vec<&'static str> {
        self.events().iter().map(KeyEvent::name).collect()
    }
}

impl KeyAuditSink for MemorySink {
    fn record(&self, event: &KeyEvent) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event.clone());
        }
    }
}

/// Sends each event to several sinks.
pub struct FanOut(pub Vec<std::sync::Arc<dyn KeyAuditSink>>);

impl KeyAuditSink for FanOut {
    fn record(&self, event: &KeyEvent) {
        for sink in &self.0 {
            sink.record(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialise_with_their_name() {
        let e = KeyEvent::VersionActivated {
            kid: "kr-b".into(),
            previous: "kr-a".into(),
        };
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["event"], "version_activated");
        assert_eq!(json["kid"], "kr-b");
        assert_eq!(e.name(), "version_activated");
        assert!(!e.is_failure());
    }
}

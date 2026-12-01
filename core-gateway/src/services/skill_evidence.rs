// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Typed, versioned evidence of a skill use (ASSURE-01).
//!
//! A row that names a skill (`proxy_logs.skill_id`) used to say only *which
//! row*: not the version, not the content the gateway served or ran, not how
//! it was delivered, and not whether the AI System's contract declared it.
//! The gateway now records those facts where it resolves the skill
//! (`skill_contract::admit`), on the request's evidence scope
//! (`evidence::request::record_skill`), and every row built afterwards in the
//! request carries them in `custom_metadata.skill` (covered by the row hash).
//! The evidence writer re-validates them and seals them as the record's
//! `context.skill` block, plus a `ai.brutor.skill-content` reference to the
//! content digest.
//!
//! ## The block, `ai.brutor/skill-evidence/v1`
//!
//! | member | meaning |
//! |---|---|
//! | `schema` | `ai.brutor/skill-evidence/v1`; a new member that changes the meaning of an old one is a new version |
//! | `skill_id` | the skill row the gateway resolved (one version of one skill) |
//! | `version` | that row's semantic version |
//! | `content_hash` | SHA-256 (hex) of the version's content manifest; absent for content with no identity yet (a draft) |
//! | `delivery_mode` | how the skill reached the agent ([`delivery`]): `remote_exec`, or `distribution` (standard distribution) |
//! | `event` | what happened to it ([`event`]) |
//! | `contract` | `{conformance, reason?}`: whether the AI System's active contract declares this version ([`conformance`]) |
//! | `activation_id` | the skill activation (BEH-01, `skill_activation`) the use was bound to: an opaque, server-issued id. Absent when the use presented no handle and none was bound by its target; a consumer must accept its absence |
//!
//! The block is optional on a record (a skill row written before the gateway
//! resolved the skill has none) and only ever carried when its `skill_id`
//! is the row's own: a fact about another skill in the same request never
//! lands on this row's record.

use serde_json::{Map, Value, json};

/// The version of the `context.skill` block.
pub const SCHEMA: &str = "ai.brutor/skill-evidence/v1";

/// The version of the row facts in `custom_metadata.skill`.
pub const ROW_VERSION: u64 = 1;

/// The row metadata key and the record context key.
pub const KEY: &str = "skill";

/// The reference type of the content digest on a record.
pub const CONTENT_REFERENCE: &str = "ai.brutor.skill-content";

/// How a skill reached the agent.
pub mod delivery {
    /// The gateway serves the skill's content over its own tools (load,
    /// read, render) and runs its scripts in the skill runner.
    pub const REMOTE_EXEC: &str = "remote_exec";
    /// Standard distribution: the version's files handed to the caller's
    /// host to run itself (the MCP Skills extension, the Portal's local
    /// install, `skill_distribution`). The gateway records the distribution;
    /// the execution is unobserved.
    pub const DISTRIBUTION: &str = "distribution";
    /// RESERVED: a host reported running the skill itself.
    pub const HOST_REPORTED: &str = "host_reported";
    /// RESERVED: found on a host by discovery, never served by the gateway.
    pub const DISCOVERED: &str = "discovered";
    pub const ALL: &[&str] = &[REMOTE_EXEC, DISTRIBUTION, HOST_REPORTED, DISCOVERED];
}

/// What happened to the skill.
pub mod event {
    /// Its content was handed to the caller: the SKILL.md and manifest a
    /// load returns, or a resource it reads.
    pub const RETRIEVAL: &str = "retrieval";
    /// One of its templates was rendered with the caller's variables.
    pub const RENDER: &str = "render";
    /// One of its scripts (or the skill as a whole) was executed.
    pub const EXECUTION: &str = "execution";
    /// The version's files (or its entry: its manifest and frontmatter)
    /// were distributed to a host: distributed, execution unobserved.
    pub const DISTRIBUTION: &str = "distribution";
    pub const ALL: &[&str] = &[RETRIEVAL, RENDER, EXECUTION, DISTRIBUTION];
}

/// Whether the AI System's active contract declares the version.
pub mod conformance {
    /// The contract declares this version and content hash.
    pub const DECLARED: &str = "declared";
    /// The contract does not (see [`reason`]).
    pub const UNDECLARED: &str = "undeclared";
    /// No contract governs the call: the caller's group is in no AI System,
    /// or the system has no active contract.
    pub const NOT_GOVERNED: &str = "not_governed";
    /// The version is revoked: refused whatever the contract declares.
    pub const REVOKED: &str = "revoked";
    pub const ALL: &[&str] = &[DECLARED, UNDECLARED, NOT_GOVERNED, REVOKED];

    /// Why a version is undeclared.
    pub mod reason {
        /// The contract declares no version of this skill.
        pub const SKILL: &str = "skill";
        /// The contract declares another version.
        pub const VERSION: &str = "version";
        /// The contract declares this version with other content, or the
        /// content has no identity (a draft).
        pub const CONTENT_HASH: &str = "content_hash";
        pub const ALL: &[&str] = &[SKILL, VERSION, CONTENT_HASH];
    }
}

/// Longest version string a record carries (the column is VARCHAR(50)).
const MAX_VERSION_LEN: usize = 64;

/// The facts about one skill use, as the gateway resolved them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillFacts {
    pub skill_id: String,
    pub version: String,
    pub content_hash: Option<String>,
    pub delivery_mode: &'static str,
    pub event: &'static str,
    pub conformance: &'static str,
    pub reason: Option<&'static str>,
    /// The activation the use was bound to (`skill_activation`), when it
    /// was bound to one.
    pub activation_id: Option<String>,
}

impl SkillFacts {
    /// The row form (`custom_metadata.skill`).
    pub fn to_row(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), json!(ROW_VERSION));
        m.insert("skill_id".into(), json!(self.skill_id));
        m.insert("version".into(), json!(self.version));
        if let Some(h) = &self.content_hash {
            m.insert("content_hash".into(), json!(h));
        }
        m.insert("delivery_mode".into(), json!(self.delivery_mode));
        m.insert("event".into(), json!(self.event));
        m.insert("conformance".into(), json!(self.conformance));
        if let Some(r) = self.reason {
            m.insert("reason".into(), json!(r));
        }
        if let Some(a) = &self.activation_id {
            m.insert("activation_id".into(), json!(a));
        }
        Value::Object(m)
    }

    /// Read the row form back, re-validated member by member. `None` for
    /// anything this version did not write: a record never carries a fact
    /// it cannot vouch for.
    pub fn from_row(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        if o.get("v").and_then(Value::as_u64) != Some(ROW_VERSION) {
            return None;
        }
        let s = |k: &str| o.get(k).and_then(Value::as_str);
        let skill_id = s("skill_id").filter(|x| !x.is_empty() && x.len() <= 255)?;
        let version = s("version").filter(|x| !x.is_empty() && x.len() <= MAX_VERSION_LEN)?;
        let content_hash = match o.get("content_hash") {
            None => None,
            Some(h) => Some(h.as_str().filter(|h| is_hex64(h))?.to_owned()),
        };
        let delivery_mode = vocab(s("delivery_mode")?, delivery::ALL)?;
        let event = vocab(s("event")?, event::ALL)?;
        let conformance = vocab(s("conformance")?, conformance::ALL)?;
        let reason = match o.get("reason") {
            None => None,
            Some(r) => Some(vocab(r.as_str()?, conformance::reason::ALL)?),
        };
        // An undeclared verdict states why; no other verdict has a reason.
        if (conformance == conformance::UNDECLARED) != reason.is_some() {
            return None;
        }
        let activation_id = match o.get("activation_id") {
            None => None,
            Some(a) => Some(a.as_str().filter(|a| is_activation_id(a))?.to_owned()),
        };
        Some(Self {
            skill_id: skill_id.to_owned(),
            version: version.to_owned(),
            content_hash,
            delivery_mode,
            event,
            conformance,
            reason,
            activation_id,
        })
    }

    /// The record form (`context.skill`).
    pub fn to_context(&self) -> Value {
        let mut contract = Map::new();
        contract.insert("conformance".into(), json!(self.conformance));
        if let Some(r) = self.reason {
            contract.insert("reason".into(), json!(r));
        }
        let mut m = Map::new();
        m.insert("schema".into(), json!(SCHEMA));
        m.insert("skill_id".into(), json!(self.skill_id));
        m.insert("version".into(), json!(self.version));
        if let Some(h) = &self.content_hash {
            m.insert("content_hash".into(), json!(h));
        }
        m.insert("delivery_mode".into(), json!(self.delivery_mode));
        m.insert("event".into(), json!(self.event));
        m.insert("contract".into(), Value::Object(contract));
        if let Some(a) = &self.activation_id {
            m.insert("activation_id".into(), json!(a));
        }
        Value::Object(m)
    }
}

/// The facts a row's metadata carries about the row's OWN skill. `None`
/// when the row names no skill, carries no facts, carries facts about
/// another skill, or carries facts this version cannot vouch for.
pub fn of_row(skill_id: Option<&str>, custom_metadata: Option<&Value>) -> Option<SkillFacts> {
    let own = skill_id?;
    let facts = SkillFacts::from_row(custom_metadata?.get(KEY)?)?;
    (facts.skill_id == own).then_some(facts)
}

fn vocab(s: &str, all: &[&'static str]) -> Option<&'static str> {
    all.iter().copied().find(|v| *v == s)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An activation id is opaque but bounded: printable ASCII without spaces,
/// at most 128 bytes. Never an identity.
fn is_activation_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> SkillFacts {
        SkillFacts {
            skill_id: "skill-01J".into(),
            version: "1.2.0".into(),
            content_hash: Some("ab".repeat(32)),
            delivery_mode: delivery::REMOTE_EXEC,
            event: event::EXECUTION,
            conformance: conformance::DECLARED,
            reason: None,
            activation_id: None,
        }
    }

    #[test]
    fn the_row_form_round_trips() {
        let f = facts();
        assert_eq!(SkillFacts::from_row(&f.to_row()), Some(f.clone()));
        let undeclared = SkillFacts {
            conformance: conformance::UNDECLARED,
            reason: Some(conformance::reason::VERSION),
            content_hash: None,
            ..f
        };
        assert_eq!(SkillFacts::from_row(&undeclared.to_row()), Some(undeclared));
    }

    #[test]
    fn anything_this_version_did_not_write_is_dropped() {
        let base = facts().to_row();
        let tamper = |k: &str, v: Value| {
            let mut x = base.clone();
            x[k] = v;
            x
        };
        for bad in [
            tamper("v", json!(2)),
            tamper("skill_id", json!("")),
            tamper("version", json!("x".repeat(65))),
            tamper("content_hash", json!("AB".repeat(32))),
            tamper("content_hash", json!("abc")),
            tamper("content_hash", Value::Null),
            tamper("delivery_mode", json!("local")),
            tamper("event", json!("load")),
            tamper("conformance", json!("approved")),
            // a reason without an undeclared verdict, and the reverse
            tamper("reason", json!("version")),
            tamper("conformance", json!("undeclared")),
            tamper("activation_id", json!("has space")),
            tamper("activation_id", json!(42)),
        ] {
            assert_eq!(SkillFacts::from_row(&bad), None, "accepted {bad}");
        }
    }

    #[test]
    fn a_row_carries_only_its_own_skills_facts() {
        let meta = json!({ KEY: facts().to_row() });
        assert!(of_row(Some("skill-01J"), Some(&meta)).is_some());
        assert_eq!(of_row(Some("skill-other"), Some(&meta)), None);
        assert_eq!(of_row(None, Some(&meta)), None);
        assert_eq!(of_row(Some("skill-01J"), Some(&json!({}))), None);
    }

    #[test]
    fn the_record_block_is_typed_and_versioned() {
        let c = SkillFacts {
            conformance: conformance::UNDECLARED,
            reason: Some(conformance::reason::CONTENT_HASH),
            ..facts()
        }
        .to_context();
        assert_eq!(c["schema"], SCHEMA);
        assert_eq!(c["skill_id"], "skill-01J");
        assert_eq!(c["version"], "1.2.0");
        assert_eq!(c["content_hash"], "ab".repeat(32));
        assert_eq!(c["delivery_mode"], "remote_exec");
        assert_eq!(c["event"], "execution");
        assert_eq!(
            c["contract"],
            json!({"conformance": "undeclared", "reason": "content_hash"})
        );
        // Reserved, and absent until activation handles exist.
        assert!(c.get("activation_id").is_none());
    }

    /// The vocabularies are part of the record format: pinned.
    #[test]
    fn the_vocabularies_are_pinned() {
        assert_eq!(
            delivery::ALL,
            ["remote_exec", "distribution", "host_reported", "discovered"]
        );
        assert_eq!(
            event::ALL,
            ["retrieval", "render", "execution", "distribution"]
        );
        assert_eq!(
            conformance::ALL,
            ["declared", "undeclared", "not_governed", "revoked"]
        );
        assert_eq!(
            conformance::reason::ALL,
            ["skill", "version", "content_hash"]
        );
        assert_eq!(SCHEMA, "ai.brutor/skill-evidence/v1");
        assert_eq!(CONTENT_REFERENCE, "ai.brutor.skill-content");
    }
}

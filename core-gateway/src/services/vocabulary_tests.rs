// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Tests of [`super`]: which submitted values are words of a closed
//! vocabulary, and through `json_body`, that only those come back.

use super::*;
use crate::services::json_body::{REDACTED, from_value};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    StrictMode,
    LooseMode,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
enum Tier {
    GoldTier,
    LeadTier,
}

/// A type's own check that quotes what it holds, beside closed fields.
#[derive(Debug)]
struct Quoted;
impl<'de> Deserialize<'de> for Quoted {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Err(serde::de::Error::custom(format!(
            "{s} refused; strict-mode gold-tier lead-tier loose-mode"
        )))
    }
}

/// A rule with a check of its own over what it holds (`try_from`): its
/// refusal is the rule's, at `rule`, and quotes the members under it.
#[derive(Deserialize, Debug)]
#[serde(try_from = "RawRule")]
struct Rule;

#[derive(Deserialize, Debug)]
struct RawRule {
    #[serde(rename = "mode")]
    _mode: Mode,
    #[serde(default, rename = "tiers")]
    _tiers: Vec<Tier>,
    #[serde(default)]
    note: Option<String>,
}

impl TryFrom<RawRule> for Rule {
    type Error = String;

    fn try_from(raw: RawRule) -> Result<Self, String> {
        Err(format!(
            "{} refused; strict-mode gold-tier lead-tier loose-mode",
            raw.note.as_deref().unwrap_or("none")
        ))
    }
}

/// A field whose own check quotes what it was sent.
#[derive(Deserialize, Debug)]
struct Checked {
    #[serde(rename = "mode")]
    _mode: Mode,
    #[serde(rename = "check")]
    _check: Quoted,
}

#[derive(Deserialize, Debug)]
struct Outer {
    #[serde(default, rename = "tier")]
    _tier: Option<Tier>,
    #[serde(rename = "rule")]
    _rule: Rule,
}

fn words(value: &serde_json::Value) -> Words {
    Words::of_json::<Outer>(value)
}

fn visible(value: &serde_json::Value, at: &[&str]) -> BTreeSet<String> {
    let at: Vec<Seg> = at.iter().map(|k| Seg::Key((*k).to_owned())).collect();
    words(value).visible_to(Some(&at))
}

#[test]
fn a_member_sent_in_its_closed_field_and_under_the_failing_one_is_visible() {
    let sent =
        json!({"rule": {"mode": "strict-mode", "tiers": ["gold-tier"], "note": "note-free-1"}});
    let shown = visible(&sent, &["rule"]);
    assert_eq!(
        shown,
        BTreeSet::from(["gold-tier".to_owned(), "strict-mode".to_owned()])
    );
    // Through `from_value`: the members stay, the free texts are cut.
    let text = from_value::<Outer>(&sent).unwrap_err();
    assert_eq!(
        text,
        format!("rule: {REDACTED} refused; strict-mode gold-tier lead-tier loose-mode")
    );
}

#[test]
fn a_member_of_a_field_outside_the_failing_one_is_cut() {
    let sent = json!({"tier": "lead-tier", "rule": {"mode": "loose-mode", "note": "note-free-2"}});
    // `rule` failed: `lead-tier` was sent at `tier`, not under it.
    let text = from_value::<Outer>(&sent).unwrap_err();
    assert!(!text.contains("lead-tier"), "{text}");
    assert!(text.contains("strict-mode gold-tier"), "{text}"); // never sent
    assert!(text.contains("loose-mode"), "{text}"); // under `rule`
    // A field's own check is the field's: a member beside it is cut.
    // Scoped at the whole body, both are members.
    assert!(visible(&sent, &[]).contains("lead-tier"));
    let checked = json!({"mode": "loose-mode", "check": "check-free-3"});
    let text = from_value::<Checked>(&checked).unwrap_err();
    assert!(
        !text.contains("loose-mode") && !text.contains("check-free-3"),
        "{text}"
    );
}

#[test]
fn a_near_miss_of_a_member_is_cut() {
    for near in [
        "Strict-mode",
        "STRICT-MODE",
        " strict-mode",
        "strict-mode ",
        "strict-mod",
        "strict-mode-x",
        "str\u{0456}ct-mode",
        "strict-mode\u{200b}",
    ] {
        let sent = json!({"rule": {"mode": near}});
        assert!(visible(&sent, &[]).is_empty(), "{near:?}");
        let text = from_value::<Outer>(&sent).unwrap_err();
        assert!(!text.contains(near), "{near:?} -> {text}");
        assert!(
            text.contains("unknown variant [redacted], expected `"),
            "{text}"
        );
    }
}

#[test]
fn a_member_sent_as_free_text_anywhere_is_cut_everywhere() {
    for sent in [
        json!({"rule": {"mode": "strict-mode", "note": "strict-mode"}}),
        json!({"rule": {"mode": "strict-mode", "note": "nf"}, "unknown": "strict-mode"}),
        json!({"tier": "strict-mode", "rule": {"mode": "strict-mode"}}),
    ] {
        assert!(!visible(&sent, &[]).contains("strict-mode"), "{sent}");
        let text = from_value::<Outer>(&sent).unwrap_err();
        assert!(!text.contains("strict-mode"), "{sent} -> {text}");
    }
}

#[test]
fn a_number_is_never_a_member() {
    #[derive(Deserialize, Debug)]
    struct Coded {
        #[serde(rename = "code")]
        _code: Code,
        #[serde(rename = "check")]
        _check: Quoted,
    }
    #[derive(Deserialize, Debug)]
    enum Code {
        #[serde(rename = "1234")]
        One,
    }
    let sent = json!({"code": 1234, "check": "c"});
    assert!(
        Words::of_json::<Coded>(&sent)
            .visible_to(Some(&[]))
            .is_empty()
    );
}

#[test]
fn a_value_serde_reads_through_a_buffer_is_free_text() {
    #[derive(Deserialize, Debug)]
    #[serde(tag = "type", rename_all = "kebab-case")]
    enum Tagged {
        Pin {
            #[serde(rename = "mode")]
            _mode: Mode,
            #[serde(rename = "check")]
            _check: Quoted,
        },
    }
    let sent = json!({"type": "pin", "mode": "strict-mode", "check": "c"});
    assert!(
        Words::of_json::<Tagged>(&sent)
            .visible_to(Some(&[]))
            .is_empty()
    );
    let text = from_value::<Tagged>(&sent).unwrap_err();
    assert!(
        !text.contains("strict-mode refused") && !text.contains("strict-mode gold"),
        "{text}"
    );

    #[derive(Deserialize, Debug)]
    struct Flat {
        #[serde(flatten, rename = "inner")]
        _inner: Rule,
    }
    let sent = json!({"mode": "strict-mode", "check": "c"});
    assert!(
        Words::of_json::<Flat>(&sent)
            .visible_to(Some(&[]))
            .is_empty()
    );
}

#[test]
fn a_member_after_the_refusal_is_still_read() {
    // serde stops at `check`; the recording reads `tier` without it.
    #[derive(Deserialize, Debug)]
    struct Late {
        #[serde(rename = "check")]
        _check: Quoted,
        #[serde(rename = "tier")]
        _tier: Tier,
    }
    let sent = json!({"check": "check-free-4", "tier": "gold-tier"});
    assert!(
        Words::of_json::<Late>(&sent)
            .visible_to(Some(&[]))
            .contains("gold-tier")
    );
    let text = from_value::<Late>(&sent).unwrap_err();
    // `tier` is not under `check`: there it is cut.
    assert_eq!(
        text,
        format!("check: {REDACTED} refused; strict-mode {REDACTED} lead-tier loose-mode")
    );
    // A list with a refused item is taken out whole; what follows is read.
    #[derive(Deserialize, Debug)]
    struct Listed {
        #[serde(rename = "items")]
        _items: Vec<Quoted>,
        #[serde(rename = "tiers")]
        _tiers: Vec<Tier>,
    }
    let sent = json!({"items": ["item-free-5"], "tiers": ["gold-tier"]});
    assert!(
        Words::of_json::<Listed>(&sent)
            .visible_to(Some(&[]))
            .contains("gold-tier")
    );
}

#[test]
fn an_unnamed_location_shows_nothing() {
    let sent = json!({"rule": {"mode": "strict-mode"}});
    assert!(words(&sent).visible_to(None).is_empty());
    assert!(words(&sent).visible_to(Some(&[Seg::Unknown])).is_empty());
}

#[test]
fn a_path_is_read_as_axum_reads_it() {
    #[derive(Deserialize, Debug)]
    struct Ids {
        #[serde(rename = "id")]
        _id: u32,
        #[serde(rename = "mode")]
        _mode: Mode,
    }
    let pairs = |p: &[(&str, &str)]| -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let by_name = path_words::<Ids>(&pairs(&[("id", "7"), ("mode", "loose-mode")]));
    assert!(by_name.is_visible_member(&[Seg::Key("mode".into())], "loose-mode"));
    assert!(!by_name.is_visible_member(&[Seg::Key("id".into())], "7"));
    let in_order = path_words::<(Mode, String)>(&pairs(&[("a", "strict-mode"), ("b", "x")]));
    assert!(in_order.is_visible_member(&[Seg::Key("a".into())], "strict-mode"));
    let single = path_words::<Mode>(&pairs(&[("k", "strict-mode")]));
    assert!(single.visible_to(Some(&[])).contains("strict-mode"));
    let near = path_words::<Mode>(&pairs(&[("k", "Strict-mode")]));
    assert!(near.visible_to(Some(&[])).is_empty());
}

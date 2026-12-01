// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Writing a guardrail's redaction back into the structured content it was
//! made for.
//!
//! A detector reads one text: the content's text slots (message parts, JSON
//! string leaves, content blocks) joined with `\n` ([`join`]). Its redaction
//! is that text rewritten, and [`split_back`] cuts it back into the slots,
//! the exact inverse of the join: each slot takes as many lines as it held,
//! so a slot spanning several lines stays one slot and an empty slot keeps
//! its place.
//!
//! A redaction that does not line up with the slots (the detector changed
//! the line structure, a span joined two slots) cannot be written back.
//! Every writer then writes nothing and says so, and its caller refuses or
//! withholds the content: the original is never passed on as if it had been
//! redacted. The writers are `#[must_use]`, so a caller that ignores the
//! answer does not build under `clippy -D warnings`.

/// The scanned text of a sequence of text slots: every slot, in order,
/// joined with `\n`. [`split_back`] is its inverse.
pub fn join<'a>(slots: impl IntoIterator<Item = &'a str>) -> String {
    slots.into_iter().collect::<Vec<_>>().join("\n")
}

/// The redacted text of each slot, the inverse of [`join`]. `None` when
/// there are no slots, or when the redacted text's lines do not line up
/// with them: the caller then writes nothing and refuses or withholds the
/// content.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn split_back<'s>(
    slots: impl IntoIterator<Item = &'s str>,
    redacted: &str,
    surface: &str,
) -> Option<Vec<String>> {
    let held: Vec<usize> = slots
        .into_iter()
        .map(|s| s.matches('\n').count() + 1)
        .collect();
    if held.is_empty() {
        tracing::warn!(
            target: "guardrails",
            surface,
            "Redaction has no text slot to be written into; the content is withheld",
        );
        return None;
    }
    let lines: Vec<&str> = redacted.split('\n').collect();
    let want: usize = held.iter().sum();
    if lines.len() != want {
        tracing::warn!(
            target: "guardrails",
            surface,
            "Redaction line-count mismatch (got {}, expected {}); the content is withheld",
            lines.len(),
            want,
        );
        return None;
    }
    let mut at = 0usize;
    Some(
        held.into_iter()
            .map(|n| {
                let slot = lines[at..at + n].join("\n");
                at += n;
                slot
            })
            .collect(),
    )
}

/// Write `redacted` back into `slots` ([`split_back`]). `false`, and
/// nothing written, when it cannot be.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn splice(slots: Vec<&mut String>, redacted: &str, surface: &str) -> bool {
    let Some(written) = split_back(slots.iter().map(|s| s.as_str()), redacted, surface) else {
        return false;
    };
    for (slot, text) in slots.into_iter().zip(written) {
        *slot = text;
    }
    true
}

/// The string inside `v`, when it is one: a text slot of a JSON body.
pub fn json_str_mut(v: &mut serde_json::Value) -> Option<&mut String> {
    match v {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    }
}

/// The refusal of a redaction that cannot be written back into the content
/// it was made for: a block by the config that redacted (from `warnings`,
/// the redacting checks), with check `redaction_unwritable`. The original
/// is never passed on in its place.
pub fn unwritable(
    warnings: &[super::GuardrailViolation],
    surface: &str,
) -> super::GuardrailViolation {
    let by = warnings
        .iter()
        .find(|w| w.action == "redact")
        .or(warnings.first());
    super::GuardrailViolation {
        config_id: by.map(|w| w.config_id.clone()).unwrap_or_default(),
        config_name: by.map(|w| w.config_name.clone()).unwrap_or_default(),
        check: UNWRITABLE_CHECK.to_string(),
        action: "block".to_string(),
        message:
            "the guardrail's redaction cannot be written back into the content, so it is refused"
                .to_string(),
        surface: surface.to_string(),
    }
}

/// The check a refused unwritable redaction is recorded under.
pub const UNWRITABLE_CHECK: &str = "redaction_unwritable";

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(slots: &[&str], edit: impl Fn(&str) -> String) -> Option<Vec<String>> {
        let mut owned: Vec<String> = slots.iter().map(|s| s.to_string()).collect();
        let redacted = edit(&join(owned.iter().map(String::as_str)));
        splice(owned.iter_mut().collect(), &redacted, "test").then_some(owned)
    }

    #[test]
    fn a_multi_line_slot_stays_one_slot() {
        let out = round_trip(&["a\nb 4242", "c"], |t| t.replace("4242", "[R]")).unwrap();
        assert_eq!(out, ["a\nb [R]", "c"]);
    }

    #[test]
    fn an_empty_slot_keeps_its_place() {
        let out = round_trip(&["", "x 4242", ""], |t| t.replace("4242", "[R]")).unwrap();
        assert_eq!(out, ["", "x [R]", ""]);
    }

    #[test]
    fn a_span_across_two_slots_writes_nothing() {
        let mut owned = vec!["12".to_string(), "34".to_string()];
        assert!(!splice(owned.iter_mut().collect(), "[R]", "test"));
        assert_eq!(owned, ["12", "34"]);
        assert!(!splice(owned.iter_mut().collect(), "1\n2\n34", "test"));
        assert_eq!(owned, ["12", "34"]);
    }

    #[test]
    fn no_slot_writes_nothing() {
        assert!(!splice(Vec::new(), "anything", "test"));
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The canonical view of a media call, and its writers
//!
//! Image generation, speech, transcription and video generation, as the
//! policy attachments read them and as a transform is written back.
//!
//! **Request**: one user message, the canonical chat view's shape with the
//! call's parameters beside the text:
//!
//! ```json
//! [{"role": "user", "content": "<the prompt>", "parameters": {"size": "1024x1024", "n": 1}}]
//! ```
//!
//! `content` is the call's prompt (the image or video prompt, the text to
//! speak, a transcription's steering prompt: `""` when it has none);
//! `parameters` holds each parameter the route exposes that the request
//! sets ([`MediaShape::parameters`]). A transform is written back into the
//! request: `content` into the prompt, `parameters` (when the value carries
//! the member) as the call's whole parameter set: a parameter it leaves out
//! takes the route's default. The route then reads the written request as
//! it reads a caller's, so a value of the wrong type is refused, and every
//! later step (the model's limits included) judges what was written.
//!
//! **Response**: one canonical response per generated image, its
//! `content` the provider's revised prompt; a transcript's text; and for
//! speech and a video job, which carry no text, one response with `content`
//! `null` (a transform can only leave it so).
//!
//! What a call cannot carry is [`Unsupported`]: more or fewer than one
//! message, a role other than `user`, a member or parameter the route does
//! not have, an empty prompt on a call that needs one, text on a response
//! that has none.

use serde_json::{Map, Value, json};

use super::{CanonicalResponse, ResponseEdit, Unsupported};

/// What a media route's request exposes to the policy attachments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaShape {
    /// The request member that holds the call's prompt.
    pub prompt: &'static str,
    /// Whether the call needs a prompt (an empty one cannot be written).
    pub prompt_required: bool,
    /// The request members that are the call's parameters.
    pub parameters: &'static [&'static str],
}

/// The view of a media request (`body` is the route's request as JSON).
pub fn view_of_media(body: &Value, shape: MediaShape) -> Value {
    let content = body
        .get(shape.prompt)
        .and_then(Value::as_str)
        .unwrap_or_default();
    let parameters: Map<String, Value> = shape
        .parameters
        .iter()
        .filter_map(|k| {
            body.get(*k)
                .filter(|v| !v.is_null())
                .map(|v| ((*k).to_owned(), v.clone()))
        })
        .collect();
    json!([{"role": "user", "content": content, "parameters": parameters}])
}

/// Write a transformed view back into a media request.
pub fn write_media(body: &mut Value, shape: MediaShape, view: &Value) -> Result<(), Unsupported> {
    let message = match view.as_array().map(Vec::as_slice) {
        Some([only]) => only.as_object().ok_or(Unsupported(
            "a media call's view is one {role, content} message",
        ))?,
        _ => return Err(Unsupported("a media call is one user message")),
    };
    if message
        .keys()
        .any(|k| !matches!(k.as_str(), "role" | "content" | "parameters"))
    {
        return Err(Unsupported(
            "the message has a member a media call cannot carry",
        ));
    }
    if message.get("role").and_then(Value::as_str) != Some("user") {
        return Err(Unsupported("a media call's message is the user's"));
    }
    let content = match message.get("content") {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Null) | None => "",
        _ => return Err(Unsupported("the content is not text")),
    };
    if content.is_empty() && shape.prompt_required {
        return Err(Unsupported("the call needs a prompt"));
    }
    let parameters = match message.get("parameters") {
        None => None,
        Some(Value::Object(p)) => {
            if let Some(unknown) = p.keys().find(|k| !shape.parameters.contains(&k.as_str())) {
                tracing::debug!(parameter = %unknown, "a media transform names a parameter the call does not have");
                return Err(Unsupported("the call has no such parameter"));
            }
            Some(p)
        }
        Some(_) => return Err(Unsupported("the parameters are not an object")),
    };
    let request = body
        .as_object_mut()
        .ok_or(Unsupported("the request is not an object"))?;
    if content.is_empty() {
        request.remove(shape.prompt);
    } else {
        request.insert(shape.prompt.to_owned(), Value::from(content));
    }
    if let Some(parameters) = parameters {
        for key in shape.parameters {
            match parameters.get(*key) {
                Some(Value::Null) | None => {
                    request.remove(*key);
                }
                Some(v) => {
                    request.insert((*key).to_owned(), v.clone());
                }
            }
        }
    }
    Ok(())
}

/// The canonical views of an image generation's answer
/// (`{"data": [{"revised_prompt": …}, …]}`), one per image.
pub(super) fn images_views(body: &Value) -> Vec<CanonicalResponse> {
    body.get("data")
        .and_then(Value::as_array)
        .map(|images| {
            images
                .iter()
                .map(|image| CanonicalResponse {
                    content: image
                        .get("revised_prompt")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    tool_calls: Vec::new(),
                    finish_reason: None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The canonical view of a transcript (`{"text": …}`).
pub(super) fn transcript_view(body: &Value) -> CanonicalResponse {
    CanonicalResponse {
        content: body.get("text").and_then(Value::as_str).map(str::to_owned),
        tool_calls: Vec::new(),
        finish_reason: None,
    }
}

pub(super) fn write_image(
    body: &mut Value,
    index: usize,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    if let Some(text) = &edit.content {
        body["data"][index]["revised_prompt"] = Value::from(text.as_str());
    }
    Ok(())
}

/// A rewritten transcript: its `text` takes the new text, and each segment's
/// and word's text is rewritten by the same change over the same span, its
/// timing kept (the transcript consistency rule). A rewrite that cannot be
/// mapped onto the segments and words (a change that straddles two of them,
/// or lies outside every one, or an entry whose text is not in the
/// transcript) is [`Unsupported`]: the transcript is never left with segments
/// or words that say what the text no longer does.
pub(super) fn write_transcript(body: &mut Value, edit: &ResponseEdit) -> Result<(), Unsupported> {
    match &edit.content {
        Some(text) => rewrite_transcript(body, text),
        None => Ok(()),
    }
}

/// Set a transcript's `text` to `new` and carry the change into its segments
/// and words (see [`write_transcript`]). Nothing changes on a refusal.
pub fn rewrite_transcript(body: &mut Value, new: &str) -> Result<(), Unsupported> {
    let old = body
        .as_object()
        .ok_or(Unsupported("the transcript is not an object"))?
        .get("text")
        .and_then(Value::as_str)
        .ok_or(Unsupported(
            "the transcript has no text to carry the content",
        ))?
        .to_owned();
    if old == new {
        return Ok(());
    }
    let changes = text_changes(&old, new);
    let mut writes: Vec<(String, String)> = Vec::new();
    for series in transcript_series(body) {
        rewrite_series(body, &series, &old, &changes, &mut writes)?;
    }
    for (pointer, value) in writes {
        if let Some(slot) = body.pointer_mut(&pointer) {
            *slot = Value::from(value);
        }
    }
    body["text"] = Value::from(new);
    Ok(())
}

/// Where the text of a transcript's segments and words are, as JSON
/// pointers in transcript order: the segments' `text`, each word key of the
/// words (`word`, `text`, `punctuated_word`), and the same of the words
/// nested in the segments.
fn transcript_series(body: &Value) -> Vec<Vec<String>> {
    const WORD_KEYS: [&str; 3] = ["word", "text", "punctuated_word"];
    let len = |p: &str| {
        body.pointer(p)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    let mut out = Vec::new();
    let mut series = |keys: &[&str], paths: Vec<String>| {
        for key in keys {
            let pointers: Vec<String> = paths
                .iter()
                .map(|p| format!("{p}/{key}"))
                .filter(|p| body.pointer(p).is_some())
                .collect();
            if !pointers.is_empty() {
                out.push(pointers);
            }
        }
    };
    series(
        &["text"],
        (0..len("/segments"))
            .map(|i| format!("/segments/{i}"))
            .collect(),
    );
    series(
        &WORD_KEYS,
        (0..len("/words")).map(|i| format!("/words/{i}")).collect(),
    );
    let nested: Vec<String> = (0..len("/segments"))
        .flat_map(|i| (0..len(&format!("/segments/{i}/words"))).map(move |j| (i, j)))
        .map(|(i, j)| format!("/segments/{i}/words/{j}"))
        .collect();
    series(&WORD_KEYS, nested);
    out
}

/// One change of the old text: `old[start..end]` becomes `with`.
struct TextChange {
    start: usize,
    end: usize,
    with: String,
}

/// The changes that make `old` into `new`: a diff over the whitespace-split
/// tokens, each changed region trimmed to the characters that differ.
fn text_changes(old: &str, new: &str) -> Vec<TextChange> {
    fn tokens(s: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut start = 0;
        let mut kind: Option<bool> = None;
        for (i, c) in s.char_indices() {
            let ws = c.is_whitespace();
            if kind.is_some_and(|k| k != ws) {
                out.push((start, i));
                start = i;
            }
            kind = Some(ws);
        }
        if kind.is_some() {
            out.push((start, s.len()));
        }
        out
    }
    /// The longest-common-subsequence cell budget; past it the middle of the
    /// two texts is one region (coarser, never wrong).
    const BUDGET: usize = 4_000_000;
    let (ot, nt) = (tokens(old), tokens(new));
    let same = |i: usize, j: usize| old[ot[i].0..ot[i].1] == new[nt[j].0..nt[j].1];
    let mut head = 0;
    while head < ot.len() && head < nt.len() && same(head, head) {
        head += 1;
    }
    let mut tail = 0;
    while tail < ot.len() - head
        && tail < nt.len() - head
        && same(ot.len() - 1 - tail, nt.len() - 1 - tail)
    {
        tail += 1;
    }
    let (om, nm) = (ot.len() - head - tail, nt.len() - head - tail);
    // The matched token pairs of the middle.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    if om > 0 && nm > 0 && om.saturating_mul(nm) <= BUDGET {
        let w = nm + 1;
        let mut table = vec![0u32; (om + 1) * w];
        for i in (0..om).rev() {
            for j in (0..nm).rev() {
                table[i * w + j] = if same(head + i, head + j) {
                    table[(i + 1) * w + j + 1] + 1
                } else {
                    table[(i + 1) * w + j].max(table[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < om && j < nm {
            if same(head + i, head + j) {
                pairs.push((head + i, head + j));
                i += 1;
                j += 1;
            } else if table[(i + 1) * w + j] >= table[i * w + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    let mut anchors: Vec<(usize, usize)> = (0..head).map(|k| (k, k)).collect();
    anchors.extend(pairs);
    anchors.extend((0..tail).map(|k| (ot.len() - tail + k, nt.len() - tail + k)));
    // Regions between consecutive anchors (and before the first, after the last).
    let (mut changes, mut oi, mut ni) = (Vec::new(), 0usize, 0usize);
    let mut region = |oi: usize, oj: usize, ni: usize, nj: usize| {
        let o0 = ot.get(oi).map_or(old.len(), |t| t.0);
        let o1 = if oj > oi { ot[oj - 1].1 } else { o0 };
        let n0 = nt.get(ni).map_or(new.len(), |t| t.0);
        let n1 = if nj > ni { nt[nj - 1].1 } else { n0 };
        let (mut o, mut n) = (&old[o0..o1], &new[n0..n1]);
        let (mut a, mut b) = (o0, o1);
        let pre = o
            .chars()
            .zip(n.chars())
            .take_while(|(x, y)| x == y)
            .map(|(x, _)| x.len_utf8())
            .sum::<usize>();
        (o, n, a) = (&o[pre..], &n[pre..], a + pre);
        let suf = o
            .chars()
            .rev()
            .zip(n.chars().rev())
            .take_while(|(x, y)| x == y)
            .map(|(x, _)| x.len_utf8())
            .sum::<usize>();
        (o, n, b) = (&o[..o.len() - suf], &n[..n.len() - suf], b - suf);
        if !(o.is_empty() && n.is_empty()) {
            changes.push(TextChange {
                start: a,
                end: b.max(a),
                with: n.to_owned(),
            });
        }
    };
    for (ai, aj) in anchors {
        if ai > oi || aj > ni {
            region(oi, ai, ni, aj);
        }
        (oi, ni) = (ai + 1, aj + 1);
    }
    if oi < ot.len() || ni < nt.len() {
        region(oi, ot.len(), ni, nt.len());
    }
    changes
}

/// Rewrite one series of segment or word texts (JSON pointers, in order),
/// pushing the new text of each changed entry onto `writes`.
fn rewrite_series(
    body: &Value,
    series: &[String],
    old: &str,
    changes: &[TextChange],
    writes: &mut Vec<(String, String)>,
) -> Result<(), Unsupported> {
    let mut spans: Vec<(usize, usize, &str, &str)> = Vec::new();
    let mut cursor = 0;
    for pointer in series {
        let Some(text) = body.pointer(pointer).and_then(Value::as_str) else {
            continue;
        };
        let core = text.trim();
        if core.is_empty() {
            continue;
        }
        let at = old[cursor..].find(core).ok_or(Unsupported(
            "a segment or word is not in the transcript text",
        ))? + cursor;
        cursor = at + core.len();
        spans.push((at, cursor, pointer.as_str(), text));
    }
    // Every change lies inside exactly one entry, or in whitespace between
    // entries.
    let mut edits: Vec<Vec<&TextChange>> = vec![Vec::new(); spans.len()];
    for change in changes {
        let inside = |&(s, e, _, _): &(usize, usize, &str, &str)| {
            if change.start == change.end {
                s <= change.start && change.start <= e
            } else {
                s <= change.start && change.end <= e
            }
        };
        match spans.iter().position(inside) {
            Some(k) => edits[k].push(change),
            None => {
                let touched = spans
                    .iter()
                    .any(|&(s, e, _, _)| change.start < e && s < change.end);
                let gap = old[change.start..change.end].trim().is_empty()
                    && change.with.trim().is_empty();
                if touched || !gap {
                    return Err(Unsupported(
                        "the rewrite does not fall within the transcript's segments or words",
                    ));
                }
            }
        }
    }
    for (&(start, end, pointer, text), edits) in spans.iter().zip(edits) {
        if edits.is_empty() {
            continue;
        }
        let lead = &text[..text.len() - text.trim_start().len()];
        let trail = &text[text.trim_end().len()..];
        let mut rewritten = String::from(lead);
        let mut at = start;
        for change in edits {
            rewritten.push_str(&old[at..change.start]);
            rewritten.push_str(&change.with);
            at = change.end;
        }
        rewritten.push_str(&old[at..end]);
        rewritten.push_str(trail);
        writes.push((pointer.to_owned(), rewritten));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{ResponseFormat, response_views, write_response};
    use super::*;

    const IMAGE: MediaShape = MediaShape {
        prompt: "prompt",
        prompt_required: true,
        parameters: &["n", "size", "quality", "style"],
    };
    const STT: MediaShape = MediaShape {
        prompt: "prompt",
        prompt_required: false,
        parameters: &["language", "temperature"],
    };

    #[test]
    fn the_view_is_one_user_message_with_the_set_parameters() {
        let body = json!({"model": "m", "prompt": "a lighthouse", "n": 1,
                          "size": "1024x1024", "quality": null, "chat_id": "c"});
        assert_eq!(
            view_of_media(&body, IMAGE),
            json!([{"role": "user", "content": "a lighthouse",
                    "parameters": {"n": 1, "size": "1024x1024"}}])
        );
        assert_eq!(
            view_of_media(&json!({"language": "en"}), STT),
            json!([{"role": "user", "content": "", "parameters": {"language": "en"}}])
        );
    }

    #[test]
    fn a_transform_writes_the_prompt_and_the_whole_parameter_set() {
        let mut body = json!({"model": "m", "prompt": "card 4242", "n": 2,
                              "size": "1024x1024", "style": "vivid", "chat_id": "c"});
        write_media(
            &mut body,
            IMAGE,
            &json!([{"role": "user", "content": "card [X]",
                     "parameters": {"n": 1, "size": "512x512"}}]),
        )
        .unwrap();
        assert_eq!(
            body,
            json!({"model": "m", "prompt": "card [X]", "n": 1, "size": "512x512", "chat_id": "c"}),
            "the style left out takes the default; what is not a parameter is kept"
        );
    }

    #[test]
    fn a_transform_without_parameters_keeps_them() {
        let mut body = json!({"prompt": "a", "n": 2});
        write_media(&mut body, IMAGE, &json!([{"role": "user", "content": "b"}])).unwrap();
        assert_eq!(body, json!({"prompt": "b", "n": 2}));
    }

    #[test]
    fn an_optional_prompt_emptied_is_removed_and_a_required_one_is_refused() {
        let mut body = json!({"prompt": "names: Ann", "language": "en"});
        write_media(&mut body, STT, &json!([{"role": "user", "content": ""}])).unwrap();
        assert_eq!(body, json!({"language": "en"}));

        let mut body = json!({"prompt": "a"});
        assert_eq!(
            write_media(&mut body, IMAGE, &json!([{"role": "user", "content": ""}])),
            Err(Unsupported("the call needs a prompt"))
        );
    }

    #[test]
    fn what_a_media_call_cannot_carry_is_refused() {
        let cases = [
            json!([]),
            json!([{"role": "user", "content": "a"}, {"role": "user", "content": "b"}]),
            json!([{"role": "system", "content": "a"}]),
            json!([{"role": "user", "content": 7}]),
            json!([{"role": "user", "content": "a", "images": []}]),
            json!([{"role": "user", "content": "a", "parameters": {"model": "other"}}]),
            json!([{"role": "user", "content": "a", "parameters": "n=1"}]),
            json!({"content": "a"}),
        ];
        for view in cases {
            let mut body = json!({"prompt": "x"});
            assert!(write_media(&mut body, IMAGE, &view).is_err(), "{view}");
            assert_eq!(body, json!({"prompt": "x"}), "nothing written: {view}");
        }
    }

    #[test]
    fn an_image_answer_is_one_view_per_image_and_takes_a_revised_prompt() {
        let mut body = json!({"data": [{"revised_prompt": "card 4242"}, {"revised_prompt": null}]});
        let views = response_views(ResponseFormat::Images, &body);
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].content.as_deref(), Some("card 4242"));
        assert_eq!(views[1].content, None);
        write_response(
            ResponseFormat::Images,
            &mut body,
            0,
            &json!({"content": "card [X]", "tool_calls": [], "finish_reason": null}),
        )
        .unwrap();
        assert_eq!(body["data"][0]["revised_prompt"], "card [X]");
        assert!(
            write_response(
                ResponseFormat::Images,
                &mut body,
                1,
                &json!({"content": "text", "tool_calls": [], "finish_reason": null}),
            )
            .is_err(),
            "an image without a revised prompt has no text to carry"
        );
    }

    fn rewrite(body: &mut Value, content: &str) -> Result<(), Unsupported> {
        write_response(
            ResponseFormat::Transcription,
            body,
            0,
            &json!({"content": content, "tool_calls": [], "finish_reason": null}),
        )
    }

    /// The verbose_json shape: segments and words are rewritten by the same
    /// change over the same span, their timings kept.
    #[test]
    fn a_rewritten_transcript_rewrites_its_segments_and_words_in_step() {
        let mut body = json!({"text": "my card is 4242 4242. Thanks a lot", "language": "en",
            "duration": 4.0,
            "segments": [
                {"id": 0, "start": 0.0, "end": 2.0, "text": " my card is 4242 4242."},
                {"id": 1, "start": 2.0, "end": 4.0, "text": " Thanks a lot"}],
            "words": [
                {"word": "my", "start": 0.0, "end": 0.2},
                {"word": "card", "start": 0.2, "end": 0.4},
                {"word": "is", "start": 0.4, "end": 0.6},
                {"word": "4242", "start": 0.6, "end": 1.0},
                {"word": "4242.", "start": 1.0, "end": 1.4},
                {"word": "Thanks", "start": 2.0, "end": 2.4}]});
        rewrite(&mut body, "my card is [X] [X]. Thanks a lot").unwrap();
        assert_eq!(body["text"], "my card is [X] [X]. Thanks a lot");
        assert_eq!(body["segments"][0]["text"], " my card is [X] [X].");
        assert_eq!(body["segments"][1]["text"], " Thanks a lot");
        assert_eq!(body["segments"][0]["end"], 2.0, "timing is kept");
        assert_eq!(body["words"][3]["word"], "[X]");
        assert_eq!(body["words"][4]["word"], "[X].");
        assert_eq!(body["words"][4]["start"], 1.0);
        assert_eq!(body["words"][5]["word"], "Thanks");
        assert_eq!(body["words"].as_array().unwrap().len(), 6);
        assert_eq!(body["duration"], 4.0);
        // No original span survives anywhere in the answer.
        assert!(!body.to_string().contains("4242"));
    }

    /// The test that fails a version which drops the segments and words.
    #[test]
    fn a_rewritten_transcript_keeps_its_segments_and_words() {
        let mut body = json!({"text": "call bob now", "segments": [{"text": "call bob now"}],
                              "words": [{"word": "call"}, {"word": "bob"}, {"word": "now"}]});
        rewrite(&mut body, "call [NAME] now").unwrap();
        assert_eq!(
            body,
            json!({"text": "call [NAME] now", "segments": [{"text": "call [NAME] now"}],
                   "words": [{"word": "call"}, {"word": "[NAME]"}, {"word": "now"}]})
        );
    }

    #[test]
    fn the_other_provider_shapes_are_rewritten_too() {
        // Deepgram: `word` and `punctuated_word`; AssemblyAI and the nested
        // segment shape: `text`.
        let mut body = json!({"text": "Hi, I am Bob.",
            "words": [{"word": "hi", "punctuated_word": "Hi,"}, {"word": "i"}, {"word": "am"},
                      {"word": "bob", "punctuated_word": "Bob."}]});
        let mut nested = json!({"text": "Hi Bob",
            "segments": [{"text": "Hi Bob", "words": [{"text": "Hi"}, {"text": "Bob"}]}]});
        rewrite(&mut nested, "Hi [NAME]").unwrap();
        assert_eq!(nested["segments"][0]["text"], "Hi [NAME]");
        assert_eq!(nested["segments"][0]["words"][1]["text"], "[NAME]");
        assert_eq!(nested["segments"][0]["words"][0]["text"], "Hi");
        // `bob` (lower case) is not in the text: the entry cannot be located.
        assert!(rewrite(&mut body, "Hi, I am [NAME].").is_err());
        let mut ok = json!({"text": "Hi, I am Bob.",
            "words": [{"punctuated_word": "Hi,"}, {"punctuated_word": "I"},
                      {"punctuated_word": "am"}, {"punctuated_word": "Bob."}]});
        rewrite(&mut ok, "Hi, I am [NAME]").unwrap();
        assert_eq!(ok["words"][3]["punctuated_word"], "[NAME]");
    }

    #[test]
    fn a_json_transcript_without_segments_takes_only_the_text() {
        let mut body = json!({"text": "my card is 4242", "language": "en"});
        rewrite(&mut body, "my card is [X]").unwrap();
        assert_eq!(body, json!({"text": "my card is [X]", "language": "en"}));
        let mut same = json!({"text": "a", "words": [{"word": "a"}]});
        rewrite(&mut same, "a").unwrap();
        assert_eq!(
            same["words"][0]["word"], "a",
            "an unchanged text keeps them"
        );
    }

    #[test]
    fn a_rewrite_that_cannot_be_mapped_is_unsupported_and_changes_nothing() {
        let original = json!({"text": "one two three four",
            "segments": [{"text": "one two"}, {"text": "three four"}],
            "words": [{"word": "one"}, {"word": "two"}, {"word": "three"}, {"word": "four"}]});
        // One change straddling two words (and two segments).
        let mut body = original.clone();
        assert!(rewrite(&mut body, "one [X] four").is_err());
        assert_eq!(body, original);
        // A change where no segment carries the text.
        let gappy = json!({"text": "one two three four",
            "segments": [{"text": "one two"}, {"text": "four"}]});
        let mut body = gappy.clone();
        assert!(rewrite(&mut body, "one two [X] four").is_err());
        assert_eq!(body, gappy);
        // A segment that is not in the text.
        let mut body = json!({"text": "hello", "segments": [{"text": "goodbye"}]});
        assert!(rewrite(&mut body, "[X]").is_err());
        assert_eq!(body["text"], "hello");
        // A transcript with no text cannot carry a content.
        let mut body = json!({"language": "en"});
        assert!(rewrite(&mut body, "x").is_err());
    }

    #[test]
    fn several_changes_in_one_segment_and_a_removed_word() {
        let mut body = json!({"text": "ann called bob at noon",
            "segments": [{"text": "ann called bob at noon"}],
            "words": [{"word": "ann"}, {"word": "called"}, {"word": "bob"},
                      {"word": "at"}, {"word": "noon"}]});
        rewrite(&mut body, "[A] called [B] at noon").unwrap();
        assert_eq!(body["segments"][0]["text"], "[A] called [B] at noon");
        assert_eq!(body["words"][0]["word"], "[A]");
        assert_eq!(body["words"][2]["word"], "[B]");
        assert_eq!(body["words"][4]["word"], "noon");
    }

    #[test]
    fn a_textless_answer_takes_no_text_and_no_model_action() {
        let mut body = json!({"job_id": "j"});
        assert_eq!(response_views(ResponseFormat::Textless, &body).len(), 1);
        write_response(
            ResponseFormat::Textless,
            &mut body,
            0,
            &json!({"content": null, "tool_calls": [], "finish_reason": null}),
        )
        .unwrap();
        for value in [
            json!({"content": "x", "tool_calls": [], "finish_reason": null}),
            json!({"content": null, "tool_calls": [{"name": "f", "args": {}}], "finish_reason": null}),
            json!({"content": null, "tool_calls": [], "finish_reason": "stop"}),
        ] {
            assert!(
                write_response(ResponseFormat::Textless, &mut body, 0, &value).is_err(),
                "{value}"
            );
        }
        assert_eq!(body, json!({"job_id": "j"}));
    }
}

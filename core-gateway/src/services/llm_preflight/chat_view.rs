// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The canonical chat view of a model call, and its writers
//!
//! What the policy attachments read of a model call, whatever the route's
//! format, and how a transformed value is written back into that format.
//!
//! **Request**: a list of `{role, content}` (`role` one of `system`, `user`,
//! `assistant`, `tool`; `content` the message's text, its text parts joined
//! with `"\n"`). A transformed list is written back through the route's own
//! format: text in place when the roles are unchanged; otherwise the list is
//! rebuilt, every message equal to one of the request's keeping that
//! message whole (its images, tool calls, ids), every other one made in the
//! route's format. Embeddings have an empty view; a media call's view is its
//! prompt and parameters ([`media`]).
//!
//! **Response**: `{content, tool_calls: [{name, args}], finish_reason}`, one
//! per choice (candidate). A transform may rewrite the text and a call's
//! arguments, or remove a call; it may not change `finish_reason`, add a
//! call or rename one (a policy never creates a model action).
//!
//! What a format cannot carry is [`Unsupported`], with the reason; the
//! surface refuses the call with it (never forwards it unjudged, never
//! drops it).

use serde_json::{Map, Value, json};

pub mod media;
pub use media::{MediaShape, view_of_media, write_media};

/// A transformed value the route's format cannot carry, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported(pub &'static str);

const ROLES: [&str; 4] = ["system", "user", "assistant", "tool"];

// ───────────────────────────── request side ─────────────────────────────

/// One message of a view, as parsed from a transformed value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ViewMessage {
    role: String,
    content: String,
}

fn parse_view(view: &Value) -> Result<Vec<ViewMessage>, Unsupported> {
    const NOT_A_VIEW: Unsupported =
        Unsupported("the value is not a list of {role, content} with a known role");
    let Some(items) = view.as_array() else {
        return Err(NOT_A_VIEW);
    };
    items
        .iter()
        .map(|m| {
            let role = m.get("role").and_then(Value::as_str).ok_or(NOT_A_VIEW)?;
            if !ROLES.contains(&role) {
                return Err(NOT_A_VIEW);
            }
            let content = match m.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => String::new(),
                _ => return Err(NOT_A_VIEW),
            };
            Ok(ViewMessage {
                role: role.to_owned(),
                content,
            })
        })
        .collect()
}

/// How a route's messages are read and written.
trait Format {
    /// The message's canonical role.
    fn role(&self, msg: &Value) -> String;
    /// The message's text: its text parts joined with `"\n"`.
    fn text(&self, msg: &Value) -> String;
    /// Write `text` into the message's text.
    fn set_text(&self, msg: &mut Value, text: &str) -> Result<(), Unsupported>;
    /// A new message of `role` carrying `text`.
    fn make(&self, role: &str, text: &str) -> Result<Value, Unsupported>;
}

/// The text slots of a list of parts: the indices of the parts whose `key`
/// is a string (and whose `type`, when `types` is given, is one of them).
fn text_slots(parts: &[Value], key: &str, types: Option<&[&str]>) -> Vec<usize> {
    parts
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            p.get(key).is_some_and(Value::is_string)
                && types.is_none_or(|t| {
                    p.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|ty| t.contains(&ty))
                })
        })
        .map(|(i, _)| i)
        .collect()
}

fn joined(parts: &[Value], slots: &[usize], key: &str) -> String {
    slots
        .iter()
        .filter_map(|i| parts[*i].get(key).and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Split `text` over `n` text slots: one slot takes the whole text; several
/// take it split on `"\n"`, which must give one piece per slot.
pub fn split_slots(text: &str, n: usize) -> Result<Vec<String>, Unsupported> {
    match n {
        0 if text.is_empty() => Ok(Vec::new()),
        0 => Err(Unsupported("the message has no text to carry the content")),
        1 => Ok(vec![text.to_owned()]),
        n => {
            let pieces: Vec<String> = text.split('\n').map(str::to_owned).collect();
            if pieces.len() == n {
                Ok(pieces)
            } else {
                Err(Unsupported(
                    "the content does not split into the message's text parts",
                ))
            }
        }
    }
}

/// Write `text` over the parts' text slots (`key`, `types` as in
/// [`text_slots`]). No slot and a non-empty text: a part made by `make`.
fn write_parts(
    parts: &mut Vec<Value>,
    key: &str,
    types: Option<&[&str]>,
    text: &str,
    make: impl FnOnce(&str) -> Value,
) -> Result<(), Unsupported> {
    let slots = text_slots(parts, key, types);
    if slots.is_empty() {
        if !text.is_empty() {
            parts.insert(0, make(text));
        }
        return Ok(());
    }
    for (slot, piece) in slots.iter().zip(split_slots(text, slots.len())?) {
        parts[*slot][key] = Value::from(piece);
    }
    Ok(())
}

/// Rewrite `messages` so that their view is `view`.
fn rewrite(
    format: &dyn Format,
    messages: &mut Vec<Value>,
    view: &[ViewMessage],
) -> Result<(), Unsupported> {
    let current: Vec<ViewMessage> = messages
        .iter()
        .map(|m| ViewMessage {
            role: format.role(m),
            content: format.text(m),
        })
        .collect();
    if current == view {
        return Ok(());
    }
    if current.len() == view.len() && current.iter().zip(view).all(|(c, v)| c.role == v.role) {
        for ((msg, c), v) in messages.iter_mut().zip(&current).zip(view) {
            if c.content != v.content {
                format.set_text(msg, &v.content)?;
            }
        }
        return Ok(());
    }
    // Removed, inserted or reordered: rebuilt, keeping every message the
    // request had whole.
    let mut used = vec![false; messages.len()];
    let mut rebuilt = Vec::with_capacity(view.len());
    for v in view {
        let kept = current
            .iter()
            .enumerate()
            .position(|(j, c)| !used[j] && c == v);
        match kept {
            Some(j) => {
                used[j] = true;
                rebuilt.push(messages[j].clone());
            }
            None => rebuilt.push(format.make(&v.role, &v.content)?),
        }
    }
    *messages = rebuilt;
    Ok(())
}

/// OpenAI-shaped messages (the gateway's internal request).
struct OpenAi;

impl Format for OpenAi {
    fn role(&self, msg: &Value) -> String {
        match msg.get("role").and_then(Value::as_str).unwrap_or("user") {
            "developer" => "system".to_owned(),
            r => r.to_owned(),
        }
    }

    fn text(&self, msg: &Value) -> String {
        match msg.get("content") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(parts)) => {
                let slots = text_slots(parts, "text", None);
                joined(parts, &slots, "text")
            }
            _ => String::new(),
        }
    }

    fn set_text(&self, msg: &mut Value, text: &str) -> Result<(), Unsupported> {
        match msg.get_mut("content") {
            Some(Value::Array(parts)) => write_parts(
                parts,
                "text",
                None,
                text,
                |t| json!({"type": "text", "text": t}),
            ),
            _ => {
                msg["content"] = Value::from(text);
                Ok(())
            }
        }
    }

    fn make(&self, role: &str, text: &str) -> Result<Value, Unsupported> {
        if role == "tool" {
            return Err(Unsupported("a new tool message answers no call"));
        }
        Ok(json!({"role": role, "content": text}))
    }
}

/// The view of OpenAI-shaped messages.
pub fn view_of_openai(messages: &[Value]) -> Value {
    Value::Array(
        messages
            .iter()
            .map(|m| json!({"role": OpenAi.role(m), "content": OpenAi.text(m)}))
            .collect(),
    )
}

/// The view of the internal request's typed messages.
pub fn view_of_chat_messages(messages: &[crate::models::proxy::ChatMessage]) -> Value {
    let values: Vec<Value> = messages
        .iter()
        .filter_map(|m| serde_json::to_value(m).ok())
        .collect();
    view_of_openai(&values)
}

/// Write a transformed view back into OpenAI-shaped messages.
pub fn write_openai(messages: &mut Vec<Value>, view: &Value) -> Result<(), Unsupported> {
    let view = parse_view(view)?;
    rewrite(&OpenAi, messages, &view)
}

/// Write a transformed view back into the internal request's typed
/// messages.
pub fn write_chat_messages(
    messages: &mut Vec<crate::models::proxy::ChatMessage>,
    view: &Value,
) -> Result<(), Unsupported> {
    let mut values: Vec<Value> = messages
        .iter()
        .map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
        .collect();
    write_openai(&mut values, view)?;
    *messages = values
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .map_err(|_| Unsupported("a rebuilt message is not a chat message"))?;
    Ok(())
}

/// Split the leading system messages off a view: the formats that hold
/// system text apart from the conversation hold it only before it.
fn split_system(view: Vec<ViewMessage>) -> Result<(Vec<String>, Vec<ViewMessage>), Unsupported> {
    let lead = view.iter().take_while(|m| m.role == "system").count();
    let mut rest = view;
    let conversation = rest.split_off(lead);
    if conversation.iter().any(|m| m.role == "system") {
        return Err(Unsupported(
            "a system message after the conversation started",
        ));
    }
    Ok((rest.into_iter().map(|m| m.content).collect(), conversation))
}

/// Anthropic `messages` (text blocks; `system` apart).
struct Anthropic;

impl Format for Anthropic {
    fn role(&self, msg: &Value) -> String {
        msg.get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .to_owned()
    }

    fn text(&self, msg: &Value) -> String {
        match msg.get("content") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(blocks)) => {
                let slots = text_slots(blocks, "text", Some(&["text"]));
                joined(blocks, &slots, "text")
            }
            _ => String::new(),
        }
    }

    fn set_text(&self, msg: &mut Value, text: &str) -> Result<(), Unsupported> {
        match msg.get_mut("content") {
            Some(Value::Array(blocks)) => write_parts(
                blocks,
                "text",
                Some(&["text"]),
                text,
                |t| json!({"type": "text", "text": t}),
            ),
            _ => {
                msg["content"] = Value::from(text);
                Ok(())
            }
        }
    }

    fn make(&self, role: &str, text: &str) -> Result<Value, Unsupported> {
        match role {
            "user" | "assistant" => Ok(json!({"role": role, "content": text})),
            _ => Err(Unsupported(
                "a message role the Messages format has no place for",
            )),
        }
    }
}

fn anthropic_system_text(system: Option<&Value>) -> Option<String> {
    match system {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(blocks)) => {
            let slots = text_slots(blocks, "text", Some(&["text"]));
            Some(joined(blocks, &slots, "text"))
        }
        _ => None,
    }
}

/// The view of an Anthropic Messages request body.
pub fn view_of_anthropic(body: &Value) -> Value {
    let mut out = Vec::new();
    if let Some(system) = anthropic_system_text(body.get("system")) {
        out.push(json!({"role": "system", "content": system}));
    }
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        out.extend(
            messages
                .iter()
                .map(|m| json!({"role": Anthropic.role(m), "content": Anthropic.text(m)})),
        );
    }
    Value::Array(out)
}

/// Write a transformed view back into an Anthropic Messages request body
/// (`system` and `messages`).
pub fn write_anthropic(body: &mut Value, view: &Value) -> Result<(), Unsupported> {
    let (system, conversation) = split_system(parse_view(view)?)?;
    let current = anthropic_system_text(body.get("system"));
    let wanted = (!system.is_empty()).then(|| system.join("\n"));
    if current != wanted {
        match (wanted, body.get_mut("system")) {
            (None, _) => {
                if let Some(o) = body.as_object_mut() {
                    o.remove("system");
                }
            }
            (Some(text), Some(Value::Array(blocks))) => {
                write_parts(
                    blocks,
                    "text",
                    Some(&["text"]),
                    &text,
                    |t| json!({"type": "text", "text": t}),
                )?;
            }
            (Some(text), _) => body["system"] = Value::from(text),
        }
    }
    let mut messages = match body.get("messages") {
        Some(Value::Array(m)) => m.clone(),
        _ => Vec::new(),
    };
    rewrite(&Anthropic, &mut messages, &conversation)?;
    body["messages"] = Value::Array(messages);
    Ok(())
}

/// Gemini `contents` (`model` is the assistant; `systemInstruction` apart).
struct Gemini;

impl Format for Gemini {
    fn role(&self, msg: &Value) -> String {
        match msg.get("role").and_then(Value::as_str).unwrap_or("user") {
            "model" => "assistant".to_owned(),
            r => r.to_owned(),
        }
    }

    fn text(&self, msg: &Value) -> String {
        match msg.get("parts").and_then(Value::as_array) {
            Some(parts) => {
                let slots = gemini_text_slots(parts);
                joined(parts, &slots, "text")
            }
            None => String::new(),
        }
    }

    fn set_text(&self, msg: &mut Value, text: &str) -> Result<(), Unsupported> {
        if !msg.get("parts").is_some_and(Value::is_array) {
            msg["parts"] = Value::Array(Vec::new());
        }
        let parts = msg["parts"].as_array_mut().expect("parts is an array");
        let slots = gemini_text_slots(parts);
        if slots.is_empty() {
            if !text.is_empty() {
                parts.insert(0, json!({"text": text}));
            }
            return Ok(());
        }
        for (slot, piece) in slots.iter().zip(split_slots(text, slots.len())?) {
            parts[*slot]["text"] = Value::from(piece);
        }
        Ok(())
    }

    fn make(&self, role: &str, text: &str) -> Result<Value, Unsupported> {
        match role {
            "user" => Ok(json!({"role": "user", "parts": [{"text": text}]})),
            "assistant" => Ok(json!({"role": "model", "parts": [{"text": text}]})),
            _ => Err(Unsupported(
                "a message role the Gemini format has no place for",
            )),
        }
    }
}

/// A Gemini part's answer text: `text`, and not a thought.
fn gemini_text_slots(parts: &[Value]) -> Vec<usize> {
    parts
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            p.get("text").is_some_and(Value::is_string)
                && !p.get("thought").and_then(Value::as_bool).unwrap_or(false)
        })
        .map(|(i, _)| i)
        .collect()
}

fn gemini_system_text(body: &Value) -> Option<String> {
    let system = body
        .get("systemInstruction")
        .or_else(|| body.get("system_instruction"))?;
    let parts = system.get("parts").and_then(Value::as_array)?;
    let slots = gemini_text_slots(parts);
    Some(joined(parts, &slots, "text"))
}

/// The view of a Gemini `generateContent` request body.
pub fn view_of_gemini(body: &Value) -> Value {
    let mut out = Vec::new();
    if let Some(system) = gemini_system_text(body) {
        out.push(json!({"role": "system", "content": system}));
    }
    if let Some(contents) = body.get("contents").and_then(Value::as_array) {
        out.extend(
            contents
                .iter()
                .map(|m| json!({"role": Gemini.role(m), "content": Gemini.text(m)})),
        );
    }
    Value::Array(out)
}

/// Write a transformed view back into a Gemini request body
/// (`systemInstruction` and `contents`).
pub fn write_gemini(body: &mut Value, view: &Value) -> Result<(), Unsupported> {
    let (system, conversation) = split_system(parse_view(view)?)?;
    let current = gemini_system_text(body);
    let wanted = (!system.is_empty()).then(|| system.join("\n"));
    if current != wanted {
        let key = if body.get("system_instruction").is_some() {
            "system_instruction"
        } else {
            "systemInstruction"
        };
        match wanted {
            None => {
                if let Some(o) = body.as_object_mut() {
                    o.remove(key);
                }
            }
            Some(text) => {
                if !body.get(key).is_some_and(Value::is_object) {
                    body[key] = json!({"parts": []});
                }
                Gemini.set_text(&mut body[key], &text)?;
            }
        }
    }
    let mut contents = match body.get("contents") {
        Some(Value::Array(c)) => c.clone(),
        _ => Vec::new(),
    };
    rewrite(&Gemini, &mut contents, &conversation)?;
    body["contents"] = Value::Array(contents);
    Ok(())
}

/// Responses API input items (`instructions` apart; items without a role,
/// such as tool outputs, are not messages of the view).
struct ResponsesInput;

impl Format for ResponsesInput {
    fn role(&self, msg: &Value) -> String {
        OpenAi.role(msg)
    }

    fn text(&self, msg: &Value) -> String {
        match msg.get("content") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(parts)) => {
                let slots = text_slots(parts, "text", None);
                joined(parts, &slots, "text")
            }
            _ => String::new(),
        }
    }

    fn set_text(&self, msg: &mut Value, text: &str) -> Result<(), Unsupported> {
        let assistant = msg.get("role").and_then(Value::as_str) == Some("assistant");
        match msg.get_mut("content") {
            Some(Value::Array(parts)) => write_parts(parts, "text", None, text, |t| {
                let ty = if assistant {
                    "output_text"
                } else {
                    "input_text"
                };
                json!({"type": ty, "text": t})
            }),
            _ => {
                msg["content"] = Value::from(text);
                Ok(())
            }
        }
    }

    fn make(&self, role: &str, text: &str) -> Result<Value, Unsupported> {
        match role {
            "user" | "assistant" | "system" => Ok(json!({"role": role, "content": text})),
            _ => Err(Unsupported("a new tool message answers no call")),
        }
    }
}

/// The view of a Responses API request: `instructions`, then the input's
/// messages.
pub fn view_of_responses(instructions: Option<&str>, input: &Value) -> Value {
    let mut out = Vec::new();
    if let Some(i) = instructions {
        out.push(json!({"role": "system", "content": i}));
    }
    match input {
        Value::String(s) => out.push(json!({"role": "user", "content": s})),
        Value::Array(items) => {
            out.extend(items.iter().filter(|i| i.get("role").is_some()).map(
                |m| json!({"role": ResponsesInput.role(m), "content": ResponsesInput.text(m)}),
            ))
        }
        _ => {}
    }
    Value::Array(out)
}

/// Write a transformed view back into a Responses API request's
/// `instructions` and `input`.
pub fn write_responses(
    extra: &mut Map<String, Value>,
    input: &mut Value,
    view: &Value,
) -> Result<(), Unsupported> {
    let parsed = parse_view(view)?;
    let has_instructions = extra.get("instructions").is_some_and(Value::is_string);
    let (system, conversation) = if has_instructions {
        let lead = usize::from(parsed.first().is_some_and(|m| m.role == "system"));
        let mut rest = parsed;
        let conversation = rest.split_off(lead);
        (
            rest.into_iter().map(|m| m.content).collect::<Vec<_>>(),
            conversation,
        )
    } else {
        (Vec::new(), parsed)
    };
    if has_instructions {
        match system.first() {
            Some(text) => {
                extra.insert("instructions".into(), Value::from(text.as_str()));
            }
            None => {
                extra.remove("instructions");
            }
        }
    }
    match input {
        Value::String(s) => match conversation.as_slice() {
            [only] if only.role == "user" => {
                *s = only.content.clone();
                Ok(())
            }
            _ => {
                let mut items = vec![json!({"role": "user", "content": s.clone()})];
                rewrite(&ResponsesInput, &mut items, &conversation)?;
                *input = Value::Array(items);
                Ok(())
            }
        },
        Value::Array(items) => {
            let opaque = items.iter().any(|i| i.get("role").is_none());
            let mut messages: Vec<Value> = items
                .iter()
                .filter(|i| i.get("role").is_some())
                .cloned()
                .collect();
            let before = messages.clone();
            rewrite(&ResponsesInput, &mut messages, &conversation)?;
            if !opaque {
                *items = messages;
                return Ok(());
            }
            // Items without a role keep their places: only text in place.
            if messages.len() != before.len()
                || messages
                    .iter()
                    .zip(&before)
                    .any(|(a, b)| a.get("role") != b.get("role"))
            {
                return Err(Unsupported(
                    "the input carries items a rebuilt conversation cannot place",
                ));
            }
            let mut rewritten = messages.into_iter();
            for item in items.iter_mut().filter(|i| i.get("role").is_some()) {
                if let Some(m) = rewritten.next() {
                    *item = m;
                }
            }
            Ok(())
        }
        _ if conversation.is_empty() => Ok(()),
        _ => Err(Unsupported("the input is neither text nor a list of items")),
    }
}

/// The view of a legacy completion prompt: one user message.
pub fn view_of_prompt(prompt: &Value) -> Value {
    match prompt {
        Value::String(s) => json!([{"role": "user", "content": s}]),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|s| json!({"role": "user", "content": s}))
                .collect(),
        ),
        _ => json!([]),
    }
}

/// Write a transformed view back into a legacy completion prompt: as many
/// user messages as the prompt had.
pub fn write_prompt(prompt: &mut Value, view: &Value) -> Result<(), Unsupported> {
    let parsed = parse_view(view)?;
    if parsed.iter().any(|m| m.role != "user") {
        return Err(Unsupported("a completion prompt holds user text only"));
    }
    match prompt {
        Value::String(s) => match parsed.as_slice() {
            [only] => {
                *s = only.content.clone();
                Ok(())
            }
            _ => Err(Unsupported("a completion prompt is one text")),
        },
        Value::Array(items) => {
            *items = parsed.into_iter().map(|m| Value::from(m.content)).collect();
            Ok(())
        }
        _ => Err(Unsupported("the prompt is not text")),
    }
}

/// The view of a call that has none (embeddings): empty. A transform
/// to anything but an empty list cannot be carried.
pub fn write_none(view: &Value) -> Result<(), Unsupported> {
    match view.as_array() {
        Some(items) if items.is_empty() => Ok(()),
        _ => Err(Unsupported("the call has no messages to carry the value")),
    }
}

/// The empty view of a call without messages.
pub fn empty_view() -> Value {
    Value::Array(Vec::new())
}

// ───────────────────────────── response side ────────────────────────────

/// A tool call of a response's canonical view.
#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalCall {
    pub name: String,
    pub args: Value,
}

/// One choice (candidate) of a response, in its canonical view.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CanonicalResponse {
    /// `None` when the response carries no text slot at all.
    pub content: Option<String>,
    pub tool_calls: Vec<CanonicalCall>,
    pub finish_reason: Option<String>,
}

impl CanonicalResponse {
    pub fn to_value(&self) -> Value {
        json!({
            "content": self.content,
            "tool_calls": self.tool_calls.iter()
                .map(|c| json!({"name": c.name, "args": c.args}))
                .collect::<Vec<_>>(),
            "finish_reason": self.finish_reason,
        })
    }
}

/// What a transform changes in a response.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseEdit {
    /// The new text, when it changed.
    pub content: Option<String>,
    /// The calls kept, in order: the index of the original call and its
    /// (possibly rewritten) arguments. A call not listed is removed.
    pub calls: Vec<(usize, Value)>,
}

impl ResponseEdit {
    /// Whether the edit changes the tool calls.
    pub fn changes_calls(&self, old: &CanonicalResponse) -> bool {
        self.calls.len() != old.tool_calls.len()
            || self
                .calls
                .iter()
                .any(|(i, args)| old.tool_calls.get(*i).is_none_or(|c| &c.args != args))
    }
}

/// A tool call's arguments as the view carries them: the JSON the model
/// sent, or its text when it is not JSON.
pub fn args_of(arguments: &Value) -> Value {
    match arguments {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone())),
        other => other.clone(),
    }
}

/// A call's arguments as text (the OpenAI and Responses formats): the text
/// as it was when it was not JSON, else the JSON serialised.
pub fn args_text(args: &Value) -> String {
    match args {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Plan the edit a transformed `value` makes to `old`.
pub fn plan_edit(old: &CanonicalResponse, value: &Value) -> Result<ResponseEdit, Unsupported> {
    const NOT_A_RESPONSE: Unsupported =
        Unsupported("the value is not {content, tool_calls, finish_reason}");
    let Some(o) = value.as_object() else {
        return Err(NOT_A_RESPONSE);
    };
    let content = match o.get("content") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        _ => return Err(NOT_A_RESPONSE),
    };
    let finish = match o.get("finish_reason") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        _ => return Err(NOT_A_RESPONSE),
    };
    if finish != old.finish_reason {
        return Err(Unsupported("the finish reason changed"));
    }
    let calls = match o.get("tool_calls") {
        Some(Value::Array(c)) => c.as_slice(),
        Some(Value::Null) | None => &[],
        _ => return Err(NOT_A_RESPONSE),
    };
    let mut kept = Vec::with_capacity(calls.len());
    let mut next = 0;
    for call in calls {
        let Some(name) = call.get("name").and_then(Value::as_str) else {
            return Err(NOT_A_RESPONSE);
        };
        let Some(j) = (next..old.tool_calls.len()).find(|j| old.tool_calls[*j].name == name) else {
            return Err(Unsupported("a tool call was added or renamed"));
        };
        kept.push((j, call.get("args").cloned().unwrap_or(Value::Null)));
        next = j + 1;
    }
    let content = match (&old.content, content) {
        (old, new) if old.as_deref().unwrap_or("") == new.as_deref().unwrap_or("") => None,
        (None, Some(_)) => {
            return Err(Unsupported("the response has no text to carry the content"));
        }
        (_, new) => Some(new.unwrap_or_default()),
    };
    Ok(ResponseEdit {
        content,
        calls: kept,
    })
}

/// The canonical `finish_reason` of a provider's stop reason.
pub fn finish_of_anthropic(stop_reason: &str) -> String {
    match stop_reason {
        "end_turn" | "stop_sequence" | "pause_turn" => "stop",
        "tool_use" => "tool_calls",
        "max_tokens" => "length",
        "refusal" => "content_filter",
        other => other,
    }
    .to_owned()
}

/// The canonical `finish_reason` of a Gemini `finishReason`.
pub fn finish_of_gemini(reason: &str) -> String {
    match reason {
        "STOP" => "stop".to_owned(),
        "MAX_TOKENS" => "length".to_owned(),
        "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII" => {
            "content_filter".to_owned()
        }
        other => other.to_ascii_lowercase(),
    }
}

/// The canonical `finish_reason` of a Responses API response.
pub fn finish_of_responses(response: &Value, has_calls: bool) -> Option<String> {
    let status = response.get("status").and_then(Value::as_str)?;
    Some(
        match status {
            "completed" if has_calls => "tool_calls",
            "completed" => "stop",
            "incomplete" => match response
                .pointer("/incomplete_details/reason")
                .and_then(Value::as_str)
            {
                Some("content_filter") => "content_filter",
                _ => "length",
            },
            other => other,
        }
        .to_owned(),
    )
}

/// The provider formats of a model response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFormat {
    /// OpenAI chat completions (every provider normalized to it), and the
    /// legacy completions converted from it.
    OpenAiChat,
    OpenAiResponses,
    AnthropicMessages,
    Gemini,
    /// An image generation's answer: one view per image, its revised prompt.
    Images,
    /// A transcript: its text.
    Transcription,
    /// An answer with no text (speech, a video job).
    Textless,
}

/// The canonical views of a non-streamed response, one per choice.
pub fn response_views(format: ResponseFormat, body: &Value) -> Vec<CanonicalResponse> {
    match format {
        ResponseFormat::OpenAiChat => body
            .get("choices")
            .and_then(Value::as_array)
            .map(|choices| choices.iter().map(openai_choice_view).collect())
            .unwrap_or_default(),
        ResponseFormat::OpenAiResponses => vec![responses_view(body)],
        ResponseFormat::AnthropicMessages => vec![anthropic_view(body)],
        ResponseFormat::Gemini => body
            .get("candidates")
            .and_then(Value::as_array)
            .map(|c| c.iter().map(gemini_candidate_view).collect())
            .unwrap_or_default(),
        ResponseFormat::Images => media::images_views(body),
        ResponseFormat::Transcription => vec![media::transcript_view(body)],
        ResponseFormat::Textless => vec![CanonicalResponse::default()],
    }
}

fn openai_choice_view(choice: &Value) -> CanonicalResponse {
    let message = choice.get("message").or_else(|| choice.get("delta"));
    let content = match message.and_then(|m| m.get("content")) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => {
            let slots = text_slots(parts, "text", None);
            joined(parts, &slots, "text")
        }
        _ => String::new(),
    };
    // A legacy completion's choice carries `text`.
    let content = choice
        .get("text")
        .and_then(Value::as_str)
        .map_or(content, str::to_owned);
    let tool_calls = message
        .and_then(|m| m.get("tool_calls"))
        .and_then(Value::as_array)
        .map(|calls| {
            calls
                .iter()
                .map(|c| CanonicalCall {
                    name: c
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    args: args_of(c.pointer("/function/arguments").unwrap_or(&Value::Null)),
                })
                .collect()
        })
        .unwrap_or_default();
    CanonicalResponse {
        content: Some(content),
        tool_calls,
        finish_reason: choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

/// The text slots of a Responses API output: `(item, part)` of every
/// `output_text` of every message item.
fn responses_text_slots(output: &[Value]) -> Vec<(usize, usize)> {
    let mut slots = Vec::new();
    for (i, item) in output.iter().enumerate() {
        if item.get("type").and_then(Value::as_str) != Some("message") {
            continue;
        }
        if let Some(parts) = item.get("content").and_then(Value::as_array) {
            for (j, p) in parts.iter().enumerate() {
                if p.get("type").and_then(Value::as_str) == Some("output_text")
                    && p.get("text").is_some_and(Value::is_string)
                {
                    slots.push((i, j));
                }
            }
        }
    }
    slots
}

fn responses_call_items(output: &[Value]) -> Vec<usize> {
    output
        .iter()
        .enumerate()
        .filter(|(_, i)| i.get("type").and_then(Value::as_str) == Some("function_call"))
        .map(|(i, _)| i)
        .collect()
}

fn responses_view(body: &Value) -> CanonicalResponse {
    let empty = Vec::new();
    let output = body
        .get("output")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let slots = responses_text_slots(output);
    let content = (!slots.is_empty()).then(|| {
        slots
            .iter()
            .filter_map(|(i, j)| output[*i]["content"][*j]["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    });
    let tool_calls: Vec<CanonicalCall> = responses_call_items(output)
        .into_iter()
        .map(|i| CanonicalCall {
            name: output[i]["name"].as_str().unwrap_or_default().to_owned(),
            args: args_of(&output[i]["arguments"]),
        })
        .collect();
    let finish_reason = finish_of_responses(body, !tool_calls.is_empty());
    CanonicalResponse {
        content,
        tool_calls,
        finish_reason,
    }
}

fn anthropic_view(body: &Value) -> CanonicalResponse {
    let empty = Vec::new();
    let blocks = body
        .get("content")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let slots = text_slots(blocks, "text", Some(&["text"]));
    CanonicalResponse {
        content: (!slots.is_empty()).then(|| joined(blocks, &slots, "text")),
        tool_calls: blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
            .map(|b| CanonicalCall {
                name: b["name"].as_str().unwrap_or_default().to_owned(),
                args: b.get("input").cloned().unwrap_or(Value::Null),
            })
            .collect(),
        finish_reason: body
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(finish_of_anthropic),
    }
}

fn gemini_candidate_view(candidate: &Value) -> CanonicalResponse {
    let empty = Vec::new();
    let parts = candidate
        .pointer("/content/parts")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let slots = gemini_text_slots(parts);
    CanonicalResponse {
        content: (!slots.is_empty()).then(|| joined(parts, &slots, "text")),
        tool_calls: parts
            .iter()
            .filter_map(|p| p.get("functionCall"))
            .map(|f| CanonicalCall {
                name: f["name"].as_str().unwrap_or_default().to_owned(),
                args: f.get("args").cloned().unwrap_or(Value::Null),
            })
            .collect(),
        finish_reason: candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .map(finish_of_gemini),
    }
}

/// Write a transformed canonical view of choice `index` back into a
/// non-streamed response body of `format`.
pub fn write_response(
    format: ResponseFormat,
    body: &mut Value,
    index: usize,
    value: &Value,
) -> Result<(), Unsupported> {
    let views = response_views(format, body);
    let old = views
        .get(index)
        .ok_or(Unsupported("the response has no such choice"))?;
    let edit = plan_edit(old, value)?;
    match format {
        ResponseFormat::OpenAiChat => write_openai_choice(body, index, old, &edit),
        ResponseFormat::OpenAiResponses => write_responses_output(body, old, &edit),
        ResponseFormat::AnthropicMessages => write_anthropic_content(body, old, &edit),
        ResponseFormat::Gemini => write_gemini_candidate(body, index, old, &edit),
        ResponseFormat::Images => media::write_image(body, index, &edit),
        ResponseFormat::Transcription => media::write_transcript(body, &edit),
        // Nothing to write: the plan holds no text and no call.
        ResponseFormat::Textless => Ok(()),
    }
}

fn write_openai_choice(
    body: &mut Value,
    index: usize,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    let choice = &mut body["choices"][index];
    if let Some(text) = &edit.content {
        if choice.get("text").is_some_and(Value::is_string) {
            choice["text"] = Value::from(text.as_str());
        } else {
            let message = &mut choice["message"];
            match message.get_mut("content") {
                Some(Value::Array(parts)) => write_parts(
                    parts,
                    "text",
                    None,
                    text,
                    |t| json!({"type": "text", "text": t}),
                )?,
                _ => message["content"] = Value::from(text.as_str()),
            }
        }
    }
    if edit.changes_calls(old) {
        let originals = choice["message"]["tool_calls"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let calls: Vec<Value> = edit
            .calls
            .iter()
            .map(|(i, args)| {
                let mut c = originals[*i].clone();
                c["function"]["arguments"] = Value::from(args_text(args));
                c
            })
            .collect();
        let message = choice["message"]
            .as_object_mut()
            .ok_or(Unsupported("the choice has no message"))?;
        if calls.is_empty() {
            message.remove("tool_calls");
        } else {
            message.insert("tool_calls".into(), Value::Array(calls));
        }
    }
    Ok(())
}

fn write_responses_output(
    body: &mut Value,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    let output = body["output"]
        .as_array_mut()
        .ok_or(Unsupported("the response has no output"))?;
    if let Some(text) = &edit.content {
        let slots = responses_text_slots(output);
        for ((i, j), piece) in slots.iter().zip(split_slots(text, slots.len())?) {
            output[*i]["content"][*j]["text"] = Value::from(piece);
        }
    }
    if edit.changes_calls(old) {
        let items = responses_call_items(output);
        let mut keep = vec![false; output.len()];
        for (k, args) in &edit.calls {
            let i = items[*k];
            keep[i] = true;
            output[i]["arguments"] = Value::from(args_text(args));
        }
        let mut n = 0;
        output.retain(|item| {
            let call = item.get("type").and_then(Value::as_str) == Some("function_call");
            let kept = !call || keep[n];
            n += 1;
            kept
        });
    }
    Ok(())
}

fn write_anthropic_content(
    body: &mut Value,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    let blocks = body["content"]
        .as_array_mut()
        .ok_or(Unsupported("the response has no content"))?;
    if let Some(text) = &edit.content {
        let slots = text_slots(blocks, "text", Some(&["text"]));
        for (slot, piece) in slots.iter().zip(split_slots(text, slots.len())?) {
            blocks[*slot]["text"] = Value::from(piece);
        }
    }
    if edit.changes_calls(old) {
        let uses: Vec<usize> = blocks
            .iter()
            .enumerate()
            .filter(|(_, b)| b.get("type").and_then(Value::as_str) == Some("tool_use"))
            .map(|(i, _)| i)
            .collect();
        let mut keep = vec![true; blocks.len()];
        for i in &uses {
            keep[*i] = false;
        }
        for (k, args) in &edit.calls {
            keep[uses[*k]] = true;
            blocks[uses[*k]]["input"] = args.clone();
        }
        let mut n = 0;
        blocks.retain(|_| {
            let kept = keep[n];
            n += 1;
            kept
        });
    }
    Ok(())
}

fn write_gemini_candidate(
    body: &mut Value,
    index: usize,
    old: &CanonicalResponse,
    edit: &ResponseEdit,
) -> Result<(), Unsupported> {
    let parts = body["candidates"][index]["content"]["parts"]
        .as_array_mut()
        .ok_or(Unsupported("the candidate has no parts"))?;
    if let Some(text) = &edit.content {
        let slots = gemini_text_slots(parts);
        for (slot, piece) in slots.iter().zip(split_slots(text, slots.len())?) {
            parts[*slot]["text"] = Value::from(piece);
        }
    }
    if edit.changes_calls(old) {
        let calls: Vec<usize> = parts
            .iter()
            .enumerate()
            .filter(|(_, p)| p.get("functionCall").is_some())
            .map(|(i, _)| i)
            .collect();
        let mut keep = vec![true; parts.len()];
        for i in &calls {
            keep[*i] = false;
        }
        for (k, args) in &edit.calls {
            keep[calls[*k]] = true;
            parts[calls[*k]]["functionCall"]["args"] = args.clone();
        }
        let mut n = 0;
        parts.retain(|_| {
            let kept = keep[n];
            n += 1;
            kept
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_written_in_place_when_the_roles_stay() {
        let mut m = vec![
            json!({"role": "system", "content": "be nice"}),
            json!({"role": "user", "content": [
                {"type": "text", "text": "card 4242"}, {"type": "image_url", "image_url": {"url": "u"}}]}),
        ];
        let view = view_of_openai(&m);
        assert_eq!(view[1], json!({"role": "user", "content": "card 4242"}));
        write_openai(
            &mut m,
            &json!([{"role": "system", "content": "be nice"},
                                  {"role": "user", "content": "card [REDACTED]"}]),
        )
        .unwrap();
        assert_eq!(m[1]["content"][0]["text"], "card [REDACTED]");
        assert_eq!(m[1]["content"][1]["type"], "image_url", "the image is kept");
    }

    #[test]
    fn a_removed_or_inserted_message_rebuilds_the_list_keeping_the_others_whole() {
        let mut m = vec![
            json!({"role": "user", "content": "a"}),
            json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c1"}]}),
            json!({"role": "tool", "tool_call_id": "c1", "content": "r"}),
        ];
        write_openai(
            &mut m,
            &json!([{"role": "system", "content": "new"},
                                  {"role": "assistant", "content": ""},
                                  {"role": "tool", "content": "r"}]),
        )
        .unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m[0], json!({"role": "system", "content": "new"}));
        assert_eq!(m[1]["tool_calls"][0]["id"], "c1");
        assert_eq!(m[2]["tool_call_id"], "c1");
    }

    #[test]
    fn what_the_format_cannot_carry_is_unsupported() {
        let mut m = vec![json!({"role": "user", "content": "a"})];
        assert!(write_openai(&mut m, &json!({"role": "user"})).is_err());
        assert!(write_openai(&mut m, &json!([{"role": "robot", "content": "x"}])).is_err());
        assert!(write_openai(&mut m, &json!([{"role": "tool", "content": "x"}])).is_err());
        assert!(write_openai(&mut m, &json!([{"role": "user", "content": 3}])).is_err());
        let mut two = vec![json!({"role": "user", "content": [
            {"type": "text", "text": "a"}, {"type": "text", "text": "b"}]})];
        assert!(
            write_openai(&mut two, &json!([{"role": "user", "content": "one piece"}])).is_err()
        );
        write_openai(&mut two, &json!([{"role": "user", "content": "x\ny"}])).unwrap();
        assert_eq!(two[0]["content"][1]["text"], "y");
        assert!(write_none(&json!([{"role": "user", "content": "x"}])).is_err());
        assert!(write_none(&json!([])).is_ok());
    }

    #[test]
    fn anthropic_holds_system_text_apart_and_only_before_the_conversation() {
        let mut body = json!({"system": "sys", "messages": [
            {"role": "user", "content": [{"type": "text", "text": "hi"},
                                          {"type": "image", "source": {}}]}]});
        assert_eq!(
            view_of_anthropic(&body),
            json!([{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}])
        );
        write_anthropic(
            &mut body,
            &json!([{"role": "system", "content": "sys2"},
                                       {"role": "user", "content": "hello"}]),
        )
        .unwrap();
        assert_eq!(body["system"], "sys2");
        assert_eq!(body["messages"][0]["content"][0]["text"], "hello");
        assert_eq!(body["messages"][0]["content"][1]["type"], "image");
        let late = json!([{"role": "user", "content": "hello"},
                          {"role": "system", "content": "late"}]);
        assert!(write_anthropic(&mut body, &late).is_err());
        write_anthropic(&mut body, &json!([{"role": "user", "content": "hello"}])).unwrap();
        assert!(body.get("system").is_none());
    }

    #[test]
    fn gemini_maps_model_to_assistant_and_keeps_system_instruction_apart() {
        let mut body = json!({"systemInstruction": {"parts": [{"text": "s"}]},
            "contents": [{"role": "user", "parts": [{"text": "q"}]},
                         {"role": "model", "parts": [{"text": "a"}]}]});
        assert_eq!(view_of_gemini(&body)[2]["role"], "assistant");
        write_gemini(
            &mut body,
            &json!([{"role": "system", "content": "s"},
                                    {"role": "user", "content": "q"},
                                    {"role": "assistant", "content": "a"},
                                    {"role": "user", "content": "more"}]),
        )
        .unwrap();
        assert_eq!(
            body["contents"][2],
            json!({"role": "user", "parts": [{"text": "more"}]})
        );
        assert_eq!(body["contents"][1]["role"], "model");
    }

    #[test]
    fn responses_and_prompts_are_written_back() {
        let mut extra = Map::new();
        extra.insert("instructions".into(), json!("i"));
        let mut input = json!("hi");
        assert_eq!(
            view_of_responses(Some("i"), &input),
            json!([{"role": "system", "content": "i"}, {"role": "user", "content": "hi"}])
        );
        write_responses(
            &mut extra,
            &mut input,
            &json!([{"role": "system", "content": "j"},
                                                   {"role": "user", "content": "yo"}]),
        )
        .unwrap();
        assert_eq!(extra["instructions"], "j");
        assert_eq!(input, "yo");
        let mut with_output = json!([{"role": "user", "content": "a"},
            {"type": "function_call_output", "call_id": "c", "output": "o"}]);
        let mut none = Map::new();
        assert!(
            write_responses(
                &mut none,
                &mut with_output,
                &json!([{"role": "user", "content": "b"}, {"role": "user", "content": "c"}])
            )
            .is_err()
        );
        write_responses(
            &mut none,
            &mut with_output,
            &json!([{"role": "user", "content": "b"}]),
        )
        .unwrap();
        assert_eq!(with_output[0]["content"], "b");
        assert_eq!(with_output[1]["type"], "function_call_output");
        let mut prompt = json!("p");
        write_prompt(&mut prompt, &json!([{"role": "user", "content": "q"}])).unwrap();
        assert_eq!(prompt, "q");
        assert!(
            write_prompt(
                &mut prompt,
                &json!([{"role": "user", "content": "q"}, {"role": "user", "content": "r"}])
            )
            .is_err()
        );
    }

    #[test]
    fn a_response_transform_rewrites_text_and_arguments_and_removes_calls() {
        let mut body = json!({"choices": [{"index": 0, "finish_reason": "tool_calls",
            "message": {"role": "assistant", "content": "card 4242",
                "tool_calls": [
                    {"id": "a", "type": "function", "function": {"name": "pay", "arguments": "{\"amount\":5}"}},
                    {"id": "b", "type": "function", "function": {"name": "log", "arguments": "{}"}}]}}]});
        let view = response_views(ResponseFormat::OpenAiChat, &body)[0].to_value();
        assert_eq!(view["tool_calls"][0]["args"], json!({"amount": 5}));
        write_response(
            ResponseFormat::OpenAiChat,
            &mut body,
            0,
            &json!({"content": "card [X]", "finish_reason": "tool_calls",
                    "tool_calls": [{"name": "pay", "args": {"amount": 1}}]}),
        )
        .unwrap();
        let m = &body["choices"][0]["message"];
        assert_eq!(m["content"], "card [X]");
        assert_eq!(m["tool_calls"].as_array().unwrap().len(), 1);
        assert_eq!(m["tool_calls"][0]["id"], "a");
        assert_eq!(
            m["tool_calls"][0]["function"]["arguments"],
            "{\"amount\":1}"
        );
    }

    #[test]
    fn a_response_transform_never_creates_a_model_action() {
        let old = CanonicalResponse {
            content: Some("x".into()),
            tool_calls: vec![CanonicalCall {
                name: "pay".into(),
                args: json!({}),
            }],
            finish_reason: Some("tool_calls".into()),
        };
        let added = json!({"content": "x", "finish_reason": "tool_calls",
            "tool_calls": [{"name": "pay", "args": {}}, {"name": "pay", "args": {}}]});
        assert_eq!(
            plan_edit(&old, &added),
            Err(Unsupported("a tool call was added or renamed"))
        );
        let renamed = json!({"content": "x", "finish_reason": "tool_calls",
            "tool_calls": [{"name": "refund", "args": {}}]});
        assert!(plan_edit(&old, &renamed).is_err());
        let finish = json!({"content": "x", "finish_reason": "stop", "tool_calls": []});
        assert_eq!(
            plan_edit(&old, &finish),
            Err(Unsupported("the finish reason changed"))
        );
        assert!(plan_edit(&old, &json!("text")).is_err());
        let unchanged = plan_edit(&old, &old.to_value()).unwrap();
        assert_eq!(unchanged.content, None);
        assert!(!unchanged.changes_calls(&old));
    }

    #[test]
    fn every_provider_format_is_read_and_written() {
        let mut anthropic = json!({"stop_reason": "tool_use", "content": [
            {"type": "text", "text": "a"}, {"type": "tool_use", "id": "t", "name": "pay", "input": {"x": 1}}]});
        let v = response_views(ResponseFormat::AnthropicMessages, &anthropic)[0].clone();
        assert_eq!(v.finish_reason.as_deref(), Some("tool_calls"));
        write_response(
            ResponseFormat::AnthropicMessages,
            &mut anthropic,
            0,
            &json!({"content": "b", "finish_reason": "tool_calls", "tool_calls": []}),
        )
        .unwrap();
        assert_eq!(anthropic["content"], json!([{"type": "text", "text": "b"}]));

        let mut gemini = json!({"candidates": [{"finishReason": "STOP", "content": {"role": "model",
            "parts": [{"text": "think", "thought": true}, {"text": "a"}, {"functionCall": {"name": "f", "args": {}}}]}}]});
        let v = response_views(ResponseFormat::Gemini, &gemini)[0].clone();
        assert_eq!(v.content.as_deref(), Some("a"));
        write_response(
            ResponseFormat::Gemini,
            &mut gemini,
            0,
            &json!({"content": "b", "finish_reason": "stop",
                    "tool_calls": [{"name": "f", "args": {"k": 2}}]}),
        )
        .unwrap();
        let parts = &gemini["candidates"][0]["content"]["parts"];
        assert_eq!(parts[0]["text"], "think", "the thought is kept");
        assert_eq!(parts[1]["text"], "b");
        assert_eq!(parts[2]["functionCall"]["args"], json!({"k": 2}));

        let mut responses = json!({"status": "completed", "output": [
            {"type": "reasoning"},
            {"type": "message", "content": [{"type": "output_text", "text": "a"}]},
            {"type": "function_call", "name": "f", "arguments": "{}", "call_id": "c"}]});
        let v = response_views(ResponseFormat::OpenAiResponses, &responses)[0].clone();
        assert_eq!(v.finish_reason.as_deref(), Some("tool_calls"));
        write_response(
            ResponseFormat::OpenAiResponses,
            &mut responses,
            0,
            &json!({"content": "b", "finish_reason": "tool_calls", "tool_calls": []}),
        )
        .unwrap();
        assert_eq!(responses["output"].as_array().unwrap().len(), 2);
        assert_eq!(responses["output"][1]["content"][0]["text"], "b");
    }
}

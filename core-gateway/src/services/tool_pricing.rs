// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Declared prices: what a call that is not a model call costs.
//!
//! An operator declares a price (USD) for what an agent uses through the
//! gateway besides models: an MCP server's tool calls, resource reads and
//! prompt gets (`mcp_servers.tool_pricing`), a skill's invocations
//! (`agent_skills.pricing`) and the A2A tasks created at an agent card
//! (`agent_cards.task_pricing`). The control plane validates and normalises
//! each table when it is saved; the gateway reads it with the same rules
//! (`tests/fixtures/tool_pricing_cases.json` is the one statement of both)
//! and resolves the price of each call:
//!
//! - **priced** (`Priced`): the call costs `micros` micro-USD, 0 for a
//!   declared free call, charged when the call is dispatched or, for an
//!   entry that says `charge_on: success`, only when its answer is not an
//!   error;
//! - **unpriced** (`Unpriced`): nothing declares a price for it. A table the
//!   gateway cannot read (one the control plane would refuse) makes every
//!   item of its server unpriced, never free: a price is never 0 by accident.
//!
//! The price of a priced call is one more dimension of the call's ONE
//! admission on its run (`run_controls::check`), held until the call is
//! dispatched and given back when a later gate refuses it. The listings the
//! gateway serves advertise the same price under `_meta["brutor/price"]`
//! ([`stamp_list`]): the value an agent sees is the value it is charged.
//!
//! Resource prices match a URI against the table's patterns: exact URIs and
//! URI Templates (the IETF standard) of levels 1–2 (`{var}`, `{+var}`).
//! Each template compiles once to a sequence of literal and variable segments, matched by a
//! linear scan of reachable positions: no regular expression engine and no
//! backtracking, whatever the URI.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
use serde_json::{Map, Value};

/// The currency of every price (and of every envelope cost term).
pub const CURRENCY: &str = "USD";
/// The highest installation ceiling (`BRUTOR_TOOL_PRICE_CEILING_USD`) on a
/// tenant's maximum price per call, in USD.
pub const MAX_CEILING_USD: i64 = 1_000_000_000;
/// A stored price above every ceiling is read as this (micro-USD): priced,
/// and above every limit, so the admission refuses it.
pub const SATURATED_MICROS: i64 = i64::MAX;
/// The most entries one part of a table may have (tools, URI patterns,
/// prompts, card skills).
pub const MAX_ENTRIES: usize = 500;
/// The longest tool, prompt or card skill name.
pub const MAX_NAME_CHARS: usize = 128;
/// The longest URI pattern.
pub const MAX_PATTERN_CHARS: usize = 1_024;
/// The longest `source` text (after trimming).
pub const MAX_SOURCE_CHARS: usize = 500;
/// The `_meta` key a listed item's price is advertised under.
pub const META_PRICE_KEY: &str = "brutor/price";

const MICROS_PER_USD: i64 = 1_000_000;

// ---------------------------------------------------------------------------
// Kinds, prices and what a step states
// ---------------------------------------------------------------------------

/// What a priceable call is (`proxy_logs.priced_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PriceKind {
    /// `tools/call` to an MCP server (the gateway's own system servers'
    /// tools are declared free).
    Tool,
    /// `resources/read`.
    Resource,
    /// `prompts/get`.
    Prompt,
    /// One skill invocation.
    Skill,
    /// An outbound A2A request that creates a task at an agent card.
    A2aTask,
}

impl PriceKind {
    pub const ALL: [PriceKind; 5] = [
        PriceKind::Tool,
        PriceKind::Resource,
        PriceKind::Prompt,
        PriceKind::Skill,
        PriceKind::A2aTask,
    ];

    /// The `priced_kind` value.
    pub fn as_str(self) -> &'static str {
        match self {
            PriceKind::Tool => "tool",
            PriceKind::Resource => "resource",
            PriceKind::Prompt => "prompt",
            PriceKind::Skill => "skill",
            PriceKind::A2aTask => "a2a_task",
        }
    }

    /// What one call of the kind is called in a message.
    pub fn noun(self) -> &'static str {
        match self {
            PriceKind::Tool => "tool call",
            PriceKind::Resource => "resource read",
            PriceKind::Prompt => "prompt",
            PriceKind::Skill => "skill invocation",
            PriceKind::A2aTask => "A2A task",
        }
    }

    /// The unit an advertised price is per.
    pub fn per(self) -> &'static str {
        match self {
            PriceKind::Tool => "call",
            PriceKind::Resource => "read",
            PriceKind::Prompt => "get",
            PriceKind::Skill => "invocation",
            PriceKind::A2aTask => "task",
        }
    }

    fn bit(self) -> u8 {
        match self {
            PriceKind::Tool => 1,
            PriceKind::Resource => 2,
            PriceKind::Prompt => 4,
            PriceKind::Skill => 8,
            PriceKind::A2aTask => 16,
        }
    }
}

/// A set of price kinds (a run's price requirement).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KindSet(u8);

impl KindSet {
    pub const EMPTY: KindSet = KindSet(0);
    /// The kinds `require_tool_prices` covers: the calls that bill per action.
    pub const TOOL_PRICES: KindSet = KindSet(1 | 8 | 16);
    /// The kinds `require_resource_prices` covers.
    pub const RESOURCE_PRICES: KindSet = KindSet(2 | 4);
    const MASK: u8 = 31;

    /// The set from its stored bits; bits that name no kind are dropped.
    pub fn from_bits(bits: i64) -> KindSet {
        KindSet((bits & i64::from(Self::MASK)) as u8)
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn contains(self, kind: PriceKind) -> bool {
        self.0 & kind.bit() != 0
    }

    pub fn union(self, other: KindSet) -> KindSet {
        KindSet(self.0 | other.0)
    }
}

/// When a priced call is charged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ChargeOn {
    /// When the call is dispatched, whatever the upstream answers (most
    /// vendors bill per request).
    #[default]
    Dispatch,
    /// Only when the answer is not an error; a failed call's price is given
    /// back.
    Success,
}

impl ChargeOn {
    pub fn as_str(self) -> &'static str {
        match self {
            ChargeOn::Dispatch => "dispatch",
            ChargeOn::Success => "success",
        }
    }

    fn parse(v: &Value) -> Option<ChargeOn> {
        match v.as_str()? {
            "dispatch" => Some(ChargeOn::Dispatch),
            "success" => Some(ChargeOn::Success),
            _ => None,
        }
    }
}

/// An exact non-negative decimal: `mantissa / 10^scale`, as a declared
/// amount or an exchange rate is written (a decimal string, never a float).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Dec {
    mantissa: u128,
    scale: u8,
}

impl Dec {
    pub const ONE: Dec = Dec {
        mantissa: 1,
        scale: 0,
    };

    /// The decimal of `micros / 10^6`, in its shortest form.
    pub fn from_micros(micros: i64) -> Dec {
        Dec {
            mantissa: micros.max(0) as u128,
            scale: 6,
        }
        .shortest()
    }

    fn shortest(mut self) -> Dec {
        while self.scale > 0 && self.mantissa.is_multiple_of(10) {
            self.mantissa /= 10;
            self.scale -= 1;
        }
        if self.mantissa == 0 {
            self.scale = 0;
        }
        self
    }

    /// A decimal string in its shortest form (digits, at most one point,
    /// no sign, no exponent, no leading zero before other digits, no
    /// trailing zero after the point), with at most `max_scale` decimals.
    pub fn parse(text: &str, max_scale: u8) -> Option<Dec> {
        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => (w, Some(f)),
            None => (text, None),
        };
        if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if whole.len() > 1 && whole.starts_with('0') {
            return None;
        }
        let frac = frac.unwrap_or("");
        if text.contains('.')
            && (frac.is_empty() || frac.ends_with('0') || !frac.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        if frac.len() > usize::from(max_scale) || whole.len() + frac.len() > 36 {
            return None;
        }
        let mantissa: u128 = format!("{whole}{frac}").parse().ok()?;
        Some(Dec {
            mantissa,
            scale: frac.len() as u8,
        })
    }

    pub fn is_zero(&self) -> bool {
        self.mantissa == 0
    }
}

impl std::fmt::Display for Dec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let digits = self.mantissa.to_string();
        let scale = usize::from(self.scale);
        if scale == 0 {
            return f.write_str(&digits);
        }
        let digits = format!("{digits:0>width$}", width = scale + 1);
        let (whole, frac) = digits.split_at(digits.len() - scale);
        write!(f, "{whole}.{frac}")
    }
}

/// What a price was declared as: the currency, the declared amount and the
/// exchange rate the control plane normalised it to US dollars with. A
/// table declared in US dollars lists its own price at a rate of 1. The
/// gateway never charges from it: it is the evidence of the declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListPrice {
    currency: [u8; 3],
    pub amount: Dec,
    pub usd_per_unit: Dec,
}

impl ListPrice {
    /// A price declared in US dollars.
    pub fn usd(micros: i64) -> ListPrice {
        ListPrice {
            currency: *b"USD",
            amount: Dec::from_micros(micros),
            usd_per_unit: Dec::ONE,
        }
    }

    /// A price declared in `currency` (three upper-case letters) as
    /// `amount` at `usd_per_unit`.
    pub fn new(currency: &str, amount: Dec, usd_per_unit: Dec) -> Option<ListPrice> {
        let currency: [u8; 3] = currency.as_bytes().try_into().ok()?;
        currency
            .iter()
            .all(u8::is_ascii_uppercase)
            .then_some(ListPrice {
                currency,
                amount,
                usd_per_unit,
            })
    }

    /// The ISO 4217 code of the declared currency.
    pub fn currency(&self) -> &str {
        std::str::from_utf8(&self.currency).unwrap_or(CURRENCY)
    }

    pub fn is_usd(&self) -> bool {
        &self.currency == b"USD"
    }
}

/// A declared price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Price {
    /// Micro-USD, `0..=1_000_000_000`: what is charged.
    pub micros: i64,
    pub charge_on: ChargeOn,
    /// What it was declared as.
    pub list: ListPrice,
}

impl Price {
    pub const FREE: Price = Price {
        micros: 0,
        charge_on: ChargeOn::Dispatch,
        list: ListPrice {
            currency: *b"USD",
            amount: Dec {
                mantissa: 0,
                scale: 0,
            },
            usd_per_unit: Dec::ONE,
        },
    };

    fn on_dispatch(micros: i64) -> Price {
        Price {
            micros,
            charge_on: ChargeOn::Dispatch,
            list: ListPrice::usd(micros),
        }
    }
}

/// The price a table resolves for one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolPrice {
    Priced(Price),
    Unpriced,
}

impl ToolPrice {
    pub fn priced(self) -> Option<Price> {
        match self {
            ToolPrice::Priced(p) => Some(p),
            ToolPrice::Unpriced => None,
        }
    }
}

/// What a step that asks the run controls declares about money. Every caller
/// of `run_controls::check` states one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepPrice<'a> {
    /// Model calls, protocol utilities (`initialize`, every `*/list`,
    /// `ping`, ...), client primitives the gateway relays, A2A messages on
    /// an existing task and task reads: neither priced nor unpriced.
    NotPriceable,
    /// A priceable call with a declared price (0 for a declared free one),
    /// and the item it is priced as: the name the price table prices (the
    /// bare tool, resource or prompt name, the skill's name, the task's
    /// skill), which a refusal of its price names.
    Priced {
        kind: PriceKind,
        price: Price,
        item: &'a str,
    },
    /// A priceable call nothing prices: what, where.
    Unpriced {
        kind: PriceKind,
        target_id: &'a str,
        target_name: &'a str,
        item: &'a str,
    },
}

impl<'a> StepPrice<'a> {
    /// The step price of `kind` for `price`, the resolution of `item` on
    /// the target `target_id` (`target_name`).
    pub fn of(
        kind: PriceKind,
        price: ToolPrice,
        target_id: &'a str,
        target_name: &'a str,
        item: &'a str,
    ) -> Self {
        match price {
            ToolPrice::Priced(price) => StepPrice::Priced { kind, price, item },
            ToolPrice::Unpriced => StepPrice::Unpriced {
                kind,
                target_id,
                target_name,
                item,
            },
        }
    }

    /// The micro-USD the admission holds for the step: the price of a priced
    /// call above 0, nothing otherwise (a free call costs nothing).
    pub fn held_micros(&self) -> i64 {
        match self {
            StepPrice::Priced { price, .. } if price.micros > 0 => price.micros,
            _ => 0,
        }
    }

    /// What every row the call writes after it is dispatched records.
    pub fn charge(&self) -> ToolCharge {
        match *self {
            StepPrice::NotPriceable => ToolCharge::None,
            StepPrice::Priced { kind, price, .. } => ToolCharge::Priced(kind, price),
            StepPrice::Unpriced { kind, .. } => ToolCharge::Unpriced(kind),
        }
    }
}

/// How a dispatched call's answer went, for a price charged on success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A 2xx answer that is not an error (no JSON-RPC `error`, no
    /// `result.isError: true`, a skill run that succeeded, an A2A task that
    /// did not fail).
    Success,
    /// Anything else: a non-2xx answer, an error result, a failed task or
    /// skill run, no answer at all (a timeout, a transport failure).
    Error,
}

/// The price a call was admitted with, carried by value to every row it
/// writes after it is dispatched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolCharge {
    /// Not priceable, or a row written before the call was dispatched.
    #[default]
    None,
    Priced(PriceKind, Price),
    Unpriced(PriceKind),
}

/// The price columns of one `proxy_logs` row.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PriceColumns {
    /// The declared price charged, USD (exact to 6 decimals).
    pub tool_cost_usd: Option<f64>,
    /// TRUE on a dispatched priceable call with no declared price.
    pub tool_unpriced: Option<bool>,
    /// TRUE on a dispatched priced call its entry did not charge (charged
    /// on success, and the answer was an error).
    pub tool_charge_waived: Option<bool>,
    /// The price kind of a dispatched priceable call.
    pub priced_kind: Option<&'static str>,
    /// What a priced or waived call's price was declared as: the currency,
    /// the declared amount, the rate to US dollars (`USD`, the price, 1 for
    /// a table declared in US dollars).
    pub list: Option<ListPrice>,
}

impl PriceColumns {
    /// `tool_list_currency`.
    pub fn tool_list_currency(&self) -> Option<String> {
        self.list.map(|l| l.currency().to_owned())
    }

    /// `tool_list_price`, as the exact decimal string it is bound as.
    pub fn tool_list_price(&self) -> Option<String> {
        self.list.map(|l| l.amount.to_string())
    }

    /// `tool_fx_rate`, as the exact decimal string it is bound as.
    pub fn tool_fx_rate(&self) -> Option<String> {
        self.list.map(|l| l.usd_per_unit.to_string())
    }
}

impl ToolCharge {
    /// The micro-USD the admission holds for the call.
    pub fn held_micros(&self) -> i64 {
        match self {
            ToolCharge::Priced(_, p) => p.micros.max(0),
            _ => 0,
        }
    }

    /// Whether the call's price is settled on its answer (charged on
    /// success) rather than committed at dispatch.
    pub fn settles_on_answer(&self) -> bool {
        matches!(self, ToolCharge::Priced(_, p) if p.charge_on == ChargeOn::Success && p.micros > 0)
    }

    /// Whether the price is charged for a call whose answer was `answer`.
    pub fn charged(&self, answer: Answer) -> bool {
        match self {
            ToolCharge::Priced(_, p) => {
                p.charge_on == ChargeOn::Dispatch || answer == Answer::Success
            }
            _ => false,
        }
    }

    /// The micro-USD the run keeps for the call after `answer`.
    pub fn kept_micros(&self, answer: Answer) -> i64 {
        match self {
            ToolCharge::Priced(_, p) if self.charged(answer) => p.micros,
            _ => 0,
        }
    }

    /// The price columns of the row the dispatched call writes once its
    /// answer is `answer`.
    pub fn columns(&self, answer: Answer) -> PriceColumns {
        match *self {
            ToolCharge::None => PriceColumns::default(),
            ToolCharge::Unpriced(kind) => PriceColumns {
                tool_unpriced: Some(true),
                priced_kind: Some(kind.as_str()),
                ..Default::default()
            },
            ToolCharge::Priced(kind, price) if self.charged(answer) => PriceColumns {
                tool_cost_usd: Some(price.micros as f64 / MICROS_PER_USD as f64),
                priced_kind: Some(kind.as_str()),
                list: Some(price.list),
                ..Default::default()
            },
            ToolCharge::Priced(kind, price) => PriceColumns {
                tool_charge_waived: Some(true),
                priced_kind: Some(kind.as_str()),
                list: Some(price.list),
                ..Default::default()
            },
        }
    }

    /// The usage row's `estimated_cost` (USD) of the dispatched call: the
    /// price it was charged, 0 for a declared free call, `None` when it was
    /// not priced or not charged.
    pub fn usage_cost(&self, answer: Answer) -> Option<f64> {
        self.columns(answer).tool_cost_usd
    }
}

/// The price kind of an MCP capability call (`tools/call` is a tool,
/// `resources/read` a resource, `prompts/get` a prompt).
pub fn capability_kind(capability_type: &str) -> Option<PriceKind> {
    match capability_type {
        "tool" => Some(PriceKind::Tool),
        "resource" => Some(PriceKind::Resource),
        "prompt" => Some(PriceKind::Prompt),
        _ => None,
    }
}

/// What a call of the MCP capability `item` (of `capability_type`) on the
/// server `target_id` (`target_name`) whose table is `pricing` costs: its
/// resolved price, of the capability's kind. A capability type no price
/// kind is for (none today) is not priceable.
pub fn capability_step_price<'a>(
    pricing: &CompiledPricing,
    capability_type: &str,
    item: &'a str,
    target_id: &'a str,
    target_name: &'a str,
) -> StepPrice<'a> {
    match capability_kind(capability_type) {
        Some(kind) => match pricing.resolve(kind, item) {
            Some(price) => StepPrice::of(kind, price, target_id, target_name, item),
            None => StepPrice::NotPriceable,
        },
        None => StepPrice::NotPriceable,
    }
}

/// How a JSON-RPC call went, from its HTTP status and answer body: a 2xx
/// answer that carries no JSON-RPC `error` and no `result.isError: true` is
/// a success. A 2xx body that is not JSON is counted a success (the call
/// was answered; a price charged on success is kept: an over-count, never
/// an under-count).
pub fn jsonrpc_answer(status: u16, body: &[u8]) -> Answer {
    if !(200..300).contains(&status) {
        return Answer::Error;
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => jsonrpc_message_answer(&v),
        Err(_) => Answer::Success,
    }
}

/// How one JSON-RPC response message went.
pub fn jsonrpc_message_answer(message: &Value) -> Answer {
    if message.get("error").is_some_and(|e| !e.is_null()) {
        return Answer::Error;
    }
    if message.pointer("/result/isError") == Some(&Value::Bool(true)) {
        return Answer::Error;
    }
    Answer::Success
}

/// Watches an SSE stream for the response to one JSON-RPC request (the
/// message carrying its `id` and a `result` or an `error`), chunk by chunk,
/// and says how the call went once the stream is over: no response in the
/// stream is an error. Holds at most one event in memory.
#[derive(Debug)]
pub struct SseAnswerWatch {
    id: Option<Value>,
    line: Vec<u8>,
    data: String,
    answer: Option<Answer>,
}

impl SseAnswerWatch {
    /// Watch for the response to the request whose id is `id` (`None`: the
    /// first response message).
    pub fn new(id: Option<Value>) -> Self {
        Self {
            id,
            line: Vec::new(),
            data: String::new(),
            answer: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.answer.is_some() {
            return;
        }
        for &b in chunk {
            if b != b'\n' {
                self.line.push(b);
                continue;
            }
            let line = std::mem::take(&mut self.line);
            let line = line.strip_suffix(b"\r").unwrap_or(&line);
            if line.is_empty() {
                self.end_event();
                if self.answer.is_some() {
                    return;
                }
            } else if let Some(data) = line.strip_prefix(b"data:") {
                let data = data.strip_prefix(b" ").unwrap_or(data);
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(&String::from_utf8_lossy(data));
            }
        }
    }

    fn end_event(&mut self) {
        let data = std::mem::take(&mut self.data);
        let Ok(message) = serde_json::from_str::<Value>(&data) else {
            return;
        };
        let is_response = message.get("result").is_some() || message.get("error").is_some();
        let ours = match &self.id {
            Some(id) => message.get("id") == Some(id),
            None => true,
        };
        if is_response && ours {
            self.answer = Some(jsonrpc_message_answer(&message));
        }
    }

    /// How the call went: the response's answer; an error when the stream
    /// carried none (it was cut, or it ended without one).
    pub fn finish(mut self) -> Answer {
        if self.answer.is_none() && !self.data.is_empty() {
            self.end_event();
        }
        self.answer.unwrap_or(Answer::Error)
    }
}

/// Put a call's price columns on its audit row (`proxy_logs.tool_cost_usd`,
/// `tool_unpriced`, `tool_charge_waived`, `priced_kind`). Every row a
/// dispatched priceable call writes passes through here with the columns its
/// charge gives for its answer ([`ToolCharge::columns`]); a row written
/// before dispatch never does.
pub fn apply_to_row(log: &mut crate::models::db::ProxyLogInsert, columns: PriceColumns) {
    log.tool_cost_usd = columns.tool_cost_usd;
    log.tool_unpriced = columns.tool_unpriced;
    log.tool_charge_waived = columns.tool_charge_waived;
    log.priced_kind = columns.priced_kind.map(str::to_owned);
    log.tool_list_currency = columns.tool_list_currency();
    log.tool_list_price = columns.tool_list_price();
    log.tool_fx_rate = columns.tool_fx_rate();
}

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

/// A price member's value in micro-USD: a JSON number (not a boolean, not a
/// string), finite, not negative, with at most 6 decimals. `None` when the
/// value is not one. A price above every ceiling ([`MAX_CEILING_USD`]) is
/// [`SATURATED_MICROS`]: what limits it is the tenant's maximum price per
/// call at the admission ([`PriceLimit`]), which refuses it, never a reading
/// that would let the call through unpriced.
pub fn price_micros(v: &Value) -> Option<i64> {
    let Value::Number(n) = v else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return match i {
            i if i < 0 => None,
            i if i > MAX_CEILING_USD => Some(SATURATED_MICROS),
            i => Some(i * MICROS_PER_USD),
        };
    }
    if n.as_u64().is_some() {
        return Some(SATURATED_MICROS); // an integer above i64: above every ceiling
    }
    let x = n.as_f64()?;
    if !x.is_finite() || x < 0.0 {
        return None;
    }
    if x > MAX_CEILING_USD as f64 {
        return Some(SATURATED_MICROS);
    }
    let micros = (x * MICROS_PER_USD as f64).round();
    // At most 6 decimals: the micro value, as a decimal, is the number
    // itself (the shortest decimal of a JSON number round-trips).
    (micros / MICROS_PER_USD as f64 == x).then_some(micros as i64)
}

/// The highest price one priced call may have (micro-USD): the tenant's
/// maximum price per call, within the installation's ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriceLimit {
    /// `tenants.max_price_per_call_micros`.
    pub tenant_micros: i64,
    /// `BRUTOR_TOOL_PRICE_CEILING_USD`, in micro-USD.
    pub ceiling_micros: i64,
}

impl PriceLimit {
    /// The tenant's maximum under `ceiling_usd`.
    pub fn new(tenant_micros: i64, ceiling_usd: i64) -> Self {
        Self {
            tenant_micros,
            ceiling_micros: ceiling_usd.saturating_mul(MICROS_PER_USD),
        }
    }

    /// The bound that applies: the lower of the two.
    pub fn effective_micros(&self) -> i64 {
        self.tenant_micros.min(self.ceiling_micros)
    }

    pub fn admits(&self, price_micros: i64) -> bool {
        (0..=self.effective_micros()).contains(&price_micros)
    }
}

/// The shortest decimal string of `micros / 10^6` (never a float).
pub fn amount_string(micros: i64) -> String {
    let sign = if micros < 0 { "-" } else { "" };
    let m = micros.unsigned_abs();
    let (whole, frac) = (m / MICROS_PER_USD as u64, m % MICROS_PER_USD as u64);
    if frac == 0 {
        return format!("{sign}{whole}");
    }
    let frac = format!("{frac:06}");
    format!("{sign}{whole}.{}", frac.trim_end_matches('0'))
}

fn name_ok(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&n) && !name.chars().any(char::is_control)
}

fn source_ok(v: &Value) -> bool {
    v.as_str()
        .map(|s| (1..=MAX_SOURCE_CHARS).contains(&s.trim().chars().count()))
        .unwrap_or(false)
}

/// One entry of a part (`{per_call, charge_on}`, `{per_get, charge_on}`,
/// `{per_task, charge_on}`): its price, `None` for an entry without one.
/// `Err` when the entry is not one.
fn entry_price(entry: &Value, price_member: &str) -> Result<Option<Price>, ()> {
    let obj = entry.as_object().ok_or(())?;
    if obj.keys().any(|k| k != price_member && k != "charge_on") {
        return Err(());
    }
    let micros = match obj.get(price_member) {
        Some(v) => Some(price_micros(v).ok_or(())?),
        None => None,
    };
    let charge_on = match obj.get("charge_on") {
        // Only beside a price.
        Some(v) => {
            if micros.is_none() {
                return Err(());
            }
            ChargeOn::parse(v).ok_or(())?
        }
        None => ChargeOn::Dispatch,
    };
    Ok(micros.map(|micros| Price {
        micros,
        charge_on,
        list: ListPrice::usd(micros),
    }))
}

fn default_price(obj: &Map<String, Value>, member: &str) -> Result<Option<Price>, ()> {
    match obj.get(member) {
        Some(v) => price_micros(v)
            .map(|m| Some(Price::on_dispatch(m)))
            .ok_or(()),
        None => Ok(None),
    }
}

/// A part of named entries (tools, prompts, card skills) with its default.
#[derive(Debug, Clone, Default)]
struct NamedPart {
    default: Option<Price>,
    /// `None`: an entry that marks the item unpriced against the default.
    entries: HashMap<String, Option<Price>>,
}

impl NamedPart {
    fn parse(
        container: &Map<String, Value>,
        default_member: &str,
        entries_member: &str,
        price_member: &str,
    ) -> Result<NamedPart, ()> {
        let default = default_price(container, default_member)?;
        let mut entries = HashMap::new();
        if let Some(v) = container.get(entries_member) {
            let map = v.as_object().ok_or(())?;
            if map.len() > MAX_ENTRIES {
                return Err(());
            }
            for (name, entry) in map {
                if !name_ok(name) {
                    return Err(());
                }
                entries.insert(name.clone(), entry_price(entry, price_member)?);
            }
        }
        Ok(NamedPart { default, entries })
    }

    fn resolve(&self, name: &str) -> ToolPrice {
        match self.entries.get(name) {
            Some(Some(price)) => ToolPrice::Priced(*price),
            // An entry without its price: unpriced, never the default.
            Some(None) => ToolPrice::Unpriced,
            None => match self.default {
                Some(price) => ToolPrice::Priced(price),
                None => ToolPrice::Unpriced,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// URIs and templates
// ---------------------------------------------------------------------------

/// One segment of a compiled template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    /// `{var}`: one or more characters other than `/`, `?` and `#`.
    Var,
    /// `{+var}`: one or more characters other than `#`.
    Reserved,
}

/// A pattern compiled once: an exact URI (no variable) or a template.
#[derive(Debug, Clone)]
struct Pattern {
    text: String,
    segs: Vec<Seg>,
    /// Characters in literal segments.
    literal_chars: usize,
    /// Every variable is simple (`{var}`).
    all_simple: bool,
    price: Option<Price>,
}

impl Pattern {
    fn is_exact(&self) -> bool {
        self.segs.iter().all(|s| matches!(s, Seg::Lit(_)))
    }

    /// The template with every variable replaced by `{}` (`{+}` for a
    /// reserved one): two templates of one shape cannot be told apart.
    fn shape(&self) -> String {
        self.segs
            .iter()
            .map(|s| match s {
                Seg::Lit(l) => l.as_str(),
                Seg::Var => "{}",
                Seg::Reserved => "{+}",
            })
            .collect()
    }

    /// The literal the pattern starts with.
    fn prefix(&self) -> &str {
        match self.segs.first() {
            Some(Seg::Lit(l)) => l,
            _ => "",
        }
    }
}

fn is_scheme_prefix(lit: &str) -> bool {
    let Some(colon) = lit.find(':') else {
        return false;
    };
    let scheme = &lit[..colon];
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

fn var_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '%'))
}

/// Compile a pattern: an absolute URI or a URI Template (the IETF standard)
/// of level 1–2.
/// `None` when it is neither (another operator, an empty or unclosed
/// expression, no scheme, too long).
fn compile_pattern(text: &str) -> Option<Vec<Seg>> {
    if !(1..=MAX_PATTERN_CHARS).contains(&text.chars().count()) {
        return None;
    }
    let mut segs = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let lit = &rest[..open];
        if lit.contains('}') {
            return None;
        }
        if !lit.is_empty() {
            segs.push(Seg::Lit(lit.to_owned()));
        }
        let after = &rest[open + 1..];
        let close = after.find('}')?;
        let expr = &after[..close];
        if expr.contains('{') {
            return None;
        }
        let (seg, name) = match expr.strip_prefix('+') {
            Some(name) => (Seg::Reserved, name),
            None => (Seg::Var, expr),
        };
        if !var_name_ok(name) {
            return None;
        }
        segs.push(seg);
        rest = &after[close + 1..];
    }
    if rest.contains('}') {
        return None;
    }
    if !rest.is_empty() {
        segs.push(Seg::Lit(rest.to_owned()));
    }
    match segs.first() {
        Some(Seg::Lit(first)) if is_scheme_prefix(first) => Some(segs),
        _ => None,
    }
}

fn split_uri(uri: &str) -> Option<(&str, Option<&str>, &str, &str)> {
    let colon = uri.find(':')?;
    if !is_scheme_prefix(&uri[..=colon]) {
        return None;
    }
    let scheme = &uri[..colon];
    let after = &uri[colon + 1..];
    let (authority, rest) = match after.strip_prefix("//") {
        Some(a) => {
            let end = a.find(['/', '?', '#']).unwrap_or(a.len());
            (Some(&a[..end]), &a[end..])
        }
        None => (None, after),
    };
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    Some((scheme, authority, &rest[..end], &rest[end..]))
}

/// RFC 3986 syntax-based normalisation: scheme and authority lower-cased,
/// percent-encodings upper-cased, dot segments removed. A string that is not
/// an absolute URI is returned as it is.
pub fn normalise_uri(uri: &str) -> String {
    let Some((scheme, authority, path, rest)) = split_uri(uri) else {
        return uri.to_owned();
    };
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "." => {}
            ".." => {
                if segs.len() > 1 {
                    segs.pop();
                }
            }
            s => segs.push(s),
        }
    }
    let mut out = scheme.to_ascii_lowercase();
    out.push(':');
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(&a.to_lowercase());
    }
    out.push_str(&segs.join("/"));
    out.push_str(rest);
    upper_percent(&out)
}

fn upper_percent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push(b[i + 1].to_ascii_uppercase() as char);
            out.push(b[i + 2].to_ascii_uppercase() as char);
            i += 3;
            continue;
        }
        // Copy one whole character.
        let ch = s[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8().max(1);
    }
    out
}

/// Whether `segs` match the whole of `uri`. The set of positions a prefix of
/// the segments can reach is carried forward one segment at a time: a
/// literal moves each position past itself where it matches, a variable
/// spreads each position over its run of allowed characters. O(segments ×
/// URI length), whatever the template.
fn template_matches(segs: &[Seg], uri: &str) -> bool {
    let bytes = uri.as_bytes();
    let n = bytes.len();
    let mut reach = vec![false; n + 1];
    reach[0] = true;
    for seg in segs {
        let mut next = vec![false; n + 1];
        let mut any = false;
        match seg {
            Seg::Lit(lit) => {
                let l = lit.as_bytes();
                for p in 0..=n {
                    if reach[p] && bytes[p..].starts_with(l) {
                        next[p + l.len()] = true;
                        any = true;
                    }
                }
            }
            Seg::Var | Seg::Reserved => {
                let stop: &[u8] = if matches!(seg, Seg::Var) {
                    b"/?#"
                } else {
                    b"#"
                };
                // One left-to-right sweep: `open` says a match of this
                // variable is under way (it started at a reached position
                // and has met no stopping character since).
                let mut open = false;
                for p in 0..n {
                    if reach[p] {
                        open = true;
                    }
                    if stop.contains(&bytes[p]) {
                        open = false;
                        continue;
                    }
                    if open {
                        // Characters p..=p belong to the variable; it may end
                        // after this one. Whole UTF-8 characters only.
                        if uri.is_char_boundary(p + 1) {
                            next[p + 1] = true;
                            any = true;
                        }
                    }
                }
            }
        }
        if !any {
            return false;
        }
        reach = next;
    }
    reach[n]
}

#[derive(Debug, Clone, Default)]
struct ResourcePart {
    default: Option<Price>,
    /// Exact URIs, by their normalised form.
    exact: HashMap<String, Option<Price>>,
    templates: Vec<Pattern>,
    /// Every pattern, in table order (for template certainty).
    all: Vec<Pattern>,
}

/// What a resource read resolved to, with the winning pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePrice {
    pub price: ToolPrice,
    /// The pattern that priced the read; `None` when the read default did,
    /// or nothing did.
    pub pattern: Option<String>,
}

impl ResourcePart {
    fn parse(obj: &Map<String, Value>) -> Result<ResourcePart, ()> {
        if obj.keys().any(|k| k != "default_per_read" && k != "uris") {
            return Err(());
        }
        let default = default_price(obj, "default_per_read")?;
        let mut part = ResourcePart {
            default,
            ..Default::default()
        };
        let Some(uris) = obj.get("uris") else {
            return Ok(part);
        };
        let uris = uris.as_array().ok_or(())?;
        if uris.len() > MAX_ENTRIES {
            return Err(());
        }
        let mut shapes = std::collections::HashSet::new();
        for entry in uris {
            let e = entry.as_object().ok_or(())?;
            if e.keys()
                .any(|k| !matches!(k.as_str(), "pattern" | "per_read" | "charge_on"))
            {
                return Err(());
            }
            let text = e.get("pattern").and_then(Value::as_str).ok_or(())?;
            let segs = compile_pattern(text).ok_or(())?;
            let mut rest = e.clone();
            rest.remove("pattern");
            let price = entry_price(&Value::Object(rest), "per_read")?;
            let literal_chars = segs
                .iter()
                .map(|s| match s {
                    Seg::Lit(l) => l.chars().count(),
                    _ => 0,
                })
                .sum();
            let all_simple = !segs.iter().any(|s| matches!(s, Seg::Reserved));
            let pattern = Pattern {
                text: text.to_owned(),
                segs,
                literal_chars,
                all_simple,
                price,
            };
            if pattern.is_exact() {
                // Two exact URIs equal after normalisation.
                let key = normalise_uri(text);
                if !shapes.insert(format!("exact:{key}")) {
                    return Err(());
                }
                part.exact.insert(key, price);
            } else {
                if !shapes.insert(format!("tmpl:{}", pattern.shape())) {
                    return Err(());
                }
                part.templates.push(pattern.clone());
            }
            part.all.push(pattern);
        }
        Ok(part)
    }

    fn resolve(&self, uri: &str) -> ResourcePrice {
        let uri = normalise_uri(uri);
        if let Some(price) = self.exact.get(&uri) {
            let pattern = self
                .all
                .iter()
                .find(|p| p.is_exact() && normalise_uri(&p.text) == uri)
                .map(|p| p.text.clone());
            return ResourcePrice {
                price: price.map_or(ToolPrice::Unpriced, ToolPrice::Priced),
                pattern,
            };
        }
        let mut best: Option<&Pattern> = None;
        let mut tied = false;
        for t in &self.templates {
            // Cheap refusals first: the leading literal and the trailing one.
            if let Some(Seg::Lit(first)) = t.segs.first()
                && !uri.starts_with(first.as_str())
            {
                continue;
            }
            if let Some(Seg::Lit(last)) = t.segs.last()
                && t.segs.len() > 1
                && !uri.ends_with(last.as_str())
            {
                continue;
            }
            if !template_matches(&t.segs, &uri) {
                continue;
            }
            match best {
                None => best = Some(t),
                Some(b) => {
                    let key = (t.literal_chars, t.all_simple);
                    let best_key = (b.literal_chars, b.all_simple);
                    if key > best_key {
                        best = Some(t);
                        tied = false;
                    } else if key == best_key {
                        tied = true;
                    }
                }
            }
        }
        if let Some(t) = best {
            if tied {
                // Two templates the save rules should have refused: never a
                // guess.
                return ResourcePrice {
                    price: ToolPrice::Unpriced,
                    pattern: None,
                };
            }
            return ResourcePrice {
                price: t.price.map_or(ToolPrice::Unpriced, ToolPrice::Priced),
                pattern: Some(t.text.clone()),
            };
        }
        ResourcePrice {
            price: self.default.map_or(ToolPrice::Unpriced, ToolPrice::Priced),
            pattern: None,
        }
    }

    /// The price every URI `uri_template` can expand to is read at, when it
    /// is certain: a pattern equal to the template that no other pattern can
    /// compete with (no other pattern's leading literal is a prefix of its
    /// own, or the other way round), or a read default and no pattern at all.
    fn template(&self, uri_template: &str) -> Option<ToolPrice> {
        if self.all.is_empty() {
            return self.default.map(ToolPrice::Priced);
        }
        let equal = self.all.iter().find(|p| p.text == uri_template)?;
        let prefix = equal.prefix();
        for other in &self.all {
            if std::ptr::eq(other, equal) {
                continue;
            }
            let op = other.prefix();
            if op.starts_with(prefix) || prefix.starts_with(op) {
                return None;
            }
        }
        equal.price.map(ToolPrice::Priced)
    }
}

// ---------------------------------------------------------------------------
// One MCP server's table
// ---------------------------------------------------------------------------

/// One MCP server's price table, compiled once (its patterns compiled).
#[derive(Debug, Clone, Default)]
pub struct CompiledPricing {
    tools: Option<NamedPart>,
    resources: Option<ResourcePart>,
    prompts: Option<NamedPart>,
    /// The table could not be read: every item of the server is unpriced.
    malformed: bool,
}

/// Compile a server's `tool_pricing`. A table that is not one the control
/// plane would store compiles to [`CompiledPricing::malformed`]: every item
/// unpriced.
pub fn compile(table: Option<&Value>) -> CompiledPricing {
    match table {
        None | Some(Value::Null) => CompiledPricing::default(),
        Some(v) => parse_mcp(v).unwrap_or(CompiledPricing {
            malformed: true,
            ..Default::default()
        }),
    }
}

fn parse_mcp(v: &Value) -> Result<CompiledPricing, ()> {
    let obj = v.as_object().ok_or(())?;
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "currency"
                | "default_per_call"
                | "tools"
                | "resources"
                | "prompts"
                | "source"
                | "declared"
        )
    }) {
        return Err(());
    }
    if obj.get("currency").and_then(Value::as_str) != Some(CURRENCY) {
        return Err(());
    }
    if let Some(s) = obj.get("source")
        && !source_ok(s)
    {
        return Err(());
    }
    let tools = NamedPart::parse(obj, "default_per_call", "tools", "per_call")?;
    let tools = (tools.default.is_some() || !tools.entries.is_empty()).then_some(tools);
    let resources = match obj.get("resources") {
        Some(r) => Some(ResourcePart::parse(r.as_object().ok_or(())?)?),
        None => None,
    };
    let prompts = match obj.get("prompts") {
        Some(p) => {
            let p = p.as_object().ok_or(())?;
            if p.keys().any(|k| k != "default_per_get" && k != "names") {
                return Err(());
            }
            Some(NamedPart::parse(p, "default_per_get", "names", "per_get")?)
        }
        None => None,
    };
    let mut compiled = CompiledPricing {
        tools,
        resources,
        prompts,
        malformed: false,
    };
    if let Some(declared) = obj.get("declared") {
        let mut d = Declared::parse(declared)?;
        if let Some(t) = compiled.tools.as_mut() {
            d.list_named(t, "default_per_call", "tools", None)?;
        }
        if let Some(r) = compiled.resources.as_mut() {
            d.list_resources(r)?;
        }
        if let Some(p) = compiled.prompts.as_mut() {
            d.list_named(p, "default_per_get", "names", Some("prompts"))?;
        }
        d.done()?;
    }
    Ok(compiled)
}

/// The `declared` member of a table stored from a price declared in another
/// currency: the currency, the rate, and the declared amount of exactly each
/// priced member of the table. Anything else in it makes the table
/// unreadable.
struct Declared {
    currency: [u8; 3],
    usd_per_unit: Dec,
    /// The mirror, as `path → declared amount`; each priced member takes its
    /// own, and none may be left.
    amounts: HashMap<String, Dec>,
}

/// The most decimals a declared amount has (a currency's minor unit, at most
/// 4, plus 4) and a rate has.
const DECLARED_MAX_SCALE: u8 = 8;
const RATE_MAX_SCALE: u8 = 18;

impl Declared {
    fn parse(v: &Value) -> Result<Declared, ()> {
        let obj = v.as_object().ok_or(())?;
        let code = obj.get("currency").and_then(Value::as_str).ok_or(())?;
        let bytes: [u8; 3] = code.as_bytes().try_into().map_err(|_| ())?;
        if !bytes.iter().all(u8::is_ascii_uppercase) || &bytes == b"USD" {
            return Err(());
        }
        let rate = obj.get("rate").and_then(Value::as_object).ok_or(())?;
        if rate.len() != 3 {
            return Err(());
        }
        let id = rate.get("id").and_then(Value::as_str).ok_or(())?;
        if id.is_empty() {
            return Err(());
        }
        let usd_per_unit = rate
            .get("usd_per_unit")
            .and_then(Value::as_str)
            .and_then(|t| Dec::parse(t, RATE_MAX_SCALE))
            .filter(|d| !d.is_zero())
            .ok_or(())?;
        let at = rate.get("effective_at").and_then(Value::as_str).ok_or(())?;
        if !at.ends_with('Z') || brutor_time::UtcDateTime::parse_rfc3339(at).is_err() {
            return Err(());
        }
        let mut amounts = HashMap::new();
        let amount = |v: &Value| {
            v.as_str()
                .and_then(|t| Dec::parse(t, DECLARED_MAX_SCALE))
                .ok_or(())
        };
        let map_of = |v: &Value, prefix: &str, out: &mut HashMap<String, Dec>| -> Result<(), ()> {
            let m = v.as_object().ok_or(())?;
            if m.is_empty() {
                return Err(());
            }
            for (k, v) in m {
                out.insert(format!("{prefix}.{k}"), amount(v)?);
            }
            Ok(())
        };
        for (key, value) in obj {
            match key.as_str() {
                "currency" | "rate" => {}
                "default_per_call" | "per_invocation" | "default_per_task" => {
                    amounts.insert(key.clone(), amount(value)?);
                }
                "tools" | "skills" => map_of(value, key, &mut amounts)?,
                "resources" | "prompts" => {
                    let part = value.as_object().ok_or(())?;
                    if part.is_empty() {
                        return Err(());
                    }
                    let (default, entries) = if key == "resources" {
                        ("default_per_read", "uris")
                    } else {
                        ("default_per_get", "names")
                    };
                    for (k, v) in part {
                        if k == default {
                            amounts.insert(format!("{key}.{k}"), amount(v)?);
                        } else if k == entries {
                            map_of(v, &format!("{key}.{k}"), &mut amounts)?;
                        } else {
                            return Err(());
                        }
                    }
                }
                _ => return Err(()),
            }
        }
        Ok(Declared {
            currency: bytes,
            usd_per_unit,
            amounts,
        })
    }

    /// The price as declared, taking the mirror's amount at `path` (which
    /// must be there).
    fn list(&mut self, path: &str, price: &mut Price) -> Result<(), ()> {
        let amount = self.amounts.remove(path).ok_or(())?;
        price.list = ListPrice {
            currency: self.currency,
            amount,
            usd_per_unit: self.usd_per_unit,
        };
        Ok(())
    }

    fn list_named(
        &mut self,
        part: &mut NamedPart,
        default: &str,
        entries: &str,
        prefix: Option<&str>,
    ) -> Result<(), ()> {
        let at = |m: &str| match prefix {
            Some(p) => format!("{p}.{m}"),
            None => m.to_owned(),
        };
        if let Some(price) = part.default.as_mut() {
            self.list(&at(default), price)?;
        }
        for (name, price) in part.entries.iter_mut() {
            if let Some(price) = price.as_mut() {
                self.list(&format!("{}.{name}", at(entries)), price)?;
            }
        }
        Ok(())
    }

    fn list_resources(&mut self, part: &mut ResourcePart) -> Result<(), ()> {
        if let Some(price) = part.default.as_mut() {
            self.list("resources.default_per_read", price)?;
        }
        for pattern in part.all.iter_mut() {
            if let Some(price) = pattern.price.as_mut() {
                self.list(&format!("resources.uris.{}", pattern.text), price)?;
            }
        }
        // The compiled lookups hold copies of the same patterns.
        let listed: HashMap<String, Option<Price>> =
            part.all.iter().map(|p| (p.text.clone(), p.price)).collect();
        for t in part.templates.iter_mut() {
            t.price = listed.get(&t.text).copied().flatten();
        }
        for p in part.all.iter().filter(|p| p.is_exact()) {
            part.exact.insert(normalise_uri(&p.text), p.price);
        }
        Ok(())
    }

    /// Every amount of the mirror was taken by a priced member.
    fn done(self) -> Result<(), ()> {
        if self.amounts.is_empty() {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl CompiledPricing {
    /// The table of the gateway's own system servers: every tool declared
    /// free by the platform.
    pub fn system_server() -> CompiledPricing {
        CompiledPricing {
            tools: Some(NamedPart {
                default: Some(Price::FREE),
                entries: HashMap::new(),
            }),
            ..Default::default()
        }
    }

    /// Whether the table could not be read (every item unpriced).
    pub fn is_malformed(&self) -> bool {
        self.malformed
    }

    /// The price of `tools/call` of `name`.
    pub fn tool(&self, name: &str) -> ToolPrice {
        match (&self.tools, self.malformed) {
            (Some(part), false) => part.resolve(name),
            _ => ToolPrice::Unpriced,
        }
    }

    /// The price of `prompts/get` of `name`.
    pub fn prompt(&self, name: &str) -> ToolPrice {
        match (&self.prompts, self.malformed) {
            (Some(part), false) => part.resolve(name),
            _ => ToolPrice::Unpriced,
        }
    }

    /// The price of `resources/read` of `uri`.
    pub fn resource(&self, uri: &str) -> ToolPrice {
        self.resource_match(uri).price
    }

    /// The price of `resources/read` of `uri`, with the pattern that won.
    pub fn resource_match(&self, uri: &str) -> ResourcePrice {
        match (&self.resources, self.malformed) {
            (Some(part), false) => part.resolve(uri),
            _ => ResourcePrice {
                price: ToolPrice::Unpriced,
                pattern: None,
            },
        }
    }

    /// The price of every read of a URI `uri_template` can expand to, when
    /// it is certain; `None` otherwise (each concrete read is priced on its
    /// own).
    pub fn resource_template(&self, uri_template: &str) -> Option<ToolPrice> {
        match (&self.resources, self.malformed) {
            (Some(part), false) => part.template(uri_template),
            _ => None,
        }
    }

    /// The price of a call of `kind` on `item` (a tool or prompt name, a
    /// URI). `None` for a kind no MCP server prices (skills, A2A tasks).
    pub fn resolve(&self, kind: PriceKind, item: &str) -> Option<ToolPrice> {
        match kind {
            PriceKind::Tool => Some(self.tool(item)),
            PriceKind::Resource => Some(self.resource(item)),
            PriceKind::Prompt => Some(self.prompt(item)),
            PriceKind::Skill | PriceKind::A2aTask => None,
        }
    }
}

/// The compiled table of the server `server_id`, compiled once per table
/// (per server and table text) and shared by every request that reads the
/// same row: a listing and a call that read one row see one price. A table
/// the gateway cannot read is logged once, when it is compiled.
pub fn for_server(server_id: &str, table: Option<&Value>) -> Arc<CompiledPricing> {
    static NONE: OnceLock<Arc<CompiledPricing>> = OnceLock::new();
    static MEMO: OnceLock<DashMap<String, (String, Arc<CompiledPricing>)>> = OnceLock::new();
    let Some(table) = table.filter(|t| !t.is_null()) else {
        return NONE
            .get_or_init(|| Arc::new(CompiledPricing::default()))
            .clone();
    };
    let text = table.to_string();
    let memo = MEMO.get_or_init(DashMap::new);
    if let Some(hit) = memo.get(server_id)
        && hit.0 == text
    {
        return hit.1.clone();
    }
    let compiled = Arc::new(compile(Some(table)));
    if compiled.is_malformed() {
        tracing::warn!(
            server_id,
            "the server's declared prices cannot be read; every tool, resource and prompt on it is unpriced"
        );
    }
    memo.insert(server_id.to_owned(), (text, compiled.clone()));
    compiled
}

/// The shared table of the gateway's own system servers.
pub fn system_server_pricing() -> Arc<CompiledPricing> {
    static SYSTEM: OnceLock<Arc<CompiledPricing>> = OnceLock::new();
    SYSTEM
        .get_or_init(|| Arc::new(CompiledPricing::system_server()))
        .clone()
}

// ---------------------------------------------------------------------------
// Skills and A2A tasks
// ---------------------------------------------------------------------------

/// The price of one invocation of a skill whose `pricing` is `table`.
pub fn resolve_skill(table: Option<&Value>) -> ToolPrice {
    let Some(obj) = table.and_then(Value::as_object) else {
        return ToolPrice::Unpriced;
    };
    let read = || -> Result<Option<Price>, ()> {
        if obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "currency" | "per_invocation" | "charge_on" | "source" | "declared"
            )
        }) {
            return Err(());
        }
        if obj.get("currency").and_then(Value::as_str) != Some(CURRENCY) {
            return Err(());
        }
        if let Some(s) = obj.get("source")
            && !source_ok(s)
        {
            return Err(());
        }
        let mut entry = obj.clone();
        entry.remove("currency");
        entry.remove("source");
        let declared = entry.remove("declared");
        let mut price = entry_price(&Value::Object(entry), "per_invocation")?;
        if let Some(declared) = declared {
            let mut d = Declared::parse(&declared)?;
            if let Some(price) = price.as_mut() {
                d.list("per_invocation", price)?;
            }
            d.done()?;
        }
        Ok(price)
    };
    match read() {
        Ok(Some(price)) => ToolPrice::Priced(price),
        _ => ToolPrice::Unpriced,
    }
}

/// One agent card's `task_pricing`, compiled.
#[derive(Debug, Clone, Default)]
pub struct CompiledTaskPricing {
    part: Option<NamedPart>,
    malformed: bool,
}

/// Compile a card's `task_pricing`.
pub fn compile_task(table: Option<&Value>) -> CompiledTaskPricing {
    let Some(table) = table.filter(|t| !t.is_null()) else {
        return CompiledTaskPricing::default();
    };
    let read = || -> Result<NamedPart, ()> {
        let obj = table.as_object().ok_or(())?;
        if obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "currency" | "default_per_task" | "skills" | "source" | "declared"
            )
        }) {
            return Err(());
        }
        if obj.get("currency").and_then(Value::as_str) != Some(CURRENCY) {
            return Err(());
        }
        if let Some(s) = obj.get("source")
            && !source_ok(s)
        {
            return Err(());
        }
        let mut part = NamedPart::parse(obj, "default_per_task", "skills", "per_task")?;
        if let Some(declared) = obj.get("declared") {
            let mut d = Declared::parse(declared)?;
            d.list_named(&mut part, "default_per_task", "skills", None)?;
            d.done()?;
        }
        Ok(part)
    };
    match read() {
        Ok(part) => CompiledTaskPricing {
            part: Some(part),
            malformed: false,
        },
        Err(()) => CompiledTaskPricing {
            part: None,
            malformed: true,
        },
    }
}

impl CompiledTaskPricing {
    pub fn is_malformed(&self) -> bool {
        self.malformed
    }

    /// The price of a task created at the card for the card skill
    /// `skill_id` (the request's, or the card's only skill); `None`: the
    /// request names no skill.
    pub fn task(&self, skill_id: Option<&str>) -> ToolPrice {
        let Some(part) = self.part.as_ref().filter(|_| !self.malformed) else {
            return ToolPrice::Unpriced;
        };
        match skill_id {
            Some(id) => part.resolve(id),
            None => part.default.map_or(ToolPrice::Unpriced, ToolPrice::Priced),
        }
    }
}

/// The price of a task created at a card whose `task_pricing` is `table`,
/// for the card skill `skill_id`.
pub fn resolve_task(table: Option<&Value>, skill_id: Option<&str>) -> ToolPrice {
    compile_task(table).task(skill_id)
}

/// The card skill a task-creating request is for: the one it names, else
/// the card's only skill.
pub fn task_skill_id<'a>(requested: Option<&'a str>, card_skills: &[&'a str]) -> Option<&'a str> {
    requested.or(match card_skills {
        [only] => Some(*only),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Advertised prices
// ---------------------------------------------------------------------------

/// The advertised price object (`_meta["brutor/price"]`, a skill's `price`).
pub fn price_object(price: Price, per: &str) -> Value {
    let mut object = serde_json::json!({
        "currency": CURRENCY,
        "amount": amount_string(price.micros),
        "amount_micros": price.micros,
        "per": per,
        "charge_on": price.charge_on.as_str(),
    });
    // A price declared in another currency also says what it was declared
    // as; what is charged is the US-dollar amount above.
    if !price.list.is_usd()
        && let Value::Object(o) = &mut object
    {
        o.insert(
            "list".to_owned(),
            serde_json::json!({
                "currency": price.list.currency(),
                "amount": price.list.amount.to_string(),
                "usd_per_unit": price.list.usd_per_unit.to_string(),
            }),
        );
    }
    object
}

/// What a list method lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// `tools/list`: items named by `name`.
    Tools,
    /// `resources/list`: items named by `uri`.
    Resources,
    /// `resources/templates/list`: items named by `uriTemplate`.
    ResourceTemplates,
    /// `prompts/list`: items named by `name`.
    Prompts,
}

impl ListKind {
    /// The list kind of a capability type (`mcp_listing::list_spec`).
    pub fn of_capability(capability_type: &str) -> Option<ListKind> {
        match capability_type {
            "tool" => Some(ListKind::Tools),
            "resource" => Some(ListKind::Resources),
            "resource_template" => Some(ListKind::ResourceTemplates),
            "prompt" => Some(ListKind::Prompts),
            _ => None,
        }
    }

    pub fn name_field(self) -> &'static str {
        match self {
            ListKind::Tools | ListKind::Prompts => "name",
            ListKind::Resources => "uri",
            ListKind::ResourceTemplates => "uriTemplate",
        }
    }

    /// The unit an advertised price of the list's items is per.
    pub fn per(self) -> &'static str {
        match self {
            ListKind::Tools => PriceKind::Tool.per(),
            ListKind::Resources | ListKind::ResourceTemplates => PriceKind::Resource.per(),
            ListKind::Prompts => PriceKind::Prompt.per(),
        }
    }

    /// The price the admission charges for a call of the item named `name`.
    pub fn price(self, pricing: &CompiledPricing, name: &str) -> Option<Price> {
        match self {
            ListKind::Tools => pricing.tool(name).priced(),
            ListKind::Resources => pricing.resource(name).priced(),
            ListKind::ResourceTemplates => {
                pricing.resource_template(name).and_then(ToolPrice::priced)
            }
            ListKind::Prompts => pricing.prompt(name).priced(),
        }
    }
}

/// Stamp one listed item with `price` (`None`: no key). An upstream
/// `brutor/price` is removed first: an upstream server cannot advertise a
/// Brutor price; every other `_meta` key is kept.
pub fn stamp_item(item: &mut Value, price: Option<Price>, per: &str) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(meta)) = obj.get_mut("_meta") {
        meta.remove(META_PRICE_KEY);
    }
    let Some(price) = price else {
        return;
    };
    let meta = obj
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if !meta.is_object() {
        *meta = Value::Object(Map::new());
    }
    if let Value::Object(meta) = meta {
        meta.insert(META_PRICE_KEY.to_owned(), price_object(price, per));
    }
}

/// Stamp every item of a list with the price the admission charges for a
/// call of it on the server whose table is `pricing`.
pub fn stamp_list(kind: ListKind, items: &mut [Value], pricing: &CompiledPricing) {
    let field = kind.name_field();
    for item in items.iter_mut() {
        let price = item
            .get(field)
            .and_then(Value::as_str)
            .and_then(|name| kind.price(pricing, name));
        stamp_item(item, price, kind.per());
    }
}

/// Stamp the items of a JSON-RPC list result (`result.<key>` or a
/// top-level `<key>`) of the capability type `capability_type`.
pub fn stamp_list_result(capability_type: &str, json: &mut Value, pricing: &CompiledPricing) {
    let Some(kind) = ListKind::of_capability(capability_type) else {
        return;
    };
    let key = match kind {
        ListKind::Tools => "tools",
        ListKind::Resources => "resources",
        ListKind::ResourceTemplates => "resourceTemplates",
        ListKind::Prompts => "prompts",
    };
    if let Some(items) = crate::services::mcp_listing::list_items_mut(json, key) {
        stamp_list(kind, items, pricing);
    }
}

/// Stamp a listed skill with its price per invocation (`price`, `None`
/// removes it).
pub fn stamp_skill(item: &mut Value, price: ToolPrice) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    match price {
        ToolPrice::Priced(price) => {
            obj.insert(
                "price".to_owned(),
                price_object(price, PriceKind::Skill.per()),
            );
        }
        ToolPrice::Unpriced => {
            obj.remove("price");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn priced(micros: i64) -> ToolPrice {
        ToolPrice::Priced(Price::on_dispatch(micros))
    }

    #[test]
    fn numbers_are_exact_micros() {
        assert_eq!(price_micros(&json!(0.1)), Some(100_000));
        assert_eq!(price_micros(&json!(2.5)), Some(2_500_000));
        assert_eq!(price_micros(&json!(0.000001)), Some(1));
        assert_eq!(price_micros(&json!(0.123456)), Some(123_456));
        assert_eq!(price_micros(&json!(1000)), Some(1_000_000_000));
        assert_eq!(price_micros(&json!(0)), Some(0));
        assert_eq!(price_micros(&json!(0.1234567)), None);
        assert_eq!(price_micros(&json!(1000.000001)), Some(1_000_000_001));
        assert_eq!(price_micros(&json!(-0.01)), None);
        assert_eq!(price_micros(&json!("0.4")), None);
        assert_eq!(price_micros(&json!(true)), None);
        assert_eq!(price_micros(&json!(u64::MAX)), Some(SATURATED_MICROS));
    }

    #[test]
    fn amounts_are_shortest_decimals() {
        assert_eq!(amount_string(0), "0");
        assert_eq!(amount_string(1), "0.000001");
        assert_eq!(amount_string(100_000), "0.1");
        assert_eq!(amount_string(12_340_000), "12.34");
        assert_eq!(amount_string(1_000_000_000), "1000");
    }

    #[test]
    fn a_template_matches_without_backtracking_blowup() {
        // Adjacent variables and a long URI: the reachable-position scan
        // stays linear in the URI per segment.
        let segs = compile_pattern("x://a/{p}{q}{r}{s}/end").unwrap();
        let long = format!("x://a/{}/nope", "b".repeat(5_000));
        assert!(!template_matches(&segs, &long));
        let ok = format!("x://a/{}/end", "b".repeat(5_000));
        assert!(template_matches(&segs, &ok));
        let segs = compile_pattern("x://{+all}").unwrap();
        assert!(template_matches(&segs, "x://a/b?c=d"));
        assert!(!template_matches(&segs, "x://a#b"));
        assert!(!template_matches(&segs, "x://"));
    }

    #[test]
    fn patterns_that_are_not_level_1_or_2_do_not_compile() {
        for bad in [
            "reports/{id}",
            "",
            "x://r/{#s}",
            "x://r{?id}",
            "x://r{/id}",
            "x://r/{a,b}",
            "x://r/{}",
            "x://r/{+}",
            "x://r/{id",
            "x://r/id}",
            "{id}://x",
        ] {
            assert!(compile_pattern(bad).is_none(), "{bad}");
        }
        assert!(compile_pattern("x://r/{id}/{+rest}").is_some());
    }

    #[test]
    fn the_system_server_is_declared_free() {
        let p = CompiledPricing::system_server();
        assert_eq!(p.tool("anything"), priced(0));
        assert_eq!(p.resource("x://y"), ToolPrice::Unpriced);
    }

    #[test]
    fn a_charge_is_recorded_by_its_answer() {
        let success = ToolCharge::Priced(
            PriceKind::Tool,
            Price {
                micros: 400_000,
                charge_on: ChargeOn::Success,
                list: ListPrice::usd(400_000),
            },
        );
        assert!(success.settles_on_answer());
        assert_eq!(success.columns(Answer::Success).tool_cost_usd, Some(0.4));
        let waived = success.columns(Answer::Error);
        assert_eq!(
            (
                waived.tool_cost_usd,
                waived.tool_unpriced,
                waived.tool_charge_waived,
                waived.priced_kind
            ),
            (None, None, Some(true), Some("tool"))
        );
        assert_eq!(success.kept_micros(Answer::Error), 0);
        let dispatch = ToolCharge::Priced(PriceKind::Resource, Price::on_dispatch(50_000));
        assert!(!dispatch.settles_on_answer());
        assert_eq!(dispatch.columns(Answer::Error).tool_cost_usd, Some(0.05));
        assert_eq!(dispatch.kept_micros(Answer::Error), 50_000);
        let unpriced = ToolCharge::Unpriced(PriceKind::Skill).columns(Answer::Success);
        assert_eq!(
            (unpriced.tool_unpriced, unpriced.priced_kind),
            (Some(true), Some("skill"))
        );
        assert_eq!(
            ToolCharge::None.columns(Answer::Success),
            PriceColumns::default()
        );
        // A free call charged on success has nothing to settle.
        let free = ToolCharge::Priced(
            PriceKind::Tool,
            Price {
                micros: 0,
                charge_on: ChargeOn::Success,
                list: ListPrice::usd(0),
            },
        );
        assert!(!free.settles_on_answer());
    }

    #[test]
    fn kind_sets_cover_their_kinds() {
        let tools = KindSet::TOOL_PRICES;
        assert!(tools.contains(PriceKind::Tool));
        assert!(tools.contains(PriceKind::Skill));
        assert!(tools.contains(PriceKind::A2aTask));
        assert!(!tools.contains(PriceKind::Resource));
        assert!(!tools.contains(PriceKind::Prompt));
        let both = tools.union(KindSet::RESOURCE_PRICES);
        assert!(PriceKind::ALL.iter().all(|k| both.contains(*k)));
        assert_eq!(KindSet::from_bits(255).bits(), 31);
    }

    #[test]
    fn a_compiled_table_is_shared_per_server_and_text() {
        let t = json!({"currency": "USD", "default_per_call": 0.1});
        let a = for_server("srv-memo", Some(&t));
        let b = for_server("srv-memo", Some(&t));
        assert!(Arc::ptr_eq(&a, &b));
        let t2 = json!({"currency": "USD", "default_per_call": 0.2});
        let c = for_server("srv-memo", Some(&t2));
        assert_eq!(c.tool("x"), priced(200_000));
    }
}

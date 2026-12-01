// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Operator actions on a subject's limit state: reset, release, recycle
//!
//! The System console's **Reset** sets a subject's rate-limit state back to
//! zero, **Release** ends its cooldown, and **Recycle** reopens the Redis
//! connection. Each is applied:
//!
//! * to the **shared counters**: the keys of the subject's limits that the
//!   action names are found with `SCAN` (steps that never block the store),
//!   then deleted in one Lua script, so no admission sees half a reset (a
//!   key made after the search began is usage after the reset). The script
//!   runs once per action however many replicas carry it out: its first run
//!   leaves a marker under the action's correlation id, and a later run
//!   answers `already_applied` with what the first one removed;
//! * to **this replica's own state**: the keys of its own store (the
//!   degraded store, [`super::degraded`]) and, for a model's cooldown, the
//!   router's.
//!
//! What a reset touches, by subject (`{s}` the subject's id, `*` one id):
//!
//! | Subject | Scope keys |
//! |---|---|
//! | `group` | `llm:g:{s}`, `llm:gm:{s}:*`, `g:{s}`, `g:{s}:s:*`, `g:{s}:t:…`, `g:{s}:s:*:t:…`, `a2a:g:{s}`, `a2a:inv:g:{s}` |
//! | `model` | `llm:gm:*:{s}`, `llm:t:{tenant}:m:{s}`, and the model's own `brutor:mdl:{s}:rpm` / `:tpm` |
//! | `mcp_server` | `g:*:s:{s}`, `g:*:s:{s}:t:…`, `t:{tenant}:s:{s}`, `t:{tenant}:s:{s}:t:…` |
//! | `tenant` | `llm:t:{s}:m:*`, `t:{s}:s:*`, `t:{s}:s:*:t:…`, `a2a:t:{s}:c:*`, `a2a:inv:t:{s}:c:*`, and every group of the tenant |
//! | `api_key` | the set of runs the key started (`brutor:runs:{tenant}:key:{s}:…`) |
//!
//! and, by kind of limit, the keys of each scope key `S`:
//!
//! | Kind | Keys |
//! |---|---|
//! | `llm_request_rate` | `S` (rate bucket), `S:rpm`, the hourly and daily windows of `S` (LLM scopes) |
//! | `llm_input_tokens` / `llm_output_tokens` / `llm_spend` | `S:itpm` / `S:otpm` / `S:usd` (LLM scopes) |
//! | `mcp_tool_rate` | `S` and its hourly and daily windows (MCP scopes) |
//! | all (no kinds named) | every one of the above, the A2A scopes' and the new-runs set |
//!
//! Never touched: in-flight slots (each belongs to the call holding it and
//! goes when the call ends), admission holds, cumulative budgets and quotas,
//! run and session counters. A cooldown is released by **Release**, not by
//! a reset: `brutor:mcp:cd:S` for every scope key, and for a model also the
//! router's cooldown.

use serde::Serialize;

use super::UsageState;
use super::store::{STORE_DEADLINE, is_unreachable};

/// How long the marker of an applied action lives: longer than any
/// acknowledgement deadline, so a late replica answers `already_applied`.
const MARKER_TTL_MS: i64 = 600_000;

/// The subject of an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    Tenant,
    Group(String),
    Model(String),
    McpServer(String),
    ApiKey(String),
}

/// Why an action cannot be carried out as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    /// No limit state is kept for this subject type (`user`).
    NoStateForScope(String),
    /// A kind that has no state a reset may drop (`llm_concurrent`: in-flight
    /// slots end with their calls; `mcp_session_rate`: no such limit).
    NotResettable(String),
    /// An id that cannot name a subject (empty, or holding a separator).
    BadId(String),
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStateForScope(s) => write!(f, "no limit state is kept per {s}"),
            Self::NotResettable(k) => write!(f, "{k} has no state a reset may drop"),
            Self::BadId(id) => write!(f, "{id:?} is not a subject id"),
        }
    }
}

/// A kind of limit a reset names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    LlmRequestRate,
    LlmInputTokens,
    LlmOutputTokens,
    LlmSpend,
    McpToolRate,
}

impl Family {
    pub fn parse(raw: &str) -> Result<Self, ScopeError> {
        Ok(match raw {
            "llm_request_rate" => Self::LlmRequestRate,
            "llm_input_tokens" => Self::LlmInputTokens,
            "llm_output_tokens" => Self::LlmOutputTokens,
            "llm_spend" => Self::LlmSpend,
            "mcp_tool_rate" => Self::McpToolRate,
            other => return Err(ScopeError::NotResettable(other.to_string())),
        })
    }
}

/// A subject's limit state, as an action names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSelector {
    pub tenant_id: String,
    pub subject: Subject,
    /// For a tenant: the tenant's resource groups (read by the caller).
    pub tenant_groups: Vec<String>,
}

fn checked_id(id: &str) -> Result<String, ScopeError> {
    let ok = !id.is_empty() && id.len() <= 255 && !id.chars().any(|c| c == ':' || c.is_control());
    if ok {
        Ok(id.to_string())
    } else {
        Err(ScopeError::BadId(id.to_string()))
    }
}

impl ScopeSelector {
    /// The selector of `scope` / `id` in `tenant_id` (the wire tokens of the
    /// System console).
    pub fn parse(tenant_id: &str, scope: &str, id: &str) -> Result<Self, ScopeError> {
        let tenant_id = checked_id(tenant_id)?;
        let subject = match scope {
            "tenant" => {
                if id != tenant_id {
                    return Err(ScopeError::BadId(id.to_string()));
                }
                Subject::Tenant
            }
            "group" => Subject::Group(checked_id(id)?),
            "model" => Subject::Model(checked_id(id)?),
            "mcp_server" => Subject::McpServer(checked_id(id)?),
            "api_key" => Subject::ApiKey(checked_id(id)?),
            other => return Err(ScopeError::NoStateForScope(other.to_string())),
        };
        Ok(Self {
            tenant_id,
            subject,
            tenant_groups: Vec::new(),
        })
    }
}

/// One piece of a key pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    /// One id: one or more characters, no `:`.
    Id,
    /// A tool name: one or more of any character (tool names may hold `:`).
    Rest,
    /// A window index: digits.
    Digits,
}

/// A whole key, anchored at both ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPattern(Vec<Seg>);

impl KeyPattern {
    fn lit(s: &str) -> Seg {
        Seg::Lit(s.to_string())
    }

    fn then(&self, more: &[Seg]) -> Self {
        let mut v = self.0.clone();
        v.extend_from_slice(more);
        Self(v)
    }

    fn prefixed(prefix: &str, s: &KeyPattern) -> Self {
        let mut v = vec![Self::lit(prefix)];
        v.extend_from_slice(&s.0);
        Self(v)
    }

    /// The `SCAN MATCH` glob: the literal prefix, then `*`.
    pub fn scan_glob(&self) -> String {
        let mut out = String::new();
        for seg in &self.0 {
            match seg {
                Seg::Lit(s) => {
                    for c in s.chars() {
                        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                            out.push('\\');
                        }
                        out.push(c);
                    }
                }
                _ => break,
            }
        }
        out.push('*');
        out
    }

    /// Whether `key` is one of this pattern's keys: on the shared store (of
    /// the keys its [`Self::scan_glob`] finds) and on this replica's own.
    pub fn matches(&self, key: &str) -> bool {
        fn go(segs: &[Seg], s: &str) -> bool {
            let Some((first, rest)) = segs.split_first() else {
                return s.is_empty();
            };
            match first {
                Seg::Lit(l) => s.strip_prefix(l.as_str()).is_some_and(|r| go(rest, r)),
                Seg::Id | Seg::Digits | Seg::Rest => {
                    let ok = |c: char| match first {
                        Seg::Id => c != ':',
                        Seg::Digits => c.is_ascii_digit(),
                        _ => true,
                    };
                    let mut ends = Vec::new();
                    for (i, c) in s.char_indices() {
                        if !ok(c) {
                            break;
                        }
                        ends.push(i + c.len_utf8());
                    }
                    ends.into_iter().rev().any(|e| go(rest, &s[e..]))
                }
            }
        }
        go(&self.0, key)
    }
}

/// The scope keys of the subject, by surface.
struct ScopeKeys {
    llm: Vec<KeyPattern>,
    mcp: Vec<KeyPattern>,
    a2a: Vec<KeyPattern>,
    /// Keys a reset of everything drops whole (the new-runs set).
    whole: Vec<KeyPattern>,
    /// A model's own cooldown keys.
    model_cooldowns: Vec<KeyPattern>,
    /// A model's own rate limits (its `rate_limit_rpm` / `rate_limit_tpm`
    /// buckets, which a call through a routing group is admitted on).
    model_rates: Option<String>,
}

fn group_scope_keys(g: &str, k: &mut ScopeKeys) {
    use Seg::*;
    let lit = KeyPattern::lit;
    k.llm.push(KeyPattern(vec![lit(&format!("llm:g:{g}"))]));
    k.llm
        .push(KeyPattern(vec![lit(&format!("llm:gm:{g}:")), Id]));
    k.mcp.push(KeyPattern(vec![lit(&format!("g:{g}"))]));
    k.mcp.push(KeyPattern(vec![lit(&format!("g:{g}:s:")), Id]));
    k.mcp
        .push(KeyPattern(vec![lit(&format!("g:{g}:t:")), Rest]));
    k.mcp.push(KeyPattern(vec![
        lit(&format!("g:{g}:s:")),
        Id,
        lit(":t:"),
        Rest,
    ]));
    k.a2a.push(KeyPattern(vec![lit(&format!("a2a:g:{g}"))]));
    k.a2a.push(KeyPattern(vec![lit(&format!("a2a:inv:g:{g}"))]));
}

fn scope_keys(sel: &ScopeSelector) -> ScopeKeys {
    use Seg::*;
    let lit = KeyPattern::lit;
    let t = &sel.tenant_id;
    let mut k = ScopeKeys {
        llm: Vec::new(),
        mcp: Vec::new(),
        a2a: Vec::new(),
        whole: Vec::new(),
        model_cooldowns: Vec::new(),
        model_rates: None,
    };
    match &sel.subject {
        Subject::Group(g) => group_scope_keys(g, &mut k),
        Subject::Model(m) => {
            k.llm
                .push(KeyPattern(vec![lit("llm:gm:"), Id, lit(&format!(":{m}"))]));
            k.llm
                .push(KeyPattern(vec![lit(&format!("llm:t:{t}:m:{m}"))]));
            k.model_cooldowns
                .push(KeyPattern(vec![lit(&format!("brutor:cooldown:{m}"))]));
            k.model_cooldowns
                .push(KeyPattern(vec![lit(&format!("cooldown:{m}"))]));
            k.model_rates = Some(m.clone());
        }
        Subject::McpServer(s) => {
            k.mcp
                .push(KeyPattern(vec![lit("g:"), Id, lit(&format!(":s:{s}"))]));
            k.mcp.push(KeyPattern(vec![
                lit("g:"),
                Id,
                lit(&format!(":s:{s}:t:")),
                Rest,
            ]));
            k.mcp.push(KeyPattern(vec![lit(&format!("t:{t}:s:{s}"))]));
            k.mcp
                .push(KeyPattern(vec![lit(&format!("t:{t}:s:{s}:t:")), Rest]));
        }
        Subject::Tenant => {
            k.llm
                .push(KeyPattern(vec![lit(&format!("llm:t:{t}:m:")), Id]));
            k.mcp.push(KeyPattern(vec![lit(&format!("t:{t}:s:")), Id]));
            k.mcp.push(KeyPattern(vec![
                lit(&format!("t:{t}:s:")),
                Id,
                lit(":t:"),
                Rest,
            ]));
            k.a2a
                .push(KeyPattern(vec![lit(&format!("a2a:t:{t}:c:")), Id]));
            k.a2a
                .push(KeyPattern(vec![lit(&format!("a2a:inv:t:{t}:c:")), Id]));
            for g in &sel.tenant_groups {
                if checked_id(g).is_ok() {
                    group_scope_keys(g, &mut k);
                }
            }
        }
        Subject::ApiKey(key) => {
            k.whole.push(KeyPattern(vec![
                lit(&format!("brutor:runs:{t}:key:{key}:")),
                Digits,
                lit(":"),
                Digits,
            ]));
        }
    }
    k
}

/// The keys a frequency scope key holds: its bucket and its windows.
fn freq_keys(s: &KeyPattern, out: &mut Vec<KeyPattern>) {
    out.push(s.clone());
    for w in ["h", "d"] {
        out.push(
            KeyPattern::prefixed(&format!("brutor:mcp:q:{w}:"), s)
                .then(&[Seg::Lit(":".into()), Seg::Digits]),
        );
    }
}

/// Every key a reset of `families` (`None`: all) drops for `sel`.
pub fn reset_patterns(sel: &ScopeSelector, families: Option<&[Family]>) -> Vec<KeyPattern> {
    let k = scope_keys(sel);
    let all = families.is_none();
    let has = |f: Family| families.is_none_or(|fs| fs.contains(&f));
    let mut out = Vec::new();
    for s in &k.llm {
        if has(Family::LlmRequestRate) {
            freq_keys(s, &mut out);
            out.push(s.then(&[Seg::Lit(":rpm".into())]));
        }
        for (f, suffix) in [
            (Family::LlmInputTokens, ":itpm"),
            (Family::LlmOutputTokens, ":otpm"),
            (Family::LlmSpend, ":usd"),
        ] {
            if has(f) {
                out.push(s.then(&[Seg::Lit(suffix.into())]));
            }
        }
    }
    if let Some(m) = &k.model_rates {
        if has(Family::LlmRequestRate) {
            out.push(KeyPattern(vec![Seg::Lit(format!("brutor:mdl:{m}:rpm"))]));
        }
        if has(Family::LlmInputTokens) || has(Family::LlmOutputTokens) {
            out.push(KeyPattern(vec![Seg::Lit(format!("brutor:mdl:{m}:tpm"))]));
        }
    }
    if has(Family::McpToolRate) {
        for s in &k.mcp {
            freq_keys(s, &mut out);
        }
    }
    if all {
        for s in &k.a2a {
            freq_keys(s, &mut out);
        }
        out.extend(k.whole.iter().cloned());
    }
    out
}

/// Every cooldown key a release drops for `sel`.
pub fn cooldown_patterns(sel: &ScopeSelector) -> Vec<KeyPattern> {
    let k = scope_keys(sel);
    let mut out: Vec<KeyPattern> = k
        .llm
        .iter()
        .chain(&k.mcp)
        .chain(&k.a2a)
        .map(|s| KeyPattern::prefixed("brutor:mcp:cd:", s))
        .collect();
    out.extend(k.model_cooldowns);
    out
}

/// Delete the keys an action found, in one step, once per action.
///
/// KEYS[1] the action's marker, KEYS[2..] the keys. ARGV[1] the marker's TTL
/// (ms). Returns `{0, removed}` when this run applied it, `{1, removed}`
/// when an earlier run had.
const DROP_LUA: &str = r#"
local done = redis.call('GET', KEYS[1])
if done then return {1, tonumber(done)} end
local n = 0
for i = 2, #KEYS do
  n = n + redis.call('DEL', KEYS[i])
end
redis.call('SET', KEYS[1], n, 'PX', tonumber(ARGV[1]))
return {0, n}
"#;

/// How many keys one `SCAN` step looks at.
const SCAN_COUNT: usize = 1000;

/// What an action did on the shared counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SharedOutcome {
    /// This replica's run applied it.
    Applied { removed: u64 },
    /// Another replica's run had.
    AlreadyApplied { removed: u64 },
    /// The shared counters could not be reached.
    Unreachable { error: String },
}

/// What an action did, on the shared counters and on this replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeOutcome {
    pub shared: SharedOutcome,
    /// Keys removed from this replica's own store.
    pub local_removed: u64,
}

impl ScopeOutcome {
    /// Applied everywhere it had to be.
    pub fn applied(&self) -> bool {
        !matches!(self.shared, SharedOutcome::Unreachable { .. })
    }
}

/// What a recycle did to this replica's Redis connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecycleOutcome {
    /// The connection's id on the server before and after.
    pub previous_client_id: i64,
    pub client_id: i64,
}

fn marker_key(correlation_id: &str) -> String {
    format!("brutor:sysop:done:{correlation_id}")
}

impl UsageState {
    async fn drop_patterns(&self, correlation_id: &str, patterns: &[KeyPattern]) -> ScopeOutcome {
        let local_removed = {
            let mut tx = self.mem.lock(super::now_epoch_ms());
            tx.del_where(|k| patterns.iter().any(|p| p.matches(k))) as u64
        };
        let Some(redis) = self.redis.as_ref() else {
            // The in-process store is the only one (tests).
            return ScopeOutcome {
                shared: SharedOutcome::Applied {
                    removed: local_removed,
                },
                local_removed,
            };
        };
        let mut conn = redis.clone();
        let marker = marker_key(correlation_id);
        let call = async {
            // Found without blocking the store (SCAN steps, each answered on
            // its own), then deleted in one atomic script. A key made after
            // the search began is usage after the reset.
            let mut keys = std::collections::BTreeSet::new();
            let already: bool = redis::cmd("EXISTS")
                .arg(&marker)
                .query_async(&mut conn)
                .await?;
            if !already {
                let mut globs: std::collections::BTreeMap<String, Vec<&KeyPattern>> =
                    std::collections::BTreeMap::new();
                for p in patterns {
                    globs.entry(p.scan_glob()).or_default().push(p);
                }
                for (glob, of) in &globs {
                    let mut cursor: u64 = 0;
                    loop {
                        let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                            .arg(cursor)
                            .arg("MATCH")
                            .arg(glob)
                            .arg("COUNT")
                            .arg(SCAN_COUNT)
                            .query_async(&mut conn)
                            .await?;
                        keys.extend(
                            batch
                                .into_iter()
                                .filter(|k| of.iter().any(|p| p.matches(k))),
                        );
                        if next == 0 {
                            break;
                        }
                        cursor = next;
                    }
                }
            }
            let lua = redis::Script::new(DROP_LUA);
            let mut script = lua.prepare_invoke();
            script.key(&marker);
            for k in &keys {
                script.key(k);
            }
            script
                .arg(MARKER_TTL_MS)
                .invoke_async::<(i64, i64)>(&mut conn)
                .await
        };
        // The search walks the keyspace: longer than one admission may take.
        let short = self.store.known_unreachable();
        let answer = match short {
            Some(e) => Ok(Err(e)),
            None => tokio::time::timeout(STORE_DEADLINE * 5, call).await,
        };
        let shared = match answer {
            Ok(Ok((0, n))) => SharedOutcome::Applied {
                removed: n.max(0) as u64,
            },
            Ok(Ok((_, n))) => SharedOutcome::AlreadyApplied {
                removed: n.max(0) as u64,
            },
            Ok(Err(e)) => {
                if is_unreachable(&e) {
                    self.store.note_unreachable(&e);
                }
                SharedOutcome::Unreachable {
                    error: e.to_string(),
                }
            }
            Err(_) => SharedOutcome::Unreachable {
                error: super::store::deadline_error().to_string(),
            },
        };
        ScopeOutcome {
            shared,
            local_removed,
        }
    }

    /// Reset the limit state `families` (`None`: all) of `sel`: atomically
    /// on the shared counters, once per `correlation_id`, and on this
    /// replica's own store.
    pub async fn reset_scope(
        &self,
        correlation_id: &str,
        sel: &ScopeSelector,
        families: Option<&[Family]>,
    ) -> ScopeOutcome {
        self.drop_patterns(correlation_id, &reset_patterns(sel, families))
            .await
    }

    /// Release every cooldown of `sel`, the same way as [`Self::reset_scope`].
    pub async fn clear_cooldown_scope(
        &self,
        correlation_id: &str,
        sel: &ScopeSelector,
    ) -> ScopeOutcome {
        self.drop_patterns(correlation_id, &cooldown_patterns(sel))
            .await
    }

    /// Close this replica's Redis connection on the server and open a new
    /// one. Every handle of this replica shares the one multiplexed
    /// connection, so all of them are on the new one when this returns.
    /// A command in flight on the old connection at that instant fails, and
    /// its call is refused as unavailable.
    pub async fn recycle_store(&self) -> Result<RecycleOutcome, redis::RedisError> {
        let Some(redis) = self.redis.as_ref() else {
            return Err(redis::RedisError::from((
                redis::ErrorKind::ClientError,
                "this gateway holds no Redis connection",
            )));
        };
        // Sent even while the store is known unreachable, and recording
        // nothing: the command the closed connection fails is expected, and
        // is no outage.
        let mut conn = redis.without_short_circuit();
        let previous: i64 =
            super::store::within_deadline(redis::cmd("CLIENT").arg("ID").query_async(&mut conn))
                .await?;
        let _: i64 = super::store::within_deadline(
            redis::cmd("CLIENT")
                .arg("KILL")
                .arg("ID")
                .arg(previous)
                .arg("SKIPME")
                .arg("no")
                .query_async(&mut conn),
        )
        .await?;
        // The manager reopens the connection on the first command that finds
        // it closed; that command fails, the next one is on the new one.
        let deadline = tokio::time::Instant::now() + STORE_DEADLINE * 5;
        loop {
            match super::store::within_deadline(
                redis::cmd("CLIENT").arg("ID").query_async::<i64>(&mut conn),
            )
            .await
            {
                Ok(id) if id != previous => {
                    return Ok(RecycleOutcome {
                        previous_client_id: previous,
                        client_id: id,
                    });
                }
                Ok(_) | Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Ok(_) => {
                    return Err(redis::RedisError::from((
                        redis::ErrorKind::ClientError,
                        "the connection was not reopened",
                    )));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(scope: &str, id: &str) -> ScopeSelector {
        ScopeSelector::parse("t1", scope, id).unwrap()
    }

    fn any_match(ps: &[KeyPattern], key: &str) -> bool {
        ps.iter().any(|p| p.matches(key))
    }

    #[test]
    fn a_group_reset_drops_the_groups_rate_state_and_nothing_else() {
        let ps = reset_patterns(&sel("group", "g1"), None);
        for hit in [
            "llm:g:g1",
            "llm:g:g1:rpm",
            "llm:g:g1:itpm",
            "llm:g:g1:otpm",
            "llm:g:g1:usd",
            "llm:gm:g1:m1",
            "llm:gm:g1:m1:rpm",
            "brutor:mcp:q:h:llm:g:g1:493000",
            "brutor:mcp:q:d:llm:gm:g1:m1:20000",
            "g:g1",
            "g:g1:s:srv",
            "g:g1:t:tool",
            "g:g1:t:ns:tool",
            "g:g1:s:srv:t:tool",
            "brutor:mcp:q:h:g:g1:s:srv:t:tool:493000",
            "a2a:g:g1",
            "a2a:inv:g:g1",
            "brutor:mcp:q:d:a2a:inv:g:g1:20000",
        ] {
            assert!(any_match(&ps, hit), "{hit}");
        }
        for miss in [
            "llm:g:g10",
            "llm:g:g10:rpm",
            "g:g10",
            "g:g10:s:srv",
            "llm:gm:g10:m1",
            "brutor:mcp:q:h:g:g10:493000",
            "brutor:mcp:cd:g:g1",
            "brutor:llm_slot:llm:g:g1",
            "brutor:hold:x",
            "brutor:uq:d:cost:grp:g1:20000",
            "brutor:run:t1:r:cost",
            "llm:t:t1:m:m1",
        ] {
            assert!(!any_match(&ps, miss), "{miss}");
        }
    }

    #[test]
    fn a_reset_of_one_kind_drops_only_that_kinds_keys() {
        let ps = reset_patterns(&sel("group", "g1"), Some(&[Family::LlmInputTokens]));
        assert!(any_match(&ps, "llm:g:g1:itpm"));
        assert!(any_match(&ps, "llm:gm:g1:m1:itpm"));
        for miss in [
            "llm:g:g1",
            "llm:g:g1:rpm",
            "llm:g:g1:otpm",
            "g:g1",
            "a2a:g:g1",
        ] {
            assert!(!any_match(&ps, miss), "{miss}");
        }
        let mcp = reset_patterns(&sel("group", "g1"), Some(&[Family::McpToolRate]));
        assert!(any_match(&mcp, "g:g1:s:srv:t:tool"));
        assert!(!any_match(&mcp, "llm:g:g1"));
    }

    #[test]
    fn a_model_and_a_server_reset_cross_their_groups_within_the_tenant() {
        let m = reset_patterns(&sel("model", "m1"), None);
        assert!(any_match(&m, "llm:gm:g1:m1") && any_match(&m, "llm:gm:g2:m1:otpm"));
        assert!(any_match(&m, "llm:t:t1:m:m1:rpm"));
        assert!(any_match(&m, "brutor:mdl:m1:rpm") && any_match(&m, "brutor:mdl:m1:tpm"));
        assert!(!any_match(&m, "llm:t:t2:m:m1"), "another tenant's");
        assert!(!any_match(&m, "llm:gm:g1:m10"));
        let s = reset_patterns(&sel("mcp_server", "s1"), None);
        assert!(any_match(&s, "g:g1:s:s1") && any_match(&s, "g:g9:s:s1:t:x"));
        assert!(any_match(&s, "t:t1:s:s1:t:x") && !any_match(&s, "t:t2:s:s1"));
        assert!(!any_match(&s, "g:g1:s:s10"));
    }

    #[test]
    fn a_tenant_reset_takes_its_groups_too() {
        let mut t = sel("tenant", "t1");
        t.tenant_groups = vec!["g1".into(), "g2".into()];
        let ps = reset_patterns(&t, None);
        for hit in [
            "llm:t:t1:m:m1",
            "t:t1:s:s1",
            "a2a:t:t1:c:c1",
            "g:g2",
            "llm:g:g1:usd",
        ] {
            assert!(any_match(&ps, hit), "{hit}");
        }
        assert!(!any_match(&ps, "g:g3") && !any_match(&ps, "t:t2:s:s1"));
    }

    #[test]
    fn an_api_key_reset_drops_the_runs_it_started() {
        let ps = reset_patterns(&sel("api_key", "k1"), None);
        assert!(any_match(&ps, "brutor:runs:t1:key:k1:3600:497000"));
        assert!(!any_match(&ps, "brutor:runs:t1:key:k10:3600:497000"));
        assert!(!any_match(&ps, "brutor:runs:t1:agent:a1:3600:497000"));
        assert!(
            reset_patterns(&sel("api_key", "k1"), Some(&[Family::LlmRequestRate])).is_empty(),
            "the runs set is a reset of everything"
        );
    }

    #[test]
    fn a_release_drops_cooldowns_only() {
        let ps = cooldown_patterns(&sel("model", "m1"));
        for hit in [
            "brutor:mcp:cd:llm:gm:g1:m1",
            "brutor:mcp:cd:llm:t:t1:m:m1",
            "brutor:cooldown:m1",
            "cooldown:m1",
        ] {
            assert!(any_match(&ps, hit), "{hit}");
        }
        assert!(!any_match(&ps, "llm:gm:g1:m1") && !any_match(&ps, "brutor:cooldown:m10"));
        let g = cooldown_patterns(&sel("group", "g1"));
        assert!(any_match(&g, "brutor:mcp:cd:g:g1:s:x:t:y"));
        assert!(!any_match(&g, "g:g1"));
    }

    #[test]
    fn what_cannot_be_named_is_refused() {
        assert_eq!(
            ScopeSelector::parse("t1", "user", "u1").unwrap_err(),
            ScopeError::NoStateForScope("user".into())
        );
        assert!(matches!(
            ScopeSelector::parse("t1", "group", "g:1"),
            Err(ScopeError::BadId(_))
        ));
        assert!(matches!(
            ScopeSelector::parse("t1", "group", ""),
            Err(ScopeError::BadId(_))
        ));
        assert!(matches!(
            ScopeSelector::parse("t1", "tenant", "t2"),
            Err(ScopeError::BadId(_))
        ));
        for k in ["llm_concurrent", "mcp_session_rate", "anything"] {
            assert_eq!(
                Family::parse(k).unwrap_err(),
                ScopeError::NotResettable(k.into())
            );
        }
    }

    #[test]
    fn the_glob_escapes_what_is_special() {
        let p = KeyPattern(vec![Seg::Lit("a-b.c*d[".into()), Seg::Id]);
        assert_eq!(p.scan_glob(), "a-b.c\\*d\\[*");
        assert!(p.matches("a-b.c*d[x") && !p.matches("a-b.c*d[x:y"));
    }

    #[tokio::test]
    async fn a_reset_on_the_in_process_store_drops_its_keys() {
        let s = UsageState::new(None);
        s.seed_key_if_absent("llm:g:g1:rpm", 3, 60).await.unwrap();
        s.seed_key_if_absent("llm:g:g2:rpm", 3, 60).await.unwrap();
        let out = s.reset_scope("c1", &sel("group", "g1"), None).await;
        assert_eq!(out.local_removed, 1);
        assert!(out.applied());
        assert_eq!(s.counter_value("llm:g:g1:rpm").await.unwrap(), 0);
        assert_eq!(s.counter_value("llm:g:g2:rpm").await.unwrap(), 3);
    }
}

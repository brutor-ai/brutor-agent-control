// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// Agent runtime authorization — "actions, not access".
//
// When a request's actor is an agent principal (Agent Identity), every
// governed action (LLM call, MCP tool call, A2A call, skill execution) is
// decided here against that agent's grants, AND combined strictest-wins with
// the existing resource-group ACL decision. This is the per-agent enforcement
// plane: a decision per action, not a static access grant.
//
// This module is the PURE decision core (no DB, no async) so it can be
// exhaustively unit-tested. The DB load of an agent's grants and the wiring
// into the request path live alongside the route handlers; they call
// `decide()` with grants already materialized.

use brutor_time::UtcDateTime;

/// The three possible authorization effects, ordered by strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    ApprovalRequired,
    Deny,
}

impl Decision {
    /// Strictness rank — higher is stricter. Used for strictest-wins merges.
    fn rank(self) -> u8 {
        match self {
            Decision::Allow => 1,
            Decision::ApprovalRequired => 2,
            Decision::Deny => 3,
        }
    }

    /// The stricter of two decisions.
    pub fn strictest(self, other: Decision) -> Decision {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// The decision [`Self::as_str`] names; `None` for any other text.
    pub fn parse(s: &str) -> Option<Decision> {
        [Decision::Allow, Decision::ApprovalRequired, Decision::Deny]
            .into_iter()
            .find(|d| d.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        use crate::constants::agent_decision;
        match self {
            Decision::Allow => agent_decision::ALLOW,
            Decision::ApprovalRequired => agent_decision::APPROVAL_REQUIRED,
            Decision::Deny => agent_decision::DENY,
        }
    }
}

/// Per-grant `constraints` (the `agent_grants.constraints` JSONB), as read by
/// [`GrantConstraints::parse`]. An absent field is "no constraint". A matched
/// grant whose constraints are violated is downgraded to `Deny`; a grant
/// whose stored constraints cannot be read denies ([`Grant::unreadable`]).
///
/// The schema is closed and is the Control Plane's
/// (`tests/fixtures/grant_constraint_cases.json` holds both planes to it):
/// every action type takes `rate`, `time_window` and `max_delegation_depth`;
/// the action types whose targets have risk classes ([`RISK_ACTION_TYPES`]:
/// an MCP tool, a skill, an agent card's capability) also take
/// `deny_tool_risk`. A model has none.
#[derive(Debug, Clone, Default)]
pub struct GrantConstraints {
    /// Rate limit: at most `max` matched actions per `window`.
    pub rate: Option<RateConstraint>,
    /// Allowed wall-clock window (UTC). The grant is inert outside it.
    pub time_window: Option<TimeWindowConstraint>,
    /// The deepest delegation step this grant authorizes: a call whose
    /// delegation depth is greater is refused. Enforced on every surface.
    pub max_delegation_depth: Option<u32>,
    /// Deny the action if the target's risk classes intersect this set
    /// (e.g. `["destructive"]` blocks any MCP tool flagged destructive). An
    /// MCP tool's classes derive from its annotation hints; a skill's and an
    /// agent card capability's are the ones each declares. A target whose
    /// classes are not known is refused. [`RISK_ACTION_TYPES`] only.
    pub deny_tool_risk: Option<Vec<String>>,
}

/// `{ "max": <1..=RATE_MAX_LIMIT>, "window": "hour"|"day"|"month" }`.
#[derive(Debug, Clone)]
pub struct RateConstraint {
    pub max: i64,
    /// "hour" (when omitted) | "day" | "month".
    pub window: String,
}

/// `{ "days": [0..6], "start": "HH:MM", "end": "HH:MM" }` — all UTC, `days`
/// uses 0=Sunday..6=Saturday. Any field may be omitted.
#[derive(Debug, Clone, Default)]
pub struct TimeWindowConstraint {
    pub days: Option<Vec<u32>>,
    pub start: Option<String>,
    pub end: Option<String>,
}

/// One thing wrong with a grant's constraints: the key (dotted for a nested
/// field) and what is wrong with it. The Control Plane answers the same
/// problems, word for word, when it refuses the grant at save.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConstraintProblem {
    pub key: String,
    pub problem: String,
}

/// The risk classes `deny_tool_risk` names ([`tool_risk_attributes`]).
pub const TOOL_RISK_CLASSES: [&str; 4] = ["destructive", "idempotent", "open_world", "read_only"];
/// The windows a `rate` counts over; `hour` when omitted.
pub const RATE_WINDOWS: [&str; 3] = ["hour", "day", "month"];
/// The deepest `max_delegation_depth` a grant may state (the chain's own
/// absolute cap).
pub const MAX_DELEGATION_DEPTH_LIMIT: i64 = 32;
/// The largest `rate.max`.
pub const RATE_MAX_LIMIT: i64 = 1_000_000_000;

/// The action types whose targets have risk classes: the grants that take
/// `deny_tool_risk`.
pub const RISK_ACTION_TYPES: [&str; 3] = ["mcp_tool", "skill_exec", "a2a_call"];

/// The constraint keys a grant of `action_type` takes, sorted.
pub fn constraint_keys(action_type: &str) -> &'static [&'static str] {
    if RISK_ACTION_TYPES.contains(&action_type) {
        &[
            "deny_tool_risk",
            "max_delegation_depth",
            "rate",
            "time_window",
        ]
    } else {
        &["max_delegation_depth", "rate", "time_window"]
    }
}

/// A JSON whole number (not a boolean, not a number written with a fraction
/// or an exponent) inside `lo..=hi`.
fn whole_in(v: &serde_json::Value, lo: i64, hi: i64) -> Option<i64> {
    let n = v.as_i64()?;
    (lo..=hi).contains(&n).then_some(n)
}

/// `HH:MM`, 00:00 to 23:59, two digits each.
fn is_hhmm(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5 && b[2] == b':' && parse_hhmm(s).is_some() && {
        [0, 1, 3, 4].iter().all(|&i| b[i].is_ascii_digit())
    }
}

impl GrantConstraints {
    /// Read a grant's stored `constraints` for a grant of `action_type`, or
    /// every problem with them (sorted by key). Nothing is skipped and
    /// nothing is defaulted: a value this does not accept is a problem, and
    /// a grant with a problem is unreadable, which denies.
    pub fn parse(
        action_type: &str,
        stored: Option<&serde_json::Value>,
    ) -> Result<Self, Vec<ConstraintProblem>> {
        let mut problems = Vec::new();
        let mut problem = |key: &str, text: String| {
            problems.push(ConstraintProblem {
                key: key.to_string(),
                problem: text,
            })
        };
        let mut out = Self::default();
        let obj = match stored {
            None | Some(serde_json::Value::Null) => return Ok(out),
            Some(serde_json::Value::Object(o)) => o,
            Some(_) => {
                problem("constraints", "must be an object or null".into());
                return Err(problems);
            }
        };
        let allowed = constraint_keys(action_type);
        for (key, value) in obj {
            match key.as_str() {
                "rate" => match value.as_object() {
                    None => problem(
                        "rate",
                        "must be an object with max and, optionally, window".into(),
                    ),
                    Some(r) => {
                        let mut max = None;
                        match r.get("max") {
                            None => problem("rate.max", "is required".into()),
                            Some(m) => match whole_in(m, 1, RATE_MAX_LIMIT) {
                                Some(n) => max = Some(n),
                                None => problem(
                                    "rate.max",
                                    format!("must be a whole number from 1 to {RATE_MAX_LIMIT}"),
                                ),
                            },
                        }
                        let mut window = Some("hour".to_string());
                        if let Some(w) = r.get("window") {
                            window = w
                                .as_str()
                                .filter(|w| RATE_WINDOWS.contains(w))
                                .map(str::to_owned);
                            if window.is_none() {
                                problem("rate.window", "must be hour, day or month".into());
                            }
                        }
                        for field in r.keys().filter(|k| *k != "max" && *k != "window") {
                            problem(
                                &format!("rate.{field}"),
                                "unknown field; rate takes max and window".into(),
                            );
                        }
                        if let (Some(max), Some(window)) = (max, window) {
                            out.rate = Some(RateConstraint { max, window });
                        }
                    }
                },
                "time_window" => match value.as_object() {
                    None => problem(
                        "time_window",
                        "must be an object with days, start and end (each optional)".into(),
                    ),
                    Some(t) => {
                        let mut tw = TimeWindowConstraint::default();
                        if let Some(d) = t.get("days") {
                            let days: Option<Vec<u32>> = d.as_array().and_then(|arr| {
                                arr.iter()
                                    .map(|x| whole_in(x, 0, 6).map(|n| n as u32))
                                    .collect()
                            });
                            let distinct = days.as_ref().is_some_and(|d| {
                                !d.is_empty()
                                    && d.iter().collect::<std::collections::BTreeSet<_>>().len()
                                        == d.len()
                            });
                            if distinct {
                                tw.days = days;
                            } else {
                                problem(
                                    "time_window.days",
                                    "must be a non-empty list of distinct whole numbers from 0 \
                                     (Sunday) to 6 (Saturday)"
                                        .into(),
                                );
                            }
                        }
                        for (field, slot) in [("start", &mut tw.start), ("end", &mut tw.end)] {
                            if let Some(v) = t.get(field) {
                                match v.as_str().filter(|s| is_hhmm(s)) {
                                    Some(s) => *slot = Some(s.to_string()),
                                    None => problem(
                                        &format!("time_window.{field}"),
                                        "must be a time HH:MM from 00:00 to 23:59".into(),
                                    ),
                                }
                            }
                        }
                        for field in t
                            .keys()
                            .filter(|k| !["days", "start", "end"].contains(&k.as_str()))
                        {
                            problem(
                                &format!("time_window.{field}"),
                                "unknown field; time_window takes days, start and end".into(),
                            );
                        }
                        out.time_window = Some(tw);
                    }
                },
                "max_delegation_depth" => match whole_in(value, 0, MAX_DELEGATION_DEPTH_LIMIT) {
                    Some(n) => out.max_delegation_depth = Some(n as u32),
                    None => problem(
                        "max_delegation_depth",
                        format!("must be a whole number from 0 to {MAX_DELEGATION_DEPTH_LIMIT}"),
                    ),
                },
                "deny_tool_risk" if !allowed.contains(&"deny_tool_risk") => problem(
                    "deny_tool_risk",
                    format!(
                        "applies to mcp_tool, skill_exec and a2a_call grants only: a \
                         {action_type} target has no risk classes"
                    ),
                ),
                "deny_tool_risk" => {
                    let classes: Option<Vec<String>> = value.as_array().and_then(|arr| {
                        arr.iter()
                            .map(|x| {
                                x.as_str()
                                    .filter(|s| TOOL_RISK_CLASSES.contains(s))
                                    .map(str::to_owned)
                            })
                            .collect()
                    });
                    match classes.filter(|c| {
                        !c.is_empty()
                            && c.iter().collect::<std::collections::BTreeSet<_>>().len() == c.len()
                    }) {
                        Some(c) => out.deny_tool_risk = Some(c),
                        None => problem(
                            "deny_tool_risk",
                            format!(
                                "must be a non-empty list of distinct risk classes: {}",
                                TOOL_RISK_CLASSES.join(", ")
                            ),
                        ),
                    }
                }
                "max_depth" => problem(
                    "max_depth",
                    "unknown constraint; the delegation depth cap is max_delegation_depth".into(),
                ),
                other => problem(
                    other,
                    format!(
                        "unknown constraint; a {action_type} grant takes {}",
                        allowed.join(", ")
                    ),
                ),
            }
        }
        if problems.is_empty() {
            Ok(out)
        } else {
            problems.sort();
            Err(problems)
        }
    }
}

/// Compute a tool's risk-attribute set from its MCP annotation hints, applying
/// the MCP spec defaults (a tool with no annotations is treated as
/// `destructive` + `open_world` — conservative for governance). Pure.
pub fn tool_risk_attributes(annotations: Option<&serde_json::Value>) -> Vec<String> {
    let ann = annotations.and_then(|a| a.as_object());
    let hint = |k: &str, default: bool| -> bool {
        ann.and_then(|o| o.get(k))
            .and_then(|v| v.as_bool())
            .unwrap_or(default)
    };
    let read_only = hint("readOnlyHint", false);
    // Spec: destructiveHint default true, but meaningless (false) for read-only.
    let destructive = if read_only {
        false
    } else {
        hint("destructiveHint", true)
    };
    // Spec: idempotentHint default false; a read-only tool is idempotent.
    let idempotent = if read_only {
        true
    } else {
        hint("idempotentHint", false)
    };
    let open_world = hint("openWorldHint", true);
    let mut attrs = Vec::new();
    if read_only {
        attrs.push("read_only".to_string());
    }
    if destructive {
        attrs.push("destructive".to_string());
    }
    if idempotent {
        attrs.push("idempotent".to_string());
    }
    if open_world {
        attrs.push("open_world".to_string());
    }
    attrs
}

/// What the gateway knows of an action target's risk classes: the input of a
/// grant's `deny_tool_risk` (and of autonomy's read/write classification).
///
/// Absence of knowledge is never an empty set. A tool's classes are
/// [`ToolRisk::Classes`] only when a definition of the tool was read
/// ([`ToolRisk::of_definition`]); a tool no definition is known of is
/// [`ToolRisk::Unknown`]. A skill's and an agent card capability's classes
/// are the ones it declares, and unknown when it declares none. A target
/// that has no risk classes at all (a model, an MCP resource or prompt) is
/// [`ToolRisk::NotATool`]. A grant that denies tool risk refuses an unknown
/// risk (`tool_risk_unknown`): only known classes can satisfy it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRisk {
    /// A target that has no risk classes (a model, an MCP resource or
    /// prompt): no tool risk applies.
    NotATool,
    /// The tool's classes, read from a definition of it.
    Classes(Vec<String>),
    /// No usable definition of the tool is known.
    Unknown(RiskUnknown),
}

/// Why a tool's risk classes are not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskUnknown {
    /// No definition lists the tool: the server was never discovered, or the
    /// tool appeared after discovery and no listing of it has been seen.
    NotDiscovered,
    /// A definition lists the tool, but its annotations are not an object.
    Unreadable,
    /// The definitions could not be read (a database error).
    LookupFailed,
    /// A skill or an agent card capability that declares no risk classes.
    NotDeclared,
}

impl RiskUnknown {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskUnknown::NotDiscovered => "not discovered",
            RiskUnknown::Unreadable => "annotations unreadable",
            RiskUnknown::LookupFailed => "definitions unreadable",
            RiskUnknown::NotDeclared => "no risk classes declared",
        }
    }
}

impl ToolRisk {
    /// The risk of the tool `definition` (an MCP tool object) describes: its
    /// annotation hints with the MCP defaults ([`tool_risk_attributes`]);
    /// annotations that are present and not an object are unreadable.
    pub fn of_definition(definition: &serde_json::Value) -> ToolRisk {
        match definition.get("annotations") {
            None | Some(serde_json::Value::Null) => ToolRisk::Classes(tool_risk_attributes(None)),
            Some(a) if a.is_object() => ToolRisk::Classes(tool_risk_attributes(Some(a))),
            Some(_) => ToolRisk::Unknown(RiskUnknown::Unreadable),
        }
    }

    /// The risk a target declares: `declaration` is its list of risk
    /// classes ([`TOOL_RISK_CLASSES`]), sorted and without repeats. No
    /// declaration is unknown ([`RiskUnknown::NotDeclared`]); a declaration
    /// that is not a list of known classes is unknown
    /// ([`RiskUnknown::Unreadable`]), never an empty set.
    pub fn of_declaration(declaration: Option<&serde_json::Value>) -> ToolRisk {
        let Some(value) = declaration.filter(|v| !v.is_null()) else {
            return ToolRisk::Unknown(RiskUnknown::NotDeclared);
        };
        let classes: Option<Vec<String>> = value.as_array().and_then(|items| {
            items
                .iter()
                .map(|c| {
                    c.as_str()
                        .filter(|c| TOOL_RISK_CLASSES.contains(c))
                        .map(str::to_owned)
                })
                .collect()
        });
        match classes {
            Some(mut classes) => {
                classes.sort();
                classes.dedup();
                ToolRisk::Classes(classes)
            }
            None => ToolRisk::Unknown(RiskUnknown::Unreadable),
        }
    }

    /// Whether the classes were read from a definition of the tool.
    pub fn is_known(&self) -> bool {
        matches!(self, ToolRisk::Classes(_))
    }

    /// The known classes; none when they are not known (which autonomy reads
    /// as side-effecting).
    pub fn classes(&self) -> &[String] {
        match self {
            ToolRisk::Classes(c) => c,
            ToolRisk::NotATool | ToolRisk::Unknown(_) => &[],
        }
    }
}

/// Parse "HH:MM" to minutes-since-midnight.
fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

/// Whether `now` (UTC) falls inside the time window. A window with no fields is
/// always open. Supports overnight ranges (start > end).
pub fn time_window_allows(tw: &TimeWindowConstraint, now: UtcDateTime) -> bool {
    if let Some(days) = &tw.days {
        // 0=Sun..6=Sat.
        let dow_sun0 = now.days_from_sunday();
        if !days.contains(&dow_sun0) {
            return false;
        }
    }
    let start = tw.start.as_deref().and_then(parse_hhmm);
    let end = tw.end.as_deref().and_then(parse_hhmm);
    if start.is_none() && end.is_none() {
        return true;
    }
    let now_min = now.hour() * 60 + now.minute();
    match (start, end) {
        (Some(s), Some(e)) if s <= e => now_min >= s && now_min < e,
        (Some(s), Some(e)) => now_min >= s || now_min < e, // overnight window
        (Some(s), None) => now_min >= s,
        (None, Some(e)) => now_min < e,
        (None, None) => true,
    }
}

/// Map a window string to a `QuotaWindow` (defaults to hour).
pub fn rate_quota_window(window: &str) -> crate::services::cache::usage_state::QuotaWindow {
    use crate::services::cache::usage_state::QuotaWindow;
    match window {
        "day" => QuotaWindow::Day,
        "month" => QuotaWindow::Month,
        _ => QuotaWindow::Hour,
    }
}

/// One agent grant, already materialized from `agent_grants`.
#[derive(Debug, Clone)]
pub struct Grant {
    pub id: String,
    /// `agent_grants.revision`: which version of the grant this is. `None`
    /// only for a grant re-read from a recorded contract that does not name
    /// it.
    pub revision: Option<i32>,
    /// "llm_call" | "mcp_tool" | "a2a_call" | "skill_exec".
    pub action_type: String,
    /// Glob over the action target (model / tool / card / skill). "*" = any.
    pub target: String,
    pub effect: Decision,
    pub enabled: bool,
    /// Unix seconds; `None` = never expires.
    pub expires_at: Option<i64>,
    /// Parsed `constraints` JSON (rate / time-window / depth / tool risk).
    pub constraints: GrantConstraints,
    /// Why the grant's stored constraints cannot be read, when they cannot:
    /// such a grant is a `deny` grant ([`Grant::unreadable`]).
    pub unreadable: Option<String>,
}

/// One `agent_grants` row as stored, before it is read.
#[derive(Debug, Clone)]
pub struct StoredGrant {
    pub id: String,
    pub revision: Option<i32>,
    pub action_type: String,
    pub target: String,
    pub effect: String,
    pub enabled: bool,
    pub expires_at: Option<i64>,
    pub constraints: Option<serde_json::Value>,
}

/// The reason a grant with unreadable constraints gives for its denial.
pub const UNREADABLE_REASON: &str = "agent grant constraints unreadable";

/// The reason a grant whose target names no server gives for its denial.
pub const UNREADABLE_TARGET_REASON: &str = "agent grant target unreadable";

/// Grants whose unreadable constraints have been logged, so each is logged
/// once per process and a hot grant does not flood the log.
static LOGGED_UNREADABLE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();
const LOGGED_UNREADABLE_CAP: usize = 4096;

impl Grant {
    /// Read one stored grant. An effect this build does not know is `deny`,
    /// and so is a grant whose constraints cannot be read: a constraint the
    /// gateway cannot read must never leave the grant unbounded.
    pub fn from_stored(row: StoredGrant) -> Grant {
        let effect = match row.effect.as_str() {
            "allow" => Decision::Allow,
            "deny" => Decision::Deny,
            "approval_required" => Decision::ApprovalRequired,
            // An effect this build does not know is the most restrictive
            // one: dropping the grant would leave the resource group's
            // decision in force.
            unknown => {
                tracing::error!(
                    grant_id = %row.id,
                    effect = unknown,
                    "agent grant effect the gateway does not know; denying"
                );
                Decision::Deny
            }
        };
        // A target that does not name its server (an `mcp_tool` grant on a
        // bare tool name) cannot say which server's tool it governs. Read as
        // allowing, it would allow the tool on every server; dropped, it
        // would leave a denial or a hold it states unenforced. It denies.
        if let Some(problem) = target_problem(&row.action_type, &row.target) {
            return Grant::unreadable_target(row, problem);
        }
        let constraints = match GrantConstraints::parse(&row.action_type, row.constraints.as_ref())
        {
            Ok(c) => c,
            Err(problems) => return Grant::unreadable(row, &problems),
        };
        Grant {
            id: row.id,
            revision: row.revision,
            action_type: row.action_type,
            target: row.target,
            effect,
            enabled: row.enabled,
            expires_at: row.expires_at,
            constraints,
            unreadable: None,
        }
    }

    /// A grant whose stored constraints cannot be read: a `deny` grant on
    /// its target (whatever effect it was saved with), with no constraint
    /// (so no time window makes it inert), logged once.
    pub fn unreadable(row: StoredGrant, problems: &[ConstraintProblem]) -> Grant {
        let detail = problems
            .iter()
            .map(|p| format!("{}: {}", p.key, p.problem))
            .collect::<Vec<_>>()
            .join("; ");
        let first = LOGGED_UNREADABLE
            .get_or_init(Default::default)
            .lock()
            .map(|mut seen| seen.len() >= LOGGED_UNREADABLE_CAP || seen.insert(row.id.clone()))
            .unwrap_or(true);
        if first {
            tracing::error!(
                grant_id = %row.id,
                action_type = %row.action_type,
                problems = %detail,
                "agent grant constraints cannot be read; the grant denies (fail closed)"
            );
        }
        Grant {
            id: row.id,
            revision: row.revision,
            action_type: row.action_type,
            target: row.target,
            effect: Decision::Deny,
            enabled: row.enabled,
            expires_at: row.expires_at,
            constraints: GrantConstraints::default(),
            unreadable: Some(format!("{UNREADABLE_REASON} ({detail})")),
        }
    }

    /// A grant whose stored target cannot be read ([`target_problem`]): an
    /// `mcp_tool` grant on a bare tool name (or glob) that names no server.
    /// It is a `deny` grant on what it does state, on every server it does
    /// not (`x` reads `*/x`, `srv/` reads `srv/*`, an empty target `*/*`),
    /// whatever effect it was
    /// saved with and with no constraint, logged once: the strictest
    /// reading of a grant whose scope is not known.
    pub fn unreadable_target(row: StoredGrant, problem: &str) -> Grant {
        let first = LOGGED_UNREADABLE
            .get_or_init(Default::default)
            .lock()
            .map(|mut seen| seen.len() >= LOGGED_UNREADABLE_CAP || seen.insert(row.id.clone()))
            .unwrap_or(true);
        if first {
            tracing::error!(
                grant_id = %row.id,
                action_type = %row.action_type,
                problem,
                "agent grant target cannot be read; the grant denies on every server (fail closed)"
            );
        }
        // Each part the target does not state is any: a bare `x` denies `x`
        // on every server, `srv/` every capability of `srv`, `` all.
        let or_any = |part: &str| {
            if part.is_empty() {
                "*".to_string()
            } else {
                part.to_string()
            }
        };
        let (server, capability) = match row.target.split_once('/') {
            Some((server, capability)) => (or_any(server), or_any(capability)),
            None => ("*".to_string(), or_any(&row.target)),
        };
        Grant {
            target: mcp_target(&server, &capability),
            id: row.id,
            revision: row.revision,
            action_type: row.action_type,
            effect: Decision::Deny,
            enabled: row.enabled,
            expires_at: row.expires_at,
            constraints: GrantConstraints::default(),
            unreadable: Some(format!("{UNREADABLE_TARGET_REASON} ({problem})")),
        }
    }

    fn is_live(&self, now_unix: i64) -> bool {
        if !self.enabled || self.expires_at.is_some_and(|e| e <= now_unix) {
            return false;
        }
        // A time-windowed grant is inert outside its window.
        if let Some(tw) = &self.constraints.time_window {
            let now = UtcDateTime::from_unix(now_unix, 0).unwrap_or_else(UtcDateTime::now);
            if !time_window_allows(tw, now) {
                return false;
            }
        }
        true
    }
}

/// The outcome of an authorization decision, with the matched grant (if any)
/// for evidence stamping on proxy_logs.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub decision: Decision,
    pub matched_grant_id: Option<String>,
    /// The matched grant's revision, beside [`Self::matched_grant_id`].
    pub matched_grant_revision: Option<i32>,
    pub reason: String,
    /// When true (agent `enforcement_mode = dry_run`), a non-Allow decision is
    /// recorded as a would-block but NOT enforced — the caller logs a shadow
    /// row and proceeds. Always false for the inactive/revoked hard-deny (a
    /// revoked credential is a security boundary, not a policy in dry-run).
    pub dry_run: bool,
    /// The autonomy level in force for this call, once the autonomy gate has
    /// run. `None` when the decision was already `Deny` before that gate, so
    /// the level was never resolved — recorded as absent rather than guessed.
    pub autonomy_level: Option<&'static str>,
    /// How [`Self::autonomy_level`] was obtained (`live` / `last_known_good` /
    /// `floor`). Persisted alongside the level so a denial taken on degraded
    /// information is distinguishable after the fact from one taken on
    /// current configuration.
    pub autonomy_provenance: Option<&'static str>,
    /// The matched grant's rate as the decision observed it: the counter it
    /// was judged against. `None` when no rate was judged (no rate on the
    /// grant, refused before the rate, or the counters could not be read).
    pub rate: Option<RateRecord>,
}

impl Outcome {
    /// The decision was refused only because the matched grant's rate
    /// counter could not be read ([`RATE_UNREADABLE`]).
    pub fn rate_unreadable(&self) -> bool {
        self.decision == Decision::Deny && self.reason == RATE_UNREADABLE
    }
}

/// How a grant decision treats the matched grant's `rate`, and when the
/// decision is taken.
#[derive(Clone, Copy)]
pub enum Counters<'a> {
    /// A live call of the request whose approvals are given (`None` for a
    /// call made with no request in front of it): the rate counts the
    /// request's logical call once,
    /// atomically on the shared counters (its approved retry takes the credit
    /// its hold left instead,
    /// [`RequestApprovals`](crate::services::agent_approval::RequestApprovals)),
    /// the decision is taken now, and what it was taken against is recorded
    /// on the call's audit row ([`DecisionRecord`]).
    Live(
        &'a crate::services::cache::usage_state::UsageState,
        Option<&'a crate::services::agent_approval::RequestApprovals>,
    ),
    /// A preview of a skill's gates for the surface in front of it: it
    /// consumes nothing, judges no rate and records nothing.
    Preview,
    /// An evaluation of the call (`action_gate::GateEffect::Evaluate`): the
    /// rate is judged against the counter as it stands
    /// (`limits::would_admit`), charging nothing and recording nothing. A
    /// counter that cannot be read is refused with [`RATE_UNREADABLE`],
    /// which the evaluation reports as undetermined.
    Peek(&'a crate::services::cache::usage_state::UsageState),
    /// A replay of a recorded decision ([`judge_recorded`]): judged at the
    /// time it was taken, its rate re-decided from the counter it observed.
    /// Consumes nothing. Never given to [`decide_for_agent_with`], which
    /// reads the live configuration: it refuses it.
    Recorded(&'a DecisionRecord),
}

/// What a live grant decision was taken against, as its audit row records
/// it (`proxy_logs.pre_action_state.agent_grants`, inside the row hash). A
/// replay re-decides the step from exactly these facts under the contract it
/// names ([`judge_recorded`]), so under a contract that holds the
/// configuration the call ran with it reaches the live decision for every
/// grant constraint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRecord {
    pub action_type: String,
    pub target: String,
    /// When the decision was taken (whole seconds): a grant's `time_window`
    /// and expiry, and the identity's expiry, are judged at this time.
    pub decided_at: UtcDateTime,
    /// The delegation depth of the step (`max_delegation_depth`).
    pub depth: u32,
    /// The target's risk as the call resolved it (`deny_tool_risk`, and
    /// autonomy's read/write classification).
    pub tool_risk: ToolRisk,
    /// Whether the call needed a grant of the agent's ([`GrantRequirement`]).
    pub grant_required: bool,
    /// The resource-group decision the grant was combined with.
    pub rg_decision: Option<String>,
    /// The matched grant's rate counter, when a rate was judged.
    pub rate: Option<RateRecord>,
    /// Why the identity could not act at all when the decision was taken
    /// (no identity row in the tenant; disabled, revoked, not active or
    /// expired), or `None` when it could. An identity's standing is not a
    /// term of the AI System's contract, so a replay takes it from here
    /// rather than from the identity as it is now.
    pub identity_refused: Option<String>,
}

/// One grant's rate as a decision observed it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateRecord {
    pub grant_id: String,
    /// The window the counter counts over (`hour` | `day` | `month`).
    pub window: String,
    /// What the grant's counter held before this call: the call is within
    /// the rate when `count + 1 <= max`. `None` for the approved retry of a
    /// held call, which took the credit its hold left: the call was counted,
    /// and judged within the rate, when it was first admitted.
    pub count: Option<i64>,
}

impl DecisionRecord {
    /// The recorded resource-group decision; an unknown one is an error.
    pub fn rg(&self) -> Result<Option<Decision>, String> {
        match self.rg_decision.as_deref() {
            None => Ok(None),
            Some(s) => Decision::parse(s)
                .map(Some)
                .ok_or_else(|| format!("recorded resource-group decision {s:?} is unknown")),
        }
    }
}

/// The action type of a skill execution, whose target names a skill or one
/// script of it ([`grant_covers`]).
const SKILL_EXEC: &str = "skill_exec";

/// The action type of a model call, whose target is the model's name
/// ([`with_model_names`]).
const LLM_CALL: &str = "llm_call";

/// The action type of an MCP capability call, whose target names the server
/// and the capability: `<server id>/<capability>` ([`mcp_target`]).
pub const MCP_TOOL: &str = "mcp_tool";

/// What is wrong with an `mcp_tool` target that does not name its server,
/// word for word what the Control Plane answers when it refuses one at save.
pub const MCP_TARGET_UNQUALIFIED: &str = "an mcp_tool target names its server: \
     <server id>/<tool>, each part a name or a glob of one";

/// The decision target of a call of the capability `capability` of the MCP
/// server `server_id`: `<server id>/<capability>`. A server id has no `/`,
/// so the first `/` separates the two; a capability (a resource URI, a tool
/// name) may hold more.
pub fn mcp_target(server_id: &str, capability: &str) -> String {
    format!("{server_id}/{capability}")
}

/// The `(server, capability)` parts of a server-qualified `mcp_tool` target
/// or grant pattern: split at the first `/`, both parts non-empty. `None`
/// for a target that does not name its server.
pub fn mcp_parts(target: &str) -> Option<(&str, &str)> {
    target
        .split_once('/')
        .filter(|(server, capability)| !server.is_empty() && !capability.is_empty())
}

/// Why `target` cannot be the target of a grant (or a call) of
/// `action_type`, or `None` when it can: an `mcp_tool` target names its
/// server ([`mcp_parts`]). Every other action type's target is a glob of
/// its own.
pub fn target_problem(action_type: &str, target: &str) -> Option<&'static str> {
    (action_type == MCP_TOOL && mcp_parts(target).is_none()).then_some(MCP_TARGET_UNQUALIFIED)
}

/// Whether a grant whose target is `pattern` covers `target`. A target is
/// matched as a whole ([`glob_match`]). A `skill_exec` target names a skill
/// (`<skill id>`) or one script of it (`<skill id>/<script>`, a script run):
/// a grant on the skill covers each of its scripts, a grant on a script
/// that script only, and of the grants that cover a run the strictest
/// decides, so a grant can deny or hold one script of an allowed skill.
///
/// An `mcp_tool` target names a server and a capability
/// (`<server id>/<capability>`, [`mcp_target`]), and so does its grant
/// (`<server glob>/<capability glob>`): each part is matched against its
/// own ([`glob_match`]), so a grant on a tool of one server never reaches a
/// tool of the same name on another, and a `*` in the server part never
/// spills into the capability. A pattern or a target that does not name its
/// server covers nothing here; [`Grant::from_stored`] reads such a stored
/// grant as a denial of the capability on every server.
fn grant_covers(action_type: &str, pattern: &str, target: &str) -> bool {
    if action_type == MCP_TOOL {
        return match (mcp_parts(pattern), mcp_parts(target)) {
            (Some((server_glob, capability_glob)), Some((server, capability))) => {
                glob_match(server_glob, server) && glob_match(capability_glob, capability)
            }
            _ => false,
        };
    }
    glob_match(pattern, target)
        || (action_type == SKILL_EXEC
            && target
                .split_once('/')
                .is_some_and(|(skill, _)| glob_match(pattern, skill)))
}

/// The `skill_exec` grants of `grants` as they are matched, given the
/// tenant's skills (`(skill id, skill name)`, one per version).
///
/// A skill's call target is its version's id (`<skill id>[/<script>]`, the
/// id of the version that runs). A grant may name the skill instead, by its
/// name (`<skill name>` or `<skill name>/<script>`): the identity a skill
/// keeps across its versions, the one configuration as code writes. Such a
/// grant covers every version of the name: it is matched as one copy per
/// version, its target the version's id (the same grant: its id, effect and
/// constraints, so a rate is one counter). A version added later is covered
/// as soon as it exists, so a deny or a hold by name never misses a new
/// version. The version a group reaches stays a separate control (pins,
/// assignments). A target that names no skill of the tenant by name (an id,
/// a glob) is matched as it is written.
pub fn with_skill_versions(grants: Vec<Grant>, skills: &[(String, String)]) -> Vec<Grant> {
    let mut out = Vec::with_capacity(grants.len());
    for g in grants {
        if g.action_type == SKILL_EXEC {
            let (skill, script) = match g.target.split_once('/') {
                Some((skill, script)) => (skill, Some(script)),
                None => (g.target.as_str(), None),
            };
            if !skill.contains(['*', '?']) {
                for (id, _) in skills.iter().filter(|(_, name)| name == skill) {
                    let mut copy = g.clone();
                    copy.target = match script {
                        Some(script) => format!("{id}/{script}"),
                        None => id.clone(),
                    };
                    out.push(copy);
                }
            }
        }
        out.push(g);
    }
    out
}

/// The `llm_call` grants of `grants` as they are matched, given the
/// tenant's models (`(model name, provider model name)`).
///
/// A model call is decided against the model's own name, unique in the
/// tenant. A grant may name it so (what configuration as code writes, a
/// Model's name), or name the provider model it calls (`gpt-4o*`, the
/// admin API's long-standing form): such a grant is matched as one more
/// copy per model whose provider model name it matches, its target that
/// model's name (the same grant: its id, effect and constraints). A grant
/// on one Model's name never reaches another Model that calls the same
/// provider model.
pub fn with_model_names(grants: Vec<Grant>, models: &[(String, String)]) -> Vec<Grant> {
    let mut out = Vec::with_capacity(grants.len());
    for g in grants {
        if g.action_type == LLM_CALL {
            for (name, provider_model) in models {
                if glob_match(&g.target, provider_model) && !glob_match(&g.target, name) {
                    let mut copy = g.clone();
                    copy.target = name.clone();
                    out.push(copy);
                }
            }
        }
        out.push(g);
    }
    out
}

/// Decide whether an agent may perform `action_type` against `target`.
///
/// - `grants`: the agent's grants (any action type; filtered here).
/// - `rg_decision`: the existing resource-group ACL decision for the same
///   action, if the RG layer expressed one. Combined strictest-wins.
/// - `default_deny`: when the agent has no matching grant, deny (true) or
///   defer to the RG decision / allow (false).
///
/// Strictest-wins everywhere: an explicit `Deny` from either plane wins; an
/// `ApprovalRequired` beats `Allow`.
pub fn decide(
    grants: &[Grant],
    action_type: &str,
    target: &str,
    now_unix: i64,
    default_deny: bool,
    rg_decision: Option<Decision>,
) -> Outcome {
    // Strictest matching grant for this action+target.
    let mut agent: Option<&Grant> = None;
    for g in grants {
        if !g.is_live(now_unix) {
            continue;
        }
        if g.action_type != action_type {
            continue;
        }
        if !grant_covers(action_type, &g.target, target) {
            continue;
        }
        let better = match agent {
            None => true,
            Some(cur) => g.effect.rank() > cur.effect.rank(),
        };
        if better {
            agent = Some(g);
        }
    }

    // Agent-plane decision (before merging with the RG plane).
    let (agent_decision, matched_id, base_reason): (Option<Decision>, Option<String>, String) =
        match agent {
            Some(g) => (
                Some(g.effect),
                Some(g.id.clone()),
                match &g.unreadable {
                    Some(reason) => reason.clone(),
                    None => format!("agent grant: {}", g.effect.as_str()),
                },
            ),
            None => {
                if default_deny {
                    (
                        Some(Decision::Deny),
                        None,
                        "agent default-deny: no matching grant".to_string(),
                    )
                } else {
                    (
                        None,
                        None,
                        "no agent grant; deferring to resource group".to_string(),
                    )
                }
            }
        };

    // Merge strictest-wins with the resource-group decision.
    let final_decision = match (agent_decision, rg_decision) {
        (Some(a), Some(r)) => a.strictest(r),
        (Some(a), None) => a,
        (None, Some(r)) => r,
        (None, None) => Decision::Allow,
    };

    // The matched grant id is only meaningful when the agent plane is what
    // drove (or tied) the final decision.
    let matched = match agent_decision {
        Some(a) if a.rank() >= rg_decision.map_or(0, |r| r.rank()) => matched_id,
        _ => None,
    };

    let reason = match (agent_decision, rg_decision) {
        (Some(a), Some(r)) if r.rank() > a.rank() => {
            format!(
                "resource group stricter ({}) than {}",
                r.as_str(),
                base_reason
            )
        }
        _ => base_reason,
    };

    // The matched grant's revision, beside its id.
    let matched_revision = matched.as_ref().and(agent).and_then(|g| g.revision);
    Outcome {
        decision: final_decision,
        matched_grant_id: matched,
        matched_grant_revision: matched_revision,
        reason,
        // Pure decision core is mode-agnostic; decide_for_agent stamps the
        // agent's enforcement_mode after loading it.
        dry_run: false,
        // Likewise: the pure core does not touch the database, so it cannot
        // resolve autonomy. decide_for_agent stamps these after its gate runs.
        autonomy_level: None,
        autonomy_provenance: None,
        rate: None,
    }
}

/// One action, as the grant plane judges it ([`judge`]).
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub action_type: &'a str,
    pub target: &'a str,
    pub now_unix: i64,
    /// Whether an action no live grant matches is denied.
    pub default_deny: bool,
    /// The resource-group decision, combined strictest-wins.
    pub rg_decision: Option<Decision>,
    /// The delegation depth of the step making the call.
    pub depth: u32,
    /// The target's risk ([`ToolRisk`]).
    pub tool_risk: &'a ToolRisk,
}

/// The grant plane's decision for one action: the strictest matching grant
/// ([`decide`]), then the matched grant's constraints, each of which can only
/// tighten it: the delegation depth, the tool's risk classes, and the rate
/// ([`Counters`]: admitted atomically on the shared counters for a live
/// call, re-decided from the recorded counter for a replay, not judged for
/// a preview). No database, so the shared constraint cases
/// (`tests/grant_constraint_fixture.rs`) drive it directly.
pub async fn judge(grants: &[Grant], req: Request<'_>, counters: Counters<'_>) -> Outcome {
    // A call target that does not name its server cannot be matched to the
    // grants of one server's tools: refused, never matched by name alone.
    if let Some(problem) = target_problem(req.action_type, req.target) {
        return refusal(problem);
    }
    let mut outcome = decide(
        grants,
        req.action_type,
        req.target,
        req.now_unix,
        req.default_deny,
        req.rg_decision,
    );
    if outcome.decision == Decision::Deny {
        return outcome;
    }
    let Some(grant) = outcome
        .matched_grant_id
        .as_deref()
        .and_then(|id| grants.iter().find(|g| g.id == id))
    else {
        return outcome;
    };
    let (refused, rate) = constraint_refusal(grant, &req, counters).await;
    outcome.rate = rate;
    if let Some(reason) = refused {
        outcome.decision = Decision::Deny;
        outcome.reason = reason;
    }
    outcome
}

/// Why the matched grant's constraints refuse this action, if they do, and
/// the rate counter the decision observed.
async fn constraint_refusal(
    grant: &Grant,
    req: &Request<'_>,
    counters: Counters<'_>,
) -> (Option<String>, Option<RateRecord>) {
    // (a) Delegation depth: the deepest step this grant authorizes.
    if let Some(cap) = grant.constraints.max_delegation_depth
        && req.depth > cap
    {
        return (
            Some(format!(
                "agent grant constraint: delegation depth {} exceeds cap {cap}{}",
                req.depth,
                crate::services::run_identity::depth_source_note(
                    crate::services::run_identity::request_depth_source()
                )
            )),
            None,
        );
    }
    // (b) Tool risk class: deny when the target tool's risk attributes
    //     intersect the grant's deny list (e.g. block any destructive MCP
    //     tool).
    //     Only known classes can satisfy the constraint: a tool whose risk is
    //     not known, and a target that is not a tool, are refused.
    if let Some(deny_list) = &grant.constraints.deny_tool_risk {
        let refusal = match req.tool_risk {
            ToolRisk::Classes(classes) => classes
                .iter()
                .find(|a| deny_list.contains(a))
                .map(|hit| format!("agent grant constraint: tool risk '{hit}' denied")),
            ToolRisk::Unknown(why) => Some(format!(
                "agent grant constraint: tool_risk_unknown: the risk classes of '{}' are not \
                 known ({}), and this grant denies tool risk",
                req.target,
                why.as_str()
            )),
            // Known not to be a tool (an MCP resource or prompt; the other
            // action types cannot carry the constraint): no tool risk.
            ToolRisk::NotATool => None,
        };
        if refusal.is_some() {
            return (refusal, None);
        }
    }
    // (c) Rate.
    let Some(rate) = &grant.constraints.rate else {
        return (None, None);
    };
    let exceeded = || {
        format!(
            "agent grant constraint: rate limit {}/{} exceeded",
            rate.max, rate.window
        )
    };
    match counters {
        Counters::Preview => (None, None),
        // An evaluation: the admission the call would be given, taken
        // nowhere. Nothing is counted and no credit is taken: an approval
        // token is not read by an evaluation.
        Counters::Peek(us) => {
            let record = |count: f64| RateRecord {
                grant_id: grant.id.clone(),
                window: rate.window.clone(),
                count: Some(count as i64),
            };
            match crate::services::limits::would_admit(us, &[rate_dim(grant, rate)]).await {
                Ok(Ok(observed)) => (None, observed.first().map(|c| record(*c))),
                Ok(Err(r)) => (Some(exceeded()), Some(record(r.current))),
                Err(e) => {
                    tracing::warn!(grant_id = %grant.id, error = %e, "grant rate unreadable; the evaluation is undetermined");
                    (Some(RATE_UNREADABLE.to_string()), None)
                }
            }
        }
        // A replay: the call is within the rate when the counter it observed
        // leaves room for it under the grant's rate as it stands now. A
        // count observed on another grant or over another window says
        // nothing about this one: the rate cannot be re-decided, and a
        // control that cannot decide refuses.
        Counters::Recorded(record) => match &record.rate {
            Some(r) if r.grant_id == grant.id && r.window == rate.window => {
                let refused = r.count.is_some_and(|c| c.saturating_add(1) > rate.max);
                (refused.then(exceeded), Some(r.clone()))
            }
            _ => (
                Some(format!(
                    "agent grant constraint: rate {}/{} cannot be re-decided: the step \
                     recorded no count on this grant's {} counter",
                    rate.max, rate.window, rate.window
                )),
                None,
            ),
        },
        // A live call: admitted atomically on the shared counters, per
        // grant. A counter store that cannot be reached denies (fail closed).
        Counters::Live(us, approvals) => {
            let unreadable = |e: &redis::RedisError| {
                tracing::error!(grant_id = %grant.id, error = %e, "grant rate unreadable; denying (fail closed)");
                (Some(RATE_UNREADABLE.to_string()), None)
            };
            // The approved retry of a held call: the call was counted when
            // it was first admitted, and its hold left one credit on this
            // grant. Taking it is one atomic step on the shared store, so of
            // any number of retries on any replicas exactly one takes it;
            // every other request counts.
            if let Some((approvals, call)) = approvals
                .and_then(|a| a.resolved_call().map(|c| (a, c)))
                .filter(|(_, c)| c.retry)
            {
                let key = crate::services::agent_approval::rate_credit_key(&grant.id, &call.id);
                match us.take_rate_credit(&key).await {
                    Ok(true) => {
                        approvals.counted_on(&grant.id);
                        return (
                            None,
                            Some(RateRecord {
                                grant_id: grant.id.clone(),
                                window: rate.window.clone(),
                                count: None,
                            }),
                        );
                    }
                    Ok(false) => {}
                    Err(e) => return unreadable(&e),
                }
            }
            let admitted = crate::services::limits::admit(
                us,
                None,
                vec![rate_dim(grant, rate)],
                crate::services::cache::usage_state::Shape::count(),
            )
            .await;
            let record = |count: f64| RateRecord {
                grant_id: grant.id.clone(),
                window: rate.window.clone(),
                count: Some(count as i64),
            };
            match admitted {
                Ok(Ok(a)) => {
                    if let Some(approvals) = approvals {
                        approvals.counted_on(&grant.id);
                    }
                    match a.observed.first() {
                        Some(count) => (None, Some(record(*count))),
                        // The admission always answers what its one
                        // dimension held; without it the decision is
                        // admitted but its evidence is missing, which the
                        // replay refuses.
                        None => (None, None),
                    }
                }
                Ok(Err(r)) => (Some(exceeded()), Some(record(r.current))),
                Err(e) => unreadable(&e),
            }
        }
    }
}

/// The reason of a decision refused because the matched grant's rate
/// counter could not be read. An enforced call is refused with it (fail
/// closed); an evaluation reports it as undetermined
/// ([`Outcome::rate_unreadable`]).
pub const RATE_UNREADABLE: &str = "agent grant constraint: rate limit cannot be checked right now";

/// The counter a grant's rate is admitted on: one per grant and window.
fn rate_dim(grant: &Grant, rate: &RateConstraint) -> crate::services::limits::LimitDim {
    crate::services::limits::window_count_dim(
        "grant",
        &format!("agentgrant:{}", grant.id),
        rate_quota_window(&rate.window),
        rate.max,
        "grant_rate",
        format!("agent grant {} rate", grant.id),
    )
}

/// The one glob of the gateway (agent grant targets, run-policy actions and
/// `where` globs, named action patterns): `*` matches any run of characters
/// (none included, `/` included), `?` exactly one character that is not
/// `/`, every other character itself. Case-sensitive; the whole text must
/// match. `tests/fixtures/glob_cases.json` is its table, shared with the
/// control plane. Linear time with one backtrack point.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len()
            && ((p[pi] == '?' && t[ti] != '/') || (p[pi] != '*' && p[pi] != '?' && p[pi] == t[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

// ---------------------------------------------------------------------------
// DB layer — load an agent's grants and decide. Async, needs a live Postgres
// (covered by the db-tests integration suite). Kept thin: the judgment lives
// in the pure `decide` above.
// ---------------------------------------------------------------------------

/// Whether the call needs a grant of the agent's to be allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRequirement {
    /// The rule: a default-deny agent with no matching grant is denied.
    Required,
    /// The platform's own call made for the agent (an embedding for the
    /// semantic cache or the Knowledge Base, verified by
    /// `internal_call::internal_embedding`): the
    /// absence of a grant does not deny it. Nothing else changes — an
    /// agent that is disabled, revoked or not active is denied, an explicit
    /// `deny` or `approval_required` grant that matches still applies with
    /// its constraints, and the autonomy gate still runs.
    NotRequired,
}

/// Load the agent's `default_deny` + live grants for `action_type` and decide.
///
/// Always decides: an agent with no identity row in the tenant is denied
/// (never `Ok(None)`, "no gate"), and an inactive/revoked
/// agent hard-denies (a revoked credential must not act). There is no "no
/// gate" answer, and the return type has none.
#[allow(clippy::too_many_arguments)]
pub async fn decide_for_agent(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: &str,
    action_type: &str,
    target: &str,
    rg_decision: Option<Decision>,
    request_depth: u32,
    counters: Counters<'_>,
    tool_risk: &ToolRisk,
) -> Result<Outcome, sqlx::Error> {
    decide_for_agent_with(
        pool,
        tenant_id,
        agent_id,
        action_type,
        target,
        rg_decision,
        request_depth,
        counters,
        tool_risk,
        GrantRequirement::Required,
    )
    .await
}

/// [`decide_for_agent`], stating whether the agent's grant is required.
///
/// A live decision ([`Counters::Live`]) records what it was taken against
/// on the request's audit rows ([`DecisionRecord`],
/// `run_end::record_agent_decision`), whatever it decides. This decides from
/// the live configuration, so a recorded step ([`Counters::Recorded`]) is
/// refused: a replay re-decides it under the contract it names
/// ([`judge_recorded`]).
pub async fn decide_for_agent_with(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: &str,
    action_type: &str,
    target: &str,
    rg_decision: Option<Decision>,
    // The delegation depth of the step making the call (0 for a call on no
    // delegation chain): a grant's `max_delegation_depth` is enforced
    // against it on every surface (`tests/grant_constraint_guard.rs`).
    request_depth: u32,
    // How the matched grant's `rate` is judged. `Counters::Live` on every
    // live call; `Counters::Preview` where a decision must consume nothing
    // (a preview of a skill's gates, a listing); the guard lists each. A
    // recorded step is refused: a replay re-decides it under its contract.
    counters: Counters<'_>,
    // The action target's risk attributes (an MCP tool's
    // read_only/destructive/... set), for the per-grant `deny_tool_risk`
    // constraint, which only an `mcp_tool` grant can carry.
    tool_risk: &ToolRisk,
    grant: GrantRequirement,
) -> Result<Outcome, sqlx::Error> {
    let mut outcomes = decide_for_agent_targets(
        pool,
        tenant_id,
        agent_id,
        action_type,
        &[target],
        rg_decision,
        request_depth,
        counters,
        tool_risk,
        grant,
    )
    .await?;
    Ok(outcomes.pop().expect("one target, one outcome"))
}

/// Whether any live grant of `agent_id` for `action_type` caps the
/// delegation depth (`max_delegation_depth`): a depth limit is then in force
/// for a delegation the agent makes. An agent the gate refuses has no grant
/// in force and answers `false` (its call is refused by the gate itself).
pub async fn grants_cap_depth(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: &str,
    action_type: &str,
) -> Result<bool, sqlx::Error> {
    let gate = AgentGate::load_at(
        pool,
        tenant_id,
        agent_id,
        action_type,
        GrantRequirement::Required,
        decision_time(),
    )
    .await?;
    Ok(gate
        .grants
        .iter()
        .any(|g| g.constraints.max_delegation_depth.is_some()))
}

/// The time a live decision is taken at: now, in whole seconds.
fn decision_time() -> UtcDateTime {
    let now = UtcDateTime::now().unix_seconds();
    UtcDateTime::from_unix(now, 0).unwrap_or_else(UtcDateTime::now)
}

/// The refusal of a recorded step given to the live decision.
pub const RECORDED_REFUSED: &str = "a recorded decision is re-decided under a contract, never \
     against the live configuration";

/// A denial taken before any grant is judged (the identity may not act, or
/// the decision cannot be taken): no grant matched, no autonomy resolved.
fn refusal(reason: &str) -> Outcome {
    Outcome {
        decision: Decision::Deny,
        matched_grant_id: None,
        matched_grant_revision: None,
        reason: reason.to_string(),
        // A revoked or unknown credential is a hard security boundary — never
        // dry-run.
        dry_run: false,
        // Denied before the autonomy gate; nothing was resolved.
        autonomy_level: None,
        autonomy_provenance: None,
        rate: None,
    }
}

/// The autonomy gate, the last of an agent decision. Like the others it can
/// only tighten. Shared by the live decision and a replay's, so the two
/// cannot disagree about what a level does.
///
/// Deliberately *not* subject to `dry_run`: `enforcement_mode` is about
/// whether policy bites, and suspending a system is not a policy experiment.
/// An operator who suspends a runaway agent and watches it keep acting
/// because it happened to be in dry-run has been handed a control that does
/// not work.
fn apply_autonomy(
    outcome: &mut Outcome,
    level: crate::services::autonomy::Autonomy,
    verdict: crate::services::autonomy::Verdict,
) {
    match verdict {
        crate::services::autonomy::Verdict::Allow => {}
        crate::services::autonomy::Verdict::RequireApproval => {
            if outcome.decision == Decision::Allow {
                outcome.decision = Decision::ApprovalRequired;
                outcome.reason = format!(
                    "autonomy level '{}': side-effecting calls need approval",
                    level.as_str()
                );
            }
        }
        crate::services::autonomy::Verdict::Deny(message) => {
            outcome.decision = Decision::Deny;
            outcome.reason = message.to_string();
            outcome.dry_run = false;
        }
    }
}

/// Re-decide a recorded agent grant decision under a contract's terms.
///
/// `grants` are the agent's grants as the contract holds them,
/// `default_deny` the identity's setting there, and `autonomy` the level the
/// contract resolves for the agent (its own and its AI System's, min-wins).
/// Everything the decision was taken against comes from `record`: the time
/// (a grant's `time_window` and expiry), the delegation depth, the target's
/// risk classes, whether a grant was required, the resource-group decision,
/// the rate counter it observed, and whether the identity could act at all.
///
/// No database and no counter store: a replay reads nothing live and
/// consumes nothing.
pub async fn judge_recorded(
    grants: &[Grant],
    default_deny: bool,
    autonomy: crate::services::autonomy::Autonomy,
    record: &DecisionRecord,
) -> Outcome {
    if let Some(reason) = &record.identity_refused {
        return refusal(reason);
    }
    let rg_decision = match record.rg() {
        Ok(rg) => rg,
        Err(reason) => return refusal(&reason),
    };
    let mut outcome = judge(
        grants,
        Request {
            action_type: &record.action_type,
            target: &record.target,
            now_unix: record.decided_at.unix_seconds(),
            default_deny: default_deny && record.grant_required,
            rg_decision,
            depth: record.depth,
            tool_risk: &record.tool_risk,
        },
        Counters::Recorded(record),
    )
    .await;
    if outcome.decision != Decision::Deny {
        let kind =
            crate::services::autonomy::classify(&record.action_type, record.tool_risk.classes());
        outcome.autonomy_level = Some(autonomy.as_str());
        apply_autonomy(
            &mut outcome,
            autonomy,
            crate::services::autonomy::decide(autonomy, kind),
        );
    }
    outcome
}

/// [`decide_for_agent_with`] for several targets of one action type, in
/// their order: [`AgentGate::load_at`] once, then [`AgentGate::decide_target`]
/// per target, exactly as a call naming it alone is decided. A live decision
/// counts the request's logical call once and records each target's decision
/// on the request's audit rows. It decides from the live configuration, so a
/// recorded step ([`Counters::Recorded`]) is refused: a replay re-decides it
/// under the contract it names ([`judge_recorded`]).
pub async fn decide_for_agent_targets(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    agent_id: &str,
    action_type: &str,
    targets: &[&str],
    rg_decision: Option<Decision>,
    request_depth: u32,
    counters: Counters<'_>,
    tool_risk: &ToolRisk,
    grant: GrantRequirement,
) -> Result<Vec<Outcome>, sqlx::Error> {
    if let Counters::Recorded(_) = counters {
        // Fail closed: a recorded step decided here would be judged against
        // the live configuration, not the contract a replay names.
        return Ok(targets.iter().map(|_| refusal(RECORDED_REFUSED)).collect());
    }
    let decided_at = decision_time();
    // The logical call this request is, for the rate: read before the
    // decision, so the approved retry of a held call takes its credit.
    if let Counters::Live(_, Some(approvals)) = counters {
        approvals.logical_call(pool, tenant_id, agent_id).await?;
    }
    let gate =
        AgentGate::load_at(pool, tenant_id, agent_id, action_type, grant, decided_at).await?;
    let mut outcomes = Vec::with_capacity(targets.len());
    for target in targets {
        let outcome = gate
            .decide_target(target, rg_decision, request_depth, counters, tool_risk)
            .await;
        if let Counters::Live(..) = counters {
            crate::middleware::run_end::record_agent_decision(&DecisionRecord {
                action_type: action_type.to_string(),
                target: target.to_string(),
                decided_at,
                depth: request_depth,
                tool_risk: tool_risk.clone(),
                grant_required: grant == GrantRequirement::Required,
                rg_decision: rg_decision.map(|d| d.as_str().to_string()),
                rate: outcome.rate.clone(),
                identity_refused: gate.refused.map(str::to_string),
            });
        }
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

/// What an agent may do with one action type, read once: its identity row,
/// its grants for the action type and its autonomy, at one decision time.
/// [`Self::decide_target`] then decides each target with no further read of
/// the agent, so a surface that must decide many targets (a listing) or
/// decide them later (inside a stream) decides them as a call does.
#[derive(Debug, Clone)]
pub struct AgentGate {
    action_type: String,
    /// Why the agent may do nothing, when it may not (a missing, disabled,
    /// revoked, expired or inactive identity): a hard deny, never dry-run.
    refused: Option<&'static str>,
    is_dry_run: bool,
    /// The agent's `default_deny`, where a grant is required.
    default_deny: bool,
    grants: Vec<Grant>,
    /// The autonomy in force, min-wins from the agent's own level and every
    /// group it belongs to (`None` when the agent is refused).
    autonomy: Option<crate::services::autonomy::Resolution>,
    /// When the decisions are taken: a grant's `time_window` and expiry are
    /// judged at this time.
    decided_at: UtcDateTime,
}

impl AgentGate {
    /// Read the gate of `agent_id` for `action_type`, deciding now.
    pub async fn load(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        action_type: &str,
        grant: GrantRequirement,
    ) -> Result<Self, sqlx::Error> {
        Self::load_at(
            pool,
            tenant_id,
            agent_id,
            action_type,
            grant,
            decision_time(),
        )
        .await
    }

    /// Read the gate of `agent_id` for `action_type`, deciding at
    /// `decided_at`; the identity's expiry is judged on the database's clock.
    pub async fn load_at(
        pool: &sqlx::PgPool,
        tenant_id: &str,
        agent_id: &str,
        action_type: &str,
        grant: GrantRequirement,
        decided_at: UtcDateTime,
    ) -> Result<Self, sqlx::Error> {
        let refused = |reason: &'static str| Self {
            action_type: action_type.to_string(),
            refused: Some(reason),
            is_dry_run: false,
            default_deny: true,
            grants: Vec::new(),
            autonomy: None,
            decided_at,
        };
        // `expired`: the identity is past its `expires_at`,
        // judged on the database's clock in the statement that reads the
        // row, as the workload-token path does. Without it the key of an
        // agent whose identity had expired was served like a valid one.
        let agent: Option<(bool, bool, Option<UtcDateTime>, String, String, bool)> =
            sqlx::query_as(
                "SELECT default_deny, enabled, revoked_at, status, enforcement_mode, \
                    (expires_at IS NOT NULL AND expires_at <= now()) AS expired \
                 FROM agent_identities WHERE id = $1 AND tenant_id = $2",
            )
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;

        let (default_deny, enabled, revoked_at, status, enforcement_mode, expired) = match agent {
            Some(r) => r,
            // No identity row for this actor in the tenant it acts in:
            // the row was deleted under a live request, or the
            // actor is another tenant's agent (a shared key bound to an agent,
            // acting for a listed tenant). The gate cannot read what the agent
            // may do here, so it refuses; "no gate" would serve a default-deny
            // agent. Enforced: there is no row to read a dry-run mode from.
            None => return Ok(refused("agent identity not found in this tenant")),
        };
        if !enabled || revoked_at.is_some() || status != "active" || expired {
            return Ok(refused("agent inactive or revoked"));
        }

        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            String,
            i32,
            String,
            String,
            String,
            bool,
            Option<UtcDateTime>,
            Option<serde_json::Value>,
        )> = sqlx::query_as(
            "SELECT id, revision, action_type, target, effect, enabled, expires_at, constraints \
             FROM agent_grants WHERE tenant_id = $1 AND agent_id = $2 AND action_type = $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(action_type)
        .fetch_all(pool)
        .await?;

        let grants: Vec<Grant> = rows
            .into_iter()
            .map(
                |(id, revision, action_type, target, effect, enabled, exp, constraints)| {
                    Grant::from_stored(StoredGrant {
                        id,
                        revision: Some(revision),
                        action_type,
                        target,
                        effect,
                        enabled,
                        expires_at: exp.map(|d| d.unix_seconds()),
                        constraints,
                    })
                },
            )
            .collect();
        // A skill named by its name covers every version of it, read now:
        // a version added since the grant was written is covered.
        let grants = if action_type == LLM_CALL {
            // A grant on the provider model a Model calls covers that Model,
            // read now: a model added since the grant was written is covered.
            let models: Vec<(String, String)> =
                sqlx::query_as("SELECT name, model_name FROM llm_model WHERE tenant_id = $1")
                    .bind(tenant_id)
                    .fetch_all(pool)
                    .await?;
            with_model_names(grants, &models)
        } else if action_type == SKILL_EXEC {
            let skills: Vec<(String, String)> =
                sqlx::query_as("SELECT id, name FROM agent_skills WHERE tenant_id = $1")
                    .bind(tenant_id)
                    .fetch_all(pool)
                    .await?;
            with_skill_versions(grants, &skills)
        } else {
            grants
        };

        Ok(Self {
            action_type: action_type.to_string(),
            refused: None,
            is_dry_run: enforcement_mode == "dry_run",
            // Where no grant is required, the absence of one defers to the
            // resource group as it does for an agent that is not
            // default-deny. A matching grant, whatever its effect, is still
            // the decision.
            default_deny: default_deny && grant == GrantRequirement::Required,
            grants,
            autonomy: Some(
                crate::services::autonomy::resolve_for_agent(pool, tenant_id, agent_id).await,
            ),
            decided_at,
        })
    }

    /// Decide one target: the strictest matching grant and its constraints
    /// (the rate judged as `counters` says), then autonomy.
    pub async fn decide_target(
        &self,
        target: &str,
        rg_decision: Option<Decision>,
        request_depth: u32,
        counters: Counters<'_>,
        tool_risk: &ToolRisk,
    ) -> Outcome {
        if let Some(reason) = self.refused {
            return refusal(reason);
        }
        let mut outcome = judge(
            &self.grants,
            Request {
                action_type: &self.action_type,
                target,
                now_unix: self.decided_at.unix_seconds(),
                default_deny: self.default_deny,
                rg_decision,
                depth: request_depth,
                tool_risk,
            },
            counters,
        )
        .await;
        // Stamp the agent's enforcement mode so the caller can shadow-log a
        // would-block instead of enforcing it.
        outcome.dry_run = self.is_dry_run;

        // (d) Autonomy ([`apply_autonomy`]), resolved min-wins from the
        //     agent's own level and every group it belongs to, so an agent
        //     can never buy itself more freedom than its AI System allows.
        if outcome.decision != Decision::Deny
            && let Some(resolution) = self.autonomy.as_ref()
        {
            let kind = crate::services::autonomy::classify(&self.action_type, tool_risk.classes());
            outcome.autonomy_level = Some(resolution.level.as_str());
            outcome.autonomy_provenance = Some(resolution.provenance.as_str());
            apply_autonomy(
                &mut outcome,
                resolution.level,
                crate::services::autonomy::decide_resolved(resolution, kind),
            );
        }
        outcome
    }

    /// Whether a call of `target` would be served, at once or after an
    /// approval it asks for: what a listing shows. A dry-run agent's
    /// would-block is served. Showing a target admits no call, so nothing of
    /// a grant's rate is judged or consumed.
    pub async fn would_serve(
        &self,
        target: &str,
        request_depth: u32,
        tool_risk: &ToolRisk,
    ) -> bool {
        let outcome = self
            .decide_target(target, None, request_depth, Counters::Preview, tool_risk)
            .await;
        outcome.decision != Decision::Deny || outcome.dry_run
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(id: &str, action: &str, target: &str, effect: Decision) -> Grant {
        Grant {
            id: id.into(),
            revision: Some(1),
            action_type: action.into(),
            target: target.into(),
            effect,
            enabled: true,
            expires_at: None,
            constraints: GrantConstraints::default(),
            unreadable: None,
        }
    }

    /// Build a grant with explicit constraints (for the constraint tests).
    fn grant_with(
        id: &str,
        action: &str,
        target: &str,
        effect: Decision,
        constraints: GrantConstraints,
    ) -> Grant {
        Grant {
            constraints,
            ..grant(id, action, target, effect)
        }
    }

    #[test]
    fn allow_when_matching_allow_grant() {
        let g = vec![grant("g1", "llm_call", "gpt-5.2", Decision::Allow)];
        let o = decide(&g, "llm_call", "gpt-5.2", 0, true, None);
        assert_eq!(o.decision, Decision::Allow);
        assert_eq!(o.matched_grant_id.as_deref(), Some("g1"));
    }

    #[test]
    fn deny_wins_over_allow() {
        let g = vec![
            grant("a", "mcp_tool", "srv/*", Decision::Allow),
            grant("d", "mcp_tool", "srv/shell.*", Decision::Deny),
        ];
        let o = decide(&g, "mcp_tool", "srv/shell.exec", 0, true, None);
        assert_eq!(o.decision, Decision::Deny);
        assert_eq!(o.matched_grant_id.as_deref(), Some("d"));
    }

    #[test]
    fn approval_beats_allow_below_deny() {
        let g = vec![
            grant("a", "a2a_call", "*", Decision::Allow),
            grant("ap", "a2a_call", "card-*", Decision::ApprovalRequired),
        ];
        let o = decide(&g, "a2a_call", "card-billing", 0, true, None);
        assert_eq!(o.decision, Decision::ApprovalRequired);
    }

    #[test]
    fn default_deny_when_no_grant() {
        let o = decide(&[], "llm_call", "gpt-5.2", 0, true, None);
        assert_eq!(o.decision, Decision::Deny);
        assert!(o.matched_grant_id.is_none());
    }

    #[test]
    fn no_grant_no_default_deny_defers_to_rg() {
        let o = decide(&[], "llm_call", "gpt-5.2", 0, false, Some(Decision::Allow));
        assert_eq!(o.decision, Decision::Allow);
        // and with no rg opinion either → allow
        let o2 = decide(&[], "llm_call", "gpt-5.2", 0, false, None);
        assert_eq!(o2.decision, Decision::Allow);
    }

    #[test]
    fn rg_stricter_than_agent_wins() {
        let g = vec![grant("a", "llm_call", "*", Decision::Allow)];
        let o = decide(&g, "llm_call", "gpt-5.2", 0, true, Some(Decision::Deny));
        assert_eq!(o.decision, Decision::Deny);
        // matched grant id suppressed because RG drove the decision
        assert!(o.matched_grant_id.is_none());
    }

    #[test]
    fn agent_stricter_than_rg_wins() {
        let g = vec![grant("d", "llm_call", "gpt-5.2", Decision::Deny)];
        let o = decide(&g, "llm_call", "gpt-5.2", 0, true, Some(Decision::Allow));
        assert_eq!(o.decision, Decision::Deny);
        assert_eq!(o.matched_grant_id.as_deref(), Some("d"));
    }

    #[test]
    fn expired_and_disabled_grants_ignored() {
        let mut expired = grant("e", "llm_call", "*", Decision::Allow);
        expired.expires_at = Some(100);
        let mut disabled = grant("x", "llm_call", "*", Decision::Allow);
        disabled.enabled = false;
        // now=200 > expiry, disabled inactive → no live grant → default-deny
        let o = decide(&[expired, disabled], "llm_call", "gpt-5.2", 200, true, None);
        assert_eq!(o.decision, Decision::Deny);
    }

    #[test]
    fn a_skill_grant_covers_its_scripts_and_a_script_grant_only_that_script() {
        assert!(grant_covers(
            "skill_exec",
            "skill-a",
            "skill-a/scripts/run.py"
        ));
        assert!(grant_covers("skill_exec", "skill-a", "skill-a"));
        assert!(grant_covers(
            "skill_exec",
            "skill-a/scripts/run.py",
            "skill-a/scripts/run.py"
        ));
        assert!(!grant_covers(
            "skill_exec",
            "skill-a/scripts/run.py",
            "skill-a/scripts/rm.py"
        ));
        assert!(!grant_covers(
            "skill_exec",
            "skill-a/scripts/run.py",
            "skill-a"
        ));
        assert!(!grant_covers(
            "skill_exec",
            "skill-b",
            "skill-a/scripts/run.py"
        ));
        // An `mcp_tool` grant names a server and a tool, each matched as a
        // whole: a bare name covers nothing.
        assert!(!grant_covers("mcp_tool", "fs", "fs/read"));

        let g = vec![
            grant("s", "skill_exec", "skill-a", Decision::Allow),
            grant("d", "skill_exec", "skill-a/scripts/rm.py", Decision::Deny),
        ];
        assert_eq!(
            decide(&g, "skill_exec", "skill-a/scripts/run.py", 0, true, None).decision,
            Decision::Allow
        );
        assert_eq!(
            decide(&g, "skill_exec", "skill-a/scripts/rm.py", 0, true, None).decision,
            Decision::Deny
        );
    }

    fn skills() -> Vec<(String, String)> {
        [
            ("skill-01A", "refunds"),
            ("skill-01B", "refunds"),
            ("skill-01C", "ledger"),
        ]
        .iter()
        .map(|(id, name)| (id.to_string(), name.to_string()))
        .collect()
    }

    #[test]
    fn a_skill_grant_by_name_covers_every_version_and_no_other_skill() {
        let g = with_skill_versions(
            vec![
                grant("any", SKILL_EXEC, "*", Decision::Allow),
                grant("name", SKILL_EXEC, "refunds", Decision::Deny),
            ],
            &skills(),
        );
        for version in ["skill-01A", "skill-01B"] {
            let o = decide(&g, SKILL_EXEC, version, 0, true, None);
            assert_eq!(o.decision, Decision::Deny, "{version}");
            assert_eq!(o.matched_grant_id.as_deref(), Some("name"), "one grant");
        }
        assert_eq!(
            decide(&g, SKILL_EXEC, "skill-01C", 0, true, None).decision,
            Decision::Allow
        );
    }

    #[test]
    fn a_skill_grant_by_name_and_script_covers_that_script_of_every_version() {
        let g = with_skill_versions(
            vec![grant(
                "s",
                SKILL_EXEC,
                "refunds/scripts/pay.py",
                Decision::Allow,
            )],
            &skills(),
        );
        assert_eq!(
            decide(&g, SKILL_EXEC, "skill-01B/scripts/pay.py", 0, true, None).decision,
            Decision::Allow
        );
        assert_eq!(
            decide(&g, SKILL_EXEC, "skill-01B/scripts/other.py", 0, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, SKILL_EXEC, "skill-01B", 0, true, None).decision,
            Decision::Deny
        );
    }

    #[test]
    fn a_version_id_a_glob_or_another_action_type_is_matched_as_written() {
        let written = vec![
            grant("id", SKILL_EXEC, "skill-01A", Decision::Allow),
            grant("glob", SKILL_EXEC, "refund*", Decision::Allow),
            grant("card", "a2a_call", "refunds", Decision::Allow),
        ];
        let g = with_skill_versions(written.clone(), &skills());
        assert_eq!(g.len(), written.len(), "nothing named a skill: {g:?}");
        assert_eq!(
            decide(&g, SKILL_EXEC, "skill-01B", 0, true, None).decision,
            Decision::Deny
        );
    }

    fn models() -> Vec<(String, String)> {
        [
            ("support-chat", "gpt-5.2"),
            ("batch-chat", "gpt-5.2"),
            ("small", "gpt-5.2-mini"),
        ]
        .iter()
        .map(|(n, m)| (n.to_string(), m.to_string()))
        .collect()
    }

    #[test]
    fn an_llm_grant_on_a_models_name_decides_that_model_only() {
        let g = with_model_names(
            vec![
                grant("any", LLM_CALL, "*", Decision::Allow),
                grant("name", LLM_CALL, "support-chat", Decision::Deny),
            ],
            &models(),
        );
        assert_eq!(
            decide(&g, LLM_CALL, "support-chat", 0, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, LLM_CALL, "batch-chat", 0, true, None).decision,
            Decision::Allow,
            "a grant on one Model's name reached another Model of the same provider model"
        );
    }

    #[test]
    fn an_llm_grant_on_the_provider_model_decides_every_model_that_calls_it() {
        let g = with_model_names(
            vec![grant("p", LLM_CALL, "gpt-5.2", Decision::Allow)],
            &models(),
        );
        for name in ["support-chat", "batch-chat"] {
            let o = decide(&g, LLM_CALL, name, 0, true, None);
            assert_eq!(o.decision, Decision::Allow, "{name}");
            assert_eq!(o.matched_grant_id.as_deref(), Some("p"));
        }
        assert_eq!(
            decide(&g, LLM_CALL, "small", 0, true, None).decision,
            Decision::Deny
        );
        let g = with_model_names(
            vec![grant("glob", LLM_CALL, "gpt-5.2*", Decision::Allow)],
            &models(),
        );
        assert_eq!(
            decide(&g, LLM_CALL, "small", 0, true, None).decision,
            Decision::Allow
        );
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("gpt-*", "gpt-5.2"));
        assert!(glob_match("*-mini", "gpt-5-mini"));
        assert!(glob_match("shell.*", "shell.exec"));
        assert!(glob_match("a*c", "abc"));
        assert!(glob_match("a*c", "axxxc"));
        assert!(!glob_match("gpt-*", "claude-3"));
        assert!(!glob_match("shell.*", "fs.read"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exactly"));
    }

    #[test]
    fn a_question_mark_in_a_grant_target_is_one_character_not_a_separator() {
        let g = vec![grant("m", "mcp_tool", "srv/report_v?", Decision::Allow)];
        assert_eq!(
            decide(&g, "mcp_tool", "srv/report_v2", 0, true, None).decision,
            Decision::Allow
        );
        // Not none, not two, and a tool name is matched as a whole.
        assert_eq!(
            decide(&g, "mcp_tool", "srv/report_v", 0, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, "mcp_tool", "srv/report_v10", 0, true, None).decision,
            Decision::Deny
        );
        // Never a path separator.
        let g = vec![grant("m", "mcp_tool", "srv/fs?read", Decision::Allow)];
        assert_eq!(
            decide(&g, "mcp_tool", "srv/fs/read", 0, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, "mcp_tool", "srv/fs_read", 0, true, None).decision,
            Decision::Allow
        );
        // A deny grant with `?` covers what it names.
        let g = vec![
            grant("a", "mcp_tool", "srv/*", Decision::Allow),
            grant("d", "mcp_tool", "srv/delete_?", Decision::Deny),
        ];
        assert_eq!(
            decide(&g, "mcp_tool", "srv/delete_x", 0, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, "mcp_tool", "srv/delete_xy", 0, true, None).decision,
            Decision::Allow
        );
    }

    #[test]
    fn action_type_scoping() {
        // an mcp_tool grant must not authorize an llm_call
        let g = vec![grant("m", "mcp_tool", "*/*", Decision::Allow)];
        let o = decide(&g, "llm_call", "gpt-5.2", 0, true, None);
        assert_eq!(o.decision, Decision::Deny); // default-deny, mcp grant doesn't apply
    }

    // --- MCP targets name their server ----------------------------------

    fn mcp(g: &[Grant], target: &str) -> Decision {
        decide(g, MCP_TOOL, target, 0, true, None).decision
    }

    /// Two servers offer a tool of the same name: a grant on one server's
    /// tool says nothing of the other's, whichever way it decides.
    #[test]
    fn an_mcp_grant_on_one_servers_tool_never_reaches_the_same_name_on_another() {
        let allow = vec![grant("a", MCP_TOOL, "srv-a/delete_record", Decision::Allow)];
        assert_eq!(mcp(&allow, "srv-a/delete_record"), Decision::Allow);
        assert_eq!(mcp(&allow, "srv-b/delete_record"), Decision::Deny);

        let deny_on_a = vec![
            grant("any", MCP_TOOL, "*/delete_record", Decision::Allow),
            grant("d", MCP_TOOL, "srv-a/delete_record", Decision::Deny),
        ];
        assert_eq!(mcp(&deny_on_a, "srv-a/delete_record"), Decision::Deny);
        assert_eq!(mcp(&deny_on_a, "srv-b/delete_record"), Decision::Allow);

        let hold_on_a = vec![
            grant("any", MCP_TOOL, "*/*", Decision::Allow),
            grant(
                "h",
                MCP_TOOL,
                "srv-a/delete_record",
                Decision::ApprovalRequired,
            ),
        ];
        assert_eq!(
            mcp(&hold_on_a, "srv-a/delete_record"),
            Decision::ApprovalRequired
        );
        assert_eq!(mcp(&hold_on_a, "srv-b/delete_record"), Decision::Allow);
    }

    #[test]
    fn each_part_of_an_mcp_grant_is_a_glob_of_its_own_part() {
        let g = vec![grant("r", MCP_TOOL, "srv-a/read_*", Decision::Allow)];
        assert_eq!(mcp(&g, "srv-a/read_file"), Decision::Allow);
        assert_eq!(mcp(&g, "srv-a/write_file"), Decision::Deny);
        assert_eq!(mcp(&g, "srv-b/read_file"), Decision::Deny);

        let g = vec![grant("all", MCP_TOOL, "srv-a/*", Decision::Allow)];
        assert_eq!(mcp(&g, "srv-a/anything"), Decision::Allow);
        // A capability may hold `/` (a resource URI): the server is the
        // part before the first one.
        assert_eq!(mcp(&g, "srv-a/file:///etc/hosts"), Decision::Allow);
        assert_eq!(mcp(&g, "srv-ab/anything"), Decision::Deny);
        assert_eq!(mcp(&g, "srv-b/srv-a/x"), Decision::Deny);

        // A server glob, as a skill grant's skill part takes one.
        let g = vec![grant("s", MCP_TOOL, "mcp-*/report", Decision::Allow)];
        assert_eq!(mcp(&g, "mcp-01/report"), Decision::Allow);
        assert_eq!(mcp(&g, "system-search-server/report"), Decision::Deny);
        assert_eq!(mcp(&g, "mcp-01/report_all"), Decision::Deny);

        // A star in the server part never spills into the tool's.
        let g = vec![grant("s", MCP_TOOL, "srv*/x", Decision::Allow)];
        assert_eq!(mcp(&g, "srv-a/x"), Decision::Allow);
        assert_eq!(mcp(&g, "srv-a/y/x"), Decision::Deny);
        // Nor a star in the tool's into the server's.
        let g = vec![grant("s", MCP_TOOL, "srv-a/*", Decision::Allow)];
        assert_eq!(mcp(&g, "srv-a-other/x"), Decision::Deny);
    }

    #[test]
    fn an_mcp_target_names_a_server_and_a_tool() {
        assert_eq!(mcp_target("srv-a", "x"), "srv-a/x");
        assert_eq!(mcp_parts("srv-a/x"), Some(("srv-a", "x")));
        assert_eq!(mcp_parts("srv-a/a/b"), Some(("srv-a", "a/b")));
        for bad in ["x", "*", "", "/x", "srv-a/", "/"] {
            assert_eq!(mcp_parts(bad), None, "{bad:?}");
            assert_eq!(target_problem(MCP_TOOL, bad), Some(MCP_TARGET_UNQUALIFIED));
        }
        assert_eq!(target_problem(MCP_TOOL, "*/*"), None);
        // Other action types keep their own targets.
        for action in ["llm_call", "a2a_call", "skill_exec"] {
            assert_eq!(target_problem(action, "*"), None);
        }
    }

    fn stored(target: &str, effect: &str) -> Grant {
        Grant::from_stored(StoredGrant {
            id: format!("g-{target}-{effect}"),
            revision: Some(1),
            action_type: MCP_TOOL.into(),
            target: target.into(),
            effect: effect.into(),
            enabled: true,
            expires_at: None,
            constraints: None,
        })
    }

    /// A stored `mcp_tool` grant on a bare tool name names no server: it
    /// denies that tool on every server, whatever effect it was saved with,
    /// and a qualified allow beside it does not lift the denial.
    #[test]
    fn a_stored_mcp_grant_that_names_no_server_denies_on_every_server() {
        let bare = stored("delete_record", "allow");
        assert_eq!(bare.effect, Decision::Deny);
        assert!(
            bare.unreadable
                .as_deref()
                .is_some_and(|r| r.starts_with(UNREADABLE_TARGET_REASON))
        );
        let g = vec![bare, stored("srv-b/delete_record", "allow")];
        assert_eq!(mcp(&g, "srv-a/delete_record"), Decision::Deny);
        assert_eq!(mcp(&g, "srv-b/delete_record"), Decision::Deny);
        let o = decide(&g, MCP_TOOL, "srv-b/delete_record", 0, true, None);
        assert!(
            o.reason.starts_with(UNREADABLE_TARGET_REASON),
            "{}",
            o.reason
        );
        // Another tool is not what it named.
        let g = vec![stored("delete_record", "allow"), stored("srv-b/*", "allow")];
        assert_eq!(mcp(&g, "srv-b/read_record"), Decision::Allow);

        // `*` was every tool: it denies every tool on every server.
        let g = vec![stored("*", "allow"), stored("srv-b/x", "allow")];
        assert_eq!(mcp(&g, "srv-b/x"), Decision::Deny);
        // A part it does not state is any.
        let g = vec![
            stored("srv-a/", "approval_required"),
            stored("*/*", "allow"),
        ];
        assert_eq!(mcp(&g, "srv-a/x"), Decision::Deny);
        assert_eq!(mcp(&g, "srv-b/x"), Decision::Allow);
        let g = vec![stored("/x", "allow"), stored("*/*", "allow")];
        assert_eq!(mcp(&g, "srv-a/x"), Decision::Deny);
        let g = vec![stored("", "allow"), stored("*/*", "allow")];
        assert_eq!(mcp(&g, "srv-a/y"), Decision::Deny);
        // A qualified one is read as it was saved.
        assert_eq!(stored("srv-a/x", "allow").effect, Decision::Allow);
        assert!(stored("srv-a/x", "allow").unreadable.is_none());
    }

    /// A call target that names no server is refused before any grant is
    /// matched: never matched by the tool name alone.
    #[tokio::test]
    async fn a_call_target_that_names_no_server_is_refused() {
        let g = vec![grant("all", MCP_TOOL, "*/*", Decision::Allow)];
        let o = judge(
            &g,
            Request {
                action_type: MCP_TOOL,
                target: "delete_record",
                now_unix: 0,
                default_deny: true,
                rg_decision: None,
                depth: 0,
                tool_risk: &ToolRisk::NotATool,
            },
            Counters::Preview,
        )
        .await;
        assert_eq!(o.decision, Decision::Deny);
        assert_eq!(o.reason, MCP_TARGET_UNQUALIFIED);
        assert!(o.matched_grant_id.is_none());
    }

    // --- Constraints -----------------------------------------------------

    use brutor_time::UtcDateTime;

    fn at_utc(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> UtcDateTime {
        UtcDateTime::from_ymd_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn time_window_hours_inclusive_start_exclusive_end() {
        let tw = TimeWindowConstraint {
            days: None,
            start: Some("09:00".into()),
            end: Some("17:00".into()),
        };
        assert!(time_window_allows(&tw, at_utc(2026, 6, 29, 9, 0))); // start edge
        assert!(time_window_allows(&tw, at_utc(2026, 6, 29, 16, 59)));
        assert!(!time_window_allows(&tw, at_utc(2026, 6, 29, 17, 0))); // end edge excluded
        assert!(!time_window_allows(&tw, at_utc(2026, 6, 29, 8, 59)));
    }

    #[test]
    fn time_window_overnight_range_wraps_midnight() {
        let tw = TimeWindowConstraint {
            days: None,
            start: Some("22:00".into()),
            end: Some("02:00".into()),
        };
        assert!(time_window_allows(&tw, at_utc(2026, 6, 29, 23, 0)));
        assert!(time_window_allows(&tw, at_utc(2026, 6, 29, 1, 0)));
        assert!(!time_window_allows(&tw, at_utc(2026, 6, 29, 12, 0)));
    }

    #[test]
    fn time_window_days_filter() {
        // 2026-06-29 is a Monday (weekday from_sunday = 1).
        let tw = TimeWindowConstraint {
            days: Some(vec![1, 2, 3, 4, 5]), // Mon–Fri
            start: None,
            end: None,
        };
        assert!(time_window_allows(&tw, at_utc(2026, 6, 29, 12, 0))); // Mon
        assert!(!time_window_allows(&tw, at_utc(2026, 6, 28, 12, 0))); // Sun
    }

    #[test]
    fn grant_is_inert_outside_its_time_window() {
        // An allow grant gated 09:00–17:00 must not authorize at 20:00 → the
        // default-deny falls through.
        let tw = TimeWindowConstraint {
            days: None,
            start: Some("09:00".into()),
            end: Some("17:00".into()),
        };
        let g = vec![grant_with(
            "t",
            "llm_call",
            "*",
            Decision::Allow,
            GrantConstraints {
                time_window: Some(tw),
                ..Default::default()
            },
        )];
        let now_out = at_utc(2026, 6, 29, 20, 0).unix_seconds();
        let now_in = at_utc(2026, 6, 29, 12, 0).unix_seconds();
        assert_eq!(
            decide(&g, "llm_call", "gpt", now_out, true, None).decision,
            Decision::Deny
        );
        assert_eq!(
            decide(&g, "llm_call", "gpt", now_in, true, None).decision,
            Decision::Allow
        );
    }

    #[test]
    fn constraints_parse_from_json() {
        let v = serde_json::json!({
            "rate": {"max": 10, "window": "day"},
            "time_window": {"days": [1, 2], "start": "09:00", "end": "17:00"},
            "max_delegation_depth": 3
        });
        let c = GrantConstraints::parse("a2a_call", Some(&v)).expect("readable");
        assert_eq!(c.rate.as_ref().unwrap().max, 10);
        assert_eq!(c.rate.as_ref().unwrap().window, "day");
        assert_eq!(c.max_delegation_depth, Some(3));
        assert_eq!(c.time_window.as_ref().unwrap().days, Some(vec![1, 2]));
    }

    /// A constraint the gateway cannot read is a problem, never "no
    /// constraint" (it once was: a depth of `"2"` left the grant unbounded).
    #[test]
    fn malformed_constraints_are_problems() {
        let problems =
            GrantConstraints::parse("llm_call", Some(&serde_json::json!("not-an-object")))
                .expect_err("unreadable");
        assert_eq!(problems[0].key, "constraints");
        let problems = GrantConstraints::parse(
            "a2a_call",
            Some(&serde_json::json!({"max_delegation_depth": "2", "rate": {"max": 0}})),
        )
        .expect_err("unreadable");
        let keys: Vec<_> = problems.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(keys, ["max_delegation_depth", "rate.max"]);
    }

    /// A grant whose constraints cannot be read is a `deny` grant on its
    /// target, whatever effect it was saved with, and says why.
    #[test]
    fn an_unreadable_grant_denies() {
        let g = Grant::from_stored(StoredGrant {
            id: "g-bad".into(),
            revision: Some(1),
            action_type: "llm_call".into(),
            target: "*".into(),
            effect: "allow".into(),
            enabled: true,
            expires_at: None,
            constraints: Some(serde_json::json!({"max_depth": 2})),
        });
        assert_eq!(g.effect, Decision::Deny);
        let o = decide(&[g], "llm_call", "gpt", 0, false, Some(Decision::Allow));
        assert_eq!(o.decision, Decision::Deny);
        assert_eq!(o.matched_grant_id.as_deref(), Some("g-bad"));
        assert!(o.reason.starts_with(UNREADABLE_REASON), "{}", o.reason);
        assert!(o.reason.contains("max_delegation_depth"), "{}", o.reason);
    }

    #[test]
    fn tool_risk_attributes_apply_mcp_spec_defaults() {
        // No annotations → conservative defaults (destructive + open_world).
        let none = tool_risk_attributes(None);
        assert!(none.contains(&"destructive".to_string()));
        assert!(none.contains(&"open_world".to_string()));
        assert!(!none.contains(&"read_only".to_string()));

        // read-only → not destructive, idempotent, (open_world default true).
        let ro = tool_risk_attributes(Some(&serde_json::json!({"readOnlyHint": true})));
        assert!(ro.contains(&"read_only".to_string()));
        assert!(ro.contains(&"idempotent".to_string()));
        assert!(!ro.contains(&"destructive".to_string()));

        // explicit non-destructive, closed-world → neither flagged.
        let safe = tool_risk_attributes(Some(&serde_json::json!({
            "destructiveHint": false, "openWorldHint": false
        })));
        assert!(!safe.contains(&"destructive".to_string()));
        assert!(!safe.contains(&"open_world".to_string()));

        // explicit destructive.
        let d = tool_risk_attributes(Some(&serde_json::json!({"destructiveHint": true})));
        assert!(d.contains(&"destructive".to_string()));
    }

    #[test]
    fn deny_tool_risk_parses_from_constraints() {
        let c = GrantConstraints::parse(
            "mcp_tool",
            Some(&serde_json::json!({
                "deny_tool_risk": ["destructive", "open_world"]
            })),
        )
        .expect("readable");
        assert_eq!(
            c.deny_tool_risk,
            Some(vec!["destructive".to_string(), "open_world".to_string()])
        );
    }
}

/// Cross-plane contract: the tool objects the control plane stores (its
/// canonical normaliser's output) must drive the SAME runtime decisions the
/// fixture pins. The Python side asserts it produces `expected[*].stored`
/// from `tools_list_result`; this side asserts what the runtime makes of
/// those stored objects. Together they fail if either plane drops or
/// reinterprets annotations — the 2026-09 bug, where the legacy discovery
/// path whitelisted fields and every read-only tool became a write.
#[cfg(test)]
mod tool_annotation_contract {
    use super::tool_risk_attributes;
    use crate::services::autonomy::{CallKind, classify};
    use crate::services::evidence::attribution::read_only_map;
    use serde_json::{Value, json};

    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/mcp_tool_annotations_contract.json"
        ))
        .expect("contract fixture parses")
    }

    #[test]
    fn stored_annotations_drive_risk_autonomy_and_evidence() {
        let fx = fixture();
        let expected = fx["expected"].as_array().expect("expected[]");
        assert!(
            expected.len() >= 4,
            "fixture must cover annotated + unannotated tools"
        );
        let stored: Vec<Value> = expected.iter().map(|e| e["stored"].clone()).collect();
        let evidence = read_only_map(Some(&json!({ "tools": stored })));

        for case in expected {
            let tool = &case["stored"];
            let name = tool["name"].as_str().expect("name");
            let attrs = tool_risk_attributes(tool.get("annotations"));
            let want: Vec<String> = case["risk_attributes"]
                .as_array()
                .expect("risk_attributes")
                .iter()
                .map(|v| v.as_str().expect("attr").to_owned())
                .collect();
            assert_eq!(attrs, want, "risk attributes for {name}");

            let kind = classify("mcp_tool", &attrs);
            let want_kind = match case["call_kind"].as_str() {
                Some("read_only") => CallKind::ReadOnly,
                Some("side_effecting") => CallKind::SideEffecting,
                other => panic!("bad call_kind {other:?} for {name}"),
            };
            assert_eq!(kind, want_kind, "autonomy classification for {name}");

            assert_eq!(
                evidence.get(name).copied(),
                case["evidence_read_only"].as_bool(),
                "evidence read-only attribution for {name}"
            );
        }
    }

    #[test]
    fn an_unannotated_tool_still_fails_closed() {
        // The fix must not weaken the rule: no annotations = side-effecting.
        assert_eq!(
            classify("mcp_tool", &tool_risk_attributes(None)),
            CallKind::SideEffecting
        );
        let fx = fixture();
        let unannotated = fx["expected"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["stored"].get("annotations").is_none())
            .expect("fixture carries an unannotated tool");
        assert_eq!(unannotated["call_kind"], "side_effecting");
    }
}

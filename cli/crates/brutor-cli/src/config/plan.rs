// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The merged plan: one part per owner and stack (Agent Control's
//! hand-written stack, each stack a provider's expansion generated, each
//! provider's own documents), in the order they apply, with one summary;
//! its table rendering; and the saved plan file.
//!
//! A saved plan (`diff --save-plan FILE`) has the form of the server's
//! `Plan` (`api_version: ai.brutor/config-plan/v1`, `kind: Plan`, the
//! resources and the permissions every Agent Control part needs, so
//! `service-accounts create --from-plan` reads it as it reads one), and
//! under `cli` what the CLI needs to apply it: each part's request (the
//! documents, secrets still as references, and where each was read), its
//! plan as its owner answered it, each skill bundle's digest, and each
//! expansion's input and output digests. `plan_digest` covers all of it:
//! a file changed by hand is refused (`plan_invalid`).

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{PLAN_API_VERSION, jcs};
use crate::error::{CliCode, CliError};
use crate::output::table::{Table, cell};

/// The `cli.format` of a saved plan.
pub const SAVED_FORMAT: &str = "ai.brutor/cli-saved-plan/v1";

/// The actions a plan counts.
pub const ACTIONS: [&str; 7] = [
    "create", "update", "delete", "adopt", "noop", "pending", "conflict",
];

/// Counts of a plan's actions, over every part.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Summary {
    /// Resources to create.
    pub create: u64,
    /// Resources to update.
    pub update: u64,
    /// Resources to delete (prune).
    pub delete: u64,
    /// Resources no stack owns, to take over (`--adopt`).
    pub adopt: u64,
    /// Resources the documents state as they are.
    pub noop: u64,
    /// Resources whose change waits on something outside the apply (admission).
    pub pending: u64,
    /// Resources another stack owns.
    pub conflict: u64,
    /// Resources the stack owns that the documents no longer name, kept (no prune).
    pub retained: u64,
}

impl Summary {
    /// Add a part's plan.
    pub fn add(&mut self, plan: &Value) {
        let n = |k: &str| plan["summary"][k].as_u64().unwrap_or(0);
        self.create += n("create");
        self.update += n("update");
        self.delete += n("delete");
        self.adopt += n("adopt");
        self.noop += n("noop");
        self.pending += n("pending");
        self.conflict += n("conflict");
        self.retained += n("retained");
    }

    /// Whether an apply would change anything, or something differs that waits or conflicts.
    pub fn changes(&self) -> bool {
        self.create + self.update + self.delete + self.adopt + self.pending + self.conflict > 0
    }

    /// Whether an apply would delete or take over anything (it needs `--yes` when no one is asked).
    pub fn destructive(&self) -> bool {
        self.delete + self.adopt > 0
    }

    /// One line.
    pub fn line(&self) -> String {
        format!(
            "{} to create, {} to update, {} to delete, {} to adopt, {} unchanged, {} pending, {} in conflict, {} retained",
            self.create,
            self.update,
            self.delete,
            self.adopt,
            self.noop,
            self.pending,
            self.conflict,
            self.retained
        )
    }
}

/// One part of a merged plan.
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct PlanPart {
    /// `agent-control`, or `provider:<name>`.
    pub owner: String,
    /// The provider's version, for a provider's part.
    pub provider_version: Option<String>,
    /// The stack.
    pub stack: String,
    /// For a stack an expansion generated: the provider that expanded it.
    pub expanded_by: Option<String>,
    /// For a stack an expansion generated: the provider document it was
    /// generated from (`Kind/name`).
    pub generated_from: Option<String>,
    /// The plan, as its owner answered it (Agent Control's `Plan`, or the provider's).
    pub plan: Value,
}

/// An expansion, as the plan records it.
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct ExpansionRecord {
    /// The provider.
    pub provider: String,
    /// The digest of the documents sent.
    pub input_digest: String,
    /// The digest of the documents it generated.
    pub output_digest: String,
    /// The stacks it generated, with the provider document each is generated from.
    pub stacks: Vec<Value>,
    /// The documents it generated, by identity: `Kind/name`, or for a kind
    /// whose names are unique within a scope `Kind/<scope>/name`
    /// (`RunPolicy/<AI System>/<name>`).
    pub generated: Vec<String>,
    /// Its warnings.
    pub warnings: Vec<Value>,
}

/// The merged plan (`brutor diff`, `apply --dry-run`).
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct MergedPlan {
    /// The tenant the plan is for.
    pub tenant_id: Option<String>,
    /// The stack of the hand-written documents.
    pub stack: Option<String>,
    /// The digest of the plan: the saved plan's `plan_digest`.
    pub digest: String,
    /// When the earliest part expires (a saved plan applies until then).
    pub expires_at: Option<String>,
    /// Every part's counts together.
    pub summary: Summary,
    /// Whether anything differs (`diff --exit-code`: exit 8).
    pub changes: bool,
    /// The parts, in the order they apply: Agent Control first, then the providers.
    pub parts: Vec<PlanPart>,
    /// The expansions.
    pub expansions: Vec<ExpansionRecord>,
    /// Warnings: the owners', the expansions', and resources a tool generated that were changed by hand.
    pub warnings: Vec<String>,
    /// The saved plan file (`--save-plan`).
    pub saved_to: Option<String>,
}

impl crate::output::kinds::Kind for MergedPlan {
    const KIND: &'static str = "Plan";
    fn table(doc: &Value, t: &mut Table) {
        render(doc, t);
    }
}

fn action_mark(action: &str) -> &'static str {
    match action {
        "create" => "+",
        "update" => "~",
        "delete" => "-",
        "adopt" => ">",
        "pending" => "…",
        "conflict" => "!",
        _ => "=",
    }
}

fn change_line(c: &Value) -> String {
    let path = cell(&c["path"]);
    if c["secret"] == Value::Bool(true) {
        let what = match (c["before"].is_null(), c["after"].is_null()) {
            (true, false) => "secret set",
            (false, true) => "secret removed",
            _ => "secret changed",
        };
        return format!("      {path}: {what}");
    }
    let show = |v: &Value| {
        if v.is_null() {
            "(none)".to_owned()
        } else {
            short(&cell(v))
        }
    };
    format!(
        "      {path}: {} → {}",
        show(&c["before"]),
        show(&c["after"])
    )
}

fn short(s: &str) -> String {
    if s.chars().count() > 80 {
        format!("{}…", s.chars().take(79).collect::<String>())
    } else {
        s.to_owned()
    }
}

/// The table form of a merged plan document.
pub fn render(doc: &Value, t: &mut Table) {
    if let Some(tenant) = doc["tenant_id"].as_str() {
        t.field("tenant", tenant);
    }
    if let Some(stack) = doc["stack"].as_str() {
        t.field("stack", stack);
    }
    for part in doc["parts"].as_array().into_iter().flatten() {
        let owner = part["owner"].as_str().unwrap_or_default();
        let title = match owner.strip_prefix("provider:") {
            Some(p) => format!("Provider {p}, stack {}", cell(&part["stack"])),
            None => format!("Agent Control, stack {}", cell(&part["stack"])),
        };
        let generated = match (
            part["expanded_by"].as_str(),
            part["generated_from"].as_str(),
        ) {
            (Some(p), Some(f)) => format!(" (generated by {p} from {f})"),
            _ => String::new(),
        };
        t.line(format!("{title}{generated}"));
        let plan = &part["plan"];
        let mut shown = 0;
        for r in plan["resources"].as_array().into_iter().flatten() {
            let action = r["action"].as_str().unwrap_or_default();
            if action == "noop" {
                continue;
            }
            shown += 1;
            let mut line = format!(
                "  {} {}/{}  {action}",
                action_mark(action),
                cell(&r["kind"]),
                cell(&r["name"])
            );
            if action == "conflict" {
                line.push_str(&format!(" (owned by stack {})", cell(&r["owner_stack"])));
            }
            if let Some(g) = r["generated_by"].as_str() {
                line.push_str(&format!("  [generated by {g}]"));
            }
            if r["changed_outside"] == Value::Bool(true) {
                line.push_str("  [changed outside this stack]");
            }
            t.line(line);
            if matches!(action, "update" | "adopt" | "pending") {
                for c in r["changes"].as_array().into_iter().flatten() {
                    t.line(change_line(c));
                }
            }
            for d in r["deferred"].as_array().into_iter().flatten() {
                t.line(format!("      waits: {}", cell(d)));
            }
            let deps: Vec<String> = r["dependents"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|d| format!("{}/{}", cell(&d["kind"]), cell(&d["name"])))
                .collect();
            if !deps.is_empty() {
                t.line(format!("      dependents: {}", deps.join(", ")));
            }
        }
        for r in plan["retained"].as_array().into_iter().flatten() {
            shown += 1;
            t.line(format!(
                "  · {}/{}  retained (not named; --prune deletes it)",
                cell(&r["kind"]),
                cell(&r["name"])
            ));
        }
        if shown == 0 {
            t.line("  no changes");
        }
        let missing: Vec<String> = plan["missing_permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .map(cell)
            .collect();
        if !missing.is_empty() {
            t.line(format!("  missing permissions: {}", missing.join(", ")));
        }
    }
    let warnings: Vec<String> = doc["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(cell)
        .collect();
    if !warnings.is_empty() {
        t.line("Warnings:");
        for w in warnings {
            t.line(format!("  {w}"));
        }
    }
    let s = &doc["summary"];
    let n = |k: &str| s[k].as_u64().unwrap_or(0);
    t.line(format!(
        "Plan: {} to create, {} to update, {} to delete, {} to adopt, {} unchanged, {} pending, {} in conflict, {} retained",
        n("create"),
        n("update"),
        n("delete"),
        n("adopt"),
        n("noop"),
        n("pending"),
        n("conflict"),
        n("retained")
    ));
    if let Some(p) = doc["saved_to"].as_str() {
        t.line(format!(
            "saved: {p} (`brutor apply --plan {p}`, until {})",
            cell(&doc["expires_at"])
        ));
    }
}

/// The warnings of the parts: each owner's, and each generated resource
/// changed by hand since it was applied (a separate warning, so stacks
/// that a tool generates are not edited by accident).
pub fn warnings(parts: &[PlanPart]) -> Vec<String> {
    let mut out = Vec::new();
    for p in parts {
        for w in p.plan["warnings"].as_array().into_iter().flatten() {
            out.push(format!("{} ({}): {}", p.owner, p.stack, cell(w)));
        }
        for r in p.plan["resources"].as_array().into_iter().flatten() {
            if r["changed_outside"] == Value::Bool(true) && r["generated_by"].is_string() {
                out.push(format!(
                    "{}/{} is generated by {} and was changed by hand: this plan puts the generated form back",
                    cell(&r["kind"]),
                    cell(&r["name"]),
                    cell(&r["generated_by"])
                ));
            }
        }
    }
    let mut seen = BTreeSet::new();
    out.retain(|w| seen.insert(w.clone()));
    out
}

/// The earliest `expires_at` of the parts.
pub fn expires_at(parts: &[PlanPart]) -> Option<String> {
    parts
        .iter()
        .filter_map(|p| p.plan["expires_at"].as_str().map(str::to_owned))
        .min()
}

/// The saved plan file of a merged plan: `cli` holds what applies it.
pub fn saved(merged: &MergedPlan, cli: Value) -> Value {
    let mut resources = Vec::new();
    let mut required: BTreeSet<String> = BTreeSet::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let mut followups = Vec::new();
    let (mut prune, mut adopt, mut mint) = (false, false, false);
    for p in &merged.parts {
        let ac = p.owner == super::AGENT_CONTROL;
        for r in p.plan["resources"].as_array().into_iter().flatten() {
            let mut r = r.clone();
            if let Some(m) = r.as_object_mut() {
                m.insert("owner".into(), json!(p.owner));
                m.insert("stack".into(), json!(p.stack));
                if !ac {
                    // A provider's permission is the provider's, not Agent Control's.
                    m.remove("required_permission");
                }
            }
            resources.push(r);
        }
        if ac {
            for k in p.plan["required_permissions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                required.insert(k.to_owned());
            }
            for k in p.plan["missing_permissions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                missing.insert(k.to_owned());
            }
            prune |= p.plan["prune"] == Value::Bool(true);
            adopt |= p.plan["adopt"] == Value::Bool(true);
            mint |= p.plan["mint_contracts"] == Value::Bool(true);
        }
        followups.extend(
            p.plan["followups"]
                .as_array()
                .into_iter()
                .flatten()
                .cloned(),
        );
    }
    let mut doc = json!({
        "api_version": PLAN_API_VERSION,
        "kind": "Plan",
        "tenant_id": merged.tenant_id,
        "stack": merged.stack,
        "prune": prune,
        "adopt": adopt,
        "mint_contracts": mint,
        "generated_at": merged.parts.iter().filter_map(|p| p.plan["generated_at"].as_str()).min(),
        "expires_at": merged.expires_at,
        "resources": resources,
        "summary": merged.summary,
        "required_permissions": required.into_iter().collect::<Vec<_>>(),
        "missing_permissions": missing.into_iter().collect::<Vec<_>>(),
        "warnings": merged.warnings,
        "followups": followups,
        "cli": cli,
    });
    let digest = jcs::digest(&doc);
    if let Some(m) = doc.as_object_mut() {
        m.insert("plan_digest".into(), json!(digest));
    }
    doc
}

/// The digest a saved plan's content gives.
pub fn digest_of_saved(doc: &Value) -> String {
    let mut d = doc.clone();
    if let Some(m) = d.as_object_mut() {
        m.remove("plan_digest");
    }
    jcs::digest(&d)
}

/// Read a saved plan's content, checked: its form and its digest.
pub fn read_saved(path: &str, text: &str) -> Result<Map<String, Value>, CliError> {
    let bad = |why: String| {
        CliError::new(CliCode::PlanInvalid, format!("{path}: {why}"))
            .with_detail("path", path)
            .with_hint("save a plan with `brutor diff -f DOCS --save-plan FILE`")
    };
    let v: Value = serde_json::from_str(text).map_err(|e| bad(format!("not JSON: {e}")))?;
    if v["api_version"] != PLAN_API_VERSION
        || v["kind"] != "Plan"
        || v["cli"]["format"] != SAVED_FORMAT
    {
        return Err(bad(format!(
            "not a saved plan of this CLI (`api_version: {PLAN_API_VERSION}`, `kind: Plan`, `cli.format: {SAVED_FORMAT}`)"
        )));
    }
    let want = v["plan_digest"].as_str().unwrap_or_default();
    if digest_of_saved(&v) != want {
        return Err(bad(
            "its content does not match its plan_digest: it was changed after it was saved".into(),
        ));
    }
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(bad("not an object".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn part(owner: &str, stack: &str, plan: Value) -> PlanPart {
        PlanPart {
            owner: owner.into(),
            provider_version: None,
            stack: stack.into(),
            expanded_by: None,
            generated_from: None,
            plan,
        }
    }

    fn plan(resources: Value, retained: Value) -> Value {
        let mut s = Map::new();
        for a in ACTIONS {
            s.insert(
                a.into(),
                json!(
                    resources
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|r| r["action"] == a)
                        .count()
                ),
            );
        }
        s.insert("retained".into(), json!(retained.as_array().unwrap().len()));
        json!({"resources": resources, "retained": retained, "summary": s, "warnings": [], "expires_at": "2026-11-26T12:00:00Z",
               "generated_at": "2026-11-26T11:00:00Z",
               "required_permissions": ["guardrail:read", "guardrail:create"], "missing_permissions": [], "prune": false, "adopt": false})
    }

    fn merged(parts: Vec<PlanPart>) -> MergedPlan {
        let mut summary = Summary::default();
        for p in &parts {
            summary.add(&p.plan);
        }
        MergedPlan {
            tenant_id: Some("t1".into()),
            stack: Some("lending".into()),
            digest: "sha256:x".into(),
            expires_at: expires_at(&parts),
            changes: summary.changes(),
            summary,
            warnings: warnings(&parts),
            parts,
            expansions: vec![],
            saved_to: None,
        }
    }

    fn sample() -> MergedPlan {
        let ac = plan(
            json!([
                {"kind": "Guardrail", "name": "pii-strict", "action": "create", "changes": [{"path": "spec.enabled", "before": null, "after": true, "secret": false}], "required_permission": "guardrail:create"},
                {"kind": "ArgumentPolicy", "name": "no-writes", "action": "update", "changed_outside": true, "changes": [
                    {"path": "spec.severity", "before": "deny", "after": "warn", "secret": false},
                    {"path": "spec.providers[0].apiKey", "before": {"fingerprint": "a"}, "after": {"fingerprint": "b"}, "secret": true}]},
                {"kind": "Model", "name": "old", "action": "delete", "dependents": [{"kind": "ResourceGroup", "name": "lending"}]},
                {"kind": "SemanticPolicy", "name": "same", "action": "noop", "changes": []},
                {"kind": "RunPolicy", "name": "r", "action": "conflict", "owner_stack": "other"}
            ]),
            json!([{"kind": "Guardrail", "name": "legacy"}]),
        );
        let generated = plan(
            json!([{"kind": "AISystem", "name": "payments", "action": "adopt", "generated_by": "ServiceTemplate/payments", "changed_outside": true, "changes": []}]),
            json!([]),
        );
        let provider = plan(
            json!([{"kind": "ServiceTemplate", "name": "payments", "action": "create", "required_permission": "template:write"}]),
            json!([]),
        );
        let mut g = part("agent-control", "svc-payments", generated);
        g.expanded_by = Some("example".into());
        g.generated_from = Some("ServiceTemplate/payments".into());
        merged(vec![
            part("agent-control", "lending", ac),
            g,
            part("provider:example", "lending", provider),
        ])
    }

    #[test]
    fn the_plan_renders_one_section_per_owner_and_one_summary() {
        let m = sample();
        let doc = serde_json::to_value(&m).unwrap();
        let mut t = Table::default();
        render(&doc, &mut t);
        let text = t.render(&crate::redact::Redactor::new());
        let golden = include_str!("plan_render.golden.txt");
        assert_eq!(text, golden, "the rendering changed:\n{text}");
        assert!(m.summary.destructive() && m.changes);
    }

    #[test]
    fn a_saved_plan_has_the_servers_form_and_refuses_an_edit() {
        let m = sample();
        let doc = saved(&m, json!({"format": SAVED_FORMAT, "parts": []}));
        assert_eq!(doc["api_version"], PLAN_API_VERSION);
        assert_eq!(doc["kind"], "Plan");
        // Agent Control's permissions only; a provider's resource has none.
        assert_eq!(
            doc["required_permissions"],
            json!(["guardrail:create", "guardrail:read"])
        );
        let provider = doc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["owner"] == "provider:example")
            .unwrap();
        assert!(provider.get("required_permission").is_none());
        let text = doc.to_string();
        assert!(read_saved("p.json", &text).is_ok());
        let edited = text.replace("\"create\"", "\"noop\"");
        assert_eq!(
            read_saved("p.json", &edited).unwrap_err().code,
            "plan_invalid"
        );
        assert_eq!(read_saved("p.json", "{}").unwrap_err().exit.code(), 7);
    }

    #[test]
    fn a_hand_edit_of_a_generated_resource_is_its_own_warning() {
        let w = warnings(&sample().parts);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains(
            "AISystem/payments is generated by ServiceTemplate/payments and was changed by hand"
        ));
    }
}

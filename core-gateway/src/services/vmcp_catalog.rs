// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What a virtual MCP server serves, and where each call goes
//!
//! A virtual server's stored `capabilities` (written by the Control Plane's
//! `vmcp_normalizer.py`) name, per kind (tools, resources, prompts), the
//! upstream items it exposes, each under an exposed name, with an optional
//! description override and a snapshot of the upstream definition, and one
//! routing map per kind:
//!
//! ```text
//! "mappings": { "tools":     { "<exposed>": { "server_id", "capability_name" } },
//!               "resources": { ... }, "prompts": { ... } }
//! ```
//!
//! This module is the one reader of that shape. It builds the list a caller is
//! served (only the items the upstream server's own route would show the
//! caller, renamed and re-described), resolves a call's exposed name to its
//! upstream server and upstream name, rewrites the call for the upstream, and
//! rewrites a `resources/read` answer back to the exposed URI. The three kinds
//! are treated alike; nothing is resolved across kinds (a tool and a prompt may
//! share a name: they are called by different methods).

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

/// A kind of MCP item a virtual server exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tools,
    Resources,
    Prompts,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Tools, Kind::Resources, Kind::Prompts];

    /// The key of the item list and of the routing map in the stored JSON,
    /// and of the list in the MCP result (`tools`, `resources`, `prompts`).
    pub fn key(self) -> &'static str {
        match self {
            Kind::Tools => "tools",
            Kind::Resources => "resources",
            Kind::Prompts => "prompts",
        }
    }

    /// The capability type the access rules name (`mcp_listing`).
    pub fn capability_type(self) -> &'static str {
        match self {
            Kind::Tools => "tool",
            Kind::Resources => "resource",
            Kind::Prompts => "prompt",
        }
    }

    /// The field an MCP item of this kind is named by, in a list and in a
    /// call's `params`.
    pub fn name_field(self) -> &'static str {
        match self {
            Kind::Resources => "uri",
            Kind::Tools | Kind::Prompts => "name",
        }
    }

    /// Where the normalizer stored the upstream definition.
    fn snapshot_key(self) -> &'static str {
        match self {
            Kind::Tools => "tool_def",
            Kind::Resources | Kind::Prompts => "def",
        }
    }

    /// The kind a call method addresses (`tools/call`, `resources/read`,
    /// `prompts/get`).
    pub fn of_call(method: &str) -> Option<Kind> {
        match method {
            "tools/call" => Some(Kind::Tools),
            "resources/read" => Some(Kind::Resources),
            "prompts/get" => Some(Kind::Prompts),
            _ => None,
        }
    }
}

/// Where a call of an exposed name goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub server_id: String,
    /// The name (a resource's URI) the upstream server knows the item by.
    pub capability_name: String,
}

/// The stored entries of `kind`.
pub fn entries(capabilities: &Value, kind: Kind) -> &[Value] {
    capabilities
        .get(kind.key())
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// What a caller is shown of each upstream server: whether that server's own
/// route would show the caller an item, and what it adds to the item as listed
/// (its price, say).
pub trait Shows {
    /// Whether upstream server `server_id`'s own route would show the caller
    /// its item `capability_name`.
    fn shows(&self, server_id: &str, capability_name: &str) -> bool;

    /// Completes the listed `item` of `kind` that serves the upstream item
    /// `capability_name` of `server_id`. Nothing by default.
    fn complete(&self, _kind: Kind, _server_id: &str, _capability_name: &str, _item: &mut Value) {}
}

/// Per upstream server, the upstream names its own route would show the
/// caller.
impl Shows for HashMap<String, HashSet<String>> {
    fn shows(&self, server_id: &str, capability_name: &str) -> bool {
        self.get(server_id)
            .is_some_and(|names| names.contains(capability_name))
    }
}

/// The list of `kind` a caller is served. `shown` says which upstream items
/// each upstream server's own route would show the caller; every other entry
/// is left out. Each item is the upstream's snapshot (a stub naming it when the
/// snapshot is missing), named by its exposed name, carrying the description
/// override when there is one, and completed by `shown`.
pub fn served_list(capabilities: &Value, kind: Kind, shown: &impl Shows) -> Vec<Value> {
    let name_field = kind.name_field();
    let mut out = Vec::new();
    for entry in entries(capabilities, kind) {
        let (Some(server_id), Some(capability_name)) = (
            entry.get("server_id").and_then(Value::as_str),
            entry.get("capability_name").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !shown.shows(server_id, capability_name) {
            continue;
        }
        let exposed = entry
            .get("exposed_name")
            .and_then(Value::as_str)
            .unwrap_or(capability_name);
        let mut item: Map<String, Value> = match entry.get(kind.snapshot_key()) {
            Some(Value::Object(snapshot)) => snapshot.clone(),
            _ => Map::new(),
        };
        item.insert(name_field.to_string(), json!(exposed));
        if let Some(desc) = entry.get("description_override").and_then(Value::as_str) {
            item.insert("description".to_string(), json!(desc));
        }
        let mut item = Value::Object(item);
        shown.complete(kind, server_id, capability_name, &mut item);
        out.push(item);
    }
    out
}

/// Where a call of `exposed` (of `kind`) goes; `None` when the virtual server
/// exposes no such item of that kind.
pub fn route(capabilities: &Value, kind: Kind, exposed: &str) -> Option<Route> {
    let target = capabilities
        .get("mappings")?
        .get(kind.key())?
        .get(exposed)?;
    Some(Route {
        server_id: target.get("server_id")?.as_str()?.to_string(),
        capability_name: target.get("capability_name")?.as_str()?.to_string(),
    })
}

/// Whether the virtual server of `capabilities` routes a call of any kind
/// to upstream server `server_id` ([`route`]): what makes that server a
/// member of it.
pub fn routes_to(capabilities: &Value, server_id: &str) -> bool {
    let Some(mappings) = capabilities.get("mappings") else {
        return false;
    };
    Kind::ALL.iter().any(|kind| {
        mappings
            .get(kind.key())
            .and_then(Value::as_object)
            .is_some_and(|by_name| {
                by_name
                    .values()
                    .any(|t| t.get("server_id").and_then(Value::as_str) == Some(server_id))
            })
    })
}

/// The exposed name a call names (`params.name`, or `params.uri` for a
/// resource).
pub fn called_name(body: &Value, kind: Kind) -> Option<&str> {
    body.get("params")?.get(kind.name_field())?.as_str()
}

/// The call as the upstream server is sent it: its own name for the item.
pub fn upstream_call(body: &Value, kind: Kind, route: &Route) -> Value {
    let mut out = body.clone();
    if let Some(params) = out.get_mut("params").and_then(Value::as_object_mut) {
        params.insert(kind.name_field().to_string(), json!(route.capability_name));
    }
    out
}

/// A `resources/read` answer as the caller is served it: each content block
/// the upstream named by its own URI names the exposed one. Content of any
/// other URI (a resource may answer several) is left as it came.
pub fn served_read_result(answer: &mut Value, route: &Route, exposed: &str) {
    if route.capability_name == exposed {
        return;
    }
    let Some(contents) = answer
        .get_mut("result")
        .and_then(|r| r.get_mut("contents"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for block in contents {
        if block.get("uri").and_then(Value::as_str) == Some(route.capability_name.as_str()) {
            block["uri"] = json!(exposed);
        }
    }
}

/// The upstream names of `kind` the stored entries name, per upstream
/// server: what the access rules are asked about.
pub fn names_by_server(capabilities: &Value, kind: Kind) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for entry in entries(capabilities, kind) {
        if let (Some(server_id), Some(name)) = (
            entry.get("server_id").and_then(Value::as_str),
            entry.get("capability_name").and_then(Value::as_str),
        ) {
            out.entry(server_id.to_string())
                .or_default()
                .push(name.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_a_member_when_a_mapping_of_any_kind_routes_to_it() {
        let caps = json!({
            "mappings": {
                "tools": {"x": {"server_id": "a", "capability_name": "t"}},
                "resources": {"r": {"server_id": "b", "capability_name": "u"}},
                "prompts": {},
            },
            // An entry without a mapping routes nothing.
            "tools": [{"server_id": "c", "capability_name": "t"}],
        });
        assert!(routes_to(&caps, "a"));
        assert!(routes_to(&caps, "b"));
        for not in ["c", "", "A"] {
            assert!(!routes_to(&caps, not), "{not}");
        }
        assert!(!routes_to(&json!({}), "a"));
        assert!(!routes_to(&json!({"mappings": {"tools": []}}), "a"));
    }

    fn caps() -> Value {
        json!({
            "tools": [
                {"server_id": "a", "capability_name": "search", "exposed_name": "acme_search",
                 "description_override": "Search the CRM.",
                 "tool_def": {"name": "search", "description": "up", "inputSchema": {"type": "object"}}},
                {"server_id": "b", "capability_name": "search", "exposed_name": "b_search"},
            ],
            "resources": [
                {"server_id": "a", "capability_name": "file:///readme", "exposed_name": "file:///vmcp/a/readme",
                 "description_override": "The A readme.",
                 "def": {"uri": "file:///readme", "name": "readme", "mimeType": "text/markdown"}},
                {"server_id": "b", "capability_name": "file:///readme", "exposed_name": "file:///readme"},
            ],
            "prompts": [
                {"server_id": "b", "capability_name": "summarise", "exposed_name": "acme_summarise",
                 "def": {"name": "summarise", "arguments": [{"name": "text"}]}},
                {"server_id": "a", "capability_name": "search", "exposed_name": "acme_search"},
            ],
            "mappings": {
                "tools": {
                    "acme_search": {"server_id": "a", "capability_name": "search"},
                    "b_search": {"server_id": "b", "capability_name": "search"},
                },
                "resources": {
                    "file:///vmcp/a/readme": {"server_id": "a", "capability_name": "file:///readme"},
                    "file:///readme": {"server_id": "b", "capability_name": "file:///readme"},
                },
                "prompts": {
                    "acme_summarise": {"server_id": "b", "capability_name": "summarise"},
                    "acme_search": {"server_id": "a", "capability_name": "search"},
                },
            },
        })
    }

    fn everything() -> HashMap<String, HashSet<String>> {
        let mut m = HashMap::new();
        for (s, names) in [
            ("a", vec!["search", "file:///readme"]),
            ("b", vec!["search", "file:///readme", "summarise"]),
        ] {
            m.insert(
                s.to_string(),
                names.into_iter().map(String::from).collect::<HashSet<_>>(),
            );
        }
        m
    }

    #[test]
    fn every_kind_is_served_under_its_exposed_name_with_its_override() {
        let tools = served_list(&caps(), Kind::Tools, &everything());
        assert_eq!(tools[0]["name"], "acme_search");
        assert_eq!(tools[0]["description"], "Search the CRM.");
        assert_eq!(tools[0]["inputSchema"]["type"], "object");
        assert_eq!(tools[1], json!({"name": "b_search"}));

        let resources = served_list(&caps(), Kind::Resources, &everything());
        assert_eq!(resources[0]["uri"], "file:///vmcp/a/readme");
        assert_eq!(resources[0]["description"], "The A readme.");
        assert_eq!(resources[0]["mimeType"], "text/markdown");
        assert_eq!(
            resources[0]["name"], "readme",
            "a resource's display name is not its key"
        );
        assert_eq!(resources[1], json!({"uri": "file:///readme"}));

        let prompts = served_list(&caps(), Kind::Prompts, &everything());
        assert_eq!(prompts[0]["name"], "acme_summarise");
        assert_eq!(prompts[0]["arguments"][0]["name"], "text");
    }

    #[test]
    fn what_the_upstream_route_would_not_show_is_not_served() {
        let mut shown = everything();
        shown.insert("a".into(), HashSet::new());
        shown.remove("b");
        for kind in Kind::ALL {
            assert!(served_list(&caps(), kind, &shown).is_empty(), "{kind:?}");
        }
        let mut only_b_summarise = HashMap::new();
        only_b_summarise.insert("b".to_string(), HashSet::from(["summarise".to_string()]));
        let prompts = served_list(&caps(), Kind::Prompts, &only_b_summarise);
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0]["name"], "acme_summarise");
    }

    #[test]
    fn a_call_is_routed_by_its_kinds_map_only() {
        let c = caps();
        assert_eq!(
            route(&c, Kind::Resources, "file:///vmcp/a/readme"),
            Some(Route {
                server_id: "a".into(),
                capability_name: "file:///readme".into()
            })
        );
        assert_eq!(
            route(&c, Kind::Prompts, "acme_search").unwrap().server_id,
            "a"
        );
        // An exposed name of another kind is not this kind's.
        assert_eq!(route(&c, Kind::Tools, "acme_summarise"), None);
        assert_eq!(route(&c, Kind::Prompts, "b_search"), None);
        // The upstream's own name is not an exposed one.
        assert_eq!(route(&c, Kind::Tools, "search"), None);
        assert_eq!(route(&json!({}), Kind::Tools, "acme_search"), None);
    }

    #[test]
    fn the_upstream_is_sent_its_own_name() {
        let r = route(&caps(), Kind::Resources, "file:///vmcp/a/readme").unwrap();
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                          "params": {"uri": "file:///vmcp/a/readme", "_meta": {"k": 1}}});
        assert_eq!(
            called_name(&body, Kind::Resources),
            Some("file:///vmcp/a/readme")
        );
        let sent = upstream_call(&body, Kind::Resources, &r);
        assert_eq!(sent["params"]["uri"], "file:///readme");
        assert_eq!(sent["params"]["_meta"]["k"], 1);
        let p = route(&caps(), Kind::Prompts, "acme_summarise").unwrap();
        let body = json!({"method": "prompts/get", "params": {"name": "acme_summarise", "arguments": {"text": "x"}}});
        let sent = upstream_call(&body, Kind::Prompts, &p);
        assert_eq!(sent["params"]["name"], "summarise");
        assert_eq!(sent["params"]["arguments"]["text"], "x");
    }

    #[test]
    fn a_read_answer_names_the_exposed_uri() {
        let r = route(&caps(), Kind::Resources, "file:///vmcp/a/readme").unwrap();
        let mut answer = json!({"result": {"contents": [
            {"uri": "file:///readme", "text": "hi"},
            {"uri": "file:///other", "text": "also"},
        ]}});
        served_read_result(&mut answer, &r, "file:///vmcp/a/readme");
        assert_eq!(
            answer["result"]["contents"][0]["uri"],
            "file:///vmcp/a/readme"
        );
        assert_eq!(answer["result"]["contents"][1]["uri"], "file:///other");
        let mut error = json!({"error": {"code": -32002}});
        served_read_result(&mut error, &r, "file:///vmcp/a/readme");
        assert_eq!(error, json!({"error": {"code": -32002}}));
    }

    #[test]
    fn the_call_methods_name_their_kinds() {
        assert_eq!(Kind::of_call("tools/call"), Some(Kind::Tools));
        assert_eq!(Kind::of_call("resources/read"), Some(Kind::Resources));
        assert_eq!(Kind::of_call("prompts/get"), Some(Kind::Prompts));
        assert_eq!(Kind::of_call("tools/list"), None);
    }

    #[test]
    fn the_access_rules_are_asked_about_upstream_names() {
        let names = names_by_server(&caps(), Kind::Resources);
        assert_eq!(names["a"], vec!["file:///readme".to_string()]);
        assert_eq!(names["b"], vec!["file:///readme".to_string()]);
    }
}

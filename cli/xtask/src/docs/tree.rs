// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The command tree as `brutor commands --json` writes it (the committed
//! copy is `cli/tests/fixtures/commands.json`, which the CLI's tests hold
//! equal to the binary's answer). Fields the docs do not use are ignored, so
//! the tree may grow without the generator changing.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Tree {
    pub binary: String,
    pub global_flags: Vec<Flag>,
    pub commands: Vec<Node>,
    pub exit_codes: Vec<ExitInfo>,
    pub error_codes: Vec<ErrorInfo>,
    pub kinds: Vec<KindInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Node {
    pub name: String,
    pub path: String,
    pub about: Option<String>,
    pub feature: Option<String>,
    pub origin: String,
    pub external: bool,
    pub runnable: bool,
    pub output: Option<String>,
    #[serde(default)]
    pub other_outputs: Vec<OtherOutput>,
    pub exit_codes: Vec<u16>,
    pub args: Vec<Positional>,
    pub flags: Vec<Flag>,
    pub subcommands: Vec<Node>,
}

/// A document a command writes instead of its `output`, and when.
#[derive(Debug, Clone, Deserialize)]
pub struct OtherOutput {
    pub kind: String,
    pub when: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Flag {
    pub name: String,
    pub short: Option<String>,
    pub help: Option<String>,
    pub value_type: String,
    pub value_name: Option<String>,
    pub values: Vec<String>,
    pub default: Option<String>,
    pub env: Option<String>,
    pub required: bool,
    pub repeatable: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Positional {
    pub name: String,
    pub help: Option<String>,
    pub value_type: String,
    pub values: Vec<String>,
    pub required: bool,
    pub repeatable: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExitInfo {
    pub code: u16,
    pub name: String,
    pub meaning: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ErrorInfo {
    pub code: String,
    pub exit_code: u16,
    pub meaning: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KindInfo {
    pub name: String,
    pub owner: String,
    pub about: String,
}

impl Tree {
    pub fn parse(text: &str) -> Result<Tree, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    /// Every command, depth first, each before its subcommands.
    pub fn all(&self) -> Vec<&Node> {
        fn walk<'a>(node: &'a Node, out: &mut Vec<&'a Node>) {
            out.push(node);
            for sub in &node.subcommands {
                walk(sub, out);
            }
        }
        let mut out = Vec::new();
        for node in &self.commands {
            walk(node, &mut out);
        }
        out
    }
}

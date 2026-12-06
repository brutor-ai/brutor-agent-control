// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask docs [--check]`: the CLI's reference pages for
//! docs.brutor.ai, written from the CLI's own sources of truth so they
//! cannot drift from it:
//!
//! | Source | Pages |
//! |---|---|
//! | the command tree (`cli/tests/fixtures/commands.json`, `brutor commands --json`) | a page per top-level command, the global flags, the exit and error codes |
//! | the output schemas (`cli/schemas/output/`) | a page per output kind |
//! | the coverage ledger and the documents it names | the API operations each command calls, with their documented refusals |
//! | the environment-variable registry (`crates/brutor-cli/src/env_vars.rs`) | the variables table |
//! | the extension `x-brutor-permission` of each operation, when the document has it | the permission each command's operations need |
//! | the CLI's mapping from an HTTP refusal to an exit code (`CliCode::for_status`, `REFUSAL_EXITS`), run | the table from a refusal to an exit code |
//! | the configuration kinds (`cli/schemas/config/`), when recorded | a page per kind, in apply order, with its examples |
//! | the provider contract (`cli/schemas/provider/v1/`), when recorded | its page |
//!
//! Everything is data: a command, kind or variable another change adds
//! appears on the next run with no change here. The pages are written to
//! `cli/docs/generated/` at the paths they have in the docs repository
//! (`src/content/docs/cli/...`, `src/partials/cli-*.mdx`); the docs
//! repository copies them from this repository's committed HEAD
//! (`npm run generate:cli-reference`) and its `check:generated` fails when
//! its copies differ. `--check` fails when the committed files differ from
//! what the sources produce.

pub mod commands;
pub mod config;
pub mod env;
pub mod http;
pub mod json;
pub mod kinds;
pub mod mdx;
pub mod permission;
pub mod schema;
pub mod tree;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Mode;
use crate::document::{Document, Method};
use crate::ledger::{Decision, Ledger, Target, check_entries};
use json::Json;
use tree::Tree;

/// Where the sources are, and where the pages go.
#[derive(Debug, Clone)]
pub struct DocsConfig {
    /// The directory the ledger's documents are named from (the repository root).
    pub documents: PathBuf,
    pub ledger: PathBuf,
    pub tree: PathBuf,
    pub output_schemas: PathBuf,
    pub config_schemas: PathBuf,
    pub provider_schemas: PathBuf,
    pub env_registry: PathBuf,
    /// The generated pages (`cli/docs/generated/`).
    pub out: PathBuf,
    /// What the CLI makes of an HTTP refusal.
    pub http: http::HttpExits,
}

impl DocsConfig {
    /// The Community workspace of this repository.
    pub fn community() -> DocsConfig {
        let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        DocsConfig {
            documents: cli.join(".."),
            ledger: cli.join("api-coverage.yaml"),
            tree: cli.join("tests/fixtures/commands.json"),
            output_schemas: cli.join("schemas/output"),
            config_schemas: cli.join("schemas/config"),
            provider_schemas: cli.join("schemas/provider/v1"),
            env_registry: cli.join("crates/brutor-cli/src/env_vars.rs"),
            out: cli.join("docs/generated"),
            http: http::HttpExits::of_cli(),
        }
    }
}

/// The docs repository's directories of the generated pages; nothing else
/// is generated (the docs repository's check holds the same list).
pub const PAGES: &str = "src/content/docs/cli";
pub const COMMANDS: &str = "src/content/docs/cli/commands";
pub const OUTPUT_KINDS: &str = "src/content/docs/cli/output-kinds";
pub const CONFIGURATION: &str = "src/content/docs/cli/configuration-reference";
pub const PARTIALS: &str = "src/partials";

/// An API operation a command calls.
#[derive(Debug, Clone)]
pub struct Operation {
    pub method: Method,
    pub path: String,
    pub summary: Option<String>,
    /// What its caller needs (`x-brutor-permission`), when the document says.
    pub permission: Option<permission::Requirement>,
    /// Each documented refusal: its status and what the document says of it.
    pub refusals: Vec<(String, String)>,
}

/// A configuration kind, as `GET /v1/admin/config/kinds` lists it, with
/// its schema from `GET /v1/admin/config/schema`.
#[derive(Debug, Clone)]
pub struct ConfigKind {
    pub info: Json,
    pub schema: Json,
}

/// Everything the pages are written from.
#[derive(Debug, Clone)]
pub struct Sources {
    pub tree: Tree,
    /// Each output kind's schema, by kind name.
    pub output_schemas: BTreeMap<String, Json>,
    pub env: Vec<env::EnvVar>,
    /// The operations each command (by its path) calls, in ledger order.
    pub operations: BTreeMap<String, Vec<Operation>>,
    /// The configuration kinds in apply order (none when not recorded).
    pub config_kinds: Vec<ConfigKind>,
    /// The provider contract's schemas, by file stem (none when not recorded).
    pub provider: BTreeMap<String, Json>,
    /// What the CLI makes of an HTTP refusal.
    pub http: http::HttpExits,
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The `*.json` files of a directory, by stem; `None` when it is absent.
fn json_dir(dir: &Path) -> Result<Option<BTreeMap<String, Json>>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out = BTreeMap::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let value = Json::parse(&read(&path)?).map_err(|e| format!("{}: {e}", path.display()))?;
        out.insert(stem.to_owned(), value);
    }
    Ok(Some(out))
}

impl Sources {
    pub fn load(config: &DocsConfig) -> Result<Sources, Vec<String>> {
        let mut errors = Vec::new();
        let tree = Tree::parse(&read(&config.tree).map_err(|e| vec![e])?)
            .map_err(|e| vec![format!("{}: {e}", config.tree.display())])?;
        let output_schemas = json_dir(&config.output_schemas)
            .map_err(|e| vec![e])?
            .unwrap_or_default();
        let env = env::registry(&read(&config.env_registry).map_err(|e| vec![e])?)
            .map_err(|e| vec![format!("{}: {e}", config.env_registry.display())])?;
        let operations = match operations(config) {
            Ok(ops) => ops,
            Err(mut e) => {
                errors.append(&mut e);
                BTreeMap::new()
            }
        };
        let config_kinds = match json_dir(&config.config_schemas) {
            Ok(Some(mut files)) => match config_kinds(&mut files) {
                Ok(kinds) => kinds,
                Err(e) => {
                    errors.push(format!("{}: {e}", config.config_schemas.display()));
                    Vec::new()
                }
            },
            Ok(None) => Vec::new(),
            Err(e) => {
                errors.push(e);
                Vec::new()
            }
        };
        let provider = match json_dir(&config.provider_schemas) {
            Ok(p) => p.unwrap_or_default(),
            Err(e) => {
                errors.push(e);
                BTreeMap::new()
            }
        };
        let sources = Sources {
            tree,
            output_schemas,
            env,
            operations,
            config_kinds,
            provider,
            http: config.http.clone(),
        };
        errors.extend(sources.consistency());
        if errors.is_empty() {
            Ok(sources)
        } else {
            Err(errors)
        }
    }

    /// Sources that contradict each other fail: the docs would otherwise
    /// say something no source says.
    fn consistency(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let registered: Vec<&str> = self.tree.kinds.iter().map(|k| k.name.as_str()).collect();
        for node in self.tree.all() {
            for kind in node
                .output
                .iter()
                .chain(node.other_outputs.iter().map(|o| &o.kind))
                .filter(|k| !registered.contains(&k.as_str()))
            {
                errors.push(format!(
                    "`{} {}` writes `{kind}`, which the tree's `kinds` does not register",
                    self.tree.binary, node.path
                ));
            }
        }
        for name in self.output_schemas.keys() {
            if !registered.contains(&name.as_str()) {
                errors.push(format!(
                    "cli/schemas/output/{name}.json is the schema of a kind the tree does not register"
                ));
            }
        }
        for kind in &self.tree.kinds {
            if kind.owner == "cli" && !self.output_schemas.contains_key(&kind.name) {
                errors.push(format!(
                    "the CLI's kind `{}` has no schema in cli/schemas/output/",
                    kind.name
                ));
            }
        }
        let mut seen = Vec::new();
        for node in &self.tree.commands {
            if node.name == "index" || seen.contains(&node.name.as_str()) {
                errors.push(format!(
                    "the top-level command `{}` cannot have a page of its own",
                    node.name
                ));
            }
            seen.push(node.name.as_str());
        }
        errors
    }
}

/// The ledger's bound operations, by command, with what the documents say
/// of each.
fn operations(config: &DocsConfig) -> Result<BTreeMap<String, Vec<Operation>>, Vec<String>> {
    let text = read(&config.ledger).map_err(|e| vec![e])?;
    let ledger: Ledger =
        serde_yaml_ng::from_str(&text).map_err(|e| vec![format!("cli/api-coverage.yaml: {e}")])?;
    let mut errors = Vec::new();
    let mut out: BTreeMap<String, Vec<Operation>> = BTreeMap::new();
    for (name, surface) in &ledger.surfaces {
        let path = config.documents.join(&surface.document);
        let doc = match read(&path).and_then(|t| Document::parse(&t)) {
            Ok(doc) => doc,
            Err(e) => {
                errors.push(format!("{name}: {}: {e}", surface.document));
                continue;
            }
        };
        let (entries, entry_errors) = check_entries(&surface.entries);
        errors.extend(entry_errors.into_iter().map(|e| format!("{name}: {e}")));
        for entry in entries {
            let (Target::Op { method, path }, Decision::Bound { command, .. }) =
                (&entry.target, &entry.decision)
            else {
                continue;
            };
            let Some(op) = doc
                .value
                .get("paths")
                .and_then(|p| p.get(path))
                .and_then(|item| item.get(method.key()))
            else {
                errors.push(format!(
                    "{name}: {}: `{method} {path}` is not in {}",
                    entry.label(),
                    surface.document
                ));
                continue;
            };
            let permission = match op.get(permission::EXTENSION) {
                None => None,
                Some(value) => match permission::Requirement::parse(value) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        errors.push(format!(
                            "{name}: `{method} {path}`: {}: {e}",
                            permission::EXTENSION
                        ));
                        None
                    }
                },
            };
            let mut refusals = Vec::new();
            if let Some(responses) = op.get("responses").and_then(|r| r.as_object()) {
                for (status, response) in responses {
                    if status.starts_with('2') || status.starts_with('1') || status.starts_with('3')
                    {
                        continue;
                    }
                    let description = response
                        .get("description")
                        .and_then(|d| d.as_str())
                        .unwrap_or_default();
                    // The framework's answer to a request it cannot read,
                    // documented on every operation that takes input: the
                    // contract page says it once.
                    if status == "422" && description == "Validation Error" {
                        continue;
                    }
                    refusals.push((status.clone(), description.to_owned()));
                }
            }
            out.entry(command.clone()).or_default().push(Operation {
                method: *method,
                path: path.clone(),
                summary: op
                    .get("summary")
                    .and_then(|s| s.as_str())
                    .map(str::to_owned),
                permission,
                refusals,
            });
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// `kinds.json` (the kinds' list) and each kind's `<Kind>.json`, in apply
/// order. Every listed kind has its schema, and every schema is listed.
fn config_kinds(files: &mut BTreeMap<String, Json>) -> Result<Vec<ConfigKind>, String> {
    let list = files
        .remove("kinds")
        .ok_or("kinds.json (the answer of GET /v1/admin/config/kinds) is missing")?;
    // The plan and apply documents' schemas: the provider contract's page
    // documents them from cli/schemas/provider/v1/.
    files.remove("contract");
    let mut kinds = Vec::new();
    for info in list
        .get("kinds")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let name = info.str_of("kind").ok_or("a kind without `kind`")?;
        let schema = files.remove(name).ok_or_else(|| {
            format!("{name}.json, the schema of the listed kind `{name}`, is missing")
        })?;
        kinds.push(ConfigKind {
            info: info.clone(),
            schema,
        });
    }
    if let Some(name) = files.keys().next() {
        return Err(format!(
            "{name}.json is the schema of a kind kinds.json does not list"
        ));
    }
    kinds.sort_by_key(|k| match k.info.get("order") {
        Some(Json::Number(n)) => n.as_i64().unwrap_or(i64::MAX),
        _ => i64::MAX,
    });
    Ok(kinds)
}

/// The header of every generated file: an MDX comment.
pub fn header(sources: &str) -> String {
    format!(
        "{{/* Generated by `cargo xtask docs` (the Brutor CLI, cli/) from {sources}. Do not edit: change the source, run `cargo xtask docs`, then `npm run generate:cli-reference` in the docs repository. */}}\n"
    )
}

/// Every generated file, by its path in the docs repository.
pub fn render(sources: &Sources) -> Result<BTreeMap<String, String>, Vec<String>> {
    let mut files = BTreeMap::new();
    commands::render(sources, &mut files);
    kinds::render(sources, &mut files);
    config::render(sources, &mut files).map_err(|e| vec![e])?;
    http::render(sources, &mut files);
    Ok(files)
}

/// Runs `docs`. `Ok` holds the summary; `Err` every problem found.
pub fn docs(config: &DocsConfig, mode: Mode) -> Result<Vec<String>, Vec<String>> {
    let sources = Sources::load(config)?;
    let files = render(&sources)?;
    sync_tree(&config.out, &files, mode)?;
    let count = |dir: &str| files.keys().filter(|p| p.starts_with(dir)).count();
    Ok(vec![
        format!("commands: {} pages", count(COMMANDS)),
        format!("output kinds: {} pages", count(OUTPUT_KINDS)),
        format!("configuration reference: {} pages", count(CONFIGURATION)),
        format!("partials: {}", count(PARTIALS)),
    ])
}

/// Every file under `dir`, by its path relative to it (`/`-separated).
fn list(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.is_dir() {
                walk(root, &path, out)?;
            } else if let Ok(rel) = path.strip_prefix(root) {
                let parts: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.push(parts.join("/"));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// Writes `files` under `dir` and removes every other file there, or
/// compares.
fn sync_tree(dir: &Path, files: &BTreeMap<String, String>, mode: Mode) -> Result<(), Vec<String>> {
    let shown = |p: &str| format!("cli/docs/generated/{p}");
    let mut errors = Vec::new();
    for present in list(dir).map_err(|e| vec![e])? {
        if files.contains_key(&present) {
            continue;
        }
        match mode {
            Mode::Check => errors.push(format!(
                "{} is not generated from the CLI's sources: run `cargo xtask docs`",
                shown(&present)
            )),
            Mode::Write => {
                if let Err(e) = fs::remove_file(dir.join(&present)) {
                    errors.push(format!("{}: {e}", shown(&present)));
                }
            }
        }
    }
    for (path, content) in files {
        let target = dir.join(path);
        if fs::read(&target).ok().as_deref() == Some(content.as_bytes()) {
            continue;
        }
        match mode {
            Mode::Check => errors.push(format!(
                "{} differs from what the CLI's sources produce: run `cargo xtask docs` and commit the result",
                shown(path)
            )),
            Mode::Write => {
                let written = target
                    .parent()
                    .map_or(Ok(()), fs::create_dir_all)
                    .and_then(|()| fs::write(&target, content));
                if let Err(e) = written {
                    errors.push(format!("{}: {e}", shown(path)));
                }
            }
        }
    }
    if mode == Mode::Write {
        remove_empty_dirs(dir);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn remove_empty_dirs(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                remove_empty_dirs(&path);
                // Fails, as it should, when the directory is not empty.
                let _ = fs::remove_dir(&path);
            }
        }
    }
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The output contract: what `brutor` writes, in which format.
//!
//! With `--output json|yaml|jsonl` (or `--json`, or `BRUTOR_OUTPUT`), stdout
//! carries exactly one document per answer, `{"apiVersion":
//! "ai.brutor/cli/v1", "kind": ..., ...}`, of a kind of the closed
//! [registry](kinds), each with a golden JSON Schema in `cli/schemas/output/`.
//! A failure writes nothing to stdout and one `Error` document to stderr. The
//! default is `table`, whatever stdout is (predictable for scripts and
//! agents); colour and progress go to stderr only.
//!
//! Every renderer writes the [redacted](crate::redact) document: the table
//! is built from it, not from the typed value, so no renderer can show what
//! another hides.

pub mod kinds;
pub mod schema;
pub mod table;

use std::ffi::OsString;
use std::io::{self, Write};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches};
use serde_json::{Map, Value};

use crate::env::Env;
use crate::error::{CliCode, CliError};
use crate::redact::Redactor;
use crate::retry::parse_duration;

pub use kinds::{Document, Kind, List, ListItem};

/// The API version of the documents this CLI writes by default.
pub const API_VERSION_V1: &str = "ai.brutor/cli/v1";

/// The variable that sets the default output format.
pub const OUTPUT_VAR: &str = "BRUTOR_OUTPUT";

/// The variable that disables colour (<https://no-color.org>).
pub const NO_COLOR_VAR: &str = "NO_COLOR";

/// The time budget of one server call, retries included, without `--timeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// An output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Aligned columns or `field: value` lines, for people.
    #[default]
    Table,
    /// One YAML document (a stream: documents separated by `---`).
    Yaml,
    /// One JSON document, indented (a stream: one compact document per line).
    Json,
    /// JSON Lines: one compact document per line.
    Jsonl,
}

impl Format {
    /// Every format, as `--output` names them.
    pub const NAMES: [&'static str; 4] = ["table", "yaml", "json", "jsonl"];

    /// The format `name` names.
    pub fn parse(name: &str) -> Option<Format> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "table" => Format::Table,
            "yaml" => Format::Yaml,
            "json" => Format::Json,
            "jsonl" => Format::Jsonl,
            _ => return None,
        })
    }

    /// Its name.
    pub const fn name(self) -> &'static str {
        match self {
            Format::Table => "table",
            Format::Yaml => "yaml",
            Format::Json => "json",
            Format::Jsonl => "jsonl",
        }
    }

    /// Whether it writes documents (everything but `table`).
    pub const fn is_structured(self) -> bool {
        !matches!(self, Format::Table)
    }
}

/// A version of the document contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputVersion {
    /// `ai.brutor/cli/v1`.
    #[default]
    V1,
}

impl OutputVersion {
    /// Every version, newest last.
    pub const ALL: [OutputVersion; 1] = [OutputVersion::V1];

    /// The version `name` names: `v1` or `ai.brutor/cli/v1`.
    pub fn parse(name: &str) -> Option<OutputVersion> {
        let name = name.trim();
        Self::ALL
            .into_iter()
            .find(|v| name == v.api_version() || name == v.short())
    }

    /// Its `apiVersion`.
    pub const fn api_version(self) -> &'static str {
        match self {
            OutputVersion::V1 => API_VERSION_V1,
        }
    }

    /// Its short name (`v1`).
    pub const fn short(self) -> &'static str {
        match self {
            OutputVersion::V1 => "v1",
        }
    }
}

/// When to colour stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorChoice {
    /// When stderr is a terminal and `NO_COLOR` is not set.
    #[default]
    Auto,
    /// Always.
    Always,
    /// Never.
    Never,
}

/// The global flags of the output contract, added to the root command.
pub fn global_args(root: clap::Command) -> clap::Command {
    root.arg(
        Arg::new("output")
            .long("output")
            .global(true)
            .value_name("FORMAT")
            .value_parser(Format::NAMES)
            .help("Output format: table (default), yaml, json, or jsonl [env: BRUTOR_OUTPUT]"),
    )
    .arg(
        Arg::new("json")
            .long("json")
            .global(true)
            .action(ArgAction::SetTrue)
            .conflicts_with("output")
            .help("Same as --output json"),
    )
    .arg(
        Arg::new("output-version")
            .long("output-version")
            .global(true)
            .value_name("VERSION")
            .value_parser(clap::builder::PossibleValuesParser::new(
                OutputVersion::ALL
                    .iter()
                    .flat_map(|v| [v.short(), v.api_version()]),
            ))
            .help("Version of the output documents (default v1 = ai.brutor/cli/v1)"),
    )
    .arg(
        Arg::new("no-input")
            .long("no-input")
            .global(true)
            .action(ArgAction::SetTrue)
            .help("Never prompt: input that is needed is an error naming the flag to pass [env: BRUTOR_NO_INPUT, CI]"),
    )
    .arg(
        Arg::new("quiet")
            .long("quiet")
            .short('q')
            .global(true)
            .action(ArgAction::SetTrue)
            .conflicts_with("verbose")
            .help("No notes or progress on stderr (errors are still written)"),
    )
    .arg(
        Arg::new("verbose")
            .long("verbose")
            .short('v')
            .global(true)
            .action(ArgAction::SetTrue)
            .help("Log requests and decisions on stderr, credentials redacted"),
    )
    .arg(
        Arg::new("color")
            .long("color")
            .global(true)
            .value_name("WHEN")
            .value_parser(["auto", "always", "never"])
            .help("Colour on stderr: auto (default), always, or never [env: NO_COLOR]"),
    )
    .arg(
        Arg::new("timeout")
            .long("timeout")
            .global(true)
            .value_name("DURATION")
            .value_parser(|v: &str| parse_duration(v))
            .help("Time budget of each server call, retries included (default 60s): 30s, 2m, 500ms"),
    )
}

/// The environment variables a global flag falls back to (for `brutor commands`).
pub const GLOBAL_FLAG_ENV: &[(&str, &str)] = &[
    ("output", OUTPUT_VAR),
    ("profile", "BRUTOR_PROFILE"),
    ("control-plane", "BRUTOR_CONTROL_PLANE_URL"),
    ("gateway", "BRUTOR_GATEWAY_URL"),
    ("tenant", "BRUTOR_TENANT"),
    ("no-input", "BRUTOR_NO_INPUT"),
    ("color", NO_COLOR_VAR),
];

/// How this run writes.
#[derive(Debug)]
pub struct Output {
    /// The format.
    pub format: Format,
    /// The format was named on the command line (`--output`, `--json`),
    /// not taken from `BRUTOR_OUTPUT` or the default.
    pub format_explicit: bool,
    /// The contract version.
    pub version: OutputVersion,
    /// No notes on stderr.
    pub quiet: bool,
    /// The `--verbose` log on stderr.
    pub verbose: bool,
    /// Colour on stderr.
    pub color: bool,
    /// The time budget of each server call.
    pub timeout: Duration,
    /// The redactor every writer uses.
    pub redactor: Redactor,
}

impl Default for Output {
    fn default() -> Self {
        Self {
            format: Format::Table,
            format_explicit: false,
            version: OutputVersion::V1,
            quiet: false,
            verbose: false,
            color: false,
            timeout: DEFAULT_TIMEOUT,
            redactor: Redactor::new(),
        }
    }
}

/// The format `BRUTOR_OUTPUT` sets, when set.
fn env_format(env: &dyn Env) -> Result<Option<Format>, CliError> {
    let Some(raw) = env.non_empty(OUTPUT_VAR) else {
        return Ok(None);
    };
    let value = raw.to_string_lossy();
    Format::parse(&value).map(Some).ok_or_else(|| {
        CliError::usage(format!(
            "{OUTPUT_VAR}={value:?} is not an output format: use {}",
            Format::NAMES.join(", ")
        ))
        .with_detail("variable", OUTPUT_VAR)
    })
}

fn color(choice: ColorChoice, env: &dyn Env, stderr_terminal: bool) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            stderr_terminal
                && env.non_empty(NO_COLOR_VAR).is_none()
                && env.var_os("TERM").is_none_or(|t| t != "dumb")
        }
    }
}

impl Output {
    /// The settings the parsed command line and the environment give.
    pub fn from_matches(
        m: &ArgMatches,
        env: &dyn Env,
        stderr_terminal: bool,
    ) -> Result<Self, CliError> {
        let format = if m.get_flag("json") {
            Format::Json
        } else if let Some(f) = m.get_one::<String>("output") {
            Format::parse(f).unwrap_or_default()
        } else {
            env_format(env)?.unwrap_or_default()
        };
        let version = m
            .get_one::<String>("output-version")
            .and_then(|v| OutputVersion::parse(v))
            .unwrap_or_default();
        let choice = match m.get_one::<String>("color").map(String::as_str) {
            Some("always") => ColorChoice::Always,
            Some("never") => ColorChoice::Never,
            _ => ColorChoice::Auto,
        };
        Ok(Self {
            format,
            format_explicit: m.get_flag("json") || m.get_one::<String>("output").is_some(),
            version,
            quiet: m.get_flag("quiet"),
            verbose: m.get_flag("verbose"),
            color: color(choice, env, stderr_terminal),
            timeout: m
                .get_one::<Duration>("timeout")
                .copied()
                .unwrap_or(DEFAULT_TIMEOUT),
            redactor: Redactor::new(),
        })
    }

    /// The format and version before the command line is parsed (to write a
    /// usage error, or an interruption, as the caller asked): the flags as
    /// far as they can be read, then `BRUTOR_OUTPUT`. Never fails.
    pub fn prescan(args: &[OsString], env: &dyn Env) -> (Format, OutputVersion) {
        let mut format = None;
        let mut version = OutputVersion::V1;
        let mut it = args.iter().skip(1).map(|a| a.to_string_lossy());
        while let Some(arg) = it.next() {
            if arg == "--" {
                break;
            }
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
                _ => (arg.clone().into_owned(), None),
            };
            match flag.as_str() {
                "--json" => format = Some(Format::Json),
                "--output" => {
                    let v = inline.or_else(|| it.next().map(|v| v.into_owned()));
                    if let Some(f) = v.as_deref().and_then(Format::parse) {
                        format = Some(f);
                    }
                }
                "--output-version" => {
                    let v = inline.or_else(|| it.next().map(|v| v.into_owned()));
                    if let Some(v) = v.as_deref().and_then(OutputVersion::parse) {
                        version = v;
                    }
                }
                _ => {}
            }
        }
        let format = format
            .or_else(|| env_format(env).ok().flatten())
            .unwrap_or_default();
        (format, version)
    }

    /// Write `doc`, as one document, to `out`.
    pub fn emit<K: Kind>(&self, out: &mut dyn Write, doc: &K) -> Result<(), CliError> {
        let value = self.document(doc)?;
        self.write_value(out, &value, K::table)
    }

    /// The redacted document of `doc`.
    pub fn document<K: Kind>(&self, doc: &K) -> Result<Value, CliError> {
        let mut value = Document::new(self.version, doc).to_value()?;
        self.redactor.value(&mut value);
        Ok(value)
    }

    fn write_value(
        &self,
        out: &mut dyn Write,
        value: &Value,
        table: fn(&Value, &mut table::Table),
    ) -> Result<(), CliError> {
        let text = match self.format {
            Format::Json => pretty_json(value)?,
            Format::Jsonl => compact_json(value)?,
            Format::Yaml => yaml(value)?,
            Format::Table => {
                let mut t = table::Table::default();
                table(value, &mut t);
                t.render(&self.redactor)
            }
        };
        out.write_all(text.as_bytes()).map_err(output_failed)
    }

    /// Whether a secret shown once (a new key or token) may be written to
    /// stdout: to a terminal in any format, and to anything else (a pipe, a
    /// file) only in a structured format named on the command line
    /// (`--output json|yaml|jsonl`, `--json`), never from `BRUTOR_OUTPUT`
    /// alone and never as a table. Asked before the server mints it, so a
    /// refusal leaves nothing behind.
    pub fn secret_destination(&self, stdout_terminal: bool, what: &str) -> Result<(), CliError> {
        if stdout_terminal || (self.format.is_structured() && self.format_explicit) {
            return Ok(());
        }
        let why = if self.format.is_structured() {
            format!(
                "standard output is not a terminal, and --output was not given on the command line ({OUTPUT_VAR} alone does not count)"
            )
        } else {
            "standard output is not a terminal, and a table is for a person".to_owned()
        };
        Err(CliError::usage(format!("the {what} is shown once, only to a terminal or as an explicit --output document: {why}"))
            .with_detail("reason", "secret_not_to_a_pipe")
            .with_hint("pass `--output json` to receive it in a pipe, and keep it in a secret store at once"))
    }

    /// Write `doc` with one secret shown once, as member `field` of the
    /// document. The secret is first registered with the redactor, so
    /// nothing else this process writes (a note, the `--verbose` log, an
    /// error document, another member that repeats it) can show it; only
    /// this one place puts it back. In a structured format it is the member
    /// `field`; in a table, a last line `field: SECRET`. Check
    /// [`secret_destination`](Self::secret_destination) before minting it.
    pub fn emit_secret<K: Kind>(
        &self,
        out: &mut dyn Write,
        doc: &K,
        field: &str,
        secret: &str,
    ) -> Result<(), CliError> {
        self.redactor.register(secret);
        let mut value = self.document(doc)?;
        let text = match self.format {
            Format::Table => {
                let mut t = table::Table::default();
                K::table(&value, &mut t);
                let mut text = t.render(&self.redactor);
                if !text.ends_with('\n') && !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&format!("{field}: {secret}\n"));
                zeroize::Zeroizing::new(text)
            }
            Format::Json | Format::Jsonl | Format::Yaml => {
                let Value::Object(map) = &mut value else {
                    return Err(CliError::unexpected(format!(
                        "the {} document is not an object",
                        K::KIND
                    )));
                };
                map.insert(field.to_owned(), Value::String(secret.to_owned()));
                let text = match self.format {
                    Format::Json => pretty_json(&value)?,
                    Format::Jsonl => compact_json(&value)?,
                    _ => yaml(&value)?,
                };
                if let Some(Value::String(s)) = value.get_mut(field) {
                    zeroize::Zeroize::zeroize(s);
                }
                zeroize::Zeroizing::new(text)
            }
        };
        out.write_all(text.as_bytes()).map_err(output_failed)
    }

    /// A stream of documents of kind `K` (`watch`, `--follow`): JSON Lines in
    /// the JSON formats, `---`-separated YAML documents, table rows.
    pub fn stream<K: Kind>(&self) -> Stream<'_, K> {
        Stream {
            output: self,
            started: false,
            _kind: std::marker::PhantomData,
        }
    }

    /// Write `error` to `err`: one `Error` document in a structured format,
    /// one line (and a hint) in table mode.
    pub fn write_error(&self, err: &mut dyn Write, error: &CliError) {
        let text = render_error(error, self.format, self.version, &self.redactor, self.color);
        // Nowhere left to report a failure to write the error.
        let _ = err.write_all(text.as_bytes());
    }

    /// A note for a person on stderr (not with `--quiet`).
    pub fn note(&self, err: &mut dyn Write, note: &str) {
        if !self.quiet {
            let _ = writeln!(err, "{}", table::sanitize(&self.redactor.text(note)));
        }
    }

    /// A `--verbose` log line on stderr, redacted.
    pub fn verbose(&self, err: &mut dyn Write, line: &str) {
        if self.verbose {
            let _ = writeln!(err, "* {}", table::sanitize(&self.redactor.text(line)));
        }
    }

    /// Log a request in `--verbose`: method, URL and headers, credentials redacted.
    pub fn log_request(
        &self,
        err: &mut dyn Write,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
    ) {
        if !self.verbose {
            return;
        }
        self.verbose(err, &format!("> {method} {}", self.redactor.url(url)));
        for (name, value) in headers {
            self.verbose(
                err,
                &format!("> {name}: {}", self.redactor.header(name, value)),
            );
        }
    }

    /// Log a response in `--verbose`: status and headers, credentials redacted.
    pub fn log_response(&self, err: &mut dyn Write, status: u16, headers: &[(&str, &str)]) {
        if !self.verbose {
            return;
        }
        self.verbose(err, &format!("< {status}"));
        for (name, value) in headers {
            self.verbose(
                err,
                &format!("< {name}: {}", self.redactor.header(name, value)),
            );
        }
    }
}

/// A stream of documents of one kind.
#[derive(Debug)]
pub struct Stream<'a, K: Kind> {
    output: &'a Output,
    started: bool,
    _kind: std::marker::PhantomData<fn() -> K>,
}

impl<K: Kind> Stream<'_, K> {
    /// Write the next document, flushed.
    pub fn item(&mut self, out: &mut dyn Write, doc: &K) -> Result<(), CliError> {
        let value = self.output.document(doc)?;
        let text = match self.output.format {
            Format::Json | Format::Jsonl => compact_json(&value)?,
            Format::Yaml => format!("---\n{}", yaml(&value)?),
            Format::Table => {
                let mut t = table::Table::default();
                K::table(&value, &mut t);
                if self.started {
                    t.render_rows(&self.output.redactor)
                } else {
                    t.render(&self.output.redactor)
                }
            }
        };
        self.started = true;
        out.write_all(text.as_bytes()).map_err(output_failed)?;
        out.flush().map_err(output_failed)
    }
}

fn output_failed(e: io::Error) -> CliError {
    CliError::new(
        CliCode::OutputFailed,
        format!("cannot write the output: {e}"),
    )
}

fn serialization(e: impl std::fmt::Display) -> CliError {
    CliError::unexpected(format!("cannot serialise the document: {e}"))
}

/// Indented JSON and a newline.
pub fn pretty_json(value: &Value) -> Result<String, CliError> {
    serde_json::to_string_pretty(value)
        .map(|s| s + "\n")
        .map_err(serialization)
}

/// One line of JSON.
pub fn compact_json(value: &Value) -> Result<String, CliError> {
    serde_json::to_string(value)
        .map(|s| s + "\n")
        .map_err(serialization)
}

/// One YAML document.
pub fn yaml(value: &Value) -> Result<String, CliError> {
    serde_yaml_ng::to_string(value).map_err(serialization)
}

/// The `Error` document of `error` (redacted).
pub fn error_document(error: &CliError, version: OutputVersion, redactor: &Redactor) -> Value {
    let mut doc = Map::new();
    doc.insert("apiVersion".into(), version.api_version().into());
    doc.insert("kind".into(), kinds::ERROR.into());
    doc.insert("error".into(), error.to_value());
    let mut doc = Value::Object(doc);
    redactor.value(&mut doc);
    doc
}

/// The problems of a refusal the error line lists (`--json` has them all).
const PROBLEMS_SHOWN: usize = 20;

/// `error` as `format` writes it on stderr.
pub fn render_error(
    error: &CliError,
    format: Format,
    version: OutputVersion,
    redactor: &Redactor,
    color: bool,
) -> String {
    let doc = error_document(error, version, redactor);
    let structured = match format {
        Format::Json => pretty_json(&doc).ok(),
        Format::Jsonl => compact_json(&doc).ok(),
        Format::Yaml => yaml(&doc).ok(),
        Format::Table => None,
    };
    if let Some(text) = structured {
        return text;
    }
    let e = &doc["error"];
    let field = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
    let (on, off) = if color {
        ("\x1b[1;31m", "\x1b[0m")
    } else {
        ("", "")
    };
    let mut line = format!(
        "{on}brutor: error:{off} {} [{}]",
        table::sanitize(field("message")),
        table::sanitize(field("code"))
    );
    if let Some(id) = e.get("request_id").and_then(Value::as_str) {
        line.push_str(&format!(" (request {})", table::sanitize(id)));
    }
    line.push('\n');
    // The problems a refusal lists (the documents' own, or the server's
    // `config_invalid`): each with its document, path and code, so a reader
    // without --json sees which document to fix.
    if let Some(problems) = e["details"]["problems"].as_array() {
        for p in problems.iter().take(PROBLEMS_SHOWN) {
            let text =
                |k: &str| table::sanitize(p.get(k).and_then(Value::as_str).unwrap_or_default());
            let mut item = String::from("  -");
            for part in [text("document"), text("path")] {
                if !part.is_empty() {
                    item.push_str(&format!(" {part}:"));
                }
            }
            item.push_str(&format!(" {}", text("message")));
            let code = text("code");
            if !code.is_empty() {
                item.push_str(&format!(" [{code}]"));
            }
            line.push_str(&item);
            line.push('\n');
        }
        if problems.len() > PROBLEMS_SHOWN {
            line.push_str(&format!(
                "  ... and {} more (--json lists them all)\n",
                problems.len() - PROBLEMS_SHOWN
            ));
        }
    }
    if let Some(hint) = e.get("hint").and_then(Value::as_str) {
        line.push_str(&format!("hint: {}\n", table::sanitize(hint)));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;

    fn args(a: &[&str]) -> Vec<OsString> {
        std::iter::once("brutor")
            .chain(a.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn formats_and_versions() {
        for n in Format::NAMES {
            assert_eq!(Format::parse(n).map(Format::name), Some(n));
        }
        assert_eq!(Format::parse("JSON"), Some(Format::Json));
        assert_eq!(Format::parse("xml"), None);
        assert_eq!(OutputVersion::parse("v1"), Some(OutputVersion::V1));
        assert_eq!(
            OutputVersion::parse("ai.brutor/cli/v1"),
            Some(OutputVersion::V1)
        );
        assert_eq!(OutputVersion::parse("v2"), None);
    }

    #[test]
    fn prescan_reads_the_flags_then_the_variable() {
        let env = MapEnv::new();
        let json = MapEnv::new().with(OUTPUT_VAR, "json");
        assert_eq!(Output::prescan(&args(&[]), &env).0, Format::Table);
        assert_eq!(Output::prescan(&args(&[]), &json).0, Format::Json);
        assert_eq!(
            Output::prescan(&args(&["x", "--json"]), &env).0,
            Format::Json
        );
        assert_eq!(
            Output::prescan(&args(&["--output", "yaml", "x"]), &json).0,
            Format::Yaml
        );
        assert_eq!(
            Output::prescan(&args(&["--output=jsonl"]), &env).0,
            Format::Jsonl
        );
        // Unreadable values and arguments after `--` are ignored.
        assert_eq!(
            Output::prescan(&args(&["--output", "xml"]), &json).0,
            Format::Json
        );
        assert_eq!(
            Output::prescan(&args(&["--", "--json"]), &env).0,
            Format::Table
        );
        let bad = MapEnv::new().with(OUTPUT_VAR, "xml");
        assert_eq!(Output::prescan(&args(&[]), &bad).0, Format::Table);
        assert_eq!(
            Output::prescan(&args(&["--output-version", "ai.brutor/cli/v1"]), &env).1,
            OutputVersion::V1
        );
    }

    #[test]
    fn an_invalid_variable_is_a_usage_error() {
        let e = env_format(&MapEnv::new().with(OUTPUT_VAR, "xml")).unwrap_err();
        assert_eq!(e.exit, crate::exit::Exit::Usage);
        assert!(e.message.contains("BRUTOR_OUTPUT"));
    }

    #[test]
    fn colour_follows_the_choice_the_terminal_and_no_color() {
        let env = MapEnv::new();
        assert!(color(ColorChoice::Auto, &env, true));
        assert!(!color(ColorChoice::Auto, &env, false));
        assert!(!color(
            ColorChoice::Auto,
            &MapEnv::new().with(NO_COLOR_VAR, "1"),
            true
        ));
        assert!(!color(
            ColorChoice::Auto,
            &MapEnv::new().with("TERM", "dumb"),
            true
        ));
        assert!(color(ColorChoice::Always, &env, false));
        assert!(!color(ColorChoice::Never, &env, true));
    }

    #[test]
    fn the_error_line_in_table_mode() {
        let r = Redactor::new();
        let mut e = CliError::new(CliCode::NotFound, "no such \x1b[31msystem\x1b[0m");
        e.request_id = Some("req_9".into());
        let text = render_error(&e, Format::Table, OutputVersion::V1, &r, false);
        assert_eq!(
            text,
            "brutor: error: no such \\x1b[31msystem\\x1b[0m [not_found] (request req_9)\n"
        );
        let text = render_error(
            &CliError::usage("bad").with_hint("try --help"),
            Format::Table,
            OutputVersion::V1,
            &r,
            true,
        );
        assert_eq!(
            text,
            "\x1b[1;31mbrutor: error:\x1b[0m bad [usage]\nhint: try --help\n"
        );
    }

    #[test]
    fn the_error_lists_its_problems_in_table_mode() {
        let r = Redactor::new();
        let problem = |i: usize| {
            serde_json::json!({"document": format!("ResourceGroup/g{i}"), "path": "spec.identityPolicy",
                               "code": "identity_policy_below_floor", "message": "relaxes \x1b[1mx\x1b[0m"})
        };
        let e = CliError::new(CliCode::Conflict, "1 problem(s) in the documents")
            .with_detail("problems", Value::Array(vec![problem(0)]));
        assert_eq!(
            render_error(&e, Format::Table, OutputVersion::V1, &r, false),
            "brutor: error: 1 problem(s) in the documents [conflict]\n  - ResourceGroup/g0: \
             spec.identityPolicy: relaxes \\x1b[1mx\\x1b[0m [identity_policy_below_floor]\n"
        );
        let many = CliError::new(CliCode::Conflict, "many")
            .with_detail("problems", Value::Array((0..25).map(problem).collect()));
        let text = render_error(&many, Format::Table, OutputVersion::V1, &r, false);
        assert_eq!(text.lines().count(), 1 + PROBLEMS_SHOWN + 1, "{text}");
        assert!(
            text.ends_with("  ... and 5 more (--json lists them all)\n"),
            "{text}"
        );
    }

    #[test]
    fn the_error_document_is_redacted_in_every_format() {
        let r = Redactor::new();
        r.register("tok-very-secret-1");
        let e = CliError::unexpected("failed with tok-very-secret-1")
            .with_detail("password", "hunter22");
        for f in [Format::Table, Format::Json, Format::Jsonl, Format::Yaml] {
            let text = render_error(&e, f, OutputVersion::V1, &r, false);
            assert!(!text.contains("tok-very-secret-1"), "{f:?}: {text}");
            assert!(!text.contains("hunter22"), "{f:?}: {text}");
        }
        let doc = error_document(&e, OutputVersion::V1, &r);
        assert_eq!(doc["apiVersion"], API_VERSION_V1);
        assert_eq!(doc["kind"], "Error");
        assert_eq!(doc["error"]["details"]["password"], "[redacted]");
    }

    #[test]
    fn the_verbose_log_is_redacted() {
        let mut o = Output {
            verbose: true,
            ..Output::default()
        };
        o.redactor.register("bcs_session_secret_value");
        let mut err = Vec::new();
        o.log_request(
            &mut err,
            "GET",
            "https://cp.example/v1/admin/x?token=abc&limit=1",
            &[
                ("Authorization", "Bearer bcs_session_secret_value"),
                ("Accept", "application/json"),
                ("X-Note", "bcs_session_secret_value"),
            ],
        );
        o.log_response(&mut err, 200, &[("Set-Cookie", "s=1")]);
        let log = String::from_utf8(err).unwrap();
        assert!(!log.contains("bcs_session_secret_value"), "{log}");
        assert!(!log.contains("token=abc"), "{log}");
        assert!(log.contains("> Accept: application/json"), "{log}");
        assert!(log.contains("< Set-Cookie: [redacted]"), "{log}");
        o.verbose = false;
        let mut err = Vec::new();
        o.log_request(&mut err, "GET", "https://x", &[]);
        o.verbose(&mut err, "x");
        assert!(err.is_empty());
    }

    #[test]
    fn notes_respect_quiet() {
        let mut o = Output::default();
        let mut err = Vec::new();
        o.note(&mut err, "hello");
        assert_eq!(err, b"hello\n");
        o.quiet = true;
        let mut err = Vec::new();
        o.note(&mut err, "hello");
        assert!(err.is_empty());
    }
}

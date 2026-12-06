// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask codegen [--check]`, `cargo xtask docs [--check]` and
//! `cargo xtask skill [--check]`: see the library.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask codegen [--check] [--documents DIR] [--out DIR]
       cargo xtask docs [--check] [--out DIR]
       cargo xtask skill [--check] [--out DIR]

  codegen            generate crates/brutor-api/src/generated/ from the recorded
                     documents and cli/api-coverage.yaml
  docs               generate the CLI's reference pages for docs.brutor.ai into
                     cli/docs/generated/ from the command tree, the output and
                     configuration schemas, the ledger and the variable registry
  skill              write the generated part of the brutor-cli Agent Skill
                     (cli/skill/brutor-cli/) from its templates and the
                     command tree, and its bundle digest
  --check            fail when the committed files differ from what they produce
  --documents DIR    read the ledger's documents under DIR instead of the
                     repository (a scratch recording: cli/scripts/regen-api.sh --scratch)
  --out DIR          write (or check) the generated files in DIR instead
";

enum Task {
    Codegen(Option<PathBuf>),
    Docs,
    Skill,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((task, mode, out)) = parse(&args) else {
        let _ = std::io::stderr().write_all(USAGE.as_bytes());
        return ExitCode::from(2);
    };
    let (result, done, name) = match task {
        Task::Codegen(documents) => {
            let mut config = xtask::Config::community();
            if let Some(dir) = documents {
                config.documents = dir;
            }
            if let Some(dir) = out {
                config.generated = dir;
            }
            (
                xtask::codegen(&config, mode),
                ["generated client: up to date", "generated client: written"],
                "codegen",
            )
        }
        Task::Docs => {
            let mut config = xtask::docs::DocsConfig::community();
            if let Some(dir) = out {
                config.out = dir;
            }
            (
                xtask::docs::docs(&config, mode),
                ["generated docs: up to date", "generated docs: written"],
                "docs",
            )
        }
        Task::Skill => {
            let mut config = xtask::skill::SkillConfig::community();
            if let Some(dir) = out {
                config.out = dir;
            }
            (
                xtask::skill::skill(&config, mode),
                ["agent skill: up to date", "agent skill: written"],
                "skill",
            )
        }
    };
    match result {
        Ok(summary) => {
            let mut stdout = std::io::stdout().lock();
            for line in summary {
                let _ = writeln!(stdout, "{line}");
            }
            let _ = writeln!(
                stdout,
                "{}",
                if mode == xtask::Mode::Check {
                    done[0]
                } else {
                    done[1]
                }
            );
            ExitCode::SUCCESS
        }
        Err(errors) => {
            let mut err = std::io::stderr().lock();
            for e in &errors {
                let _ = writeln!(err, "error: {e}");
            }
            let _ = writeln!(err, "{name}: {} problem(s)", errors.len());
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[String]) -> Option<(Task, xtask::Mode, Option<PathBuf>)> {
    let mut rest = args.iter().map(String::as_str);
    let (codegen, skill) = match rest.next() {
        Some("codegen") => (true, false),
        Some("docs") => (false, false),
        Some("skill") => (false, true),
        _ => return None,
    };
    let mut mode = xtask::Mode::Write;
    let (mut documents, mut out) = (None, None);
    while let Some(arg) = rest.next() {
        match arg {
            "--check" if mode == xtask::Mode::Write => mode = xtask::Mode::Check,
            "--documents" if codegen && documents.is_none() => {
                documents = Some(PathBuf::from(rest.next()?));
            }
            "--out" if out.is_none() => out = Some(PathBuf::from(rest.next()?)),
            _ => return None,
        }
    }
    let task = if codegen {
        Task::Codegen(documents)
    } else if skill {
        Task::Skill
    } else {
        Task::Docs
    };
    Some((task, mode, out))
}

// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! External subcommands on Windows, and the credential channel there: the
//! named pipe that answers only the processes of the subcommand's job
//! object. The same cases as the Unix ones in `tests/auth.rs`, with the
//! Windows adversaries: a process of the same user outside the job that
//! knows the pipe's name, and pipes and paths that are not the channel.
//!
//! A test harness of its own (`harness = false`): this executable is also
//! the probe. Copied as `brutor-<name>.exe` it is an external subcommand,
//! whose steps `PROBE_PLAN` names (a Windows subcommand is an `.exe`; there
//! is no shell script to write). Elsewhere it runs nothing.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, ExitStatus, Output, Stdio};
    use std::sync::mpsc::Receiver;
    use std::time::{Duration, Instant};

    const TOKEN: &str = "opaque-Session-Secret-7f3a9c2e1b";
    const RUNTIME_KEY: &str = "opaque-Runtime-Key-55aa66bb77cc";
    const BRUTOR: &str = env!("CARGO_BIN_EXE_brutor");
    const PIPE_PREFIX: &str = r"\\.\pipe\brutor-credential-";

    type Outcome = Result<(), String>;
    type Case = (&'static str, fn() -> Outcome);

    /// `?` for a setup step: its failure is the test's.
    trait Ctx<T> {
        fn ctx(self, what: &str) -> Result<T, String>;
    }
    impl<T, E: std::fmt::Display> Ctx<T> for Result<T, E> {
        fn ctx(self, what: &str) -> Result<T, String> {
            self.map_err(|e| format!("{what}: {e}"))
        }
    }
    impl<T> Ctx<T> for Option<T> {
        fn ctx(self, what: &str) -> Result<T, String> {
            self.ok_or_else(|| what.to_owned())
        }
    }

    pub fn main() -> ExitCode {
        let me = std::env::current_exe().ok();
        let stem = me
            .as_deref()
            .and_then(Path::file_stem)
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        if stem.starts_with("brutor-") {
            return probe::main();
        }
        run_tests()
    }

    // ---------------------------------------------------------------- the runner

    fn run_tests() -> ExitCode {
        let tests: &[Case] = &[
            (
                "the_child_gets_the_context_and_never_a_credential",
                the_child_gets_the_context_and_never_a_credential,
            ),
            (
                "an_environment_credential_reaches_the_childs_helpers_and_their_children_through_the_pipe_and_nowhere_else",
                an_environment_credential_reaches_the_childs_helpers_and_their_children_through_the_pipe_and_nowhere_else,
            ),
            (
                "the_channel_closes_when_the_child_exits",
                the_channel_closes_when_the_child_exits,
            ),
            (
                "a_process_outside_the_job_or_a_name_that_is_not_the_channel_gets_nothing",
                a_process_outside_the_job_or_a_name_that_is_not_the_channel_gets_nothing,
            ),
            (
                "the_channel_serves_only_the_parents_profile_and_only_what_came_from_the_environment",
                the_channel_serves_only_the_parents_profile_and_only_what_came_from_the_environment,
            ),
            (
                "no_channel_without_an_environment_credential_or_for_a_read_only_profile",
                no_channel_without_an_environment_credential_or_for_a_read_only_profile,
            ),
            ("a_built_in_always_wins", a_built_in_always_wins),
            (
                "never_from_the_working_directory_or_a_relative_path_entry",
                never_from_the_working_directory_or_a_relative_path_entry,
            ),
            (
                "the_name_grammar_and_the_suggestion",
                the_name_grammar_and_the_suggestion,
            ),
            (
                "commands_lists_the_external_subcommands",
                commands_lists_the_external_subcommands,
            ),
        ];
        let filters: Vec<String> = std::env::args()
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .collect();
        let mut out = std::io::stdout();
        let (mut passed, mut failed) = (0, Vec::new());
        for (name, test) in tests {
            if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
                continue;
            }
            let result = std::panic::catch_unwind(test).unwrap_or_else(|p| {
                Err(p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_else(|| "panicked".to_owned()))
            });
            match result {
                Ok(()) => {
                    passed += 1;
                    let _ = writeln!(out, "test {name} ... ok");
                }
                Err(e) => {
                    let _ = writeln!(out, "test {name} ... FAILED\n    {e}");
                    failed.push(*name);
                }
            }
        }
        let _ = writeln!(
            out,
            "\ntest result: {}. {passed} passed; {} failed",
            if failed.is_empty() { "ok" } else { "FAILED" },
            failed.len()
        );
        if failed.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }

    // ---------------------------------------------------------------- helpers

    /// A directory with the probe as `brutor-<name>.exe` for each name.
    fn probes(dir: &Path, names: &[&str]) -> Outcome {
        let me = std::env::current_exe().ctx("this executable")?;
        for name in names {
            std::fs::copy(&me, dir.join(format!("brutor-{name}.exe"))).ctx("copy the probe")?;
        }
        Ok(())
    }

    fn config(cfg: &Path, text: &str) -> Outcome {
        std::fs::create_dir_all(cfg.join("brutor")).ctx("config dir")?;
        std::fs::write(cfg.join("brutor").join("config.toml"), text).ctx("config")
    }

    const PROFILES: &str = "[profiles.local]\ncontrol_plane = \"https://cp.example\"\n\
        credential_storage = \"file\"\n[profiles.other]\ncontrol_plane = \"https://cp.example\"\n\
        credential_storage = \"file\"\n";

    /// `brutor` with only the system's variables, `path` as PATH, and its
    /// configuration under `cfg`.
    fn brutor(path: &std::ffi::OsStr, cfg: &Path) -> Command {
        let mut c = Command::new(BRUTOR);
        c.env_clear();
        for keep in [
            "SystemRoot",
            "windir",
            "SystemDrive",
            "TEMP",
            "TMP",
            "ComSpec",
            "PATHEXT",
        ] {
            if let Some(v) = std::env::var_os(keep) {
                c.env(keep, v);
            }
        }
        c.env("PATH", path)
            .env("APPDATA", cfg)
            .env("LOCALAPPDATA", cfg)
            .env("USERPROFILE", cfg)
            .stdin(Stdio::null());
        c
    }

    fn plan(c: &mut Command, plan: &str, out: &Path) {
        c.env("PROBE_PLAN", plan).env("PROBE_OUT", out);
    }

    fn code(c: &mut Command) -> Result<i32, String> {
        let o = output(c, "run brutor")?;
        Ok(o.status.code().unwrap_or(-1))
    }

    /// How long a run of brutor may take: its child's longest step (the
    /// probe's `wait`, 120 s) and a margin.
    const WITHIN: Duration = Duration::from_secs(180);

    /// `child` waited for within [`WITHIN`]: one that does not end is
    /// killed, and the test fails saying so instead of hanging.
    fn finish(mut child: Child, what: &str) -> Result<ExitStatus, String> {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().ctx(what)? {
                return Ok(status);
            }
            if start.elapsed() >= WITHIN {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{what}: it did not end within {WITHIN:?}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Everything `pipe` gives until its end, read on a thread of its own.
    fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Some(mut pipe) = pipe {
            std::thread::spawn(move || {
                let mut all = Vec::new();
                let _ = pipe.read_to_end(&mut all);
                let _ = tx.send(all);
            });
        }
        rx
    }

    /// `c` run to its end, its output captured, all within [`WITHIN`].
    fn output(c: &mut Command, what: &str) -> Result<Output, String> {
        let mut child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ctx(what)?;
        let (stdout, stderr) = (drain(child.stdout.take()), drain(child.stderr.take()));
        let status = finish(child, what)?;
        // A pipe ends with the last process that holds it, one the child
        // left behind among them: bounded too.
        let all = |rx: Receiver<Vec<u8>>| {
            rx.recv_timeout(WITHIN)
                .map_err(|_| format!("{what}: its output did not end within {WITHIN:?}"))
        };
        Ok(Output {
            status,
            stdout: all(stdout)?,
            stderr: all(stderr)?,
        })
    }

    fn read(dir: &Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(name)).unwrap_or_default()
    }

    fn wait_for(file: &Path, within: Duration) -> bool {
        let start = Instant::now();
        while !file.exists() && start.elapsed() < within {
            std::thread::sleep(Duration::from_millis(100));
        }
        file.exists()
    }

    fn tmp() -> Result<tempfile::TempDir, String> {
        tempfile::tempdir().ctx("a temporary directory")
    }

    // ---------------------------------------------------------------- the cases

    fn the_child_gets_the_context_and_never_a_credential() -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(
            cfg.path(),
            "[profiles.local]\ncontrol_plane = \"https://cp.example\"\ngateway = \"https://gw.example\"\n\
             [profiles.local.services]\nagents = \"https://agents.example\"\n",
        )?;
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "context", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .env("BRUTOR_API_KEY", RUNTIME_KEY)
            .args(["--profile", "local", "--json", "probe", "run", "--fast"]);
        assert_eq!(code(&mut c)?, 7);
        let env = read(out.path(), "env.txt");
        for want in [
            "BRUTOR_PROFILE=local",
            "BRUTOR_CONTROL_PLANE_URL=https://cp.example",
            "BRUTOR_GATEWAY_URL=https://gw.example",
            "BRUTOR_SERVICE_AGENTS_URL=https://agents.example",
            "BRUTOR_OUTPUT=json",
            &format!("BRUTOR_CLI_VERSION={}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(env.contains(want), "{want} missing:\n{env}");
        }
        assert_eq!(read(out.path(), "args.txt"), "args:run --fast");
        assert!(
            !env.contains(TOKEN) && !env.contains(RUNTIME_KEY),
            "a credential reached the child:\n{env}"
        );
        assert!(
            !env.contains("BRUTOR_TOKEN=") && !env.contains("BRUTOR_API_KEY="),
            "{env}"
        );
        Ok(())
    }

    fn an_environment_credential_reaches_the_childs_helpers_and_their_children_through_the_pipe_and_nowhere_else()
    -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(cfg.path(), PROFILES)?;
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "helpers", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .env("BRUTOR_API_KEY", RUNTIME_KEY)
            .args(["--profile", "local", "probe"]);
        assert_eq!(code(&mut c)?, 0);
        let o = out.path();
        // Repeated and concurrent helper calls, and one from the child's own
        // child, all get the parent's credentials.
        assert_eq!(read(o, "a1.txt").trim(), TOKEN, "{}", read(o, "a1.err"));
        assert_eq!(read(o, "a2.txt").trim(), TOKEN);
        assert_eq!(read(o, "r.txt").trim(), RUNTIME_KEY);
        for i in 1..=6 {
            assert_eq!(
                read(o, &format!("c{i}.txt")).trim(),
                TOKEN,
                "concurrent call {i}: {}",
                read(o, &format!("c{i}.err"))
            );
        }
        assert_eq!(read(o, "g.txt").trim(), TOKEN, "{}", read(o, "g.err"));
        assert!(
            read(o, "verbose.err").contains("(from parent"),
            "{}",
            read(o, "verbose.err")
        );
        // Never in the child's environment or its arguments: only the pipe's name.
        let env = read(o, "env.txt");
        assert!(!env.contains(TOKEN) && !env.contains(RUNTIME_KEY), "{env}");
        assert!(
            !env.contains("BRUTOR_TOKEN=") && !env.contains("BRUTOR_API_KEY="),
            "{env}"
        );
        assert!(!env.contains("BRUTOR_CREDENTIAL_FD"), "{env}");
        let pipe = env
            .lines()
            .find_map(|l| l.strip_prefix("BRUTOR_CREDENTIAL_PIPE="))
            .ctx("no channel in the child's environment")?;
        assert!(pipe.starts_with(PIPE_PREFIX), "{pipe}");
        assert!(!read(o, "args.txt").contains(TOKEN));
        Ok(())
    }

    fn the_channel_closes_when_the_child_exits() -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(cfg.path(), PROFILES)?;
        // The child leaves a process behind that asks after the child has gone.
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "late", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"]);
        assert_eq!(code(&mut c)?, 0);
        let o = out.path();
        assert!(wait_for(&o.join("late.code"), Duration::from_secs(30)));
        assert_ne!(read(o, "late.code").trim(), "0", "{}", read(o, "late.err"));
        assert!(read(o, "late.txt").is_empty());
        assert!(!read(o, "late.err").contains(TOKEN));
        assert!(
            read(o, "late.err").contains("closed"),
            "{}",
            read(o, "late.err")
        );
        Ok(())
    }

    fn a_process_outside_the_job_or_a_name_that_is_not_the_channel_gets_nothing() -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(cfg.path(), PROFILES)?;
        // The child publishes the pipe's name and waits while the channel is open.
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "wait", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = c.spawn().ctx("start brutor")?;
        let o = out.path();
        let published = wait_for(&o.join("pipe.txt"), Duration::from_secs(30));
        let result = (|| -> Outcome {
            assert!(published, "the child did not publish the pipe");
            let pipe = read(o, "pipe.txt");
            assert!(pipe.starts_with(PIPE_PREFIX), "{pipe}");
            let decoy = o.join("decoy");
            std::fs::write(&decoy, "").ctx("decoy")?;
            let pid = pipe
                .strip_prefix(PIPE_PREFIX)
                .and_then(|r| r.split_once('-'))
                .map(|(p, _)| p.to_owned())
                .ctx("the pipe's pid")?;
            let cases: [(&str, OsString, &str); 4] = [
                // This test's own process tree is not the job: same user,
                // the right name, refused.
                ("foreign", pipe.clone().into(), "refusal"),
                // A file behind the variable: never opened for writing.
                ("file", decoy.clone().into_os_string(), "does not name"),
                ("other-pipe", r"\\.\pipe\other".into(), "does not name"),
                // The grammar, but no such pipe.
                (
                    "gone",
                    format!("{PIPE_PREFIX}{pid}-{}", "f".repeat(32)).into(),
                    "closed",
                ),
            ];
            for (case, value, why) in cases {
                let mut h = brutor(bin.path().as_os_str(), cfg.path());
                h.env("BRUTOR_CREDENTIAL_PIPE", &value)
                    .env("BRUTOR_PROFILE", "local")
                    .args(["auth", "admin-token"])
                    .stdout(File::create(o.join(format!("{case}.txt"))).ctx("out")?)
                    .stderr(File::create(o.join(format!("{case}.err"))).ctx("err")?);
                let status = finish(h.spawn().ctx("run the helper")?, "run the helper")?;
                let err = read(o, &format!("{case}.err"));
                assert!(!status.success(), "{case}: {err}");
                assert!(read(o, &format!("{case}.txt")).is_empty(), "{case}");
                assert!(!err.contains(TOKEN), "{case}");
                assert!(err.contains(why), "{case}: {err}");
            }
            assert_eq!(
                read(o, "decoy"),
                "",
                "the file behind the variable was written to"
            );
            Ok(())
        })();
        let _ = std::fs::write(o.join("go"), "");
        let status = finish(parent, "wait for brutor")?;
        result?;
        assert!(status.success());
        Ok(())
    }

    fn the_channel_serves_only_the_parents_profile_and_only_what_came_from_the_environment()
    -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(cfg.path(), PROFILES)?;
        // Only the admin credential is in the environment.
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "profiles", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"]);
        assert_eq!(code(&mut c)?, 0);
        let o = out.path();
        assert_ne!(read(o, "other.code").trim(), "0");
        assert!(read(o, "other.txt").is_empty() && !read(o, "other.err").contains(TOKEN));
        // No runtime key anywhere: the store of the profile has none.
        assert_ne!(read(o, "rt.code").trim(), "0", "{}", read(o, "rt.err"));
        assert!(read(o, "rt.txt").is_empty());
        Ok(())
    }

    fn no_channel_without_an_environment_credential_or_for_a_read_only_profile() -> Outcome {
        let (bin, cfg, out) = (tmp()?, tmp()?, tmp()?);
        probes(bin.path(), &["probe"])?;
        config(cfg.path(), PROFILES)?;
        // A stored credential: the helper reads the store itself; nothing is opened.
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "envonly", out.path());
        c.args(["--profile", "local", "probe"]);
        assert_eq!(code(&mut c)?, 0);
        assert!(!read(out.path(), "env.txt").contains("BRUTOR_CREDENTIAL_PIPE"));
        // A read-only profile refuses BRUTOR_TOKEN: nothing is served.
        config(
            cfg.path(),
            &PROFILES.replace("[profiles.local]\n", "[profiles.local]\nread_only = true\n"),
        )?;
        let mut c = brutor(bin.path().as_os_str(), cfg.path());
        plan(&mut c, "envonly", out.path());
        c.env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"]);
        assert_eq!(code(&mut c)?, 0);
        let env = read(out.path(), "env.txt");
        assert!(
            !env.contains("BRUTOR_CREDENTIAL_PIPE") && !env.contains(TOKEN),
            "{env}"
        );
        assert!(read(out.path(), "a.txt").is_empty());
        Ok(())
    }

    fn a_built_in_always_wins() -> Outcome {
        let (bin, cfg) = (tmp()?, tmp()?);
        let marker = cfg.path().join("ran");
        probes(bin.path(), &["version", "profile", "commands"])?;
        for args in [&["profile", "list"][..], &["commands", "--json"][..]] {
            let mut c = brutor(bin.path().as_os_str(), cfg.path());
            c.env("PROBE_PLAN", "touch")
                .env("PROBE_MARK", &marker)
                .args(args);
            assert_eq!(code(&mut c)?, 0, "{args:?}");
        }
        assert!(
            !marker.exists(),
            "an external subcommand shadowed a built-in"
        );
        Ok(())
    }

    fn never_from_the_working_directory_or_a_relative_path_entry() -> Outcome {
        let (cwd, cfg) = (tmp()?, tmp()?);
        let marker = cfg.path().join("ran");
        probes(cwd.path(), &["probe"])?;
        std::fs::create_dir(cwd.path().join("rel")).ctx("rel")?;
        probes(&cwd.path().join("rel"), &["probe"])?;
        let here = cwd.path().as_os_str().to_owned();
        for path in [".".into(), "rel".into(), OsString::new(), here] {
            let mut c = brutor(&path, cfg.path());
            c.current_dir(cwd.path())
                .env("PROBE_PLAN", "touch")
                .env("PROBE_MARK", &marker)
                .arg("probe");
            assert_eq!(code(&mut c)?, 2, "{path:?}");
        }
        assert!(!marker.exists(), "ran a binary from the working directory");
        Ok(())
    }

    fn the_name_grammar_and_the_suggestion() -> Outcome {
        let (bin, cfg) = (tmp()?, tmp()?);
        let marker = cfg.path().join("ran");
        probes(bin.path(), &["Probe", "a_b"])?;
        for name in ["Probe", "a_b", "../x"] {
            let mut c = brutor(bin.path().as_os_str(), cfg.path());
            c.env("PROBE_PLAN", "touch")
                .env("PROBE_MARK", &marker)
                .arg(name);
            assert_eq!(code(&mut c)?, 2, "{name}");
        }
        assert!(!marker.exists());
        let o = output(
            brutor(bin.path().as_os_str(), cfg.path()).args(["--json", "logni"]),
            "run brutor",
        )?;
        assert_eq!(o.status.code(), Some(2));
        let doc: serde_json::Value = serde_json::from_slice(&o.stderr).ctx("the error document")?;
        assert_eq!(doc["error"]["hint"], "did you mean `brutor login`?");
        Ok(())
    }

    fn commands_lists_the_external_subcommands() -> Outcome {
        let (bin, cfg) = (tmp()?, tmp()?);
        probes(bin.path(), &["agent", "login"])?;
        let o = output(
            brutor(bin.path().as_os_str(), cfg.path()).args(["commands", "--json"]),
            "run brutor",
        )?;
        assert!(o.status.success());
        let doc: serde_json::Value = serde_json::from_slice(&o.stdout).ctx("the document")?;
        let ext: Vec<&serde_json::Value> = doc["commands"]
            .as_array()
            .ctx("commands")?
            .iter()
            .filter(|c| c["external"] == true)
            .collect();
        assert_eq!(ext.len(), 1, "{ext:?}");
        assert_eq!(ext[0]["name"], "agent");
        let want: PathBuf = bin.path().join("brutor-agent.exe");
        assert_eq!(ext[0]["executable"], want.to_str().ctx("a text path")?);
        Ok(())
    }

    // ---------------------------------------------------------------- the probe

    /// The external subcommand: the steps `PROBE_PLAN` names, its files in `PROBE_OUT`.
    mod probe {
        use super::*;

        fn out() -> PathBuf {
            std::env::var_os("PROBE_OUT")
                .map(PathBuf::from)
                .unwrap_or_default()
        }

        fn file(name: &str) -> Stdio {
            File::create(out().join(name)).map_or_else(|_| Stdio::null(), Stdio::from)
        }

        /// `brutor <args>`, its output to `name.txt` and `name.err`.
        fn helper(args: &[&str], name: &str) -> Command {
            let mut c = Command::new(BRUTOR);
            c.args(args)
                .stdin(Stdio::null())
                .stdout(file(&format!("{name}.txt")))
                .stderr(file(&format!("{name}.err")));
            c
        }

        fn run(args: &[&str], name: &str) -> i32 {
            helper(args, name)
                .status()
                .ok()
                .and_then(|s| s.code())
                .unwrap_or(-1)
        }

        fn write(name: &str, text: &str) {
            let _ = std::fs::write(out().join(name), text);
        }

        fn dump_env() {
            let mut lines: Vec<String> =
                std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
            lines.sort();
            write("env.txt", &lines.join("\n"));
        }

        /// This executable again, with another plan.
        fn again(plan: &str) -> Command {
            let mut c = Command::new(std::env::current_exe().unwrap_or_default());
            c.env("PROBE_PLAN", plan)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            c
        }

        pub fn main() -> ExitCode {
            let plan = std::env::var("PROBE_PLAN").unwrap_or_default();
            let code: u8 = match plan.as_str() {
                "context" => {
                    dump_env();
                    let args: Vec<String> = std::env::args().skip(1).collect();
                    write("args.txt", &format!("args:{}", args.join(" ")));
                    7
                }
                "helpers" => {
                    dump_env();
                    let args: Vec<String> = std::env::args().skip(1).collect();
                    write("args.txt", &args.join(" "));
                    run(&["auth", "admin-token"], "a1");
                    run(&["auth", "admin-token"], "a2");
                    run(&["auth", "runtime-key"], "r");
                    let at_once: Vec<_> = (1..=6)
                        .filter_map(|i| {
                            helper(&["auth", "admin-token"], &format!("c{i}"))
                                .spawn()
                                .ok()
                        })
                        .collect();
                    for mut c in at_once {
                        let _ = c.wait();
                    }
                    // A process the child starts asks too.
                    if let Ok(mut g) = again("grandchild").spawn() {
                        let _ = g.wait();
                    }
                    let _ = Command::new(BRUTOR)
                        .args(["--verbose", "auth", "admin-token"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(file("verbose.err"))
                        .status();
                    0
                }
                "grandchild" => {
                    run(&["auth", "admin-token"], "g");
                    0
                }
                "late" => {
                    // Left behind: not waited for.
                    let _ = again("late-asker").spawn();
                    0
                }
                "late-asker" => {
                    std::thread::sleep(Duration::from_secs(2));
                    let code = run(&["auth", "admin-token"], "late");
                    write("late.code", &code.to_string());
                    0
                }
                "wait" => {
                    write(
                        "pipe.txt",
                        &std::env::var("BRUTOR_CREDENTIAL_PIPE").unwrap_or_default(),
                    );
                    let _ = wait_for(&out().join("go"), Duration::from_secs(120));
                    0
                }
                "profiles" => {
                    let c = run(&["--profile", "other", "auth", "admin-token"], "other");
                    write("other.code", &c.to_string());
                    let c = run(&["auth", "runtime-key"], "rt");
                    write("rt.code", &c.to_string());
                    0
                }
                "envonly" => {
                    dump_env();
                    run(&["auth", "admin-token"], "a");
                    0
                }
                "touch" => {
                    if let Some(m) = std::env::var_os("PROBE_MARK") {
                        let _ = std::fs::write(m, "");
                    }
                    0
                }
                _ => 64,
            };
            ExitCode::from(code)
        }
    }
}

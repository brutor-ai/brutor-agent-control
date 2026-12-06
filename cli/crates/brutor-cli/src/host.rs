// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a run needs of the machine it runs on, behind one trait: the
//! environment, which streams are terminals, standard input, the terminal
//! for a prompt, the credential stores, the browser and the host name.
//! [`ProcessHost`] is the real one; tests give their own.

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::credentials::{self, CredentialError, SecretStore, StoragePolicy};
use crate::env::{Env, ProcessEnv};
use crate::interaction::Terminals;

/// The longest line read from standard input or the terminal.
pub const MAX_LINE_BYTES: usize = 8192;

/// The machine a run talks to.
pub trait Host: Sync {
    /// The environment.
    fn env(&self) -> &dyn Env;
    /// Which streams are terminals.
    fn terminals(&self) -> Terminals;
    /// The next line of standard input, without its line end; `None` at the
    /// end of input.
    fn stdin_line(&self) -> io::Result<Option<Zeroizing<String>>>;
    /// Ask the person at the controlling terminal (not standard input, which
    /// may carry a password): write `prompt`, read one line.
    fn ask_terminal(&self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// The credential store of `policy`.
    fn store(&self, policy: StoragePolicy) -> Result<Box<dyn SecretStore>, CredentialError>;
    /// Open `url` (http or https, already checked) in the person's browser;
    /// whether a browser was started.
    fn open_browser(&self, url: &str) -> bool;
    /// This machine's name, for the device sign-in's approver.
    fn hostname(&self) -> Option<String>;
    /// The working directory (never searched for an external subcommand).
    fn current_dir(&self) -> Option<PathBuf>;
    /// Wait `duration` (between the polls of a device sign-in).
    fn sleep(&self, duration: std::time::Duration) {
        std::thread::sleep(duration);
    }
}

/// Read one line of at most [`MAX_LINE_BYTES`] from `r`, without `\n` or `\r\n`.
pub fn read_line(r: &mut dyn BufRead) -> io::Result<Option<Zeroizing<String>>> {
    let mut buf = Zeroizing::new(Vec::new());
    let n = r
        .take(u64::try_from(MAX_LINE_BYTES + 2).unwrap_or(u64::MAX))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    } else if n > MAX_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a line of input is longer than {MAX_LINE_BYTES} bytes"),
        ));
    }
    let text = String::from_utf8(buf.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the input is not UTF-8"))?;
    Ok(Some(Zeroizing::new(text)))
}

/// This process's machine.
#[derive(Debug)]
pub struct ProcessHost {
    terminals: Terminals,
    stdin: Mutex<io::BufReader<io::Stdin>>,
}

impl ProcessHost {
    /// The host of this process.
    pub fn new() -> Self {
        Self {
            terminals: Terminals::detect(),
            stdin: Mutex::new(io::BufReader::new(io::stdin())),
        }
    }
}

impl Default for ProcessHost {
    fn default() -> Self {
        Self::new()
    }
}

/// The opener of a URL on this platform: an absolute path and its arguments.
fn opener(env: &dyn Env) -> Option<(PathBuf, Vec<String>)> {
    if cfg!(target_os = "macos") {
        return Some(("/usr/bin/open".into(), Vec::new()));
    }
    if cfg!(windows) {
        let root = env
            .non_empty("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())?;
        return Some((
            root.join("System32").join("rundll32.exe"),
            vec!["url.dll,FileProtocolHandler".to_owned()],
        ));
    }
    let path = env.var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("xdg-open"))
        .find(|p| p.is_file())
        .map(|p| (p, Vec::new()))
}

impl Host for ProcessHost {
    fn env(&self) -> &dyn Env {
        &ProcessEnv
    }

    fn terminals(&self) -> Terminals {
        self.terminals
    }

    fn stdin_line(&self) -> io::Result<Option<Zeroizing<String>>> {
        let mut r = self.stdin.lock().unwrap_or_else(PoisonError::into_inner);
        read_line(&mut *r)
    }

    fn ask_terminal(&self, prompt: &str) -> io::Result<Zeroizing<String>> {
        #[cfg(unix)]
        let (input, mut output) = {
            let tty = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")?;
            (tty.try_clone()?, tty)
        };
        #[cfg(windows)]
        let (input, mut output) = (
            std::fs::OpenOptions::new().read(true).open("CONIN$")?,
            std::fs::OpenOptions::new().write(true).open("CONOUT$")?,
        );
        output.write_all(prompt.as_bytes())?;
        output.flush()?;
        let mut r = io::BufReader::new(input);
        read_line(&mut r)?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no answer"))
    }

    fn store(&self, policy: StoragePolicy) -> Result<Box<dyn SecretStore>, CredentialError> {
        credentials::open(policy, &ProcessEnv)
    }

    fn open_browser(&self, url: &str) -> bool {
        let Some((program, args)) = opener(&ProcessEnv) else {
            return false;
        };
        Command::new(program)
            .args(args)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    fn hostname(&self) -> Option<String> {
        hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .and_then(|h| host_label(&h))
    }

    fn current_dir(&self) -> Option<PathBuf> {
        std::env::current_dir().ok()
    }
}

/// A host name as the approver sees it: letters, digits, `.`, `-` and `_`,
/// at most 128; anything else is no label.
pub fn host_label(raw: &str) -> Option<String> {
    let h = raw.trim();
    ((1..=128).contains(&h.len())
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    .then(|| h.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let mut r = io::Cursor::new(b"pass word\r\n123456\nlast".to_vec());
        assert_eq!(read_line(&mut r).unwrap().unwrap().as_str(), "pass word");
        assert_eq!(read_line(&mut r).unwrap().unwrap().as_str(), "123456");
        assert_eq!(read_line(&mut r).unwrap().unwrap().as_str(), "last");
        assert!(read_line(&mut r).unwrap().is_none());
        let mut long = io::Cursor::new(vec![b'a'; MAX_LINE_BYTES + 10]);
        assert!(read_line(&mut long).is_err());
    }

    #[test]
    fn host_labels() {
        assert_eq!(
            host_label("ada-mbp.local").as_deref(),
            Some("ada-mbp.local")
        );
        assert_eq!(host_label("bad name"), None);
        assert_eq!(host_label(""), None);
    }
}

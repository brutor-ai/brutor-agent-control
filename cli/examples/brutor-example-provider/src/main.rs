// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor-example-provider`: see the library.
//!
//! ```text
//! brutor-example-provider config describe --json
//! brutor-example-provider serve [--listen 127.0.0.1:8390] [--state FILE]
//! ```
//!
//! Register it with a profile and point the profile's `example` service at it:
//!
//! ```text
//! brutor profile set config_providers example-provider
//! brutor profile set services.example http://127.0.0.1:8390
//! ```

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use brutor_example_provider as provider;
use serde_json::{Value, json};

const USAGE: &str = "usage: brutor-example-provider config describe --json
       brutor-example-provider serve [--listen ADDR] [--state FILE]
";

/// The largest request body read.
const MAX_BODY: usize = 32 * 1024 * 1024;

/// How long a closing connection waits for the client to close first.
const LINGER: Duration = Duration::from_secs(2);

/// The most a closing connection reads and discards.
const LINGER_BYTES: usize = 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = std::io::stdout().lock();
    match a.as_slice() {
        ["config", "describe", "--json"] => {
            let _ = writeln!(out, "{}", provider::describe());
            ExitCode::SUCCESS
        }
        ["serve", rest @ ..] => {
            let mut listen = "127.0.0.1:8390".to_owned();
            let mut state = PathBuf::from("brutor-example-provider.state.json");
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                match (*flag, it.next()) {
                    ("--listen", Some(v)) => listen = (*v).to_owned(),
                    ("--state", Some(v)) => state = PathBuf::from(v),
                    _ => {
                        let _ = std::io::stderr().write_all(USAGE.as_bytes());
                        return ExitCode::from(2);
                    }
                }
            }
            match serve(&listen, &state) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "brutor-example-provider: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            let _ = std::io::stderr().write_all(USAGE.as_bytes());
            ExitCode::from(2)
        }
    }
}

fn load(path: &PathBuf) -> provider::State {
    let mut s = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map(|v| provider::State::from_value(&v))
        .unwrap_or_default();
    if s.key.is_empty() {
        s.key = provider::new_key();
    }
    s
}

fn save(path: &PathBuf, s: &provider::State) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&s.to_value()).unwrap_or_default(),
    )?;
    std::fs::rename(tmp, path)
}

fn serve(listen: &str, state_path: &PathBuf) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    let _ = writeln!(
        std::io::stderr(),
        "brutor-example-provider: listening on http://{}",
        listener.local_addr()?
    );
    let mut state = load(state_path);
    save(state_path, &state)?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if let Err(e) = handle(stream, &mut state, state_path) {
            let _ = writeln!(std::io::stderr(), "brutor-example-provider: {e}");
        }
    }
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn handle(
    stream: TcpStream,
    state: &mut provider::State,
    state_path: &PathBuf,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or_default().to_owned(),
        parts.next().unwrap_or_default().to_owned(),
    );
    let (mut length, mut bearer) = (0usize, false);
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = v.trim().parse().unwrap_or(0),
                "authorization" => bearer = v.trim().starts_with("Bearer ") && v.trim().len() > 7,
                _ => {}
            }
        }
    }
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let answer = if length > MAX_BODY {
        Err(provider::Refusal {
            status: 413,
            body: json!({"detail": {"code": "request_too_large", "message": "the request is too large"}}),
        })
    } else if !bearer {
        // A real provider validates the token against Agent Control.
        Err(provider::Refusal {
            status: 401,
            body: json!({"detail": {"code": "not_authenticated", "message": "a bearer token is required"}}),
        })
    } else {
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        route(&method, path, query, &request, state, state_path)
    };
    let (status, body) = match answer {
        Ok(v) => (200, v),
        Err(r) => (r.status, r.body),
    };
    let text = body.to_string();
    let mut s = stream;
    write!(
        s,
        "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        if status == 200 { "OK" } else { "Refused" },
        text.len()
    )?;
    s.flush()?;
    linger(&s);
    Ok(())
}

/// Closes a connection the way HTTP/1.1 asks of a server that closes after
/// its response (the "Tear-down" section of its message syntax
/// specification): it closes its sending side first, then
/// reads and discards what the client still sends (the body of a request
/// it refused unread, say) until the client closes, within [`LINGER`] and
/// [`LINGER_BYTES`]. Closing a socket with unread input makes the kernel
/// send a reset, and a client that has not read the response yet loses it.
/// Failures here change nothing: the response is already sent.
fn linger(s: &TcpStream) {
    if s.shutdown(Shutdown::Write).is_err() {
        return;
    }
    let until = Instant::now() + LINGER;
    let mut left = LINGER_BYTES;
    let mut sink = [0u8; 8192];
    let mut input = s;
    while left > 0 {
        let Some(wait) = until
            .checked_duration_since(Instant::now())
            .filter(|w| !w.is_zero())
        else {
            return;
        };
        if s.set_read_timeout(Some(wait)).is_err() {
            return;
        }
        match input.read(&mut sink) {
            Ok(0) => return,
            Ok(n) => left = left.saturating_sub(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

fn route(
    method: &str,
    path: &str,
    query: &str,
    request: &Value,
    state: &mut provider::State,
    state_path: &PathBuf,
) -> Result<Value, provider::Refusal> {
    let param = |name: &str| {
        query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_owned())
    };
    match (method, path) {
        ("POST", "/v1/config/expand") => provider::expand(request),
        ("POST", "/v1/config/plan") => provider::plan(state, request, now()),
        ("POST", "/v1/config/apply") => {
            let mut next = state.clone();
            let r = provider::apply(&mut next, request, now())?;
            save(state_path, &next).map_err(|e| provider::Refusal {
                status: 500,
                body: json!({"detail": {"code": "state_unwritable", "message": e.to_string()}}),
            })?;
            *state = next;
            Ok(r)
        }
        ("GET", "/v1/config/export") => Ok(provider::export(
            state,
            param("stack").as_deref(),
            param("generated").as_deref().unwrap_or("all"),
        )),
        _ => Err(provider::Refusal {
            status: 404,
            body: json!({"detail": "Not Found"}),
        }),
    }
}
